#!/usr/bin/env python3
"""Exercise every bound NetOps task with an isolated store and a loopback switch."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import threading
import time

import lab_layout

ROOT = Path(__file__).resolve().parents[1]
common = runpy.run_path(str(ROOT / "scripts/verify-firemon.py"))
tele = runpy.run_path(str(ROOT / "scripts/verify-swtele.py"))
require, MCP = common["require"], common["MCP"]
SOURCE, DEST = "192.0.2.71", "192.0.2.72"


def cli(binary, directory, env, *args):
    proc = subprocess.run([binary, *args, "--environment", "lab", "--json"], env=env, cwd=directory,
                          text=True, capture_output=True, timeout=60)
    require(proc.stdout.strip(), f"netops {args}: {proc.returncode}: {proc.stderr[:400]}")
    return json.loads(proc.stdout)


def patrol_checks(client, binary, directory, env):
    for task in ("endpoint", "dns", "monitor"):
        review = client.call("netops_review", {"case": task})
        native = cli(binary, directory, env, "review", "--case", task)
        require(review["result"]["case"] == task and review["result"]["handoff"]
                and [r["module"] for r in native["result"]["reports"]] == [r["module"] for r in review["result"]["reports"]]
                and all(i["service"]["status"] == "not_verified" and i["verification_steps"] for i in review["result"]["items"]),
                "review must preserve scope and require end-to-end evidence")
    doc = client.call("netops_patrol", {})
    common["require_result"](doc, "netops.patrol", 2)
    data = doc["result"]
    reports = {r["module"]: r for r in data["reports"]}
    require(data["scope"] == "authorized" and doc["status"] == "partial"
            and set(reports) == {"swtele", "wireless", "baseline", "fabric", "bam", "firemon"},
            f"unexpected granted patrol scope: {sorted(reports)}")
    native = cli(binary, directory, env, "patrol")
    require(doc["status"] == native["status"] and
            all(not r["comparable"] for r in data["reports"]),
            "patrol inferred changes from unscheduled evidence")
    common["require_result"](native, "netops.patrol", 2)
    missing = "e_" + "0" * 32
    recheck = client.call("netops_patrol", {"module": "wireless", "event": missing})
    common["require_result"](recheck, "netops.patrol", 2)
    require(recheck["status"] == "partial" and not recheck["result"]["items"]
            and recheck["result"]["matched"] == 0 and recheck["result"]["reports"][0]["gaps"],
            "an unknown event suppressed missing controller evidence")
    invalid = client.send("tools/call", {"name": "netops_patrol", "arguments": {"event": "display-name"}})
    require(invalid.get("isError"), "patrol accepted a display label as an event reference")
    by_module = {r["module"]: r for r in native["result"]["reports"]}
    for module in ("bam", "firemon"):
        expected = by_module[module]
        actual = client.call("netops_patrol", {"module": module})["result"]
        require(actual["reports"] == [reports[module]] == [expected]
                and expected["checked"] == 0 and expected["gaps"],
                f"patrol drill-down changed evidence for {module}")
    for focus in ("ap", "redundancy"):
        scoped = client.call("netops_patrol", {"module": "wireless", "focus": focus})["result"]
        comparison = cli(binary, directory, env, "patrol", "--module", "wireless", "--focus", focus)["result"]
        require([r["module"] for r in scoped["reports"]] == ["wireless"]
                and all(scoped[k] == comparison[k] for k in ("matched", "failures", "needs_verification")),
                "wireless focus changed scope or counters")
    invalid = client.send("tools/call", {"name": "netops_patrol", "arguments": {"focus": "ap"}})
    require(invalid.get("isError"), "overview accepted wireless focus without wireless module")
    invalid = client.send("tools/call", {"name": "netops_patrol", "arguments":{"before": "unpaired"}})
    require(invalid.get("isError"), "overview accepted an unpaired batch")


def diagnosis_checks(client, tools, binary, directory, env):
    fields = tools["netops_diagnose"]["inputSchema"]["properties"]
    symptoms = {"auto", "connect", "slow", "disconnect", "roam", "address", "unreachable"}
    require(set(fields["symptom"]["enum"]) == symptoms and "collect" not in fields,
            "unexpected ticket symptoms or online collection option")
    # The controller fixture is incomplete. No endpoint may be inferred from
    # an unobserved client, including one found in a different wired batch.
    pin = "wireless=wireless-fixture"
    for symptom in sorted(symptoms):
        args = {"target": SOURCE, "symptom": symptom, "collection": [pin]}
        argv = ["diagnose", SOURCE, "--symptom", symptom, "--collection", pin]
        if symptom == "unreachable":
            args["to"] = DEST
            argv.extend(["--to", DEST])
        doc = client.call("netops_diagnose", args)
        common["require_result"](doc, "netops.diagnose", 2)
        result = doc["result"]
        require(doc["status"] == "partial" and result == cli(binary, directory, env, *argv)["result"]
                and result["symptom"] == symptom and result["impact"]["scope"] == "unverified"
                and not result["facts"] and not result["exclusions"] and not result["hypotheses"]
                and result["gaps"] and result["next_steps"] and not doc["next_actions"]
                and doc["evidence"] == ["wireless-fixture"],
                f"{symptom}: offline diagnosis guessed an identity or changed scope")
    login = "fixture-private-user"
    args = {"account": login, "symptom": "connect", "collection": [pin]}
    response = client.send("tools/call", {"name": "netops_diagnose", "arguments": args})
    require(login not in json.dumps(response), "diagnosis disclosed the supplied account")
    if "account" in fields:
        doc = response["structuredContent"]
        common["require_result"](doc, "netops.diagnose", 2)
        expected = cli(binary, directory, env, "diagnose", "--account", login,
                       "--symptom", "connect", "--collection", pin)
        require(doc["result"] == expected["result"] and doc["status"] == "partial"
                and "wireless.incomplete_account_scope" in doc["result"]["gaps"]
                and not doc["result"]["target"] and not doc["result"]["steps"]
                and not doc["next_actions"], "unverified account crossed domains")
    else:
        require(response.get("isError"), "ungranted account lookup was accepted")
    ticket = "wireless=wireless-ticket"
    args["collection"] = [ticket]
    response = client.send("tools/call", {"name": "netops_diagnose", "arguments": args})
    require(login not in json.dumps(response) and "AP-Ticket" not in json.dumps(response),
            "account diagnosis disclosed private labels")
    if "account" in fields:
        doc = response["structuredContent"]
        result = doc["result"]
        expected = cli(binary, directory, env, "diagnose", "--account", login,
                       "--symptom", "connect", "--collection", ticket)
        require(result == expected["result"] and result["impact"]["scope"] == "endpoint"
                and result["target"] == "02:00:5e:10:00:01"
                and any(f["code"] == "wireless.account_resolved" for f in result["facts"])
                and any(h["code"] == "wireless.vlan_conflict" for h in result["hypotheses"]),
                "verified ticket missing the identity or VLAN evidence")
        for claim in result["facts"] + result["hypotheses"] + result["exclusions"]:
            require(claim["evidence"] and set(claim["evidence"]) <= set(result["evidence"]),
                    "claim lost its observation references")
        print("Verified authorized account resolution and VLAN evidence without private labels", flush=True)
    else:
        require(response.get("isError"), "ungranted verified account lookup was accepted")
    for invalid in ({"target": SOURCE, "symptom": "unreachable"},
                    {"target": SOURCE, "symptom": "slow", "collect": True}):
        response = client.send("tools/call", {"name": "netops_diagnose", "arguments": invalid})
        require(response.get("isError"), "invalid ticket accepted")


def handoffs(client, tools):
    values = {"target": "LAB-EDGE", "directory": "capture", "from": "before", "to": "after",
              "output": "evidence.json", "file": "candidate.yml", "script": "reviewed.txt", "batch": "batch",
              "commands-file": "reviewed-commands.txt"}
    for name, row in tools.items():
        if row["_meta"]["gatework.dev/effect"] != "operator_cli":
            continue
        args = {key: values[key] for key in row["inputSchema"].get("required", [])}
        if name == "netops_change_plan_deploy":
            args["script"] = "reviewed.txt"
        doc = client.call(name, args)
        route = doc["result"]["cli"]
        require(doc["status"] == "requires_operator" and route[0] == "netops" and
                doc["next_actions"][0]["route"] == route and ("--environment=lab" in route or ("--environment" in route and "lab" in route)),
                f"{name}: unbound CLI handoff")
        require(all(str(v) in route or any(x.endswith("=" + str(v)) for x in route) for v in args.values()),
                f"{name}: handoff dropped input")


def watch_controls(client):
    forbidden = {"wireless_watch", "swtele_watch", "netops_watch_cancel", "netops_watch_status"}
    require(forbidden.isdisjoint(client.stdio.session.catalog),
            "personal collection exposed a watch or a session control")


def check_inspection_privacy(directory, *documents):
    # Include MCP text content and secondary fields as well as structuredContent.
    forbidden = ("PRIVATE_SENTINEL", "192.0.2.1", "192.0.2.2", "hostname sw", "switchport mode access",
                 " no shutdown", "line protocol is", "packets input", "packets output", "show interfaces",
                 "ntp server ", "show ntp status", "Clock is synchronized", "clock offset is", "root delay is",
                 "authentication port-control", "dot1x pae", "show authentication sessions", "0200.0000.0001",
                 "000000000000000000000001", "Authz Success", "Cisco IOS", "uptime is", "input errors",
                 "Gi1/0/2", "Po81", "show cdp neighbors", "show etherchannel", str(directory))
    wire = json.dumps(documents, ensure_ascii=False)
    require(not any(marker in wire for marker in forbidden), "raw inspection data in reply")


def port_load(url, token, directory, cases):
    """Alternate pinned and current reads on eight independent HTTP sessions."""
    workers, rounds = 8, 5
    barrier = threading.Barrier(workers, timeout=60)

    def worker(index):
        session = MCP(url, token)
        barrier.wait()
        samples = []
        for step in range(rounds):
            fields, expected = cases[(index + step) % 2]
            start = time.perf_counter()
            reply = session.send("tools/call", {"name": "netops_port_check", "arguments": fields})
            elapsed = (time.perf_counter() - start) * 1000
            check_inspection_privacy(directory, reply)
            doc = reply["structuredContent"]
            require(not reply.get("isError") and doc["operation"] == "netops.port.check"
                    and all(doc.get(f) == expected.get(f) for f in ("status", "result", "evidence", "issues")),
                    "concurrent port result or evidence differs from the matching CLI query")
            samples.append((elapsed, doc["request_id"], doc["result"]["selection"]))
        return samples

    # The normal route assertions already trace both modes. Keep the timed
    # HTTP clients off the shared JSONL writer, as in the Baseline load check.
    trace = os.environ.pop("GATEWORK_VERIFY_TRACE", None)
    try:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            samples = [item for batch in pool.map(worker, range(workers)) for item in batch]
    finally:
        if trace is not None:
            os.environ["GATEWORK_VERIFY_TRACE"] = trace
    times = sorted(ms for ms, _, _ in samples)
    require(len({rid for _, rid, _ in samples if rid}) == workers * rounds, "missing or reused port request ID")
    counts = {mode: sum(s == mode for _, _, s in samples) for mode in ("pinned", "current")}
    return {"status": "ok", "operation": "netops.port.check", "http": {
        "workers": workers, "queries": len(times), **counts, "p95_ms": round(times[math.ceil(.95 * len(times)) - 1], 2)}}


def check_port(client, args, directory, env, data, token, tools):
    key = subprocess.check_output([args.fixture, "port", data / "environment.sqlite"], text=True).strip()
    port = {"device_key": key, "port": "Gi1/0/1"}

    def compare(name, fields):
        flags = []
        for k, v in fields.items():
            flags.append("--" + k.replace("_", "-"))
            if v is not True:
                flags.append(v)
        expected = cli(args.cli, directory, env, name + "-check", *flags)
        reply = client.send("tools/call", {"name": f"netops_{name}_check", "arguments": fields})
        check_inspection_privacy(directory, expected, reply)
        if "object_key" in fields:
            wire = json.dumps((expected, reply))
            require("Gi1/0/1" not in wire and "GigabitEthernet1/0/1" not in wire,
                    f"{name}-check: exposed private interface name in object lookup")
        require(not reply.get("isError"), f"{name}-check: MCP failed")
        doc = reply["structuredContent"]
        require(doc["operation"] == f"netops.{name}.check", f"{name}-check: wrong operation")
        for k in ("schema", "operation", "result_version", "result", "evidence", "issues", "status"):
            require(doc.get(k) == expected.get(k), f"{name}-check: CLI and MCP differ on {k}")
        r = doc["result"]
        require(r["environment"] == "lab" and r["device_key"] == key and r["service_recovery"] == "not_verified",
                f"{name}-check: wrong scope or unsupported recovery claim")
        return expected

    def pair(name, scope, runtime_id):
        fields = {**scope, "configuration_id": "port-config", "runtime_id": runtime_id}
        fixed = compare(name, fields)
        r = fixed["result"]
        require(fixed["status"] == "ok" and r["selection"] == "pinned" and len(set(fixed["evidence"])) == 2
                and r["configuration_id"] == "port-config" and r["runtime_id"] == runtime_id
                and fixed["evidence"] == [r["configuration"]["observation_id"], *r["runtime"]["observation_ids"]],
                f"{name}-check: wrong pinned evidence")
        latest = {**scope, "current": True}
        current = compare(name, latest)
        require(current["result"] == {**r, "selection": "current"} and current["evidence"] == fixed["evidence"]
                and current["status"] == fixed["status"], f"{name}-check: current selection changed evidence")
        return (fields, fixed), (latest, current)

    pinned, current = pair("port", port, "port-state")
    fields, expected = pinned
    r = expected["result"]
    require(r["admin_comparison"] == "consistent" and r["link_observation"] == "link_down"
            and r["configuration"]["shutdown_line"] == 6 and r["configuration"]["object_key"], "invalid port correlation")
    missing = compare("port", {**fields, "runtime_id": "absent"})
    require(missing["status"] == "partial" and missing["result"]["admin_comparison"] == "unknown"
            and missing["issues"][0]["code"] == "swtele.member_unavailable", "missing evidence accepted")

    (_, clock), _ = pair("clock", {"device_key": key}, "port-clock")
    c = clock["result"]
    require(c["sync_observation"] == "synchronized" and c["source_comparison"] == "matched"
            and c["runtime"]["offset_ms"] == -0.125 and c["configuration"]["servers"] == 1,
            "incorrect clock or NTP source comparison")

    (_, access), _ = pair("access", port, "port-access")
    a = access["result"]
    require(a["authorization_observation"] == "authorized" and a["method_comparison"] == "matched"
            and a["runtime"]["dot1x_authorized"] == 1
            and a["configuration"]["object_key"] == r["configuration"]["object_key"],
            "incorrect authorization or port identity")

    # Pinned releases without object resolution still support explicit port names.
    resolvers = {name for name in ("port", "access", "clock", "uplink")
                 if "object_key" in tools[f"netops_{name}_check"]["inputSchema"]["properties"]}
    if resolvers:
        require(resolvers == {"port", "access"}, "inconsistent object lookup catalog")
        for name, named in (("port", expected), ("access", access)):
            selector = {"device_key": key, "object_key": r["configuration"]["object_key"],
                        "configuration_id": "port-config", "runtime_id": named["result"]["runtime_id"]}
            resolved = compare(name, selector)
            require(all(resolved.get(k) == named.get(k) for k in ("status", "result", "issues", "evidence")),
                    f"{name}-check: object and named lookups disagree")
            unknown = compare(name, {**selector, "object_key": "a" * 64})
            require(unknown["status"] == "partial" and unknown["issues"][0]["code"] == "baseline.interface_not_found"
                    and unknown["result"]["next_step"] == "verify_interface_mapping"
                    and not unknown["result"].get("runtime") and not unknown.get("evidence"),
                    f"{name}-check: mismatched object reached runtime")

    # A different dimension on the right device is not a substitute for missing evidence.
    for name, scope, wrong, gap, verdict in (
        ("clock", {"device_key": key}, "port-access", "swtele.ntp_unavailable", "sync_observation"),
        ("access", port, "port-clock", "swtele.access_sessions_unavailable", "authorization_observation"),
    ):
        missing = compare(name, {**scope, "configuration_id": "port-config", "runtime_id": wrong})
        require(missing["status"] == "partial" and missing["result"][verdict] == "unknown"
                and missing["issues"][0]["code"] == gap and len(missing["evidence"]) == 1,
                f"{name}-check: crossed runtime dimensions")

    samples = {**port, "previous_id": "uplink-before", "runtime_id": "uplink-after"}
    uplink = compare("uplink", samples)
    u = uplink["result"]
    require(uplink["status"] == "findings" and u["previous_id"] == samples["previous_id"]
            and u["runtime_id"] == samples["runtime_id"] and u["counter_assessment"] == "growth"
            and u["crc_delta"] == "2" and u["input_errors_delta"] == "3"
            and u["neighbor_comparison"] == u["aggregate_comparison"] == "same"
            and len(set(uplink["evidence"])) == 8
            and uplink["evidence"] == u["previous"]["observation_ids"] + u["runtime"]["observation_ids"],
            "incorrect uplink deltas, continuity, or evidence")
    duplicate = compare("uplink", {**samples, "previous_id": samples["runtime_id"]})
    require(duplicate["status"] == "partial" and duplicate["issues"][0]["code"] == "swtele.session_reused"
            and duplicate["result"]["counter_assessment"] == "unknown"
            and not {"crc_delta", "input_errors_delta"}.intersection(duplicate["result"]),
            "reused uplink sample became a measured delta")

    if args.load:
        require(not client.stdio, "port load requires managed HTTP")
        report = port_load(client.url, token, directory, (pinned, current))
        output = json.dumps(report, separators=(",", ":"))
        args.load.write_text(output + "\n")
        print(output, flush=True)


def exercise(args, directory):
    env = tele["setup"](directory, ("127.0.0.1",))
    env = {k: v for k, v in env.items() if not k.startswith("NETOPS_")}
    env.update(NETOPS_DEVICE_USERNAME="fixture", NETOPS_DEVICE_PASSWORD="fixture")
    data = lab_layout.lab(directory) / "data"
    subprocess.run([args.fixture, "evidence", data / "environment.sqlite"], check=True)
    now = datetime.now(timezone.utc).isoformat()
    # Replace the empty CDP answer before export so one ordered command set
    # serves the offline import and the loopback SSH fixture.
    cdp = "Device-ID: peer\nInterface: Ethernet1/7, Port ID (outgoing port): Ethernet1/2\nTotal entries displayed: 1"
    captures = tele["captures"](directory, "after", ("127.0.0.1",), now,
                                 extra={"show cdp neighbors detail": cdp}, fixture=args.fixture)
    switch = captures / "127.0.0.1"
    with tele["switch"](directory, args.ssh, switch, env) as trace:
        imported = cli(args.cli, directory, env, "cache", "import", str(captures))["result"]
        require(imported and imported.get("snapshot"), "missing bound runtime import")
        snapshot = imported["snapshot"]
        backup = directory / "config-backup"
        backup.mkdir()
        (backup / "LAB-EDGE-127.0.0.1.txt").write_text("hostname LAB-EDGE\ninterface Ethernet1/7\n  switchport\n")
        config = cli(args.cli, directory, env, "cache", "import", str(backup))["result"]["snapshot"]
        with common["server"](args.net_mcp, directory, env, "collect,plan,verify", module="netops") as (first, token):
            client = MCP(first.removesuffix("firemon") + "netops", token)
            tools = {}
            params = {}
            while True:
                page = client.send("tools/list", params)
                tools.update((r["name"], r) for r in page["tools"])
                if not page.get("nextCursor"):
                    break
                params = {"cursor": page["nextCursor"]}
            require(tools and all(name.startswith("netops_") for name in tools), "unexpected HTTP catalog")
            fields = tools["netops_describe"]["inputSchema"]["properties"]
            paged = "offset" in fields
            if paged:
                described = []
                offset = 0
                while True:
                    result = client.call("netops_describe", {"module": "netops", "offset": offset})
                    rows = result["result"]
                    require(len(rows) <= 25 and all("input_schema" not in r for r in rows), "expected lightweight catalog page")
                    described.extend(rows)
                    offset = result["pagination"].get("next_offset")
                    if offset is None:
                        break
                detail = client.call("netops_describe", {"operation": "netops.path"})["result"]
                require("input_schema" in detail and "output_schema" in detail, "detail omitted operation schemas")
            else:
                described = client.call("netops_describe", {"full": True} if "full" in fields else {})["result"]
            require({r["id"] for r in described if r["id"].startswith("netops.")} == {r["_meta"]["gatework.dev/operation"] for r in tools.values()},
                    "HTTP describe and tools/list disagree")
            before = tele["trace_commands"](trace)
            patrol_checks(client, args.cli, directory, env)
            require(tele["trace_commands"](trace) == before, "patrol triggered collection")
            subprocess.run([args.fixture, "ticket", data / "environment.sqlite"], check=True)
            diagnosis_checks(client, tools, args.cli, directory, env)
            require(tele["trace_commands"](trace) == before, "diagnosis triggered collection")
            for key, cli_args, fields in [
                ("locate", ["locate", SOURCE], {"target": SOURCE}),
                ("check", ["check", "--select", "site=campus"], {"select": ["site=campus"]}),
                ("diagnose", ["diagnose", SOURCE, "--collection", "swtele=swtele-fixture"],
                 {"target": SOURCE, "collection": ["swtele=swtele-fixture"]}),
                ("diagnose_endpoint", ["diagnose", "endpoint", SOURCE, "--collection", "swtele=swtele-fixture"],
                 {"target": SOURCE, "collection": ["swtele=swtele-fixture"]}),
                ("path", ["path", SOURCE, DEST, "--collection", "swtele=swtele-fixture"],
                 {"source": SOURCE, "destination": DEST, "collection": ["swtele=swtele-fixture"]}),
            ]:
                expected = cli(args.cli, directory, env, *cli_args)
                actual = client.call("netops_" + key, fields)
                for field in ("schema", "operation", "result_version", "status", "result", "evidence", "issues", "next_actions", "pagination"):
                    # A managed endpoint must withhold suggestions outside the caller's
                    # authorized inventory. All returned operations must be native.
                    if field == "next_actions" and not client.stdio:
                        allowed = {r["operation"] for r in expected.get(field, [])}
                        require(all(r["operation"] in allowed for r in actual.get(field, [])),
                                f"{key}: unexpected HTTP follow-up")
                    else:
                        require(actual.get(field) == expected.get(field), f"{key}: native and HTTP differ on {field}")
                require(actual["evidence"], key + ": lost stored evidence")
                if key == "locate":
                    edge_key = actual["result"][0]["device_key"]
                if key == "check":
                    require(any(r.get("rule") == "fixture.crc" for r in actual["result"]) and actual["issues"], "check lost its finding or missing controller coverage")
                if key == "diagnose_endpoint":
                    replay = actual["result"]["replay"]
                    require([r["collection_id"] for r in replay["collections"]] == ["swtele-fixture"] and
                            replay["service"] == "not_verified", "first-hop replay changed scope")
                if key == "diagnose":
                    require([r["collection_id"] for r in actual["result"]["collections"]] == ["swtele-fixture"]
                            and not actual["next_actions"], "diagnosis left the pinned batch")
                if key == "path":
                    require("swtele-fixture" in [r["collection_id"] for r in actual["result"]["collections"]],
                            "path ignored fixed collection")
            sample_id = "c" * 32
            receipt = dict(id=sample_id, environment="lab", module="swtele", digest="a"*64,
                           started_at="2025-01-02T10:00:00Z", deadline="2025-01-02T10:15:00Z",
                           state="cancelled", slots=[dict(scheduled_at="2025-01-02T10:00:00Z",
                                                         state="collected", collection_id="swtele-fixture")])
            samples = data / "jobs/netops/samples"
            samples.mkdir(parents=True, exist_ok=True, mode=0o700)
            sample = samples / (sample_id+".json")
            sample.write_text(json.dumps(receipt))
            sample.chmod(0o600)
            require({tool for tool in tools if tool.startswith("netops_schedule_")} == {"netops_schedule_sample_status"},
                    "sample execution or preparation reachable from MCP")
            status = client.call("netops_schedule_sample_status", {"id":sample_id})
            expected = cli(args.cli, directory, env, "schedule", "sample", "status", "--id", sample_id)
            require(status["result"] == expected["result"] == receipt, "sample evidence differs")
            for name in ("settings_explain", "jobs_status"):
                doc = client.call("netops_" + name, {"module": "swtele"})
                expected = cli(args.cli, directory, env, *name.split("_"), "--module", "swtele")
                if name == "settings_explain":
                    # The MCP host adds a per-process worker cap of eight.
                    row, = expected["result"]["modules"]
                    require(row["refresh_mode"] == "offline" and row["config_versions"] == 3
                            and (row["fast"], row["runtime"], row["running_config"]) == ("30m0s","2h0m0s","48h0m0s"),
                            "unexpected defaults")
                    if row["effective"] > 8:
                        row.update(effective=8, limits=["host"])
                require(doc["result"] == expected["result"] and doc["result"] is not None,
                        f"{name}: service and CLI differ")
            for name in ("access", "clock", "port", "uplink"):
                fields = {"device_key": edge_key, "runtime_id": "swtele-fixture"}
                if name != "clock":
                    fields["port"] = "Ethernet1/7"
                if name == "uplink":
                    fields["previous_id"] = "swtele-before"
                else:
                    fields["configuration_id"] = "missing-config"
                doc = client.call("netops_" + name + "_check", fields)
                require(doc["status"] == "partial" and doc["result"]["device_key"] == edge_key
                        and doc["result"]["runtime_id"] == "swtele-fixture" and doc["issues"],
                        f"{name}: missing input should preserve device identity and evidence gap")
            retention = client.call("netops_history_status", {})["result"]
            require(retention["policy"]["full_days"] == 7 and retention["policy"]["daily_days"] == 30,
                    "unexpected evidence retention policy")
            comparison = client.call("netops_compare", {"module": "swtele", "before": "swtele-before",
                                                       "after": "swtele-fixture"})["result"]
            require(comparison["before"] == "swtele-before" and comparison["after"] == "swtele-fixture",
                    "comparison changed pinned scope")
            # Only SWTele evidence exists in this lab. Neither source may fall
            # back to the current snapshot or report a clean compliance result.
            correlation = client.call("netops_fabric_compliance", {
                "fabric_collection_id": "missing-fabric", "baseline_collection_id": "missing-baseline",
                "subject_id": "device-ref",
            })
            report = correlation["result"]
            require(correlation["status"] == "partial" and correlation["operation"] == "netops.fabric.compliance"
                    and any(issue["code"] == "source_unavailable" for issue in correlation["issues"])
                    and report["fabric"] == {"module": "fabric", "collection_id": "missing-fabric"}
                    and report["baseline"] == {"module": "baseline", "collection_id": "missing-baseline"}
                    and report["subject_id"] == "device-ref" and report["same_configuration"] is False
                    and report["baseline_counts"] == {}, "unavailable sources must leave a pinned compliance gap")
            check_port(client, args, directory, env, data, token, tools)
            if client.stdio:
                watch_controls(client)
            handoffs(client, tools)
            fixed = {"select": ["id=LAB-EDGE"]}
            for name, fields in [("settings_show", {}), ("settings_validate", {}), ("settings_defaults", {}),
                                 ("inventory_list", fixed), ("inventory_list_live", fixed),
                                 ("collect", fixed), ("cache_status", {}), ("snapshot_list", {}),
                                 ("snapshot_show", {"target": snapshot}), ("topology_discover", {"snapshot": snapshot}),
                                 ("topology_discover_live", fixed), ("topology_discover_collect", fixed)]:
                doc = client.call("netops_" + name, fields)
                require(doc["result"] is not None, f"{name}: missing professional result")
            for name in ("netops_backup_plan", "netops_change_plan_live", "netops_change_plan_collect"):
                if name in tools and tools[name]["_meta"]["gatework.dev/effect"] != "operator_cli":
                    doc = client.call(name, fixed)
                    require(doc["result"] is not None, name + ": missing scoped preview")
            save = client.call("netops_change_plan_save", {"snapshot": config, **fixed})["result"]
            require(save["kind"] == "save" and save["save"] and save["snapshot"] == config
                    and set(save["save_procedures"]) == set(save["configuration_baselines"]) == {"LAB-EDGE"}
                    and save == cli(args.cli, directory, env, "change", "--show", save["digest"])["result"],
                    "save procedure or reviewed configuration was not bound to the selected device")
            rejected = client.send("tools/call", {"name": "netops_change_plan",
                                                  "arguments": {"snapshot": snapshot, **fixed}})
            denied = rejected.get("structuredContent", {})
            failed = denied.get("result") or {}
            require(not rejected.get("isError") and denied.get("status") == "partial"
                    and failed.get("success") is False and not failed.get("digest")
                    and [(r.get("identity"), r.get("failure")) for r in failed.get("receipts", [])] ==
                    [("unavailable", "incomplete")], f"expected explicit rejection of untrusted import: {denied}")
            # The explicit collection above verified both answers over the
            # loopback session. Only that private active cache can be reused.
            commands = tele["trace_commands"](trace)
            require("show cdp neighbors detail" in commands and "show running-config" in commands,
                    "the loopback switch was not queried for both inputs")
            plan = client.call("netops_change_plan", fixed)["result"]
            require("digest" in plan and tele["trace_commands"](trace) == commands,
                    f"expected a cached topology plan, got {plan}")
            reviewed = client.call("netops_change_show", {"reference": plan["digest"]})
            require(reviewed["result"] == cli(args.cli, directory, env, "change", "--show", plan["digest"])["result"],
                    "review differs from the persisted native plan")
            # A durable started journal with no finish marker must stay explicitly incomplete.
            attempt = subprocess.check_output([args.fixture, "attempt", data / "changes/netops",
                                               plan["digest"]], text=True).strip()
            doc = client.call("netops_change_verify", {"reference": attempt})
            require(doc["result"]["state"] == "incomplete" and doc["result"]["attempt"] == attempt,
                    "uncertain execution was declared completed")
            print(f"NetOps CLI/MCP agree on pinned diagnosis, path and mixed check, reviewed topology plan {plan['digest']}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--load", nargs="?", type=Path, const=Path("port-load.json"), metavar="REPORT",
                        help="measure concurrent managed HTTP port checks and save a JSON summary")
    for name in ("net-mcp", "cli", "fixture", "ssh"):
        parser.add_argument("--" + name, required=True, type=lambda path: Path(path).resolve(strict=True))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="netops-routes-") as tmp:
        exercise(args, Path(tmp) / "lab")


if __name__ == "__main__":
    main()
