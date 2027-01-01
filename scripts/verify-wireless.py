#!/usr/bin/env python3
"""Compare Wireless CLI, Streamable HTTP, loopback Comware SSH and real Codex jobs."""
import argparse
import contextlib
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import runpy
import select
import shlex
import socket
import subprocess
import tempfile
import time

import lab_layout
import replay_checks
import runtime_fixture
import stdio_client
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
common = runpy.run_path(str(ROOT / "scripts/verify-firemon.py"))
MCP, server, require = (common[k] for k in ("MCP", "server", "require"))
FILES = ("clients", "dot1x", "mac", "aps", "bss", "conflicts", "blocked", "config")
AC1, AC2 = "198.51.100.1", "198.51.100.2"
SCOPE = {"select": ["id=ac1"]}
DUTY_READS = {"coverage", "redundancy"}
ATOMIC = DUTY_READS | {
    "collection_resolve", "controller_list", "controller_get", "ap_list", "ap_get", "ap_check", "ap_peers",
    "radio_list", "bss_list", "assessment_list", "risk_summary", "risk_list", "risk_compare",
    "client_list", "client_associations", "auth_sessions", "client_diagnose",
    "config_aps", "config_services", "radio_check", "service_check",
}
MAC = "0200-5e10-0001"
IP = "192.0.2.10"
STAMP = "2026-11-13T07:47:00Z"


def artifact_dir(directory):
    return lab_layout.lab(directory) / "artifacts"


def env_for(directory):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("WIRELESS_", "GATEWORK_", "NET_MCP_", "NC_"))}
    env.update(GATEWORK_HOME=str(lab_layout.root(directory)),
               GATEWORK_ENVIRONMENT="lab")
    return env


def setup_inventory(directory, live=False):
    directory.mkdir(parents=True, exist_ok=False)
    conf = lab_layout.init(directory)
    (conf / "wireless.yml").write_text("{}\n")
    (conf / "environment.yml").write_text("inventory: devices.yml\n")
    hosts = ("127.0.0.1",) if live else (AC1, AC2)
    devices = [f"  - {{id: ac{i}, name: AC-{i}, platform: h3c_wireless, mgmt: {host}, site: {site}}}"
               for i, (host, site) in enumerate(zip(hosts, ("hq", "branch")), 1)]
    (conf / "devices.yml").write_text("devices:\n" + "\n".join(devices) + "\n")
    return hosts


def setup(directory, source, live=False):
    hosts = setup_inventory(directory, live)
    art = artifact_dir(directory)
    rows, changed = [], []
    for name in FILES:
        body = (source / "vendors/h3c/testdata" / (name + ".txt")).read_bytes()
        if name == "config":
            # A fixed AP channel and an AP-specific VLAN deliberately disagree
            # with the observed BSS. No real endpoint or secret is needed.
            extra = (b"wlan ap AP-1F-01 model WA6330\n radio 1\n"
                     b"  channel 36\n  service-template corp vlan 123\n#\n")
            body = body.replace(b"\nreturn\n", b"\n" + extra + b"return\n")
        command = body.decode().splitlines()[0].strip()
        rows.append(runtime_fixture.sample(command, body, STAMP, "<AC-1>"))
        if name == "config":
            content = body.replace(b"\nreturn\n", b"\nwlan static-blacklist mac-address 0200-5e10-0001\nreturn\n")
            changed.append(runtime_fixture.sample(command, content, "2026-11-13T07:48:00Z", "<AC-1>"))
        else:
            changed.append(rows[-1])
    runtime_fixture.export(directory, art / "captures" / hosts[0], rows)
    if not live:
        timeout = runtime_fixture.sample("display wlan client verbose", b"", STAMP, "<AC-2>", "timeout")
        for label, records in (("partial", rows), ("blacklist", changed)):
            runtime_fixture.export(directory, art / label / AC1, records)
            runtime_fixture.export(directory, art / label / AC2, [timeout])
    (art / "stations.txt").write_text("# Wireless lab ticket\nalice\n")
    env = env_for(directory)
    (directory / "env.sh").write_text("".join(f"export {k}={shlex.quote(v)}\n" for k, v in env.items()
                                             if k.startswith("GATEWORK_")))
    return env


def native(binary, directory, args, env=None, codes=(0, 1, 3, 4)):
    cmd = [binary, *args, "--environment", "lab", "--json"]
    proc = subprocess.run(cmd, cwd=directory, env=env or env_for(directory), capture_output=True, text=True, timeout=50)
    require(proc.returncode in codes and proc.stdout, f"CLI {args}: exit {proc.returncode} {proc.stderr[:600]}")
    return json.loads(proc.stdout)


def pinned(binary, directory, mode):
    args = ["cache", "import", str(artifact_dir(directory) / mode)]
    if mode == "captures":
        args.extend(["--select", "id=ac1"])
    return native(binary, directory, args)["result"]["snapshot"]


@contextlib.contextmanager
def service(binary, directory, env):
    with server(binary, directory, env, "collect,plan,verify", module="wireless") as (url, token):
        yield url.removesuffix("firemon") + "wireless", token


def call(client, name, args=None):
    reply = client.send("tools/call", {"name": "wireless_" + name, "arguments": args or {}})
    payload = reply.get("structuredContent")
    require(isinstance(payload, dict), f"{name} missing structured result: {str(reply)[:380]}")
    return payload


def json_args(args):
    flags = []
    for key, value in args.items():
        if isinstance(value, bool):
            if value:
                flags.append("--" + key)
        else:
            for v in value if isinstance(value, list) else [value]:
                flags.extend(["--" + key, str(v)])
    return flags


def read_cases():
    return [
        ("lookup", [], MAC, {}), ("find", ["find"], IP, {}), ("client", ["client"], MAC, {}),
        ("ap", ["ap"], None, {}), ("ap", ["ap"], None, {"weak": 45}),
        ("auth", ["auth"], None, {"method": "dot1x", "vlan": "120"}),
        ("conflicts", ["conflicts"], None, {"ip": "192.0.2.11"}),
        ("rf", ["rf"], None, {"band": "5", "top": 2}),
        ("roam", ["roam"], None, {"since": "24h", "top": 2}), ("roam", ["roam"], MAC, {}),
        ("summary", ["summary"], None, {}), ("health", ["health"], None, {}),
        ("block_list", ["block", "list"], None, {}),
    ]


@contextlib.contextmanager
def controller(fixture, directory):
    with (directory / "ssh.log").open("w") as log:
        proc = subprocess.Popen([fixture, "--wireless", artifact_dir(directory) / "captures/127.0.0.1"],
                                stdout=subprocess.PIPE, stderr=log, text=True)
        try:
            require(select.select([proc.stdout], [], [], 90)[0], "loopback controller startup timed out")
            address, key = proc.stdout.readline().strip().split(" ", 1)
            host, port = address.split(":")
            require(host == "127.0.0.1" and 0 < int(port) < 65536, "non-loopback controller")
            conf = lab_layout.config(directory)
            (conf / "known_hosts").write_text(f"[{host}]:{port} {key}\n")
            (conf / "environment.yml").write_text(f"inventory: devices.yml\nssh: {{port: {port}, known_hosts: known_hosts, "
                                              "login_timeout: 10s, command_timeout: 15s}\n")
            env = env_for(directory)
            env.update(NC_DEVICE_USERNAME="fixture", NC_DEVICE_PASSWORD="fixture")
            yield proc, env
        finally:
            proc.terminate()
            proc.wait(timeout=10)


def catalog(client, binary):
    def cli(path):
        help_text = lab_layout.cli_help(binary, *path).partition("操作选项：")[0]
        # Cobra leaves just one space after the longest command (associations).
        children = [v for v in re.findall(r"^  ([a-z][a-z0-9-]*) +\S", help_text, re.M)
                    if v not in ("completion", "help", "wireless")]
        if not children:
            return {"_".join(path)}
        return set().union(*(cli([*path, child]) for child in children))
    paths = cli([])
    inspect = (paths & DUTY_READS) | {name.removeprefix("inspect_") for name in paths if name.startswith("inspect_")}
    require(inspect == ATOMIC, f"incomplete inspect directory: {sorted(inspect ^ ATOMIC)}")
    actions = {name for name in paths if not name.startswith("inspect_")} - DUTY_READS
    require("patrol" in actions, "missing native patrol route")
    actions.remove("change")
    actions |= {"lookup", "change_plan", "change_show", "change_apply", "change_verify"}
    variants = {"collect_preview", "cache_import_preview", "settings_import_preview", "health_collect"}
    variants |= {name + "_live" for name, _, _, _ in read_cases()}
    # Only a dry-run import is callable over MCP. Installation is local CLI work.
    expected = {"wireless_" + name for name in (actions - {"cache_import"}) | variants | replay_checks.ACTIONS | inspect}
    if client.stdio:
        expected.discard("wireless_watch")
    actual = client.tools()
    require(actual == expected, f"catalog mismatch {sorted(actual ^ expected)}")
    prompts = client.send("prompts/list", {})["prompts"]
    expected_prompts = {"wireless_" + name for name in ("evidence", "station", "radio", "health_watch", "station_change")}
    expected_prompts |= {"wireless_station_evidence", "wireless_ap_evidence", "wireless_risk_review"}
    expected_prompts |= {"wireless_collection_selection", "wireless_ap_redundancy", "wireless_risk_triage", "wireless_shift_review"}
    if client.stdio:
        expected_prompts.discard("wireless_health_watch")
    require({p["name"] for p in prompts} == expected_prompts, "unexpected Wireless prompt catalog")
    for prompt in prompts:
        require(client.send("prompts/get", {"name": prompt["name"]})["messages"], "empty prompt")
    print(f"MCP: {len(actual)} Wireless routes, {len(actions) + len(inspect)} native CLI actions, {len(prompts)} prompts", flush=True)


def verify_settings_handoff(client, directory):
    settings_file = lab_layout.config(directory) / "wireless.yml"
    previous = settings_file.read_bytes()
    candidate = "candidate settings.yml"
    (artifact_dir(directory) / candidate).write_text("history_days: 7\n")
    settings = {"file": candidate, "replace": True}
    check = call(client, "settings_import_preview", settings)
    require(check["status"] == "ok" and previous == settings_file.read_bytes(), "settings replace preview failed")
    schema = client.tool_schemas()["wireless_settings_import"]
    if "file" in schema["properties"]:
        publish = call(client, "settings_import", settings)
        expected = ["wireless", "settings", "import", "--environment", "lab", "--replace=true", "--", candidate]
        invalid_settings = [{"file": "../outside.yml"}, {"file": candidate, "replace": "true"}]
        if "file" in schema.get("required", []):
            invalid_settings.append({})
    else:
        # Published Wireless versions with a generic handoff only accept a template request.
        publish = call(client, "settings_import")
        expected = ["wireless", "settings", "import", "FILE"]
        if not client.stdio:
            expected += ["--environment", "lab"]
        invalid_settings = [settings]
    argv = publish["result"]["cli"]
    require(publish["status"] == "requires_operator" and stdio_client.cli_environment(argv) == expected and
            publish["next_actions"][0]["route"] == argv, f"unexpected settings handoff {publish}")
    for args in invalid_settings:
        invalid = call(client, "settings_import", args)
        require(invalid["result"] is None and invalid.get("issues"), f"settings import accepted {args}")
    require(previous == settings_file.read_bytes(), "settings handoff changed the installed file")


def private_projection(doc):
    encoded = json.dumps(doc)
    require(not any(text in encoded for text in ("alice", "Corp", "AP-1F-01", '"username"', '"ssid"', '"ap_name"',
                                                 "display wlan", "reset wlan", "wlan static-blacklist")),
            f"{doc['operation']} returned a protected field or raw command")


def compare_projection(actual, expected):
    """Omitted fields may differ. Returned facts, list order and types must match."""
    def subset(value, original):
        if type(value) is not type(original):
            return False
        if isinstance(value, dict):
            return all(k in original and subset(v, original[k]) for k, v in value.items())
        if isinstance(value, list):
            return len(value) == len(original) and all(subset(a, b) for a, b in zip(value, original))
        return value == original

    private_projection(actual)
    require(all(actual.get(k) == expected[k] for k in ("operation", "schema", "status", "result_version"))
            and subset(actual.get("result"), expected["result"]),
            f"{expected['operation']} projection differs from CLI: {str(actual)[:380]}")


def verify_disclosure(client, snapshot):
    scope = {"snapshot": snapshot, "select": ["id=ac1"]}
    for name, args in (("find", {"target": "alice"}), ("ap", {"target": "AP-1F-01"}),
                       ("change_plan", {"action": "kick", "file": "stations.txt"})):
        reply = call(client, name, {**args, **scope})
        require(reply.get("result") is None and reply.get("issues"), f"accepted private selector in {name}")
    props = client.tool_schemas()["wireless_auth"]["properties"]
    private = {"user", "ssid", "include_sensitive"}
    if client.stdio:
        require(private.isdisjoint(props), "personal catalog advertised sensitive selectors")
        return
    require(private <= set(props), "missing authorized selectors")
    named = {**scope, "include_sensitive": True}
    station = call(client, "find", {**named, "target": "alice"})["result"]["clients"][0]["client"]
    require(station["username"] == "alice" and station["ap_name"] == "AP-1F-01", "authorized lookup lost names")
    auth = call(client, "auth", {**named, "method": "dot1x", "user": "alice", "ssid": "Corp", "vlan": "120"})
    require(auth["result"][0]["session"]["username"] == "alice", "authorized auth selector lost its result")
    require(call(client, "ap", {**named, "target": "AP-1F-01"})["result"], "authorized AP query failed")
    private_projection(call(client, "find", {**scope, "target": MAC}))


def verify_offline(client, binary, directory, snapshot, partial):
    for name, command, target, options in read_cases():
        scope = {"snapshot": snapshot, "select": ["id=ac1"], **options}
        expected = native(binary, directory, command + ([target] if target else []) + json_args(scope))
        actual = call(client, name, {**scope, **({"target": target} if target else {})})
        compare_projection(actual, expected)
    verify_disclosure(client, snapshot)
    member = call(client, "snapshot_show", {"target": partial})["result"]["members"]
    require({m["device"]["id"]: m["status"] for m in member} == {"ac1": "available", "ac2": "partial"},
            "partial snapshot lost controller identity")
    query = call(client, "find", {"target": MAC, "snapshot": partial})
    private_projection(query)
    require(query["status"] == "partial" and query["result"]["clients"][0]["client"]["mac"] == "02:00:5e:10:00:01"
            and failed_controller(query), "partial search must preserve the station and AC2 failure")
    rows = query["evidence"]["controllers"]
    require(len({r["device_key"] for r in rows}) == 2 and
            all(re.fullmatch("[0-9a-f]{64}", r["device_key"]) for r in rows), "missing or duplicate AC device key")
    for name, args in (("find", {"target": MAC, "environment": "other"}),
                       ("cache_import_preview", {"file": "../captures"}),
                       ("change_plan", {"file": "../stations.txt", "action": "block"})):
        if client.stdio and "environment" in args:
            continue  # The aggregate client can explicitly select an environment.
        invalid = call(client, name, args)
        require(invalid["result"] is None and invalid.get("issues"), f"{name} accepted out-of-scope input")
    for name in ("cache_status", "settings_show", "settings_validate", "snapshot_list"):
        result = call(client, name)
        expected = native(binary, directory, name.split("_"))
        if name == "cache_status":
            lab_layout.stable_windows(result["result"])
            lab_layout.stable_windows(expected["result"])
        compare_projection(result, expected)
    verify_settings_handoff(client, directory)
    require(call(client, "cache_prune")["status"] == "requires_operator", "cache prune did not hand off")
    artifact = {"file": "captures", "select": ["id=ac1"]}
    preview = call(client, "cache_import_preview", artifact)["result"]
    require(preview["snapshot"] == snapshot and preview["dry_run"], "preview changed capture identity or installed data")
    # A stored configuration proves presence or absence. A failed controller cannot prove either.
    installed = stdio_client.local_import("wireless", env_for(directory), artifact_dir(directory) / "blacklist", cli=binary)
    require(not installed["result"]["dry_run"], "local import unexpectedly used preview mode")
    imported = installed["result"]["snapshot"]
    coverage = call(client, "block_list", {"snapshot": imported})["result"]
    require(coverage["entries"].get("02:00:5e:10:00:01") == ["ac1"] and coverage["unknown"] == ["ac2"],
            "missing static blacklist or controller incorrectly marked absent")
    for name in ("kick", "block", "unblock"):
        args = {"action": name, "snapshot": snapshot, "select": ["id=ac1"]}
        if name == "block":
            if client.stdio:
                args.update(target=MAC, save=True)
            else:
                args.update(file="stations.txt", save=True, include_sensitive=True)
        elif name == "kick":
            args["target"] = IP
        else:
            args.update(targets=[MAC], all=True)
        proposed = call(client, "change_plan", args)["result"]
        review = call(client, "change_show", {"reference": proposed["plan_id"]})
        compare_projection(review, native(binary, directory, ["change", "--show", proposed["plan_id"]]))
        require(review["result"]["plan_id"] == proposed["plan_id"], "plan identity changed in review")
        require(proposed["steps"][0]["action"] == name, "wrong planned action")
        if name == "block":
            require(len(proposed["steps"]) == 2 and proposed["steps"][1]["requires"] == proposed["steps"][0]["step"],
                    "block and kick dependency missing")
    print("MCP projected from native CLI: fixed-snapshot queries, full and partial import, filters, settings and three change actions",
          flush=True)


def compare_reference(reference, binary, directory, snapshot):
    for name, command, target, options in read_cases():
        args = command + ([target] if target else []) + json_args({**options, "snapshot": snapshot, "select": ["id=ac1"]})
        want = native(reference, directory, args)
        actual = native(binary, directory, args)
        require(actual["result"] == want["result"] and actual["status"] == want["status"],
                f"reference CLI differs for {name}")
    version = subprocess.check_output([reference, "--version"], text=True).strip()
    print(f"{reference}: {version}, {len(read_cases())} read cases match the current CLI", flush=True)


def failed_controller(doc):
    evidence = doc.get("evidence")
    controllers = evidence.get("controllers", []) if isinstance(evidence, dict) else []
    return any(receipt.get("device", {}).get("id") == "ac2" and
               any(d["dimension"] == "clients" and d["status"] == "failed" and
                   any(c.get("failure") == "timeout" for c in d.get("commands", [])) for d in receipt["dimensions"])
               for receipt in (row.get("receipt") or {} for row in controllers))


def commands(directory):
    return [json.loads(line.removeprefix("received ")) for line in (directory / "ssh.log").read_text().splitlines()]


def watch_cancel(client, directory):
    # Use a real TCP connection, and close only the outstanding watch request.
    require(client.headers["MCP-Protocol-Version"] == "2025-11-25", "expected the negotiated 2025 HTTP protocol")
    url = urlsplit(client.url)
    conn = http.client.HTTPConnection(url.hostname, url.port, timeout=10)
    reads = commands(directory).count("display wlan client verbose")
    client.request += 1
    params = {"name": "wireless_watch", "arguments": {**SCOPE, "interval": "30s", "rounds": 3},
              "_meta": {"progressToken": "first-observation"}}
    body = json.dumps({"jsonrpc": "2.0", "id": client.request, "method": "tools/call", "params": params})
    try:
        conn.request("POST", url.path, body=body, headers=client.headers)
        sock = conn.sock
        response = conn.getresponse()
        require(response.getheader("Content-Type", "").startswith("text/event-stream"), "watch progress requires SSE")
        for line in response:
            if not line.startswith(b"data:") or not line[5:].strip():
                continue
            message = json.loads(line[5:])
            require(message.get("method") == "notifications/progress", "watch ended before the first round")
            progress = message["params"]
            require(progress["progressToken"] == "first-observation", "wrong watch progress token")
            event = progress["_meta"]["gatework.dev/progress"]
            if event["kind"] == "round":
                require(event["completed"] == 1, "wrong watch round")
                break
        else:
            raise RuntimeError("watch response ended without a completed round")
        require(commands(directory).count("display wlan client verbose") == reads, "watch bypassed its reuse window")
        sock.shutdown(socket.SHUT_RDWR)
        response.close()
    finally:
        conn.close()
    return reads


def stdio_smoke(binary, directory, env):
    env = {**env, "GATEWORK_HOME": lab_layout.personal(directory)}
    with stdio_client.service(binary, directory, env, "collect") as (url, token):
        client = MCP(url.removesuffix("firemon")+"wireless", token)
        # Personal sessions have no background job grants, even with collect.
        client.denied("wireless_watch", {**SCOPE, "environment":"lab", "rounds":1})
        require({"netops_watch_status", "netops_watch_cancel"}.isdisjoint(client.stdio.session.catalog),
                "personal session exposed a watch control")
        bad = client.send("tools/call", {"name":"wireless_find", "arguments":{"unexpected":True}})
        require(bad["structuredContent"]["issues"][0]["code"] == "invalid_arguments", "invalid query accepted")
        require(client.call("wireless_change_apply", {"reference":"1"*64})["status"] == "requires_operator",
                "stdio handoff missing")
    print("Stdio: watch denied, invalid arguments and operator handoff verified", flush=True)


def verify_station_handoff(netops, directory, batch):
    # Run only the exact expected read. A suggestion is never shell input.
    def hint(args, label, expected):
        proc = subprocess.run([netops, *args], cwd=directory, env=env_for(directory),
                              capture_output=True, text=True, timeout=60)
        lines = [line for line in proc.stdout.splitlines() if line.startswith(label + "  ")]
        require(proc.returncode in (0, 1, 3) and len(lines) == 1, f"missing {label} in {proc.stdout[:500]}")
        command = shlex.split(lines[0].split("  ", 1)[1])
        require(command == [str(netops), *expected], f"handoff drifted: {command}")
        return command[1:]

    args = hint(["locate", IP, "--environment", "lab", "--collection", batch], "复核同批无线接入",
                ["diagnose", IP, "--environment", "lab", "--collection", "wireless=" + batch])
    args = hint(args, "查看同批无线诊断",
                ["wireless", "inspect", "client", "diagnose", "--target", IP,
                 "--environment", "lab", "--collection-id", batch])
    result = subprocess.run([netops, *args, "--json"], cwd=directory, env=env_for(directory),
                            capture_output=True, text=True, timeout=60)
    require(result.returncode in (0, 1), f"same-batch inspection failed: {result.stderr[:300]}")
    page = json.loads(result.stdout)["result"]
    require(page["scope"]["collection_id"] == batch and page["rows"], "station evidence was lost")


def atomic_reader(client, binary, netops, directory):
    # Every read is local. Compare the result with the CLI in the same environment.
    def read(action, *, link=None, issue=None, status=None, **args):
        name = action.replace(".", "_")
        doc = call(client, name, args)
        version = 2 if action in ("redundancy", "assessment.list") else 1
        require(doc.get("status") in ("ok", "partial", "findings") and doc["result_version"] == version
                and doc["operation"] == "wireless." + action and doc.get("result") is not None,
                f"wireless.{action}: unexpected response {str(doc)[:320]}")
        private_projection(doc)
        page = doc["result"]
        require(page["scope"]["environment"] == "lab" and len(page["rows"]) <= page["limit"]
                and page["total"] >= len(page["rows"]), f"{action}: unstable page")
        if status:
            require(doc["status"] == status, f"{action}: expected {status}, received {doc['status']}")
        if issue:
            require(issue in {v["code"] for v in doc["issues"]}, f"{action}: missing issue {issue}")
        if link is not None:
            expected = [] if not link else [{"operation": "wireless." + link[0],
                "arguments": {**link[1], **({"environment": "lab"} if client.stdio else {})}}]
            require(doc["next_actions"] == expected, f"{action}: unexpected next_actions {doc['next_actions']}")
        expected_links = []
        for suggestion in doc["next_actions"]:
            operation = suggestion["operation"]
            follow = operation.removeprefix("wireless.").replace(".", "_")
            require(operation.startswith("wireless.") and follow in ATOMIC, "unexpected follow-up")
            inputs = suggestion["arguments"]
            require(inputs.get("environment") == ("lab" if client.stdio else None), "incorrect follow-up environment")
            expected_links.append({"operation": operation, "arguments": {**inputs, "environment": "lab"}})
            result = call(client, follow, inputs)
            require(result["operation"] == operation and result["status"] in ("ok", "partial"),
                    f"{action}: rejected follow-up to {operation}")
        flags = json_args({k.replace("_", "-"): v for k, v in args.items()})
        commands_to_check = [(binary, [action] if action in DUTY_READS else ["inspect", *action.split(".")])]
        if netops:
            commands_to_check.append((netops, ["evidence", doc["operation"]]))
        for executable, argv in commands_to_check:
            cli = native(executable, directory, [*argv, *flags])
            for field in ("operation", "schema", "status", "result_version", "issues", "evidence"):
                require(cli[field] == doc[field], f"{action}: different {field} from CLI")
            require(cli["next_actions"] == expected_links, f"{action}: different next_actions from CLI")
            for field in ("scope", "rows", "total", "limit", "offset", "next_offset", "unique", "gaps",
                          "evidence_issues", "observations"):
                require(cli["result"].get(field) == page.get(field), f"{action}: different {field} from CLI")
        return page

    return read


def verify_events(client, binary, netops, directory, scope, patrol, basis):
    private_projection(patrol)
    require(patrol["result_version"] == 2 and patrol["operation"] == "wireless.patrol", "unexpected patrol version")
    events = [row["event"] for row in patrol["result"]["items"] if "event" in row]
    require(events, "no stable patrol events")
    for event in events:
        require(re.fullmatch(r"e_[0-9a-f]{32}", event["ref"]) and event["basis"] == basis
                and event["priority"] in ("P1", "P2", "P3")
                and event["state"] in ("observed", "needs_verification", "rule_passed", "unverified"),
                "invalid event metadata")
        if event["state"] != "unverified":
            require(event.get("observed_at"), "verified event has no observation time")
        for group in event.get("related", []):
            require(re.fullmatch(r"g_[0-9a-f]{32}", group["ref"]) and group["findings"] >= 2
                    and group["by"] in ("object", "site", "device", "uplink"), "invalid related findings")
    groups = [g for e in events for g in e.get("related", [])]
    if basis == "saved":
        require(groups and any(e.get("previous_at") for e in events), "saved comparison lost groups or history")

    refs = [events[0]["ref"]] + ([groups[0]["ref"]] if groups else [])
    for ref in refs:
        args = {**scope, "event": ref}
        selected = call(client, "patrol", args)
        private_projection(selected)
        page = selected["result"]
        require(selected["evidence"] == patrol["evidence"] and page["matched"] > 0 and page["items"]
                and all(ref == i["event"]["ref"] or any(g["ref"] == ref for g in i["event"].get("related", []))
                        for i in page["items"]), "event lookup lost its scope")
        for executable, argv in [(binary, ["patrol"]), (netops, ["patrol", "--module", "wireless"])]:
            if not executable:
                continue
            cli = native(executable, directory, [*argv, *json_args(args)])["result"]
            require(page["matched"] == cli["matched"] and [i["event"] for i in cli["items"]] ==
                    [i["event"] for i in page["items"]], "event ordering, identity or evidence differs from CLI")
    absent = call(client, "patrol", {**scope, "event": "e_" + "0" * 32})
    require(absent["result"]["matched"] == 0 and not absent["result"]["items"] and
            absent["result"]["total"] == patrol["result"]["total"], "missing event changed the underlying findings")


def verify_redundancy(net_mcp, binary, directory, netops):
    # Two simultaneous controller tables are not reproducible by joining
    # independent one-AC acquisitions. Seed an isolated store via Publish.
    setup_inventory(directory)
    conf = lab_layout.config(directory)
    settings = conf / "wireless.yml"
    settings.write_text("redundancy: [{mode: dual, devices: [ac1, ac2]}]\n")
    subprocess.run(["go", "run", "./testdata/wireless", lab_layout.root(directory), conf / "devices.yml"],
                   cwd=ROOT, check=True, timeout=180)
    with service(net_mcp, directory, env_for(directory)) as (url, token):
        client = MCP(url, token)
        read = atomic_reader(client, binary, netops, directory)
        paired, = read("redundancy", collection_id="paired", link=[])["rows"]
        expected, = paired["expectations"]
        require(paired["paired"] == paired["objects"] == expected["paired"] == 1 and paired["observations"] == 2
                and expected["mode"] == "dual" and expected["verdict"] == "match"
                and len(set(expected["device_keys"])) == len(set(expected["evidence_refs"])) == 2,
                "dual AC inventory lost or duplicated evidence")
        conflict, = read("redundancy", collection_id="conflict")["rows"]
        deviation, = conflict["expectations"]
        require(deviation["verdict"] == "mismatch" and deviation["reason"] == "role_conflict"
                and conflict["objects"] == 2 and deviation["role_conflicts"] == conflict["role_conflicts"] == 1
                and conflict["samples"][0]["relation"] == "role_conflict", "role conflict hidden by a configured pair")
        scope = {"before": "paired", "after": "conflict", "focus": "redundancy"}
        patrol = call(client, "patrol", scope)
        item, = [i for i in patrol["result"]["items"] if i["rule"] == "redundancy.expectation"]
        require(item["status"] == "fail" and item["confirmation"] == "needs_verification"
                and item["event"]["state"] == "needs_verification" and item["event"]["priority"] == "P3"
                and set(item["evidence"]) == set(deviation["evidence_refs"])
                and item["next_action"]["operation"] == "wireless.redundancy"
                and item["next_action"]["arguments"]["collection_id"] == "conflict",
                "unverified registration became a confirmed outage or lost its batch")
        verify_events(client, binary, netops, directory, scope, patrol, "preview")
        ap_focus = call(client, "patrol", {**scope, "focus": "ap"})
        private_projection(ap_focus)
        require(all(ap_focus["result"][k] == patrol["result"][k] for k in
                    ("failures", "needs_verification", "total", "unknown")) and
                not any(i["rule"] == "redundancy.expectation" for i in ap_focus["result"]["items"]),
                "AP focus changed global redundancy counts or displayed an unrelated finding")
        key = expected["device_keys"][0]
        read("collection.resolve", operation="client.list", device_key=key, status="partial", issue="observation_unavailable",
             link=("controller.list", {"device_key": key}))
        read("assessment.list", device_key=key, status="ok", issue="assessment_pair_required", link=[])
        settings.write_text("redundancy: [{mode: single, devices: [ac1]}, {mode: stack, devices: [ac2]}]\n")
        entry, = read("redundancy", collection_id="paired")["rows"]
        require(entry["paired"] == 1 and {x["mode"] for x in entry["expectations"]} == {"single", "stack"}
                and all(x["verdict"] == "mismatch" and x["unexpected_peers"] == 1 for x in entry["expectations"]),
                "declared topology suppressed an unexpected peer")
        settings.write_text("redundancy: [{mode: dual, devices: [ac1, private-controller]}]\n")
        partial, = read("redundancy", collection_id="conflict")["rows"]
        check, = partial["expectations"]
        require(check["device_keys"] == [key] and check["verdict"] == "unknown" and
                check["reason"] == "scope_incomplete" and "private-controller" not in json.dumps(partial),
                "missing configured endpoint disclosed or inferred")
        unknown = call(client, "patrol", scope)
        private_projection(unknown)
        item, = [i for i in unknown["result"]["items"] if i["rule"] == "redundancy.expectation"]
        require(item["status"] == "unknown" and item["event"]["state"] == "unverified",
                "missing endpoint produced a fault")
    print("Wireless: dual-AC replay, expectation drift, patrol events and missing evidence verified", flush=True)


def verify_atomic(client, binary, netops, directory, earlier, later):
    capture = commands(directory)
    read = atomic_reader(client, binary, netops, directory)
    review = call(client, "review", {"before": earlier, "after": later})
    private_projection(review)
    require(review["result"]["items"] and all(x["service"]["status"] == "not_verified" for x in review["result"]["items"]), "association is not proof of recovery")
    patrol = call(client, "patrol", {"before": earlier, "after": later})
    private_projection(patrol)
    report, = patrol["result"]["reports"]
    expected = native(binary, directory, ["patrol", "--before", earlier, "--after", later])["result"]
    require(patrol["operation"] == "wireless.patrol" and patrol["result_version"] == 2
            and patrol["evidence"] == [earlier, later] and patrol["result"]["reports"] == expected["reports"]
            and report["module"] == "wireless" and report["selection"] == "pinned"
            and report["source"] == "wireless_assessment" and report["checked"] == 1
            and report["before"] == earlier and report["after"] == later,
            f"unverified wireless patrol: {report}")
    require("latest" not in report["coverage"] and "reference" not in report["coverage"],
            "pinned comparison discovered unrequested history")
    verify_events(client, binary, netops, directory, {"before": earlier, "after": later}, patrol, "saved")
    automatic = call(client, "patrol")
    private_projection(automatic)
    current, = automatic["result"]["reports"]
    require(current["coverage"]["latest"]["members"] == current["coverage"]["selected"] == 1,
            "patrol counted controllers outside the authorized fixture")
    for focus in ("ap", "redundancy"):
        focused = call(client, "patrol", {"focus": focus, "before": earlier, "after": later})
        private_projection(focused)
        result = focused["result"]
        selected, = result["reports"]
        require(all(result[k] == patrol["result"][k] for k in ("failures", "needs_verification", "total"))
                and "latest" not in selected["coverage"] and "reference" not in selected["coverage"],
                "focus changed global counts or escaped the comparison")
        if focus == "redundancy":
            require(selected["next_action"]["arguments"]["collection_id"] == later
                    and selected["next_action"]["operation"] == "wireless.redundancy",
                    "redundancy focus switched batches")
        if netops:
            native_result = native(netops, directory, ["patrol", "--module", "wireless", "--focus", focus,
                                                        "--before", earlier, "--after", later])["result"]
            require(native_result["matched"] == result["matched"] and
                    native_result["reports"][0].get("breakdown") == selected.get("breakdown"),
                    "focus differs between suite and MCP")
    checked = set()
    for result in (patrol, automatic):
        page = result["result"]
        require(0 <= page["needs_verification"] <= page["failures"], "inconsistent verification count")
        # Fixed review links are keyed to a particular visible finding.
        # Native suggestions remain independent atomic reads with a purpose.
        pointers = page.get("handoffs", [])
        by_action = {p["action_index"]: p for p in pointers}
        require(len(pointers) == len(by_action) and all(
            0 <= n < len(result["next_actions"]) and 0 <= p["item_index"] < len(page["items"])
            and result["next_actions"][n]["operation"] == "wireless.review"
            for n, p in by_action.items()), "invalid patrol action reference")
        actions = [*result["next_actions"], *(i["next_action"] for i in page["items"] if "next_action" in i)]
        for n, link in enumerate(actions):
            operation, args = link["operation"], link["arguments"]
            if operation == "wireless.review":
                require(n in by_action and by_action[n]["mode"] == "fixed", "unbound wireless review")
                item = page["items"][by_action[n]["item_index"]]
                require(args.get("environment") == ("lab" if client.stdio else None)
                        and (args["before"], args["after"]) == (earlier, later)
                        and args["rule"] == item["rule"] and len(args["subject_key"]) == 64,
                        "wireless review changed scope")
                replay = call(client, "review", args)
                private_projection(replay)
                row, = replay["result"]["items"]
                require(replay["result"]["matched"] == 1 and row["subject_key"] == args["subject_key"]
                        and row["subject"] == item["subject"] and row["rule"] == item["rule"]
                        and row["service"]["status"] == "not_verified", "wireless review target drift")
                checked.add("review")
                continue
            follow = operation.removeprefix("wireless.").replace(".", "_")
            require(link["purpose"] and operation.startswith("wireless.") and follow in ATOMIC, "not an atomic read")
            require(args.get("environment") == ("lab" if client.stdio else None), "incorrect patrol environment")
            if follow == "risk_compare":
                require((args["before"], args["after"]) == (earlier, later), "comparison drift")
            elif follow not in ("controller_list", "coverage"):
                require(args["collection_id"] == page["reports"][0]["after"], "changed observation")
            if follow not in checked:
                reply = call(client, follow, args)
                require(reply["operation"] == operation and reply["status"] in ("ok", "partial"), "patrol replay failed")
                checked.add(follow)
    require(checked, "no permitted patrol follow-up survived projection")
    controllers = read("controller.list")
    controller, = controllers["rows"]
    key = controller["device_key"]
    coverage, = read("coverage", device_key=key)["rows"]
    require(coverage["device_key"] == key and len(coverage["dimensions"]) == 8,
            "missing coverage dimensions")
    redundancy, = read("redundancy", collection_id=later)["rows"]
    require(redundancy["selected"] == redundancy["members"] == 1 and redundancy["historical"],
            "incorrect pinned redundancy scope")
    require(any(d.get("collection_id") == later for d in controller["dimensions"]), "new evidence was not discoverable")
    require(read("controller.list", mgmt_ip="127.0.0.1")["rows"] == [controller], "management IP selection failed")
    choice, = read("collection.resolve", operation="ap.list", device_key=key)["rows"]
    require(choice["recommended"] and choice["collection_id"] == later and choice["complete_devices"] == 1,
            "batch resolution did not retain the authorized AP observation")
    by_rule = read("collection.resolve", operation="risk.summary", device_key=key, rule="wireless.ap_not_running")
    require(by_rule["scope"]["required_dimensions"] == ["access_points"] and by_rule["rows"] == [choice],
            "risk selection did not use the rule's own evidence requirements")
    scope = {"collection_id": later, "device_key": key}
    require(read("controller.get", **scope)["total"] == 1, "controller identity missing")
    page = read("ap.list", **scope, limit=1)
    second = read("ap.list", **scope, limit=1, offset=page["next_offset"])
    require(page["total"] == 2 and second["rows"] != page["rows"] and not second.get("next_offset"),
            "AP pagination repeated or lost an object")
    if netops:
        verify_station_handoff(netops, directory, earlier)
    station, = read("client.list", **scope, target=IP)["rows"]
    obj = station["object"]
    require(obj["mac"] == "02:00:5e:10:00:01" and obj["device_key"] == key, "wrong station")
    ap = {**scope, "ap_key": obj["ap_key"]}
    for selector in ({"ap_id": 3}, {"ap_ip": "198.51.100.21"}):
        selected = read("ap.list", **scope, **selector, inventory_only=True)
        match, = selected["rows"]
        require(selected.get("unique") and match["object"]["ap_key"] == obj["ap_key"] and match.get("clients") is None,
                "precise AP selection changed identity or inferred a client count")
    peer, = read("ap.peers", **ap)["rows"]
    require(peer["object"]["ap_key"] == ap["ap_key"] and peer["object"]["device_key"] == key,
            "peer lookup changed the AP or controller")
    require(peer["relation"] == "unverified" and peer["peer"] is None and peer["included"],
            "a single controller does not establish a peer relationship")
    require(read("ap.get", **ap)["total"] == 1, "station AP not found")
    radio = {**ap, "radio_id": obj["radio_id"]}
    bss = read("bss.list", **radio)["rows"]
    require(read("radio.list", **radio)["total"] == 1 and bss, "lost station radio")
    audit = read("ap.check", **scope, limit=1)
    audit2 = read("ap.check", **scope, limit=1, offset=audit["next_offset"])
    require(audit["total"] == 2 and audit2["rows"][0]["presence"] == "runtime_only"
            and audit2["rows"][0]["capwap"] == "Idle", "unmatched AP missing or mislabeled")
    deployed, = read("ap.check", **ap)["rows"]
    require(deployed["presence"] == "both" and deployed["capwap"] == "Run"
            and deployed["object"]["ap_key"] == obj["ap_key"], "AP reconciliation lost the association")
    configured = read("config.aps", **scope)["rows"]
    require(any(row["object"]["ap_key"] == obj["ap_key"] for row in configured), "configured AP not joinable")
    services = read("config.services", **scope)["rows"]
    rf, = read("radio.check", **radio)["rows"]
    require(any(item["rule"] == "radio.channel" and item["verdict"] == "mismatch" for item in rf["checks"]),
            "fixed RF channel discrepancy missing")
    service, = read("service.check", **scope, target=bss[0]["bssid"])["rows"]
    require(any(row["object"]["object_key"] == service["service_key"] for row in services),
            "service key not joinable")
    require(any(c["rule"] == "service.vlan" and c["source"] == "ap_radio" and c["verdict"] == "mismatch"
                for c in service["checks"]), "per-radio VLAN override lost")
    read("client.list", **radio, weak=True)
    for action in ("client.associations", "auth.sessions", "client.diagnose"):
        require(read(action, **scope, target=obj["mac"])["rows"], f"{action}: missing evidence for associated station")
    pair = {"device_key": key, "before": earlier, "after": later}
    history = read("assessment.list", device_key=key, link=("risk.compare", pair))
    require({earlier, later} <= {row["collection_id"] for row in history["rows"]}, "assessments missing from history")
    read("assessment.list", device_key=key, limit=1, status="ok", issue="assessment_pair_page_required",
         link=("assessment.list", {"device_key": key, "limit": 1, "offset": 1}))
    read("risk.compare", device_key=key, before="missing", after=later, status="partial", issue="before_assessment_unavailable",
         link=("assessment.list", {"device_key": key}))
    risks = read("risk.list", **scope)
    require(risks["rows"], "health findings not returned")
    summary = read("risk.summary", **scope)
    require(sum(group["count"] for group in summary["rows"]) == risks["total"], "risk grouping lost evidence")
    for level in ("observed", "needs_verification"):
        subset = read("risk.list", **scope, confirmation=level)
        expected = sum(group["count"] for group in summary["rows"] if group["confirmation"] == level)
        require(subset["total"] == expected and all(r["confirmation"] == level for r in subset["rows"]),
                "confirmation filter disagrees with the risk summary")
    require(read("risk.compare", device_key=key, before=earlier, after=later)["rows"], "risk comparison unavailable")
    require(capture == commands(directory), "offline evidence query contacted the controller")
    print(f"Wireless: {len(ATOMIC)} scoped evidence operations verified", flush=True)


def verify_pinned_model(client, row):
    latest, = client.call("wireless_collections", {"limit": 1})["result"]["collections"]
    batch = {"collection_id": latest["collection_id"]}
    member, = client.call("wireless_members", batch)["result"]["members"]
    pin = {**batch, "device_key": member["device_key"]}
    current = client.call("wireless_current", {"device_key": pin["device_key"], "dimension": ["clients"]})
    require(current["status"] == "ok", "missing current wireless evidence")
    def model(table, **fields):
        doc = client.call("wireless_model", {**pin, "table": table, **fields})
        private_projection(doc)
        require(doc["status"] == "ok" and doc["result"]["collection_id"] == pin["collection_id"] and
                doc["result"]["device_key"] == pin["device_key"], "wireless model changed scope")
        return doc
    ac, = model("controller")["result"]["rows"]
    require(ac["controller"]["running_aps"] == 1 and ac["controller"]["idle_aps"] == 1, "incorrect AP census")
    station, = model("clients", mac=MAC, ip=IP)["result"]["rows"]
    require(station == row, "exact station query changed evidence")
    ap, = model("aps", ap_key=station["ap_key"])["result"]["rows"]
    require(ap["ap_state"] == "Run", "incorrect AP join")
    radio, = model("radios", ap_key=ap["ap_key"], radio_id=1, min_usage_percent=80)["result"]["rows"]
    require(radio["usage_percent"] == 82, "incorrect measured usage")
    weak, = model("clients", rssi_below=20)["result"]["rows"]
    require(weak["rssi"] == 12, "incorrect weak signal filter")
    page = model("radios", ap_key=ap["ap_key"], limit=1, min_usage_percent=0)
    follow, = page["next_actions"]
    require(follow["arguments"]["ap_key"] == ap["ap_key"] and follow["arguments"]["min_usage_percent"] == 0 and
            follow["arguments"]["offset"] == 1, "next page dropped wireless selectors")
    second = client.call("wireless_model", follow["arguments"])
    require(second["status"] == "ok" and second["result"]["device_key"] == pin["device_key"] and
            second["result"]["collection_id"] == pin["collection_id"] and
            second["result"]["rows"][0]["radio_id"] != page["result"]["rows"][0]["radio_id"],
            "wireless continuation changed pinned evidence or repeated a radio")
    private_projection(second)
    for table, key, value in (("controller", "mac", MAC), ("clients", "min_usage_percent", 70), ("aps", "radio_id", 1)):
        bad = call(client, "model", {**pin, "table": table, key: value})
        require(bad["status"] == "invalid" and bad["result"] is None and bad["issues"]
                and bad["issues"][0].get("field") == key,
                f"invalid selector {key} needs a field diagnostic")


def verify_live_scope(client, directory):
    # Supply valid query fields so the missing scope is the only invalid input.
    cases = {}
    for name, _, target, options in read_cases():
        cases.setdefault(name + "_live", {**options, **({"target": target} if target else {})})
    for name, query in cases.items():
        for selector in (None, [], [""], [" "]):
            args = query if selector is None else {**query, "select": selector}
            refused = call(client, name, args)
            require(refused["status"] == "invalid" and refused["result"] is None and refused["issues"],
                    f"{name} needs an explicit, nonempty select")
    for args in ({"exclude": ["id=ac2"]}, {"select": ["site=hq"]}):
        refused = call(client, "summary_live", args)
        require(refused["result"] is None and refused["issues"], "unbounded online read accepted")
    for name in ("refresh", "collect", "health_collect", "cache_refresh", "watch"):
        if name == "watch" and client.stdio:
            continue
        refused = call(client, name, {"all": True})
        require(refused["status"] == "invalid" and refused["result"] is None and refused["issues"],
                f"{name} accepted all in an interactive request")
    require(not commands(directory), "a rejected request contacted the controller")


def verify_live(net_mcp, binary, fixture, directory, source, netops):
    setup(directory, source, live=True)
    snapshot = pinned(binary, directory, "captures")
    with controller(fixture, directory) as (device, env), service(net_mcp, directory, env) as (url, token):
        client = MCP(url, token)
        for args in ({}, {**SCOPE, "all": True}):
            refused = call(client, "collect", args)
            require(refused["result"] is None and refused["issues"] and not commands(directory),
                    "missing or ambiguous scope reached the controller")
        verify_live_scope(client, directory)
        preview = call(client, "collect_preview", SCOPE)
        require(preview["status"] == "ok" and preview["result_version"] == 3 and not commands(directory),
                "preview contacted the controller or returned an outdated plan")
        actual = call(client, "collect", {**SCOPE, "export": True})
        report = actual["result"]
        require(actual["result_version"] == 3 and report["collection_id"] and report["publication"] == "published"
                and report["plan"] == preview["result"]["plan"] and report["summary"]["counts"]["succeeded"] == 1
                and set(report["dimensions"]["ac1"]) == set(report["plan"]["requested_dimensions"])
                and len(report["dimensions"]["ac1"]) == 8,
                "collection diverged from the planned eight-dimensional scope or lost its publication")
        capture_ref = report["path"]
        require(actual["artifacts"] and all(ref.startswith(capture_ref + "/") and
                (artifact_dir(directory) / ref).is_file() for ref in actual["artifacts"]) and
                not Path(capture_ref).is_absolute() and (artifact_dir(directory) / capture_ref).is_dir(), "missing reusable capture reference")
        preview = call(client, "cache_import_preview", {"file": capture_ref})["result"]
        imported = stdio_client.local_import("wireless", env, artifact_dir(directory) / capture_ref, cli=binary)["result"]
        require(preview["dry_run"] and not imported["dry_run"] and imported["devices"] == 1
                and preview["snapshot"] == imported["snapshot"], "published capture cannot be replayed")
        cached_reads = commands(directory)
        reused = call(client, "collect", {**SCOPE, "dimension": ["clients"], "max-age": "10m"})
        require(reused["status"] == "ok" and cached_reads == commands(directory), "fresh evidence was recollected")
        row = replay_checks.verify_replay(client, "wireless", "ac1", "clients", lambda: commands(directory),
                                          "display wlan client verbose")
        require(row["ipv4"] == IP and row["ap_id"] == 3 and "username" not in row,
                "unexpected client model or exposed username")
        before = commands(directory)
        verify_pinned_model(client, row)
        require(commands(directory) == before, "pinned reads contacted the controller")
        events = client.call("wireless_timeline", {"target": MAC, "since": "1h"})["result"]["events"]
        missing = {"target": "0200-5eff-fffe", "since": "1h", "include-absent": True}
        absent = client.call("wireless_timeline", missing)["result"]["events"]
        require(absent and all(e["kind"] == "absent" and e["controller"] == "ac1" and e["source_digest"]
                               and e["collection_id"] for e in absent), "unproven client absence")
        latest, = [e for e in events if e["kind"] == "association" and e["observed_at"] == row["observed_at"]]
        require(latest["controller"] == "ac1" and latest["address"] == IP, "timeline lost the refreshed station")
        trend = client.call("wireless_trend", {"group-by": "site", "since": "1h"})["result"]
        require(trend["group_by"] == "site" and latest["collection_id"] in trend["current"]["collections"] and
                trend["current"]["client_samples"] >= 2 and commands(directory) == before,
                "trend lacks both fresh client samples or contacted the controller")

        # Keep the trace tied to its transport. The personal schema excludes
        # sensitive names even for requests to the same logical tool.
        if os.environ.get("GATEWORK_VERIFY_TRANSPORT") != "http":
            stdio_smoke(net_mcp, directory, env)
        for name, _, target, options in read_cases():
            args = {**SCOPE, **options, **({"target": target} if target else {})}
            doc = call(client, name + "_live", args)
            require(doc.get("result") is not None and doc["status"] in ("ok", "partial", "findings"),
                    f"{name}_live: {str(doc)[:400]}")
        station = call(client, "client_live", {**SCOPE, "target": MAC})
        private_projection(station)
        client_row = station["result"][0]["view"]["client"]
        require(client_row["mac"] == "02:00:5e:10:00:01" and client_row["ipv4"] == IP,
                "targeted live observation lost the station's MAC or IPv4 address")
        before = commands(directory)
        refreshed = call(client, "cache_refresh", {**SCOPE, "dimension": ["clients"]})
        require(refreshed["result"]["collection_id"] and
                commands(directory)[len(before):].count("display wlan client verbose") == 1 and
                set(refreshed["result"]["dimensions"]) == {"ac1"} and
                list(refreshed["result"]["dimensions"]["ac1"]) == ["clients"],
                "scoped cache refresh lost its receipt or collected unrequested dimensions")
        # Pin one controller and only the three required dimensions. The
        # preview is offline. Replaying these checks cannot expand the plan.
        minimal = {**SCOPE, "dimension": ["access_points", "bss", "configuration"]}
        before = commands(directory)
        planned = call(client, "collect_preview", minimal)
        require(planned["status"] == "ok" and commands(directory) == before, "preview did IO")
        sampled = call(client, "collect", minimal)["result"]
        requested = {"display wlan ap all verbose", "display wlan bss all verbose", "display current-configuration"}
        executed = commands(directory)[len(before):]
        require(sampled["plan"] == planned["result"]["plan"] and sampled["collection_id"]
                and set(sampled["dimensions"]) == {"ac1"}
                and set(sampled["dimensions"]["ac1"]) == set(minimal["dimension"])
                and set(c for c in executed if c.startswith("display ")) == requested
                and sum(c.startswith("display ") for c in executed) == len(requested),
                "configuration check collected extra data or silently reused a different batch")
        health = call(client, "health_collect", SCOPE)
        require(refreshed.get("result") is not None and health["result"].get("collection_id"), "missing collection ID")
        later = call(client, "health_collect", SCOPE)["result"]["collection_id"]
        verify_atomic(client, binary, netops, directory, health["result"]["collection_id"], later)
        if client.stdio:
            status = call(client, "status")
            require(status["result"]["controllers"] and status["evidence"]["controllers"][0]["dimension_evidence"],
                    "missing personal controller evidence")
            require("wireless_watch" not in client.tools(), "personal collection exposed a watch")
        else:
            watch = call(client, "watch", SCOPE)
            require(watch["result"]["rounds"] == 1 and watch["result"]["failed"] == 0, "default HTTP watch must finish")
            require(call(client, "status")["result"].get("last_runs"), "watch history was not committed")
            refused = call(client, "watch", {**SCOPE, "rounds": 0})
            require(refused["result"] is None and any(i["code"] == "invalid_arguments" for i in refused["issues"]),
                    "unbounded HTTP watch accepted")

            start_rounds = commands(directory).count("display wlan client verbose")
            twice = call(client, "watch", {**SCOPE, "interval": "30s", "rounds": 2})
            require(twice["result"]["rounds"] == 2 and twice["result"]["failed"] == 0 and
                    commands(directory).count("display wlan client verbose") == start_rounds,
                    "watch ignored fresh samples or did not complete its two rounds")
            print("HTTP watch: default one round, invalid unbounded request rejected, two rounds reused the fresh sample", flush=True)
            expected_reads = watch_cancel(client, directory)
            cancel_time = time.monotonic()
        start = len(commands(directory))
        missing = call(client, "change_plan", {**SCOPE, "action": "kick", "snapshot": snapshot, "target": "0200-5e10-00ff"})
        require(missing["status"] == "failed" and "plan_id" not in missing["result"] and
                missing["result"]["issues"][0]["code"] == "no_online_association" and
                missing["result"]["issues"][0]["next"] == "review_association",
                "an offline station must produce an actionable issue without a plan")
        invalid = call(client, "change_plan", {**SCOPE, "action": "kick", "save": True, "snapshot": snapshot, "target": MAC})
        require(invalid["result"] is None and invalid["issues"][0]["code"] == "invalid_arguments",
                "a kick-only plan accepted a save request")

        requested = {**SCOPE, "action": "block", "save": True, "snapshot": snapshot, "target": MAC}
        proposed = call(client, "change_plan", requested)
        private_projection(proposed)
        plan = proposed["result"]
        digest = plan["plan_id"]
        procedure = plan["save_procedures"]["ac1"]
        block, kick = plan["steps"]
        require(proposed["status"] == "ok" and proposed["result_version"] == 2 and
                re.fullmatch("[a-f0-9]{64}", digest) and re.fullmatch("[a-f0-9]{64}", procedure) and
                plan["save"] and plan["save_policy"] == 1 and set(plan["save_procedures"]) == {"ac1"} and
                block["action"] == "block" and kick["action"] == "kick" and kick["requires"] == block["step"] and
                all(s["mac"] == MAC and s["controller"] == "AC-1(127.0.0.1)" for s in plan["steps"]),
                "plan lost its controller, frozen save procedure or reviewed kick dependency")
        reviewed = call(client, "change_show", {"reference": digest})
        require(reviewed["status"] == "ok" and reviewed["result"] == plan, "saved plan changed before handoff")
        handoff = call(client, "change_apply", {"reference": digest})
        argv = handoff["result"]["cli"]
        require(handoff["status"] == "requires_operator" and
                argv[:6] == ["wireless", "change", "--apply", digest, "--confirm", digest] and
                len(commands(directory)) == start, "planning, review and handoff must not contact the controller")

        # The synthetic CLI is the only writer. The fixture ACKs save but
        # provides no independent startup read. A repeat must not re-send.
        apply_args = ["change", "--apply", digest, "--confirm", digest]
        applied = native(binary, directory, apply_args, env, codes=(4,))
        apply = applied["result"]
        execution = apply["execution_id"]
        require(applied["status"] == "needs_review" and apply["finished"] and apply["plan_id"] == digest and
                [o["record"]["status"] for o in apply["outcomes"]] == ["verified", "verified"] and
                all(not o.get("saved") for o in apply["outcomes"]),
                "runtime verification incorrectly implied startup verification")
        receipt = apply["outcomes"][0]["save_receipt"]
        facts = apply["facts"][block["step"]]
        require(receipt["attempted"] and receipt["sent"] and receipt["confirmed"] and not receipt["uncertain"] and
                receipt["startup_verified"] is False and facts["runtime_verified"] and facts["save_acknowledged"] and
                facts["startup_verified"] is False and facts["save_procedure"] == procedure and
                not apply["facts"][kick["step"]]["save_required"], "save receipt and per-step facts diverged")
        wire = commands(directory)[start:]
        mutations = [f"wlan static-blacklist mac-address {MAC}", "save force", f"reset wlan client mac-address {MAC}"]
        require([c for c in wire if c in mutations] == mutations and
                f"display wlan client mac-address {MAC} verbose" in wire[wire.index("save force"):wire.index(mutations[-1])],
                "dependent kick did not recheck the online station after the save ACK")

        start = len(commands(directory))
        shown = call(client, "change_show", {"reference": execution})
        private_projection(shown)
        require(shown["status"] == "needs_review" and shown["result"]["facts"] == apply["facts"] and
                shown["result"]["save_procedures"] == plan["save_procedures"], "receipt review lost startup uncertainty")
        repeated = native(binary, directory, apply_args, env, codes=(4,))
        require(repeated["status"] == "needs_review" and repeated["result"]["previous_execution_id"] == execution and
                not repeated["result"]["outcomes"] and len(commands(directory)) == start,
                "review or replay dispatched a pending plan")

        verification = call(client, "change_verify", {"reference": execution})
        private_projection(verification)
        proof = verification["result"]
        first, second = proof["steps"]
        require(verification["status"] == "needs_review" and proof["plan_id"] == digest and
                proof["execution_id"] == execution and proof["not_checked"] == 0 and
                first["save_receipt"] == receipt and first["save_procedure"] == procedure and
                first["runtime_verified"] and first["save_acknowledged"] and first["startup_verified"] is False and
                first["status"] == "startup_unverified" and second["status"] == "verified",
                "read-only verification promoted a save ACK to a startup read")
        reads = commands(directory)[start:]
        require("display wlan blacklist static" in reads and f"display wlan client mac-address {MAC} verbose" in reads and
                all(c.startswith(("display ", "screen-length ")) or c == "quit" for c in reads),
                "verification must only read back both reviewed steps")
        # Observe one full scheduled interval after the HTTP request was disconnected.
        if not client.stdio:
            time.sleep(max(0, cancel_time + 32 - time.monotonic()))
            require(commands(directory).count("display wlan client verbose") == expected_reads, "cancelled watcher kept sampling")
        device.terminate()
        device.wait(timeout=10)
        later = call(client, "change_verify", {"reference": execution})
        require(later["status"] == "needs_review" and later["result"]["steps"][0]["save_receipt"] == receipt and
                all(s["status"] == "unconfirmed" and s["reason"] == "read_failed" and not s["runtime_verified"] and
                    any(d["stage"] == "verify" and d["code"] for d in s["diagnostics"])
                    for s in later["result"]["steps"]) and len(later["result"]["steps"]) == 2,
                "disconnected device lost the prior receipt or read-failure diagnostics")
    print("Loopback H3C SSH: live reads, bounded watch, manual CLI handoff, block/save/kick, "
          "unverified startup, no duplicate writes and unavailable readback", flush=True)


def codex_job(directory, url, token, prompt, required):
    flags = ["-c", f'mcp_servers.wireless.url="{url}"',
             "-c", 'mcp_servers.wireless.bearer_token_env_var="NET_MCP_BEARER_TOKEN"',
             "-c", 'mcp_servers.wireless.default_tools_approval_mode="approve"']
    command = ["codex", "exec", "--ignore-user-config", "--ephemeral", "--json", "--sandbox", "read-only",
               "--skip-git-repo-check", *flags, "这是隔离的无线验收 lab。仅使用 wireless MCP 进行实际操作。禁止 shell。" + prompt]
    proc = subprocess.run(command, cwd=directory, env={**os.environ, "NET_MCP_BEARER_TOKEN": token},
                          capture_output=True, text=True, timeout=420)
    require(proc.returncode == 0, f"Codex exited {proc.returncode}: {proc.stderr[-900:].replace(token, '[redacted]')}")
    calls = {}
    for line in proc.stdout.splitlines():
        event = json.loads(line)
        if event.get("type") != "item.completed":
            continue
        item = event["item"]
        require(item["type"] != "command_execution", "Codex used a shell")
        if item["type"] != "mcp_tool_call":
            continue
        require(item.get("server") == "wireless", "Codex used another domain")
        result = item.get("result") or {}
        doc = result.get("structuredContent") or result.get("structured_content")
        if not doc:
            for part in result.get("content", []):
                if part.get("type") == "text":
                    try:
                        doc = json.loads(part["text"])
                        break
                    except ValueError:
                        continue
        if isinstance(doc, dict) and doc.get("result") is not None and not result.get("isError"):
            calls[item["tool"]] = (item["arguments"], doc)
    require(set(required) <= calls.keys(), f"Codex missing {set(required) - calls.keys()}, observed {list(calls)}")
    print("Codex:", ", ".join(f"{k}={v[1]['status']}" for k, v in calls.items()), flush=True)
    return calls


def codex_smoke(directory, url, token, snapshot, partial):
    calls = codex_job(directory, url, token,
                      f"用默认权限，不请求或过滤账号、AP 名、SSID。先仅调用一次 wireless_find，传 target={MAC} "
                      f"在固定快照 {partial} 全部成员中定位终端，说明哪个 AC 有数据、哪个超时。"
                      f"然后在完整快照 {snapshot} 中按 id=ac1 调用 wireless_client，传同一 MAC。"
                      "用 wireless_auth 查同一快照的 802.1X 会话，按 MAC 对照信道、接入 VLAN 和授权 VLAN。",
                      ["wireless_find", "wireless_client", "wireless_auth"])
    args, found = calls["wireless_find"]
    require(args.get("target") == MAC and args.get("snapshot") == partial and failed_controller(found),
            "Codex omitted the requested MAC or partial controller")
    for tool in ("wireless_find", "wireless_client", "wireless_auth"):
        private_projection(calls[tool][1])
    view = calls["wireless_client"][1]["result"][0]["view"]["client"]
    sessions = calls["wireless_auth"][1]["result"]
    require(view["ipv4"] == IP and view["mac"] == "02:00:5e:10:00:01" and view["channel"] == 44 and view["vlan"] == 100 and
            any(r["session"]["mac"] == view["mac"] and r["session"].get("authorized_vlan") == 120 for r in sessions),
            "Codex used a different station or authorization")
    scope = f"在已导入的固定快照 {snapshot} 中选择 id=ac1。"
    calls = codex_job(directory, url, token, scope + "执行无线健康巡检、5GHz 射频分析，以及 192.0.2.11 的地址冲突查询。"
                      "仅使用默认权限，列出异常规则、许可证情况、信道和地址冲突次数，不请求名称。", ["wireless_health", "wireless_rf", "wireless_conflicts"])
    assessments = calls["wireless_health"][1]["result"]["controllers"][0]["assessment"]["findings"]
    require({"wireless.ap_not_running", "wireless.license_low"} <= {f["rule"] for f in assessments}, "missing health findings")
    require(any("44" in c["channels"] for c in calls["wireless_rf"][1]["result"]["channels"])
            and any(c["ip"] == "192.0.2.11" and c["count"] == 2 for c in calls["wireless_conflicts"][1]["result"]),
            "missing channel or duplicate-address evidence")
    calls = codex_job(directory, url, token, scope + f"用默认权限为 target={MAC} 规划添加静态黑名单，传 action=block "
                      "和 save=true。核对两个步骤的依赖和保存流程摘要，解释保存应答与独立启动核验的区别。"
                      "使用本次方案完整摘要审阅，再获取人工 CLI 下发交接。止于交接，禁止执行或实时复核。",
                      ["wireless_change_plan", "wireless_change_show", "wireless_change_apply"])
    args, planned = calls["wireless_change_plan"]
    private_projection(planned)
    plan = planned["result"]
    digest = plan["plan_id"]
    require(args.get("target") == MAC and args.get("snapshot") == snapshot and args.get("action") == "block" and
            args.get("save") and not args.get("include_sensitive") and plan["save_policy"] == 1 and
            plan["save_procedures"].get("ac1") and [s["action"] for s in plan["steps"]] == ["block", "kick"] and
            plan["steps"][1]["requires"] == plan["steps"][0]["step"], "Codex planned a different change")
    require(calls["wireless_change_show"][0].get("reference") == digest and
            calls["wireless_change_show"][1]["result"] == plan and
            calls["wireless_change_apply"][0].get("reference") == digest and
            calls["wireless_change_apply"][1]["status"] == "requires_operator" and "wireless_change_verify" not in calls,
            "Codex did not stop at handoff of the reviewed plan")
    print(f"Codex reviewed plan {digest} from snapshot {snapshot}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--net-mcp", type=Path, default=ROOT / "bin/net-mcp")
    parser.add_argument("--netops", type=Path, help="compare wireless evidence with the linked NetOps CLI")
    parser.add_argument("--wireless", type=Path, default=ROOT / "bin/wireless")
    parser.add_argument("--reference-wireless", type=Path, help="also compare an installed or previous CLI")
    parser.add_argument("--wireless-source", type=Path, default=ROOT.parent / "wireless")
    parser.add_argument("--lab", type=Path, help="retain this new directory after verification")
    parser.add_argument("--ssh-fixture", type=Path, help="prebuilt loopback SSH fixture")
    parser.add_argument("--skip-codex", action="store_true")
    opts = parser.parse_args()
    net_mcp, binary, source = (p.resolve(strict=True) for p in (opts.net_mcp, opts.wireless, opts.wireless_source))
    for path in (net_mcp, binary):
        print(path, "SHA-256", hashlib.sha256(path.read_bytes()).hexdigest(), flush=True)
    with contextlib.ExitStack() as stack:
        if opts.lab:
            root = opts.lab.resolve()
            root.mkdir(parents=True, exist_ok=False)
        else:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory(dir="/tmp", prefix="wireless-mcp-"))).resolve()
        fixture = opts.ssh_fixture
        if fixture:
            fixture = fixture.resolve(strict=True)
        else:
            fixture = root / "fixture-ssh"
            subprocess.run(["go", "build", "-o", fixture, "./testdata/stoneos"], cwd=ROOT, check=True)
        verify_redundancy(net_mcp, binary, root / "redundancy", opts.netops.resolve(strict=True) if opts.netops else None)
        directory = root / "offline"
        env = setup(directory, source)
        snapshot, partial = (pinned(binary, directory, kind) for kind in ("captures", "partial"))
        (lab_layout.config(directory) / "wireless.yml").write_text(f"snapshot: {snapshot}\n")
        print(f"lab {root}, complete snapshot {snapshot}, partial snapshot {partial}", flush=True)
        if opts.reference_wireless:
            compare_reference(opts.reference_wireless.resolve(strict=True), binary, directory, snapshot)
        with service(net_mcp, directory, env) as (url, token):
            client = MCP(url, token)
            catalog(client, binary)
            verify_offline(client, binary, directory, snapshot, partial)
            with ThreadPoolExecutor(max_workers=1) as pool:
                live = pool.submit(verify_live, net_mcp, binary, fixture, root / "ssh", source, opts.netops.resolve(strict=True) if opts.netops else None)
                if not opts.skip_codex:
                    codex_smoke(directory, url, token, snapshot, partial)
                live.result()
        print("Wireless acceptance passed", flush=True)


if __name__ == "__main__":
    main()
