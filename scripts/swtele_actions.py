"""Exercise SWTele's native business actions on the disposable acceptance environment."""
import hashlib
import json
from pathlib import Path
import subprocess

import lab_layout
import replay_checks
import stdio_client

LOCAL_ACTIONS = {"swtele_" + name for name in (
    "cache_import", "collect", "watch", "ledger_build", "ledger_backfill",
    "doctor", "silence_add", "silence_list", "silence_show", "silence_cancel",
    "evidence_list", "evidence_show", "evidence_verify", "evidence_rebuild",
)}
MCP_ACTION_COUNT = 80
MCP_ONLY = {"swtele_" + name for name in (
    "device_detail", "cache_import_preview", "collect_preview", "ledger_prune_preview", "settings_import_preview",
    "discover_export", "report_export", "topology_export", *(replay_checks.ACTIONS - {"reproject"}),
)}


def environment_dir(directory):
    return lab_layout.lab(directory)


def verify_catalog(actions, tools):
    """Assert the complete allowlist even for an administrator with collect privileges."""
    expected = actions - LOCAL_ACTIONS
    # The duty command is published as a task, independent of its CLI alias.
    expected.discard("swtele_maintenance")  # CLI shorthand for swtele_impact
    expected.remove("swtele_duty")
    expected.add("swtele_triage")
    public = expected | MCP_ONLY
    if not LOCAL_ACTIONS <= actions or len(expected) != MCP_ACTION_COUNT or tools != public:
        raise AssertionError(f"SWTele catalog mismatch: {len(actions)} CLI actions, "
                             f"missing {public - tools}, unexpected {tools - public}")
    return expected


def command(cli, env, *args):
    result = subprocess.run([cli, *args, "--json"], cwd=env["HOME"], env=env,
                            capture_output=True, text=True, timeout=60)
    if result.returncode not in (0, 1, 3, 4) or not result.stdout.strip():
        raise AssertionError(f"CLI {args}: exit {result.returncode}, {result.stderr[:600]}")
    return json.loads(result.stdout)["result"]


def native_catalog(cli, env):
    declarations = [
        ("network", "scope", "add", "campus", "--kind", "vrf"),
        ("network", "subnet", "add", "users", "--scope", "campus", "--cidr", "192.0.2.0/24"),
        ("topology", "node", "add", "edge", "--kind", "switch"),
        ("topology", "node", "add", "core", "--kind", "switch"),
        ("topology", "link", "add", "uplink", "--kind", "physical", "--from", "edge", "--to", "core"),
    ]
    for args in declarations:
        command(cli, env, *args)


def read_actions(records):
    last, ip = records[-1], "192.0.2.71"
    # Each pair contains native operands/options, and their MCP representation.
    queries = {}
    for name in ("assets_hardware assets_history assets_optics assets_software capacity devices discover "
                 "endpoints errors flap health ledger_arp ledger_fdb ledger_changes ledger_evpn optics "
                 "port report risk risk_history topology topology_map topology_peers trend").split():
        queries[name] = (["--batch", last["batch"]], {"batch": last["batch"]})
    for name in ("ledger_arp", "ledger_fdb"):
        queries[name] = (["--ip", ip, "--batch", last["batch"]], {"ip": ip, "batch": last["batch"]})
    for name in ("cache_status inventory_list ledger_list settings_show settings_validate snapshot_list").split():
        queries[name] = ([], {})
    queries["settings_show"] = (["--environment", "lab"], {})
    for name, target in {"device": "198.51.100.71", "locate": ip, "history": ip,
                         "path_access": ip, "route": "203.0.113.8"}.items():
        queries[name] = ([target, "--batch", last["batch"]], {"target": target, "batch": last["batch"]})
    for name, target in {"inventory_show": "198.51.100.71", "snapshot_show": last["snapshot"]}.items():
        queries[name] = ([target], {"target": target})
    for group, target in (("network_scope", "campus"), ("network_subnet", "users"),
                          ("topology_node", "edge"), ("topology_link", "uplink")):
        queries[group+"_list"] = ([], {})
        queries[group+"_show"] = ([target], {"target": target})
    before, after = records[0]["batch"], last["batch"]
    queries["ledger_diff"] = ([before, after], {"from": before, "to": after})
    queries["path"] = ([ip, "192.0.2.72", "--batch", after],
                       {"source": ip, "destination": "192.0.2.72", "batch": after})
    return queries


def handoffs():
    jobs = {"inventory_sync": {}, "ledger_prune": {}, "settings_import": {"file": "swtele.yml"}}
    objects = [
        ("inventory", "198.51.100.99", {"platform": "cisco_nxos"}, {"site": "campus"}),
        ("network_scope", "new-scope", {"kind": "vrf"}, {"name": "campus north"}),
        ("network_subnet", "new-subnet", {"scope": "campus", "cidr": "198.51.100.0/24"}, {"vlan": 171, "vni": 12000001}),
        ("topology_node", "new-node", {"kind": "switch"}, {"name": "new switch"}),
        ("topology_link", "new-link", {"kind": "physical", "from": "edge", "to": "core"}, {"to-port": "Eth1/48"}),
    ]
    for group, target, create, update in objects:
        for action, fields in (("add", create), ("update", update), ("remove", {})):
            jobs[group+"_"+action] = {"target": target, **fields}
    jobs["inventory_restore"] = {"target": "198.51.100.99"}
    return jobs


def verify_patrol(client, cli, env, records):
    """MCP redacts subjects and uses its request clock. Compare the frozen ledger provenance."""
    before, after = records[0]["batch"], records[-1]["batch"]
    actual = client.call("swtele_patrol", {"before": before, "after": after})
    expected = command(cli, env, "patrol", "--before", before, "--after", after)
    page = actual["result"]
    report, = page["reports"]
    if not (actual["operation"] == "swtele.patrol" and actual["result_version"] == 1
            and page["reports"] == expected["reports"] and page["total"] == expected["total"]
            and report["module"] == "swtele" and report["selection"] == "pinned"
            and report["before"] == before and report["after"] == after
            and report["source"] == "swtele_ledger" and actual["evidence"] == [before, after]):
        raise AssertionError("patrol did not retain the pinned ledger sources")
    return actual["status"]


def pick(row, names):
    return {key: row[key] for key in names.split() if key in row}


def public_device(row):
    identity = row["identity"]
    stream = (identity.get("id") or identity["mgmt"], identity["mgmt"], identity.get("platform", ""),
              (identity.get("labels") or {}).get("view", ""))
    dims = ("configuration_backup", "config", "interfaces", "aggregates")
    return {
        "device_key": hashlib.sha256("\0".join(stream).encode()).hexdigest(),
        "observed": row["observed"],
        "coverage": {key: row["coverage"].get(key, "not_requested") for key in dims},
        "interfaces": [pick(port, "name admin oper speed_bps") for port in row["interfaces"]],
    }


def public_port(row, batch):
    refs = row.get("observations") or []
    key = row.get("device_key")
    if (not key or len(refs) != 2 or {r["dimension"] for r in refs} != {"interfaces", "counters"}
            or any(r["batch"] != batch or r["device_key"] != key or r["port"] != row["port"] for r in refs)):
        raise AssertionError("port evidence lost its pinned batch, device, port or dimensions")
    safe = pick(row, "device_key port admin oper speed_bps aggregate switching role macs crc input_errors input_packets error_growth counters")
    safe["observations"] = [{k: v for k, v in ref.items() if k != "mgmt"} for ref in refs]
    return safe


def mask_change(row):
    # Match the public comparison contract while retaining every change and gap.
    if row.get("kind") in ("port_description", "vlan", "config_port"):
        for key in ("device", "device_id", "mgmt"):
            row.pop(key, None)
        if row["kind"] != "config_port":
            if not row.get("key", "").startswith("Ethernet"):
                row.pop("key", None)
            row.pop("before", None)
            row.pop("after", None)
            row["redacted"] = True
    gap = row.get("not_comparable")
    if gap and (gap.get("kind") in ("port_description", "vlan", "config_port") or gap.get("dimension") == "config"):
        gap["mgmt"] = ""


def project_native(client, name, fields, native, resp):
    if name == "device":
        full = client.call("swtele_device_detail", fields)
        if resp["result_version"] != 2 or not native or full["result"] != native:
            raise AssertionError("device summary version or authorized full device result changed")
        return [public_device(row) for row in native]
    if name in ("port", "errors"):
        return [public_port(row, fields["batch"]) for row in native]
    if name == "ledger_diff":
        for gap in native.get("not_comparable") or []:
            mask_change({"not_comparable": gap})
        for row in native.get("changes") or []:
            mask_change(row)
    if name == "ledger_changes":
        for row in native or []:
            mask_change(row)
    return native


def verify_named_crc(client, cli, env, batch, ports):
    native = command(cli, env, "errors", "--batch", batch, "--kind", "crc", "--offline")
    actual = client.call("swtele_errors", {"batch": batch, "kind": "crc"})["result"]
    expected = [public_port(row, batch) for row in native]
    if actual != expected or len(actual) != 2 or len({row["device_key"] for row in actual}) != 2:
        raise AssertionError("CRC query did not return both switches with their observation references")
    for row in actual:
        summary = {k: v for k, v in row.items() if k != "counters"}
        if summary not in ports or row.get("counters") != [{"name": "crc", "total": 13, "delta": 10}]:
            raise AssertionError("named CRC query disagrees with error summary or measured counter growth")


def verify_switch_reads(client, cli, env, records):
    """Exercise each pinned read through its public MCP projection and the local CLI."""
    before, after = records[0]["batch"], records[-1]["batch"]
    port = {"target": "198.51.100.71", "port": "Ethernet1/7", "batch": after}
    actions = {
        "review": {"before": before, "after": after},
        "situation": {"batch": after, "compare": before},
        "telemetry_catalog": {},
        "telemetry_coverage": {"batch": after, "dimension": "counters"},
        "telemetry_summary": {"batch": after, "compare": before, "metric": "crc"},
        "triage": {"batch": after, "detail": True, "limit": 20},
        "diagnose": {"target": "192.0.2.71", "batch": after, "symptom": "loss", "compare": before, "limit": 20},
        "measurement": {**port, "metric": "crc", "compare": before},
        "intent": {**port, "compare": before},
        "drift": port,
        "dependencies": {**port, "port": "Ethernet1/48", "direction": "upstream"},
        "impact": {"target": "198.51.100.72", "port": "Ethernet1/48", "batch": after},
        "redundancy": {"target": port["target"], "batch": after},
    }
    outcomes = {}
    for name, args in actions.items():
        words = ["duty"] if name == "triage" else name.split("_")
        if "target" in args:
            words.append(args["target"])
        for key, value in args.items():
            if key != "target":
                words += ["--" + key] if value is True else ["--" + key, str(value)]
        expected = command(cli, env, *words)
        reply = client.call("swtele_" + name, args)
        actual = reply["result"]
        if not actual or reply["operation"] != "swtele." + name.replace("_", "."):
            raise AssertionError("missing result for " + name)
        outcomes[name] = reply["status"]
        if name == "review":
            if (actual["reports"] != expected["reports"] or not actual["items"]
                    or any(i["service"]["status"] != "not_verified" or not i["verification_steps"]
                           for i in actual["items"])):
                raise AssertionError("review lost evidence or asserted service recovery")
            first = actual["items"][0]
            pinned = {**args, "subject_key": first["subject_key"], "rule": first["rule"]}
            if client.stdio:
                pinned["environment"] = "lab"
            if reply["next_actions"][0] != {"operation": "swtele.review", "arguments": pinned}:
                raise AssertionError("review follow-up lost its subject, rule or evidence")
            checked = client.call("swtele_review", pinned)
            rows = checked["result"]["items"]
            if not rows or checked["next_actions"] or any(
                    row["subject_key"] != first["subject_key"] or row["rule"] != first["rule"]
                    or row["service"]["status"] != "not_verified" for row in rows):
                raise AssertionError("review follow-up changed subject or claimed recovery")
        elif name == "triage":
            if (not actual["items"] or actual["batch"] != after or actual["summary"] != expected["summary"]
                    or [r["key"] for r in actual["items"]] != [r["key"] for r in expected["items"]]):
                raise AssertionError("triage priority or batch changed")
        elif name == "diagnose":
            if ("commands" in actual or any(actual.get(k) != expected.get(k)
                    for k in ("target", "batch", "summary", "checks", "review", "hypotheses", "gaps"))):
                raise AssertionError("diagnosis changed evidence or exposed local commands")
        else:
            # The managed host binds the environment, so inner action arguments
            # must not send it again. Personal stdio carries the selected lab.
            for row in [expected, *(expected.get("items") or [])]:
                for action in row.get("next_actions") or []:
                    if action["arguments"].get("environment") != "lab":
                        raise AssertionError("lost environment pin for " + name)
                    if not client.stdio:
                        del action["arguments"]["environment"]
            if expected != actual:
                raise AssertionError(name + " pinned result differs from CLI")
        if name == "measurement" and (actual["delta"] != 10 or actual["elapsed_seconds"] != 300):
            raise AssertionError("incorrect measured CRC interval")
        if name in ("intent", "drift") and (reply["status"] != "partial" or not actual["gaps"]):
            raise AssertionError("missing configuration became conclusive")
        if name == "dependencies" and [r["state"] for r in actual["items"]] != ["confirmed"]:
            raise AssertionError("expected a single confirmed upstream link")
    verify_maintenance(client, cli, env, actions["impact"])
    if "swtele_maintenance" in {row["path"].replace(" ", "_") for row in command(cli, env, "commands")["commands"]}:
        verify_members(client, cli, env, actions["impact"], before)
    return outcomes


def verify_maintenance(client, cli, env, args):
    opts = {**args, "maintenance": True, "vlan": 171}
    expected = command(cli, env, "impact", args["target"], "--port", args["port"],
                       "--batch", args["batch"], "--maintenance", "--vlan", "171")
    reply = client.call("swtele_impact", opts)
    if reply["result"] != expected or expected["maintenance"]["service_verified"] is not False:
        raise AssertionError("maintenance changed evidence or claimed service reachability")
    follow, = reply["next_actions"]
    detail = follow["arguments"]
    pinned = {"batch": args["batch"], "device-key": expected["device_key"], "port": args["port"],
              "detail": True, "maintenance": True, "vlan": 171}
    if client.stdio:
        pinned["environment"] = "lab"
    if follow["operation"] != "swtele.impact" or detail != pinned:
        raise AssertionError("maintenance follow-up lost the batch, device, port or VLAN")
    result = client.call("swtele_impact", detail)["result"]
    if (result["batch"] != args["batch"] or result["device_key"] != expected["device_key"]
            or "198.51.100." in json.dumps(result) or result["maintenance"]["service_verified"] is not False):
        raise AssertionError("key-only maintenance detail changed scope or exposed management data")


def verify_members(client, cli, env, impact, before):
    target, batch = impact["target"], impact["batch"]
    opts = {"target": target, "port": "Po101", "batch": batch, "maintenance": True,
            "each-member": True, "compare": before, "vlan": 171}
    expected = command(cli, env, "maintenance", target, "Po101", "--batch", batch,
                       "--each-member", "--compare", before, "--vlan", "171")
    reply = client.call("swtele_impact", opts)
    if reply["status"] != "partial" or reply["result"] != expected:
        raise AssertionError("member simulation disagrees with the offline CLI")
    model = expected["maintenance"]
    rows = model["member_scenarios"]
    if (model["object"] != "members" or model.get("service_verified") is not False
            or model["comparison"] != "unverified" or not model["gaps"]
            or len(rows) != 2 or {r["port"] for r in rows} != {"Ethernet1/45", "Ethernet1/46"}):
        raise AssertionError("unverified peer or missing STP was taken as proof of redundancy")
    action, = reply["next_actions"]
    args = action["arguments"]
    if (action["operation"] != "swtele.impact" or args.get("target") or args.get("each-member")
            or args["device-key"] != expected["device_key"] or args["batch"] != batch
            or args["port"] != rows[0]["port"] or args.get("vlan") != 171 or args.get("compare") != before):
        raise AssertionError("member detail lost the original scope")
    result = client.call("swtele_impact", args)["result"]
    if "198.51.100." in json.dumps(result) or result["maintenance"]["object"] != "port":
        raise AssertionError("member detail disclosed management information or withdrew the group")


def verify_actions(client, cli, env, records, actions=None):
    """Run after pinned-batch assertions. All catalog seed writes use the native fixture CLI."""
    native_catalog(cli, env)
    effects = {}
    params = {}
    while True:
        page = client.send("tools/list", params)
        effects.update((item["name"], item["_meta"]["gatework.dev/effect"]) for item in page["tools"])
        if not page.get("nextCursor"):
            break
        params = {"cursor": page["nextCursor"]}
    for name, effect in effects.items():
        if name == "swtele_refresh":
            if effect != "collect":
                raise AssertionError("scoped refresh must require the collect grant")
        elif effect not in {"read", "plan", "operator_cli"}:
            raise AssertionError(f"unexpected SWTele effect {effect} for {name}")
    if effects.get("swtele_patrol") != "read":
        raise AssertionError("patrol must be read-only")
    outcomes = {"patrol": verify_patrol(client, cli, env, records)}
    outcomes.update(verify_switch_reads(client, cli, env, records))
    for name, (args, fields) in read_actions(records).items():
        native = command(cli, env, *name.split("_"), *args, "--offline")
        resp = client.call("swtele_"+name, fields)
        got = resp["result"]
        native = project_native(client, name, fields, native, resp)
        if name == "cache_status":
            lab_layout.stable_windows(got)
            lab_layout.stable_windows(native)
        if got != native:
            raise AssertionError(f"{name}: MCP {str(got)[:450]} differs from CLI {str(native)[:450]}")
        if name == "errors":
            verify_named_crc(client, cli, env, fields["batch"], got)
        outcomes[name] = resp["status"]
    for name, args in handoffs().items():
        resp = client.call("swtele_"+name, args)
        route = resp["result"]["cli"]
        expected = ["swtele", *name.split("_"), "--environment", "lab"]
        for k in sorted(args.keys()-{"target", "file"}):
            expected.append(f"--{k}={args[k]}")
        for k in ("file", "target"):
            if k in args:
                expected.extend(["--", args[k]])
        # The bound HTTP provider prepends the environment. The aggregate
        # provider sorts this named option together with the domain's options.
        normalized = stdio_client.cli_environment(route)
        flag = normalized.index("--environment")
        if normalized[flag:flag+2] == ["--environment", "lab"]:
            del normalized[flag:flag+2]
            start = 1 + len(name.split("_"))
            normalized[start:start] = ["--environment", "lab"]
        if (resp["status"] != "requires_operator" or normalized != expected
                or resp["next_actions"][0]["route"] != route):
            raise AssertionError(f"{name}: expected handoff {expected}, got {resp}")
        outcomes[name] = resp["status"]

    preview = client.call("swtele_cache_import_preview", {"file": "after"})
    if (not preview["result"]["dry_run"] or preview["result"]["environment"] != "lab"
            or preview["result"]["snapshot"] != records[-1]["snapshot"]):
        raise AssertionError("import preview did not match the local snapshot")
    source = environment_dir(env["HOME"]) / "artifacts/after"
    imported = stdio_client.local_import("swtele", env, source, cli=cli)
    if imported["status"] != "ok" or imported["result"]["snapshot"] != records[-1]["snapshot"]:
        raise AssertionError("local reimport changed snapshot identity")
    built = command(cli, env, "ledger", "build", "--snapshot", records[-1]["snapshot"], "--offline")
    if not built["batch"]["batch"]:
        raise AssertionError("local ledger build did not publish a batch")
    if command(cli, env, "ledger", "backfill", "--offline") is None:
        raise AssertionError("local backfill omitted its counts")
    if len(outcomes) != MCP_ACTION_COUNT:
        raise AssertionError(f"verified {len(outcomes)} native actions, expected {MCP_ACTION_COUNT}")
    if actions is not None and {"swtele_"+n for n in outcomes} != verify_catalog(actions, set(effects)):
        raise AssertionError("native action tree differs from exercised actions")
    report = Path(env["HOME"]) / "action-results.json"
    rows = {name: {"cli": "swtele " + ("duty" if name == "triage" else name.replace("_", " ")), "tool": "swtele_" + name,
                   "effect": effects["swtele_"+name], "status": status}
            for name, status in outcomes.items()}
    report.write_text(json.dumps(rows, indent=2, sort_keys=True)+"\n")
    print(f"{len(rows)} MCP actions verified against the native CLI. Results in {report}", flush=True)
