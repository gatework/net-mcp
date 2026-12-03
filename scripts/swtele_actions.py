"""Exercise SWTele's native business actions on the disposable acceptance environment."""
import json
from pathlib import Path
import subprocess

import stdio_client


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
    outcomes = {}
    for name, (args, fields) in read_actions(records).items():
        native = command(cli, env, *name.split("_"), *args, "--offline")
        resp = client.call("swtele_"+name, fields)
        got = resp["result"]
        if got != native:
            raise AssertionError(f"{name}: MCP {str(got)[:450]} differs from CLI {str(native)[:450]}")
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

    imported = client.call("swtele_cache_import", {"file": "after"})
    if imported["result"]["snapshot"] != records[-1]["snapshot"]:
        raise AssertionError("reimport changed snapshot identity")
    built = client.call("swtele_ledger_build", {"snapshot": records[-1]["snapshot"]})
    if not built["result"]["batch"]["batch"]:
        raise AssertionError("ledger build did not publish a batch")
    backfill = client.call("swtele_ledger_backfill", {})
    if backfill["result"] is None:
        raise AssertionError("backfill omitted its counts")
    outcomes.update(cache_import=imported["status"], ledger_build=built["status"], ledger_backfill=backfill["status"])
    # The live suite runs these two against an actual SSH listener.
    outcomes.update(collect="pending SSH", watch="pending SSH")
    if len(outcomes) != 71:
        raise AssertionError(f"verified {len(outcomes)} native actions, expected 71")
    if actions is not None and {"swtele_"+n for n in outcomes} != set(actions):
        raise AssertionError("native action tree differs from exercised actions")
    report = Path(env["HOME"]) / "action-results.json"
    rows = {name: {"cli": "swtele " + name.replace("_", " "), "tool": "swtele_" + name,
                   "effect": effects["swtele_"+name], "status": status}
            for name, status in outcomes.items()}
    report.write_text(json.dumps(rows, indent=2, sort_keys=True)+"\n")
    return report


def finish_report(report, live):
    rows = json.loads(report.read_text())
    for name in ("collect", "watch"):
        rows[name].update(live[name])
    report.write_text(json.dumps(rows, indent=2, sort_keys=True)+"\n")
    print(f"71 native actions verified; results in {report}", flush=True)
