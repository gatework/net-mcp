#!/usr/bin/env python3
"""Exercise every bound NetOps task with an isolated store and a loopback switch."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import runpy
import subprocess
import tempfile

import stdio_client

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


def exercise(args, directory):
    env = tele["setup"](directory, ("127.0.0.1",))
    data = Path(env["GATEWORK_DATA_HOME"]) / "v1"
    subprocess.run([args.fixture, "evidence", data], check=True)
    now = datetime.now(timezone.utc).isoformat()
    captures = tele["captures"](directory, "after", ("127.0.0.1",), now)
    switch = captures / "127.0.0.1"
    # A real CDP neighbor on the synthetic port produces a reviewed topology plan.
    (switch / "cdp.json").write_text(json.dumps({"command": "show cdp neighbors detail", "recorded_at": now,
                                                  "prompt": "LAB-EDGE#"}))
    (switch / "cdp.txt").write_text("Device-ID: peer\nInterface: Ethernet1/7, Port ID (outgoing port): Ethernet1/2\n"
                                    "Total entries displayed: 1\n")
    with tele["switch"](directory, args.ssh, switch, env):
        imported = cli(args.cli, directory, env, "cache", "import", str(captures))["result"]
        snapshot = imported["snapshot"]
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
            for key, cli_args, fields in [
                ("locate", ["locate", SOURCE], {"target": SOURCE}),
                ("check", ["check", "--select", "site=campus"], {"select": ["site=campus"]}),
                ("diagnose", ["diagnose", SOURCE, "--collection", "swtele=swtele-fixture"],
                 {"target": SOURCE, "collection": ["swtele=swtele-fixture"]}),
                ("path", ["path", SOURCE, DEST, "--collection", "swtele=swtele-fixture"],
                 {"source": SOURCE, "destination": DEST, "collection": ["swtele=swtele-fixture"]}),
            ]:
                expected = cli(args.cli, directory, env, *cli_args)
                actual = client.call("netops_" + key, fields)
                for field in ("schema", "status", "result", "evidence", "issues", "next_actions", "pagination"):
                    require(actual.get(field) == expected.get(field), f"{key}: native and HTTP differ on {field}")
                require(actual["evidence"], key + ": lost stored evidence")
                if key == "check":
                    require(any(r.get("rule") == "fixture.crc" for r in actual["result"]) and actual["issues"], "check lost its finding or missing controller coverage")
                if key == "diagnose":
                    require([r["collection_id"] for r in actual["result"]["collections"]] == ["swtele-fixture"]
                            and not actual["next_actions"], "diagnosis left the pinned batch")
                if key == "path":
                    require("swtele-fixture" in [r["collection_id"] for r in actual["result"]["collections"]],
                            "path ignored fixed collection")
            if client.stdio:
                ticket = client.call("swtele_watch", {"once": True})["result"]
                key = {"id": ticket["id"]}
                stopped = client.call("netops_watch_cancel", key)["result"]
                observed = client.call("netops_watch_status", key)["result"]
                require(stopped["id"] == observed["id"] == ticket["id"], "job control crossed sessions")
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
            plan = client.call("netops_change_plan", {"snapshot": snapshot, **fixed})["result"]
            require("digest" in plan, f"expected a saved topology plan, got {plan}")
            reviewed = client.call("netops_change_show", {"reference": plan["digest"]})
            require(reviewed["result"] == cli(args.cli, directory, env, "change", "--show", plan["digest"])["result"],
                    "review differs from the persisted native plan")
            # A durable started journal with no finish marker must stay explicitly incomplete.
            attempt = subprocess.check_output([args.fixture, "attempt", data / "environments/lab/tools/netops/changes",
                                               plan["digest"]], text=True).strip()
            doc = client.call("netops_change_verify", {"reference": attempt})
            require(doc["result"]["state"] == "incomplete" and doc["result"]["attempt"] == attempt,
                    "uncertain execution was declared completed")
            print(f"NetOps CLI/MCP agree on pinned diagnosis, path and mixed check, reviewed topology plan {plan['digest']}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("net-mcp", "cli", "fixture", "ssh"):
        parser.add_argument("--" + name, required=True, type=lambda path: Path(path).resolve(strict=True))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="netops-routes-") as tmp:
        exercise(args, Path(tmp) / "lab")


if __name__ == "__main__":
    main()
