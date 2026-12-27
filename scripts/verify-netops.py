#!/usr/bin/env python3
"""Compare the registered NetOps MCP with its native CLI in the existing offline SWTele lab."""
import argparse
from datetime import datetime
import json
import os
from pathlib import Path
import runpy
import subprocess

import lab_layout

ROOT = Path(__file__).resolve().parents[1]
common = runpy.run_path(str(ROOT / "scripts/verify-firemon.py"))
MCP, require = common["MCP"], common["require"]
TARGET = "192.0.2.71"
QUERIES = {"netops_locate": {"target": TARGET}, "netops_check": {}}


def evidence(document):
    # Each invocation has its own generation time. The observed times and IDs live in the rows.
    require(document["schema"] == "gatework.operation.v2" and document["request_id"], "missing operation metadata")
    return {k: document[k] for k in ("schema", "operation", "result_version", "status", "result", "issues", "evidence", "pagination")}


def native(cli, lab, tool):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GATEWORK_", "NETOPS_"))}
    env.update(GATEWORK_HOME=str(lab_layout.root(lab)),
               GATEWORK_ENVIRONMENT="lab")
    args = ["locate", TARGET] if tool == "netops_locate" else ["check"]
    proc = subprocess.run([cli, *args, "--environment", "lab", "--json"], env=env, cwd=lab,
                          capture_output=True, text=True, timeout=60)
    require(proc.stdout.strip(), f"{tool}: CLI returned no JSON (exit {proc.returncode})")
    doc = evidence(json.loads(proc.stdout))
    expected_exit = {"ok": 0, "partial": 1, "findings": 3}
    require(expected_exit.get(doc["status"]) == proc.returncode,
            f"{tool}: CLI exit {proc.returncode} for status {doc['status']}")
    require(doc["result"] or doc["issues"], f"{tool}: absent results must have a reason")
    return doc


def registered_codex(url, token, expected):
    codex = ["codex", "--disable", "plugins"]
    config = json.loads(subprocess.check_output([*codex, "mcp", "list", "--json"], text=True))
    entries = {entry["name"]: entry for entry in config if entry["enabled"]}
    require("netops" in entries and entries["netops"]["transport"].get("url") == url,
            f"Codex needs an enabled netops registration for {url}")
    env = os.environ.copy()
    if token_var := entries["netops"]["transport"].get("bearer_token_env_var"):
        env[token_var] = token
    cmd = [*codex, "exec", "--ephemeral", "--json", "--sandbox", "read-only", "--disable", "shell_tool",
           "-c", 'web_search="disabled"', "-c", 'mcp_servers.netops.default_tools_approval_mode="approve"',
           "-c", "mcp_servers.netops.enabled_tools=" + json.dumps(list(QUERIES))]
    for name in sorted(entries.keys() - {"netops"}):
        cmd.extend(["-c", f"mcp_servers.{name}.enabled=false"])
    cmd.append(f"仅用已注册的 netops MCP 离线查询 lab。先用 netops_locate 定位 {TARGET}，"
               "只传 target，再以空参数调用 netops_check 查询环境巡检。报告证据与缺口。")
    proc = subprocess.run(cmd, cwd=ROOT, env=env, timeout=420, capture_output=True, text=True)
    require(proc.returncode == 0, f"Codex exited {proc.returncode}: {proc.stderr[-500:].replace(token, '[redacted]')}")
    verified = set()
    for line in proc.stdout.splitlines():
        event = json.loads(line)
        if event.get("type") != "item.completed":
            continue
        item = event["item"]
        require(item["type"] not in ("command_execution", "web_search"), "Codex left the offline MCP workflow")
        if item["type"] != "mcp_tool_call":
            continue
        name = item["tool"]
        require(item["server"] == "netops" and name in QUERIES, f"Unexpected Codex call {item['server']}/{name}")
        require(item["arguments"] == QUERIES[name], f"Codex changed the scope of {name}")
        reply = item.get("result") or {}
        require(not (reply.get("is_error") or reply.get("isError") or item.get("error")), f"{name} failed in Codex")
        doc = reply.get("structured_content") or reply.get("structuredContent")
        if doc is None:
            doc = next((json.loads(row["text"]) for row in reply.get("content", []) if row["type"] == "text"), {})
        require(evidence(doc) == expected[name], f"{name}: Codex and CLI evidence differs")
        verified.add(name)
    require(verified == QUERIES.keys(), f"Missing Codex calls: {sorted(QUERIES.keys() - verified)}")
    print("Codex verified " + ", ".join(sorted(verified)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lab", type=Path, default=ROOT / "bin/swtele-delivery/offline",
                        help="existing lab directory containing gatework/")
    parser.add_argument("--cli", type=Path, default=ROOT / "bin/netops", help="netops binary built with net-mcp")
    parser.add_argument("--port", type=int, default=18081, help="local lab listener")
    parser.add_argument("--token-env", default="NET_MCP_BEARER_TOKEN", help="read the lab bearer token from this environment variable")
    parser.add_argument("--skip-codex", action="store_true", help="only compare direct HTTP with CLI")
    args = parser.parse_args()
    lab = args.lab.resolve()
    require((lab_layout.root(lab) / "gatework.yml").is_file() and (lab_layout.lab(lab) / "data").is_dir(), f"Missing lab at {lab}")
    require(args.cli.is_file(), f"Missing CLI at {args.cli}. Run make build-local first.")
    token = os.environ.get(args.token_env, "").strip()
    require(token, f"Set {args.token_env} to a named lab token for netops and swtele")
    base = f"http://127.0.0.1:{args.port}/mcp/"
    netops = MCP(base + "netops", token)
    expected = {}
    for name, arguments in QUERIES.items():
        expected[name] = native(args.cli.resolve(), lab, name)
        require(evidence(netops.call(name, arguments)) == expected[name], f"{name}: HTTP and CLI evidence differs")
        print(f"{name} " + json.dumps(expected[name], ensure_ascii=False), flush=True)

    swtele = MCP(base + "swtele", token)
    ledger = swtele.call("swtele_ledger_list", {})["result"]
    latest, = [row["batch"] for row in ledger if row["latest"]]
    by_time = sorted(((datetime.fromisoformat(row["at"].replace("Z", "+00:00")), row["batch"])
                      for row in ledger), reverse=True)
    require(len(by_time) >= 2 and by_time[0][1] == latest and by_time[0][0] > by_time[1][0] and
            (len(by_time) == 2 or by_time[1][0] > by_time[2][0]), "Ambiguous latest two published batches")
    before = by_time[1][1]
    rows = swtele.call("swtele_locate", {"target": TARGET, "batch": latest})["result"]
    row, = [r for r in rows if r.get("ip") == TARGET]
    access = [{k: port[k] for k in ("device", "interface", "vlan")} for port in row["access"]]
    require(row.get("mac") == "02:00:00:00:00:71" and access == [
                {"device": "LAB-EDGE", "interface": "Ethernet1/7", "vlan": 171}],
            "SWTele access, VLAN or MAC differs from the retained lab")
    delta = swtele.call("swtele_ledger_diff", {"from": before, "to": latest, "kind": ["port_state"]})["result"]
    changes = [(c["device"], c["key"], c["before"], c["after"]) for c in delta["changes"]]
    require((delta["from"], delta["to"]) == (before, latest) and not delta["not_comparable"] and
            changes == [("LAB-EDGE", "Ethernet1/8", "up", "down")], "SWTele port changes differ from the retained lab")
    print("SWTele " + json.dumps({"batch": latest, "mac": row["mac"], "access": access, "diff": delta}), flush=True)
    if not args.skip_codex:
        registered_codex(base + "netops", token, expected)


if __name__ == "__main__":
    main()
