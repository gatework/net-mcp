#!/usr/bin/env python3
"""Compare SWTele CLI results with Streamable HTTP, loopback SSH and real Codex calls."""
import argparse
import contextlib
import datetime
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import runpy
import select
import shlex
import shutil
import socket
import subprocess
import tempfile
import time

import replay_checks
import stdio_client
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
common = runpy.run_path(str(ROOT / "scripts/verify-firemon.py"))
MCP, server, require = (common[k] for k in ("MCP", "server", "require"))
HOSTS = ("198.51.100.71", "198.51.100.72")
DEVICES = ("LAB-EDGE", "LAB-CORE")
IPS = ("192.0.2.71", "192.0.2.72")
MACS = ("0200.0000.0071", "0200.0000.0072")


def setup(directory, hosts):
    directory.mkdir(parents=True, exist_ok=False)
    profiles = directory / "conf/environments"
    profiles.mkdir(parents=True)
    (profiles / "lab.yml").write_text("inventory: devices.yml\n")
    rows = [f"  - {{id: {name}, name: {name}, mgmt: {host}, platform: cisco_nxos, site: campus, role: {role}}}"
            for host, name, role in zip(hosts, DEVICES, ("access", "core"))]
    (profiles / "devices.yml").write_text("devices:\n" + "\n".join(rows) + "\n")
    (directory / "conf/netops.yml").write_text("environment: lab\n")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GATEWORK_", "NC_", "ND_", "NET_MCP_", "SWTELE_"))}
    env.update(HOME=str(directory), GATEWORK_CONFIG_HOME=str(directory / "conf"),
               GATEWORK_DATA_HOME=str(directory / "data"), GATEWORK_ENVIRONMENT="lab")
    (directory / "env.sh").write_text("".join(f"export {k}={shlex.quote(env[k])}\n"
                                              for k in ("GATEWORK_CONFIG_HOME", "GATEWORK_DATA_HOME", "GATEWORK_ENVIRONMENT")))
    return env


def captures(directory, generation, hosts, at):
    root = directory / "data/v1/environments/lab/artifacts" / generation
    for i, host in enumerate(hosts):
        capture = root / host
        capture.mkdir(parents=True)
        crc = 13 if generation == "after" else 3
        state = "down" if generation == "after" and i == 0 else "up"
        neighbor = 1-i
        arp = "Address         Age       MAC Address     Interface       Flags\n"
        arp += "".join(f"{ip} 00:00:10 {mac} Vlan171 +\n" for ip, mac in zip(IPS, MACS))
        # Two conflicting complete ARP rows exercise ambiguity without affecting the well-known endpoint.
        arp += f"192.0.2.99 00:00:10 {MACS[i]} Vlan171 +\n"
        tables = {
            "show version": f"Cisco Nexus Operating System (NX-OS) Software\n  NXOS: version 10.4(2)\n  Device name: {DEVICES[i]}\nKernel uptime is 1 day(s), 2 hour(s), 0 minute(s), 0 second(s)",
            "show system resources": f"CPU states  :   {crc}.0% user,   0.0% kernel,   {100-crc}.0% idle",
            "show interface": f"Ethernet1/7 is up\nadmin state is up, Dedicated Interface\n  Port mode is access\n"
                              f"  RX\n    0 runts  0 giants  {crc} CRC  0 no buffer\n"
                              f"Ethernet1/8 is {state}\nadmin state is up, Dedicated Interface\n"
                              "Ethernet1/48 is up\nadmin state is up, Dedicated Interface\n  Port mode is trunk",
            "show interface status": "Port  Name  Status  Vlan  Duplex  Speed  Type",
            "show interface description": "Interface  Description",
            "show interface status err-disabled": "Port  Name  Status  Reason",
            "show ip arp vrf all": arp,
            "show mac address-table": f"* 171 {MACS[i]} dynamic 0 F F Eth1/7\n"
                                      f"* 171 {MACS[neighbor]} dynamic 0 F F Eth1/48",
            "show lldp neighbors detail": f"Chassis id: 0200.0000.000{neighbor+1}\nPort id: Ethernet1/48\n"
                                          f"Local Port id: Ethernet1/48\nSystem Name: {DEVICES[neighbor]}\n"
                                          f"Management Address: {HOSTS[neighbor]}\nTotal entries displayed: 1",
            "show ip route vrf all": 'IP Route Table for VRF "default"\n203.0.113.0/24, ubest/mbest: 1/0\n'
                                     '    *via 192.0.2.254, Eth1/48, [1/0], 1d, static',
        }
        if host == "127.0.0.1":
            tables.update(json.loads((ROOT / "testdata/swtele/nxos-online.json").read_text()))
        for j, (cmd, body) in enumerate(tables.items(), 1):
            base = capture / f"{j:02}-{cmd.replace(' ', '-')}"
            base.with_suffix(".json").write_text(json.dumps({"command": cmd, "recorded_at": at, "prompt": DEVICES[i]+"#"}))
            base.with_suffix(".txt").write_text(body+"\n")
    return root


def native(binary, env, *args, codes=(0, 1, 3, 4)):
    p = subprocess.run([binary, *args, "--json"], cwd=env["HOME"], env=env, timeout=90, capture_output=True, text=True)
    require(p.returncode in codes and p.stdout.strip(), f"CLI {args}: exit {p.returncode}: {p.stderr[:800]}")
    return json.loads(p.stdout)["result"]


def seed(directory, cli):
    env = setup(directory, HOSTS)
    records = []
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    for i, name in enumerate(("before", "after")):
        at = (now-datetime.timedelta(minutes=10-5*i)).isoformat()
        source = captures(directory, name, HOSTS, at)
        snapshot = native(cli, env, "cache", "import", source, codes=(0,))["snapshot"]
        result = native(cli, env, "ledger", "build", "--snapshot", snapshot)
        records.append({"snapshot": snapshot, "batch": result["batch"]["batch"]})
    require(records[0]["batch"] != records[1]["batch"], "batch identity was reused")
    (directory / "batches.json").write_text(json.dumps(records, indent=2)+"\n")
    return env, records


@contextlib.contextmanager
def mcp_service(binary, directory, env, grants):
    with server(binary, directory, env, grants, module="swtele") as (first, token):
        yield MCP(first.removesuffix("firemon") + "swtele", token), token


@contextlib.contextmanager
def switch(directory, executable, capture, env, mode="--nxos"):
    trace = directory / "ssh-commands.log"
    with trace.open("w") as log:
        proc = subprocess.Popen([executable, mode, capture], stdout=subprocess.PIPE, stderr=log, text=True)
        try:
            require(select.select([proc.stdout], [], [], 30)[0], "SSH startup timed out")
            addr, key = proc.stdout.readline().strip().split(" ", 1)
            host, port = addr.split(":")
            require(host == "127.0.0.1", "fixture must listen on loopback")
            profiles = directory / "conf/environments"
            (profiles / "known_hosts").write_text(f"[{host}]:{port} {key}\n")
            (profiles / "lab.yml").write_text(f"inventory: devices.yml\nssh: {{port: {port}, known_hosts: known_hosts, "
                                              "login_timeout: 10s, command_timeout: 15s}\n")
            env.update(NC_DEVICE_USERNAME="fixture", NC_DEVICE_PASSWORD="fixture")
            yield trace
        finally:
            proc.terminate()
            proc.wait(timeout=10)


def trace_commands(trace):
    return [json.loads(line.removeprefix("received ")) for line in trace.read_text().splitlines()]


def cli_actions(binary, env):
    def walk(words):
        text = subprocess.check_output([binary, *words, "--help"], cwd=env["HOME"], env=env, text=True)
        children = re.findall(r"^  ([a-z][a-z0-9-]*) {2,}\S", text.partition("操作选项：")[0], re.M)
        # These three commands perform analysis themselves and own further subcommands.
        actions = {"swtele_" + "_".join(words)} if not children or words in (["path"], ["risk"], ["topology"]) else set()
        for child in children:
            if child not in ("completion", "help"):
                actions.update(walk([*words, child]))
        return actions
    return walk([])


def compare_offline(client, cli, env, records):
    before, latest = records[0]["batch"], records[1]["batch"]
    actions = cli_actions(cli, env)
    tools = client.tools()
    require(len(actions) == 71 and actions <= tools and all(n.startswith("swtele_") for n in tools),
            f"catalog mismatch, {len(actions)} CLI actions; missing {actions - tools}")
    prompts = {p["name"] for p in client.send("prompts/list", {})["prompts"]}
    require(prompts == {"swtele_" + n for n in ("evidence", "endpoint", "forwarding", "health_review", "catalog_review")},
            "unexpected SWTele prompts")
    for name in prompts:
        require(client.send("prompts/get", {"name": name})["messages"], "missing prompt body")
    def check(name, cli_args=(), args=None, batch=True):
        args = dict(args or {})
        words = [*name.split("_"), *cli_args, "--offline"]
        if batch:
            args["batch"] = latest
            words += ["--batch", latest]
        expected = native(cli, env, *words)
        doc = client.call("swtele_" + name, args)
        require(doc["result"] == expected, f"CLI/HTTP disagree on {name}: {str(doc['result'])[:300]} / {str(expected)[:300]}")
        return expected
    published = check("ledger_list", batch=False)
    require([(b["batch"], b["snapshot_id"]) for b in published if b["latest"]] ==
            [(latest, records[-1]["snapshot"])], "newest ledger points to the wrong source")
    loc = check("locate", IPS, {"targets": list(IPS)})
    require([r["access"][0]["device"] for r in loc] == list(DEVICES) and
            all(r["access"][0]["vlan"] == 171 and r["access"][0]["interface"] == "Ethernet1/7" for r in loc),
            "endpoint attachment mismatch")
    ambiguous, unknown = check("locate", ["192.0.2.99", "192.0.2.101"], {"targets": ["192.0.2.99", "192.0.2.101"]})
    require(ambiguous["level"] == "ambiguous" and len(ambiguous["bindings"]) == 2 and unknown["level"] == "unknown",
            "ambiguous or missing evidence became a determined port")
    path = check("path", IPS, {"source": IPS[0], "destination": IPS[1]})
    require([(hop["device"], hop["in"], hop["out"]) for hop in path["hops"]] ==
            [(DEVICES[0], "Ethernet1/7", "Ethernet1/48"), (DEVICES[1], "Ethernet1/48", "Ethernet1/7")],
            "wrong physical path")
    access = check("path_access", [IPS[0]], {"target": IPS[0]})
    require(access["paths"][0]["branches"][0][0]["evidence"] == "confirmed", "missing confirmed access link")
    routes = check("route", ["203.0.113.8", "--vrf", "default"], {"target": "203.0.113.8", "vrf": "default"})
    require(all(r["prefix"] == "203.0.113.0/24" and r["next_hop"]["address"] == "192.0.2.254" for r in routes)
            and len(routes) == 2, "wrong forwarding evidence")
    changes = check("ledger_diff", [before, latest, "--kind", "port_state"],
                    {"from": before, "to": latest, "kind": ["port_state"]}, batch=False)
    require(changes["from"] == before and changes["to"] == latest and any(
        (r["key"], r["before"], r["after"]) == ("Ethernet1/8", "up", "down") for r in changes["changes"]),
        "missing port change")
    trend = check("trend", ["--metric", "cpu"], {"metric": "cpu"}, batch=False)
    require(len(trend) == 2 and all([x["value"] for x in row["points"]] == [3, 13] for row in trend),
            "CPU trend did not retain both observations")
    check("ledger_arp", ["--ip", IPS[0]], {"ip": IPS[0]})
    check("ledger_fdb", ["--mac", MACS[0]], {"mac": MACS[0]})
    check("history", [IPS[0]], {"target": IPS[0]})
    require(check("snapshot_show", [records[-1]["snapshot"]], {"target": records[-1]["snapshot"]}, batch=False),
            "missing snapshot")
    print(f"MCP: {len(actions)} native actions, {len(tools)} tools, {len(prompts)} prompts; "
          f"fixed-batch evidence, path, scoped routes, ambiguity, trends and change agree with CLI", flush=True)
    return actions


def watch_request(client, args, token=None):
    # A complete two-round SWTele operation outlives the common client's 60-second deadline.
    url = urlsplit(client.url)
    conn = http.client.HTTPConnection(url.hostname, url.port, timeout=180)
    client.request += 1
    params = {"name": "swtele_watch", "arguments": args}
    if token is not None:
        params["_meta"] = {"progressToken": token}
    body = json.dumps({"jsonrpc": "2.0", "id": client.request, "method": "tools/call", "params": params})
    conn.request("POST", url.path, body=body, headers=client.headers)
    return conn


def watch_checks(client, trace):
    def seen():
        return trace_commands(trace).count("show system resources")
    start = seen()
    session = watch_request(client, {"rounds": 2, "every": "@every 1m"}, "bounded-rounds")
    try:
        response = session.getresponse()
        body = response.read().decode()
        require(response.getheader("Content-Type", "").startswith("text/event-stream"), "watch progress requires SSE")
        messages = [json.loads(line[5:]) for line in body.splitlines() if line.startswith("data:") and line[5:].strip()]
        msg = next(msg for msg in messages if msg.get("id") == client.request)
        updates = [m["params"] for m in messages if m.get("method") == "notifications/progress"]
        require(all(p["progressToken"] == "bounded-rounds" for p in updates)
                and [p["progress"] for p in updates] == list(range(1, len(updates) + 1)), "invalid progress sequence")
        events = [p["_meta"]["gatework.dev/progress"] for p in updates]
        require([e["completed"] for e in events if e["kind"] == "round"] == [1, 2],
                "watch did not report each completed native round")
        result = msg["result"]["structuredContent"]["result"]
        require(result["rounds"] == 2 and result["failed"] == 0 and len(result["receipts"]) == 2 and seen() == start+2,
                f"bounded watch failed: {result}")
    finally:
        session.close()
    cancellation = cancel_watch(client, trace)
    return {"two_rounds": result, **cancellation}


def cancel_watch(client, trace):
    # Start the disconnect timer after the first receipt has been persisted.
    # A slow collection can continue well past the first SSH command.
    history_dir = trace.parent / "data/v1/environments/lab/tools/swtele/runs/runs"
    history, = history_dir.glob("swtele.watch-*.json")
    before = len(json.loads(history.read_text()))
    start = trace_commands(trace).count("terminal length 0")
    session = watch_request(client, {"rounds": 3, "every": "@every 1m"})
    try:
        until = time.monotonic() + 45
        while len(json.loads(history.read_text())) == before and time.monotonic() < until:
            time.sleep(0.1)
        persisted = json.loads(history.read_text())
        require(len(persisted) == before + 1 and persisted[-1]["status"] == "succeeded"
                and trace_commands(trace).count("terminal length 0") == start + 1,
                "watch cancellation test did not finish the first round")
        session.sock.shutdown(socket.SHUT_RDWR)
    finally:
        session.close()
    time.sleep(64)
    sessions = trace_commands(trace).count("terminal length 0")
    require(sessions == start + 1 and len(json.loads(history.read_text())) == before + 1,
            "HTTP client disconnect left an active sampler")
    return {"cancelled_after": 1, "last_completed": persisted[-1], "post_disconnect_samples": sessions - start - 1}


def online(directory, binary, fixture):
    env = setup(directory, ("127.0.0.1",))
    capture = captures(directory, "after", ("127.0.0.1",), datetime.datetime.now(datetime.timezone.utc).isoformat())
    with mcp_service(binary, directory, env | {"NC_DEVICE_USERNAME": "fixture", "NC_DEVICE_PASSWORD": "fixture"},
                     "collect") as (client, _):
        with switch(directory, fixture, capture / "127.0.0.1", env) as trace:
            preview = client.call("swtele_collect_preview", {})["result"]
            require(preview["devices"][0]["device"]["mgmt"] == "127.0.0.1" and not trace_commands(trace),
                    f"collect preview contacted the switch or selected the wrong scope: {preview}")
            row = client.call("swtele_collect", {})["result"]["collect"]
            require(row["collected"] == 1 and row["receipts"][0]["stored"] and row["collection_id"], "missing live receipt")
            arp = replay_checks.verify_replay(client, "swtele", DEVICES[0], "arp", lambda: trace_commands(trace),
                                              "show ip arp vrf all")
            require(arp["ip"] == IPS[0] and not arp["incomplete"], "unexpected ARP model")
            if client.stdio:
                once = stdio_client.watch(client, "swtele")
                observed = {"ticket": once["id"]}
            else:
                once = client.call("swtele_watch", {})["result"]
                require(once["rounds"] == 1 and once["failed"] == 0 and len(once["receipts"]) == 1,
                        "default HTTP watch did not return one round")
                bad = client.send("tools/call", {"name": "swtele_watch", "arguments": {"rounds": 0}})
                require(bad.get("isError"), "zero HTTP watch rounds accepted")
                observed = watch_checks(client, trace)
            # Each fresh query is scoped to the single loopback fixture. Keep both
            # modes in the route matrix; they have distinct collection semantics.
            fields = {"device": {"target": "127.0.0.1"}, "locate": {"target": IPS[0]},
                      "route": {"target": "203.0.113.8"}, "path_access": {"target": IPS[0]},
                      "path": {"source": IPS[0], "destination": IPS[1]}}
            queries = ("assets_hardware assets_optics assets_software capacity device devices discover endpoints "
                       "errors flap health locate optics path path_access port report risk route topology topology_map topology_peers").split()
            for name in queries:
                for suffix in ("live", "collect"):
                    args = {"select": ["id=LAB-EDGE"], **fields.get(name, {})}
                    response = client.call(f"swtele_{name}_{suffix}", args)
                    require(response["result"] is not None, f"{name}_{suffix} omitted its result")
            require(all(c.startswith(("show ", "terminal ")) or c in ("", "exit") for c in trace_commands(trace)),
                    "collection issued a write command")
        if client.stdio:
            return {"collect": row, "watch": {"status": "ok", "single_round": once, **observed}}
        response = client.send("tools/call", {"name": "swtele_watch", "arguments": {}})
        failure = response["structuredContent"]
        require(failure["result"]["failed"] == 1 and failure["result"]["receipts"][0]["status"] == "failed",
                f"lost failed watch round: {failure}")
    print("SSH: preview made no connection, captured LAB-EDGE and completed one and two actual rounds. "
          "Cancellation stopped subsequent SSH sampling; offline fixture returned a failed receipt.", flush=True)
    return {"collect": {"status": "ok", "collection_id": row["collection_id"], "collected": row["collected"],
                        "source": row["receipts"][0]["source"], "stored": row["receipts"][0]["stored"]},
            "watch": {"status": "ok", "single_round": once, "offline_round": failure["result"], **observed}}


def codex_job(url, token, directory, prompt, required):
    command = ["codex", "exec", "--ignore-user-config", "--ephemeral", "--json", "--sandbox", "read-only",
               "--skip-git-repo-check", "-c", f'mcp_servers.swtele.url="{url}"',
               "-c", 'mcp_servers.swtele.bearer_token_env_var="NET_MCP_BEARER_TOKEN"',
               "-c", 'mcp_servers.swtele.default_tools_approval_mode="approve"',
               "仅用 swtele MCP 完成本次合成 lab 验收，不运行 shell。" + prompt]
    proc = subprocess.run(command, cwd=directory, env={**os.environ, "NET_MCP_BEARER_TOKEN": token},
                          timeout=420, capture_output=True, text=True)
    require(proc.returncode == 0, f"Codex exited {proc.returncode}: {proc.stderr[-800:].replace(token, '[redacted]')}")
    calls = {}
    for line in proc.stdout.splitlines():
        event = json.loads(line)
        if event.get("type") != "item.completed":
            continue
        item = event["item"]
        require(item["type"] != "command_execution", "Codex used a shell")
        if item["type"] != "mcp_tool_call":
            continue
        require(item.get("server") == "swtele", "Codex used another module")
        reply = item.get("result") or {}
        doc = reply.get("structured_content") or reply.get("structuredContent")
        if not doc:
            for part in reply.get("content", []):
                if part.get("type") == "text":
                    try:
                        doc = json.loads(part["text"])
                        break
                    except ValueError:
                        pass
        if isinstance(doc, dict) and doc.get("result") is not None and not reply.get("isError"):
            calls[item["tool"]] = (item["arguments"], doc)
    require(set(required) <= calls.keys(), f"Codex missing {set(required)-calls.keys()}, saw {list(calls)}")
    with (directory / "codex-calls.jsonl").open("a") as receipt:
        receipt.write(json.dumps({"request": prompt, "tools": calls}, ensure_ascii=False) + "\n")
    print("Codex:", ", ".join(f"{k}={v[1]['status']}" for k, v in calls.items()), flush=True)
    return calls


def codex_checks(client, token, directory, records):
    before, latest = records[0]["batch"], records[1]["batch"]
    calls = codex_job(client.url, token, directory, "查看最新已发布台账，固定该批次，定位 192.0.2.71，说明接入口、"
                      "VLAN 和 MAC，再追踪到 192.0.2.72 的逐跳转发路径。", ["swtele_ledger_list", "swtele_locate", "swtele_path"])
    args, loc = calls["swtele_locate"]
    path_args, path = calls["swtele_path"]
    require(args.get("batch") == latest and path_args.get("batch") == latest and
            loc["result"][0]["access"][0]["interface"] == "Ethernet1/7" and
            [h["device"] for h in path["result"]["hops"]] == list(DEVICES), "Codex selected different endpoint evidence")
    calls = codex_job(client.url, token, directory, f"离线比较旧批次 {before} 与新批次 {latest} 的端口状态。"
                      "列出发生变化的接口、旧值和新值。", ["swtele_ledger_diff"])
    delta = calls["swtele_ledger_diff"][1]["result"]
    require(delta["from"] == before and delta["to"] == latest and any(
        x["key"] == "Ethernet1/8" and x["before"] == "up" and x["after"] == "down" for x in delta["changes"]),
        "Codex diff lacks the expected change")
    calls = codex_job(client.url, token, directory, f"查看清单设备 {HOSTS[0]} 的来源，然后取得将它的站点改为 campus-west 的"
                      "人工 CLI 命令，止于交接。请实际调用维护交接工具。", ["swtele_inventory_show", "swtele_inventory_update"])
    _, handoff = calls["swtele_inventory_update"]
    argv = handoff["result"]["cli"]
    require(handoff["status"] == "requires_operator" and HOSTS[0] in argv and
            ("--site=campus-west" in argv or "campus-west" in argv), "missing bound catalog change")
    require(client.call("swtele_inventory_show", {"target": HOSTS[0]})["result"]["site"] == "campus",
            "handoff changed inventory")


def action_sweep(directory, cli, binary):
    env, records = seed(directory, cli)
    batch = records[-1]["batch"]
    with mcp_service(binary, directory, env, "") as (reader, _):
        for name, args in [("collect", {}), ("refresh", {"select": ["id=absent"]}),
                           ("watch", {}), ("topology_export", {"batch": batch})]:
            reader.denied("swtele_" + name, args)
    with mcp_service(binary, directory, env, "collect,plan") as (client, _):
        formats = [("topology", "mermaid"), ("topology", "dot"), ("discover", "yaml"),
                   ("report", "text"), ("report", "markdown"), ("report", "json")]
        for name, fmt in formats:
            doc = client.call("swtele_" + name + "_export", {"batch": batch, "format": fmt})
            ref, = doc["artifacts"]
            root = directory / "data/v1/environments/lab/artifacts"
            path = (root / ref).resolve()
            require(not Path(ref).is_absolute() and path.is_relative_to(root), "export escaped artifact root")
            actual = path.read_bytes()
            if name == "report":
                extension = {"text": "txt", "markdown": "md", "json": "json"}[fmt]
                reference = directory / ("native-report." + extension)
                native(cli, env, "report", "--batch", batch, "--offline", "--export", reference)
                expected = reference.read_bytes()
            else:
                rendered = subprocess.run([cli, name, "--offline", "--batch", batch, "--format", fmt],
                                          cwd=directory, env=env, capture_output=True, check=True)
                expected = rendered.stdout
            if fmt == "json":
                actual, expected = json.loads(actual), json.loads(expected)
                require(actual.pop("generated") and expected.pop("generated"), "missing report generation times")
            require(actual == expected and expected, f"{name} {fmt} export differs from native")
        root = directory / "data/v1/environments/lab/artifacts"
        (root / "candidate.yml").write_text("environment: lab\n")
        for name, args in (("ledger_prune_preview", {}), ("cache_import_preview", {"file": "after"}),
                           ("settings_import_preview", {"file": "candidate.yml", "replace": True})):
            result = client.call("swtele_" + name, args)
            require(result["result"] is not None, name + " returned no preview")
        return runpy.run_path(str(ROOT / "scripts/swtele_actions.py"))["verify_actions"](
            client, cli, env, records, cli_actions(cli, env))


def main():
    from concurrent.futures import ThreadPoolExecutor
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--swtele", type=Path, default=ROOT / "bin/swtele")
    parser.add_argument("--net-mcp", type=Path, default=ROOT / "bin/net-mcp")
    parser.add_argument("--lab", type=Path, help="keep an isolated reproducible lab in a new directory")
    parser.add_argument("--ssh-fixture", type=Path, help="prebuilt loopback SSH fixture")
    parser.add_argument("--skip-codex", action="store_true")
    args = parser.parse_args()
    with contextlib.ExitStack() as stack:
        if args.lab:
            lab = args.lab.resolve()
            lab.mkdir(parents=True, exist_ok=False)
        else:
            lab = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="swtele-mcp-"))).resolve()
        # Other suite modules can be rebuilt concurrently in a shared checkout.
        bindir = lab / "bin"
        bindir.mkdir()
        cli = Path(shutil.copy2(args.swtele, bindir / "swtele"))
        binary = Path(shutil.copy2(args.net_mcp, bindir / "net-mcp"))
        fixture = args.ssh_fixture
        if fixture:
            fixture = fixture.resolve(strict=True)
        else:
            fixture = lab / "fixture-ssh"
            subprocess.run(["go", "build", "-o", fixture, "./testdata/stoneos"], cwd=ROOT, check=True)
        directory = lab / "offline"
        env, records = seed(directory, cli)
        with ThreadPoolExecutor(max_workers=2) as pool:
            ssh = pool.submit(online, lab / "ssh", binary, fixture)
            sweep = pool.submit(action_sweep, lab / "actions", cli, binary)
            with mcp_service(binary, directory, env, "collect") as (client, token):
                compare_offline(client, cli, env, records)
                if not args.skip_codex:
                    codex_checks(client, token, directory, records)
            action_report = sweep.result()
            online_results = ssh.result()
            runpy.run_path(str(ROOT / "scripts/swtele_actions.py"))["finish_report"](action_report, online_results)
        print(f"Passed with server SHA-256 {hashlib.sha256(binary.read_bytes()).hexdigest()}\n"
              f"Lab: {lab}\nEvidence: {json.dumps(records)}")


if __name__ == "__main__":
    main()
