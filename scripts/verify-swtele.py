#!/usr/bin/env python3
"""Compare SWTele CLI results with Streamable HTTP, loopback SSH and real Codex calls."""
import argparse
import contextlib
import datetime
import hashlib
import json
import os
from pathlib import Path
import runpy
import select
import shlex
import shutil
import subprocess
import tempfile

import lab_layout
import replay_checks
import runtime_fixture
import stdio_client
import swtele_actions

ROOT = Path(__file__).resolve().parents[1]
common = runpy.run_path(str(ROOT / "scripts/verify-firemon.py"))
MCP, server, require = (common[k] for k in ("MCP", "server", "require"))
HOSTS = ("198.51.100.71", "198.51.100.72")
DEVICES = ("LAB-EDGE", "LAB-CORE")
IPS = ("192.0.2.71", "192.0.2.72")
MACS = ("0200.0000.0071", "0200.0000.0072")


def setup(directory, hosts):
    directory.mkdir(parents=True, exist_ok=False)
    profiles = lab_layout.init(directory)
    (profiles / "environment.yml").write_text("inventory: devices.yml\n")
    rows = [f"  - {{id: {name}, name: {name}, mgmt: {host}, platform: cisco_nxos, site: campus, role: {role}}}"
            for host, name, role in zip(hosts, DEVICES, ("access", "core"))]
    (profiles / "devices.yml").write_text("devices:\n" + "\n".join(rows) + "\n")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GATEWORK_", "NC_", "ND_", "NET_MCP_", "SWTELE_"))}
    env.update(HOME=str(directory), GATEWORK_HOME=str(lab_layout.root(directory)), GATEWORK_ENVIRONMENT="lab")
    (directory / "env.sh").write_text("".join(f"export {k}={shlex.quote(env[k])}\n"
                                              for k in ("GATEWORK_HOME", "GATEWORK_ENVIRONMENT")))
    return env


def captures(directory, generation, hosts, at, *, extra=None, fixture=None):
    root = swtele_actions.environment_dir(directory) / "artifacts" / generation
    for i, host in enumerate(hosts):
        capture = root / host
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
        if host in HOSTS:
            for port in ("Ethernet1/45", "Ethernet1/46", "port-channel101"):
                tables["show interface"] += f"\n{port} is up\nadmin state is up, Dedicated Interface\n  Port mode is trunk"
            tables["show port-channel summary"] = (
                "Group Port-       Type     Protocol  Member Ports\n      Channel\n"
                "101   Po101(SU)   Eth      LACP      Eth1/45(P)    Eth1/46(P)")
        if host == "127.0.0.1":
            # A complete NX-OS resource probe must contain both readings.
            tables["show system resources"] += "\nMemory usage: 1000K total, 400K used, 600K free"
            tables.update(json.loads((ROOT / "testdata/swtele/nxos-online.json").read_text()))
        if extra:
            tables.update(extra)
        rows = [runtime_fixture.sample(cmd, body + "\n", at, DEVICES[i] + "#") for cmd, body in tables.items()]
        runtime_fixture.export(directory, capture, rows, fixture)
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
        imported = stdio_client.local_import("swtele", env, source, cli=cli)
        require(imported["status"] == "ok" and imported["result"]["environment"] == "lab"
                and not imported["result"]["dry_run"], "could not seed the selected lab")
        snapshot = imported["result"]["snapshot"]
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
            profiles = lab_layout.config(directory)
            (profiles / "known_hosts").write_text(f"[{host}]:{port} {key}\n")
            (profiles / "environment.yml").write_text(f"inventory: devices.yml\nssh: {{port: {port}, known_hosts: known_hosts, "
                                              "login_timeout: 10s, command_timeout: 15s}\n")
            env.update(NC_DEVICE_USERNAME="fixture", NC_DEVICE_PASSWORD="fixture")
            yield trace
        finally:
            proc.terminate()
            proc.wait(timeout=10)


def trace_commands(trace):
    return [json.loads(line.removeprefix("received ")) for line in trace.read_text().splitlines()]


def cli_actions(binary, env):
    # Read runnable paths directly. Help padding varies with the longest
    # command and some parent commands also run their own analysis.
    catalog = native(binary, env, "commands", codes=(0,))
    paths = [row["path"] for row in catalog["commands"] if row["runnable"]]
    require(len(paths) == len(set(paths)) and all(p.startswith("swtele ") for p in paths),
            "invalid or duplicate SWTele command paths")
    return {path.replace(" ", "_") for path in paths if path not in ("swtele commands", "swtele completion")}


def compare_offline(client, cli, env, records):
    before, latest = records[0]["batch"], records[1]["batch"]
    actions = cli_actions(cli, env)
    tools = client.tools()
    covered = swtele_actions.verify_catalog(actions, tools)
    swtele_actions.verify_patrol(client, cli, env, records)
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
    print(f"MCP: {len(covered)} of {len(actions)} CLI actions, {len(tools)} tools, {len(prompts)} prompts; "
          f"fixed-batch evidence, path, scoped routes, ambiguity, trends and change agree with CLI", flush=True)
    return actions


def partial_resources(directory, cli, fixture):
    env = setup(directory, ("127.0.0.1",))
    at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    source = captures(directory, "memory", ("127.0.0.1",), at,
                      extra={"show system resources": "Memory usage: 1000K total, 400K used, 600K free"})
    with switch(directory, fixture, source / "127.0.0.1", env) as trace:
        p = subprocess.run([cli, "devices", "id=LAB-EDGE", "--live", "--json"],
                           cwd=directory, env=env, timeout=90, capture_output=True, text=True)
        doc = json.loads(p.stdout)
        (directory / "devices.json").write_text(p.stdout)
        require(p.returncode == 1 and doc["status"] == "partial", "incomplete live resource query must be partial")
        row, = doc["result"]
        require(row["memory_percent"] == 40 and row["cpu_percent"] is None and row["score"] is None,
                "memory must survive missing CPU without a health score")
        received, = doc["evidence"]["devices"]
        dims = {d["dimension"]: d["status"] for d in received["receipt"]["dimensions"]}
        require(dims["memory"] == "complete" and dims["cpu"] in ("partial", "failed"),
                "missing CPU and complete memory must be distinguishable")
        require(trace_commands(trace).count("show system resources") == 1, "expected a single joint resource probe")
    print("SSH: incomplete CPU evidence retained memory, left health unknown and exited 1.", flush=True)


def verify_selected_resources(client, cli, env, trace):
    """A joint CPU/memory command must neither refresh ARP nor expand the target scope."""
    target = "id=" + DEVICES[0]
    dims = ["cpu", "memory"]
    before = trace_commands(trace)
    doc = client.call("swtele_refresh", {"select": [target], "dimension": dims})
    fresh = doc["result"]
    require(doc["status"] == "ok" and fresh["collection_id"] and fresh["ledger_batch"]
            and fresh["dimensions"] == dims, f"selected refresh: {doc['status']} {doc.get('issues')}")
    after = trace_commands(trace)
    require(after.count("show system resources") == before.count("show system resources") + 1
            and after.count("show ip arp vrf all") == before.count("show ip arp vrf all"),
            "scoped refresh ran unrelated commands or duplicated a shared probe")
    cached = native(cli, env, "collect", target, "--dimension", "cpu", "--max-age", "5m", codes=(0,))
    require(cached["projection_status"] == "reused" and cached["ledger_batch"] == fresh["ledger_batch"]
            and trace_commands(trace) == after, "fresh selection contacted the switch or published a duplicate")
    watched = native(cli, env, "watch", target, "--dimension", "cpu", "--once", codes=(0,))
    require(watched["projection_status"] == "reused" and watched["collection_id"] == fresh["collection_id"] and trace_commands(trace) == after,
            f"watch replaced fresh evidence or reconnected: {str(watched)[:280]}")


def online(directory, cli, binary, fixture):
    env = setup(directory, ("127.0.0.1",))
    capture = captures(directory, "after", ("127.0.0.1",), datetime.datetime.now(datetime.timezone.utc).isoformat())
    with switch(directory, fixture, capture / "127.0.0.1", env) as trace:
        with mcp_service(binary, directory, env, "collect") as (client, _):
            preview = client.call("swtele_collect_preview", {
                "select": ["id=" + DEVICES[0]], "dimension": ["cpu", "memory"],
            })["result"]
            target, = preview["devices"]
            require(target["device"]["mgmt"] == "127.0.0.1" and set(target["pending"]) == {"cpu", "memory"}
                    and target["commands"] == ["show system resources"] and not trace_commands(trace),
                    f"collect preview contacted the switch or selected the wrong scope: {preview}")
            schema = client.tool_schemas()["swtele_refresh"]
            require("select" in schema["required"] and "max-age" not in schema["properties"],
                    "supplemental collection needs a selector and must not reuse prior evidence")
            # Seed an existing collection as an operator, then prove that the
            # sole MCP collection route reads the fixture once and publishes a new ID.
            receipt = native(cli, env, "collect", "id=LAB-EDGE", "--native-only")
            row = receipt["collect"]
            require(row["collected"] == 1 and row["receipts"][0]["stored"] and row["collection_id"]
                    and receipt["ledger_batch"] == receipt["import"]["manifest"]["batch"]
                    and receipt["projection_status"] == "complete" and receipt["collection_id"] == row["collection_id"],
                    "missing local CLI collection receipt")
            arp = replay_checks.verify_replay(client, "swtele", DEVICES[0], "arp", lambda: trace_commands(trace),
                                              "show ip arp vrf all")
            require(arp["ip"] == IPS[0] and not arp["incomplete"], "unexpected ARP model")
            verify_selected_resources(client, cli, env, trace)
            require(all(c.startswith(("show ", "terminal ")) or c in ("", "exit") for c in trace_commands(trace)),
                    "collection issued a write command")
    print("SSH: preview stayed offline, native collection and scoped refresh each read the loopback fixture. "
          "Pinned replay issued no commands.", flush=True)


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
        for name, args in [("refresh", {"select": ["id=absent"]}), ("topology_export", {"batch": batch}),
                           ("device_detail", {"target": HOSTS[0], "batch": batch})]:
            reader.denied("swtele_" + name, args)
    with mcp_service(binary, directory, env, "collect,plan,save,sensitive_read") as (client, _):
        formats = [("topology", "mermaid"), ("topology", "dot"), ("discover", "yaml"),
                   ("report", "text"), ("report", "markdown"), ("report", "json")]
        for name, fmt in formats:
            doc = client.call("swtele_" + name + "_export", {"batch": batch, "format": fmt})
            ref, = doc["artifacts"]
            root = swtele_actions.environment_dir(directory) / "artifacts"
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
                require(actual.pop("request_id") and expected.pop("request_id"), "missing report request IDs")
            require(actual == expected and expected, f"{name} {fmt} export differs from native")
        root = swtele_actions.environment_dir(directory) / "artifacts"
        (root / "candidate.yml").write_text("{}\n")
        for name, args in (("ledger_prune_preview", {}),
                           ("settings_import_preview", {"file": "candidate.yml", "replace": True})):
            result = client.call("swtele_" + name, args)
            require(result["result"] is not None, name + " returned no preview")
        swtele_actions.verify_actions(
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
            lab = Path(stack.enter_context(tempfile.TemporaryDirectory(dir="/tmp", prefix="swtele-mcp-"))).resolve()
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
            ssh = pool.submit(online, lab / "ssh", cli, binary, fixture)
            sweep = pool.submit(action_sweep, lab / "actions", cli, binary)
            with mcp_service(binary, directory, env, "collect,plan,save,sensitive_read") as (client, token):
                compare_offline(client, cli, env, records)
                if not args.skip_codex:
                    codex_checks(client, token, directory, records)
            sweep.result()
            ssh.result()
            partial_resources(lab / "partial", cli, fixture)
        print(f"Passed with server SHA-256 {hashlib.sha256(binary.read_bytes()).hexdigest()}\n"
              f"Lab: {lab}\nEvidence: {json.dumps(records)}")


if __name__ == "__main__":
    main()
