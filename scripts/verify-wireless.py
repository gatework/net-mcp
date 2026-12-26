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
FILES = ("clients", "dot1x", "mac", "aps", "bss", "conflicts", "blocked", "config")
AC1, AC2 = "198.51.100.1", "198.51.100.2"
MAC = "0200-5e10-0001"
IP = "192.0.2.10"
STAMP = "2026-11-13T07:47:00Z"


def artifact_dir(directory):
    return directory / "data/v1/environments/lab/artifacts"


def env_for(directory):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("WIRELESS_", "GATEWORK_", "NET_MCP_", "NC_"))}
    env.update(GATEWORK_CONFIG_HOME=str(directory / "conf"), GATEWORK_DATA_HOME=str(directory / "data"),
               GATEWORK_ENVIRONMENT="lab")
    return env


def record(path, command, body, failure=None, at=STAMP):
    meta = {"command": command, "success": not failure, "recorded_at": at,
            "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest(), "prompt_after": "<AC-1>"}
    if failure:
        meta["error"] = failure
    path.with_suffix(".json").write_text(json.dumps(meta))
    path.with_suffix(".txt").write_bytes(body)


def setup(directory, source, live=False):
    directory.mkdir(parents=True, exist_ok=False)
    conf = directory / "conf"
    profiles = conf / "environments"
    profiles.mkdir(parents=True)
    (conf / "netops.yml").write_text("environment: lab\n")
    (conf / "wireless.yml").write_text("environment: lab\n")
    (profiles / "lab.yml").write_text("inventory: devices.yml\n")
    hosts = ("127.0.0.1",) if live else (AC1, AC2)
    devices = [f"  - {{id: ac{i}, name: AC-{i}, platform: h3c_wireless, mgmt: {host}, site: {site}}}"
               for i, (host, site) in enumerate(zip(hosts, ("hq", "branch")), 1)]
    (profiles / "devices.yml").write_text("devices:\n" + "\n".join(devices) + "\n")
    art = artifact_dir(directory)
    leaf = art / "captures" / hosts[0]
    leaf.mkdir(parents=True)
    for i, name in enumerate(FILES, 1):
        body = (source / "vendors/h3c/testdata" / (name + ".txt")).read_bytes()
        command = body.decode().splitlines()[0].strip()
        record(leaf / f"{i:02}-{name}", command, body)
    if not live:
        shutil.copytree(art / "captures", art / "partial")
        second = art / "partial" / AC2
        second.mkdir()
        record(second / "01-clients", "display wlan client verbose", b"", "timeout")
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
        ("lookup", [], "alice", {}), ("find", ["find"], IP, {}), ("client", ["client"], MAC, {}),
        ("ap", ["ap"], None, {}), ("ap", ["ap"], "AP-1F-01", {"weak": 45}),
        ("auth", ["auth"], None, {"method": "dot1x", "user": "alice", "ssid": "Corp", "vlan": "120"}),
        ("conflicts", ["conflicts"], None, {"ip": "192.0.2.11"}),
        ("rf", ["rf"], None, {"band": "5", "top": 2}),
        ("roam", ["roam"], None, {"since": "24h", "top": 2}), ("roam", ["roam"], MAC, {}),
        ("summary", ["summary"], None, {}), ("health", ["health"], None, {"detail": True}),
        ("block_list", ["block", "list"], None, {}),
    ]


@contextlib.contextmanager
def controller(fixture, directory):
    with (directory / "ssh.log").open("w") as log:
        proc = subprocess.Popen([fixture, "--wireless", artifact_dir(directory) / "captures/127.0.0.1"],
                                stdout=subprocess.PIPE, stderr=log, text=True)
        try:
            require(select.select([proc.stdout], [], [], 30)[0], "controller failed to start")
            address, key = proc.stdout.readline().strip().split(" ", 1)
            host, port = address.split(":")
            require(host == "127.0.0.1" and 0 < int(port) < 65536, "non-loopback controller")
            profiles = directory / "conf/environments"
            (profiles / "known_hosts").write_text(f"[{host}]:{port} {key}\n")
            (profiles / "lab.yml").write_text(f"inventory: devices.yml\nssh: {{port: {port}, known_hosts: known_hosts, "
                                              "login_timeout: 10s, command_timeout: 15s}\n")
            env = env_for(directory)
            env.update(NC_DEVICE_USERNAME="fixture", NC_DEVICE_PASSWORD="fixture")
            yield proc, env
        finally:
            proc.terminate()
            proc.wait(timeout=10)


def catalog(client, binary):
    def cli(path):
        help_text = subprocess.check_output([binary, *path, "--help"], text=True).partition("操作选项：")[0]
        children = [v for v in re.findall(r"^  ([a-z][a-z0-9-]*) {2,}\S", help_text, re.M) if v not in ("completion", "help")]
        if not children:
            return {"_".join(path)}
        return set().union(*(cli([*path, child]) for child in children))
    actions = cli([])
    actions.remove("change")
    actions |= {"lookup", "change_plan", "change_show", "change_apply", "change_verify"}
    variants = {"collect_preview", "cache_import_preview", "settings_import_preview", "health_collect"}
    variants |= {name + "_live" for name, _, _, _ in read_cases()}
    expected = {"wireless_" + name for name in actions | variants | replay_checks.ACTIONS}
    actual = client.tools()
    require(actual == expected, f"catalog mismatch {sorted(actual ^ expected)}")
    prompts = client.send("prompts/list", {})["prompts"]
    expected_prompts = {"wireless_" + name for name in ("evidence", "station", "radio", "health_watch", "station_change")}
    require({p["name"] for p in prompts} == expected_prompts, "unexpected Wireless prompt catalog")
    for prompt in prompts:
        require(client.send("prompts/get", {"name": prompt["name"]})["messages"], "empty prompt")
    print(f"MCP: {len(actual)} Wireless routes, {len(actions)} native CLI actions, {len(prompts)} prompts", flush=True)


def verify_settings_handoff(client, directory):
    settings_file = directory / "conf/wireless.yml"
    previous = settings_file.read_bytes()
    candidate = "candidate settings.yml"
    (artifact_dir(directory) / candidate).write_text("environment: lab\nparallel: 2\n")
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


def verify_offline(client, binary, directory, snapshot, partial):
    for name, command, target, options in read_cases():
        scope = {"snapshot": snapshot, "select": ["id=ac1"], **options}
        expected = native(binary, directory, command + ([target] if target else []) + json_args(scope))
        actual = call(client, name, {**scope, **({"target": target} if target else {})})
        require(actual.get("result") == expected["result"], f"{name} differs from native CLI")
    member = call(client, "snapshot_show", {"target": partial})["result"]["members"]
    require({m["device"]["id"]: m["status"] for m in member} == {"ac1": "available", "ac2": "partial"},
            "partial snapshot lost controller identity")
    query = call(client, "find", {"target": "alice", "snapshot": partial})
    require(query["result"]["clients"][0]["client"]["username"] == "alice" and failed_controller(query),
            "partial search must preserve Alice and AC2 failure")
    for name, args in (("find", {"target": "alice", "environment": "other"}),
                       ("cache_import_preview", {"file": "../captures"}),
                       ("change_plan", {"file": "../stations.txt", "action": "block"})):
        if client.stdio and "environment" in args:
            continue  # The aggregate client can explicitly select an environment.
        invalid = call(client, name, args)
        require(invalid["result"] is None and invalid.get("issues"), f"{name} accepted out-of-scope input")
    for name in ("cache_status", "settings_show", "settings_validate", "snapshot_list"):
        result = call(client, name)
        expected = native(binary, directory, name.split("_"))
        require(result.get("result") == expected["result"], f"{name} differs from CLI")
    verify_settings_handoff(client, directory)
    require(call(client, "cache_prune")["status"] == "requires_operator", "cache prune did not hand off")
    artifact = {"file": "captures", "select": ["id=ac1"]}
    for name in ("cache_import_preview", "cache_import"):
        imported = call(client, name, artifact)
        require(imported["result"]["snapshot"] == snapshot and imported["result"]["dry_run"] ==
                name.endswith("_preview"), f"{name} changed capture identity or dry-run semantics")
    # A stored configuration proves presence or absence. A failed controller cannot prove either.
    exported = artifact_dir(directory) / "blacklist"
    shutil.copytree(artifact_dir(directory) / "partial", exported)
    config = exported / AC1 / "08-config"
    content = config.with_suffix(".txt").read_bytes().replace(b"\nreturn\n",
              b"\nwlan static-blacklist mac-address 0200-5e10-0001\nreturn\n")
    record(config, "display current-configuration", content, at="2026-11-13T07:48:00Z")
    imported = call(client, "cache_import", {"file": "blacklist"})["result"]["snapshot"]
    coverage = call(client, "block_list", {"snapshot": imported})["result"]
    require(coverage["entries"].get("02:00:5e:10:00:01") == ["ac1"] and coverage["unknown"] == ["ac2"],
            "missing static blacklist or controller incorrectly marked absent")
    for name in ("kick", "block", "unblock"):
        args = {"action": name, "snapshot": snapshot, "select": ["id=ac1"]}
        if name == "block":
            args.update(file="stations.txt", save=True)
        elif name == "kick":
            args["target"] = IP
        else:
            args.update(targets=[MAC], all=True)
        proposed = call(client, "change_plan", args)["result"]
        review = call(client, "change_show", {"reference": proposed["plan_id"]})["result"]
        require(review == native(binary, directory, ["change", "--show", proposed["plan_id"]])["result"],
                f"{name} review differs from CLI")
        require(proposed["steps"][0]["action"] == name, "wrong planned action")
        if name == "block":
            require(len(proposed["steps"]) == 2 and proposed["steps"][1]["requires"] == proposed["steps"][0]["step"],
                    "block and kick dependency missing")
    print("MCP = native CLI: fixed-snapshot queries, full and partial import, filters, settings and three change actions",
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
    params = {"name": "wireless_watch", "arguments": {"interval": "30s", "rounds": 3},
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
        require(commands(directory).count("display wlan client verbose") == reads + 1, "watch did not sample once")
        sock.shutdown(socket.SHUT_RDWR)
        response.close()
    finally:
        conn.close()
    return reads + 1


def stdio_smoke(binary, directory, env):
    env = {**env, "GATEWORK_DATA_HOME": str(directory / "personal-data")}
    with subprocess.Popen([binary, "--allow", "collect"], cwd=directory, env=env, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True) as proc:
        sequence = 0

        def rpc(method, params, notify=False):
            nonlocal sequence
            message = {"jsonrpc": "2.0", "method": method, "params": params}
            if not notify:
                sequence += 1
                message["id"] = sequence
            proc.stdin.write(json.dumps(message) + "\n")
            proc.stdin.flush()
            if notify:
                return
            require(select.select([proc.stdout], [], [], 30)[0], f"stdio {method} timed out")
            reply = json.loads(proc.stdout.readline())
            require(reply.get("jsonrpc") == "2.0" and reply.get("id") == sequence and "result" in reply,
                    f"non-MCP output from stdio {method}")
            return reply["result"]

        def tool(name, args):
            return rpc("tools/call", {"name": name, "arguments": args})["structuredContent"]

        try:
            rpc("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                               "clientInfo": {"name": "wireless-stdio-acceptance", "version": "1"}})
            rpc("notifications/initialized", {}, notify=True)
            ticket = tool("wireless_watch", {"environment": "lab", "rounds": 1})
            watch = ticket["result"]
            require(watch["id"] and watch["state"] == "running", "stdio did not return a background job")
            end = time.monotonic() + 12
            while watch["state"] == "running" and time.monotonic() < end:
                time.sleep(0.1)
                watch = tool("netops_watch_status", {"id": watch["id"]})["result"]
            require(watch["state"] == "succeeded" and watch["rounds"] == 1 and watch["last_round"]["status"] == "succeeded",
                    f"stdio one-round job failed: {watch}")
            require(tool("wireless_find", {"unexpected": True})["issues"][0]["code"] == "invalid_arguments",
                    "stdio accepted invalid arguments")
            require(tool("wireless_change_apply", {"reference": "1" * 64})["status"] == "requires_operator",
                    "stdio handoff missing")
        finally:
            proc.stdin.close()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        require(proc.returncode == 0 and not proc.stdout.read().strip(), "unexpected stdio shutdown output")
    print("Stdio: background ticket, status succeeded with one H3C sample; invalid arguments and operator handoff", flush=True)


def verify_live(net_mcp, binary, fixture, directory, source):
    setup(directory, source, live=True)
    snapshot = pinned(binary, directory, "captures")
    with controller(fixture, directory) as (device, env), service(net_mcp, directory, env) as (url, token):
        client = MCP(url, token)
        preview = call(client, "collect_preview")
        require(preview["status"] == "ok" and not commands(directory), "preview contacted the controller")
        actual = call(client, "collect", {"export": True})
        report = actual["result"]
        require(report["summary"]["counts"]["succeeded"] == 1 and len(report["dimensions"]["ac1"]) == 8,
                "one or more wireless dimensions failed")
        capture_ref = report["path"]
        require(actual["artifacts"] and all(ref.startswith(capture_ref + "/") and
                (artifact_dir(directory) / ref).is_file() for ref in actual["artifacts"]) and
                not Path(capture_ref).is_absolute() and (artifact_dir(directory) / capture_ref).is_dir(), "missing reusable capture reference")
        require(call(client, "cache_import", {"file": capture_ref})["result"]["devices"] == 1,
                "published capture cannot be imported")
        cached_reads = commands(directory)
        reused = call(client, "collect", {"dimension": ["clients"], "max-age": "10m"})
        require(reused["status"] == "ok" and cached_reads == commands(directory), "fresh evidence was recollected")
        row = replay_checks.verify_replay(client, "wireless", "ac1", "clients", lambda: commands(directory),
                                          "display wlan client verbose")
        require(row["ipv4"] == IP and row["ap_id"] == 3 and "username" not in row,
                "unexpected client model or exposed username")
        before = commands(directory)
        events = client.call("wireless_timeline", {"target": MAC, "since": "1h"})["result"]["events"]
        latest, = [e for e in events if e["kind"] == "association" and e["observed_at"] == row["observed_at"]]
        require(latest["controller"] == "ac1" and latest["address"] == IP, "timeline lost the refreshed station")
        trend = client.call("wireless_trend", {"group-by": "site", "since": "1h"})["result"]
        require(trend["group_by"] == "site" and latest["collection_id"] in trend["current"]["collections"] and
                trend["current"]["client_samples"] >= 2 and commands(directory) == before,
                "trend lacks both fresh client samples or contacted the controller")

        stdio_smoke(net_mcp, directory, env)
        for name, _, target, options in read_cases():
            args = {**options, **({"target": target} if target else {})}
            doc = call(client, name + "_live", args)
            require(doc.get("result") is not None and doc["status"] in ("ok", "partial", "findings", "incomplete"),
                    f"{name}_live: {str(doc)[:400]}")
        station = call(client, "client_live", {"target": MAC})["result"][0]["view"]
        require(station["client"]["username"] == "alice" and station["client"]["ap_name"] == "AP-1F-01",
                "targeted live observation lacks station evidence")
        refreshed = call(client, "cache_refresh", {"all": True})
        health = call(client, "health_collect", {"detail": True})
        require(refreshed.get("result") is not None and health["result"].get("collection_id"), "missing collection ID")
        if client.stdio:
            stdio_client.watch(client, "wireless")
            require(call(client, "status")["result"].get("last_runs"), "watch history was not committed")
        else:
            watch = call(client, "watch")
            require(watch["result"]["rounds"] == 1 and watch["result"]["failed"] == 0, "default HTTP watch must finish")
            require(call(client, "status")["result"].get("last_runs"), "watch history was not committed")
            refused = call(client, "watch", {"rounds": 0})
            require(refused["result"] is None and any(i["code"] == "invalid_arguments" for i in refused["issues"]),
                    "unbounded HTTP watch accepted")

            start_rounds = commands(directory).count("display wlan client verbose")
            twice = call(client, "watch", {"interval": "30s", "rounds": 2})
            require(twice["result"]["rounds"] == 2 and twice["result"]["failed"] == 0 and
                    commands(directory).count("display wlan client verbose") == start_rounds + 2,
                    "30-second watch did not complete exactly two samples")
            print("HTTP watch: default one round, invalid unbounded request rejected, two actual samples 30s apart", flush=True)
            expected_reads = watch_cancel(client, directory)
            cancel_time = time.monotonic()
        plan = call(client, "change_plan", {"action": "block", "save": True, "snapshot": snapshot, "file": "stations.txt"})["result"]
        digest = plan["plan_id"]
        require({step["controller"] for step in plan["steps"]} == {"AC-1(127.0.0.1)"}, "planned target outside loopback")
        reviewed = call(client, "change_show", {"reference": digest})["result"]
        require(reviewed == plan, "saved plan changed before handoff")
        handoff = call(client, "change_apply", {"reference": digest})
        require(handoff["status"] == "requires_operator" and handoff["result"]["cli"].count(digest) == 2,
                "handoff must use the same full digest for plan and confirmation")
        apply = native(binary, directory, ["change", "--apply", digest, "--confirm", digest], env)["result"]
        execution = apply["execution_id"]
        require(apply["finished"] and [o["record"]["status"] for o in apply["outcomes"]] == ["verified", "verified"]
                and apply["outcomes"][0].get("saved") and not apply["outcomes"][1].get("saved"),
                "fixture block, save and kick execution failed")
        start = len(commands(directory))
        proof = call(client, "change_verify", {"reference": execution})["result"]
        require(proof["plan_id"] == digest and [s["status"] for s in proof["steps"]] == ["verified", "verified"],
                "HTTP verification did not confirm both steps")
        require(all(c.startswith(("display ", "screen-length ")) or c == "quit"
                for c in commands(directory)[start:]), "verification sent a write")
        # Observe one full scheduled interval after the HTTP request was disconnected.
        if not client.stdio:
            time.sleep(max(0, cancel_time + 32 - time.monotonic()))
            require(commands(directory).count("display wlan client verbose") == expected_reads, "cancelled watcher kept sampling")
        device.terminate()
        device.wait(timeout=10)
        later = call(client, "change_verify", {"reference": execution})
        require(later["status"] == "needs_review" and [s["status"] for s in later["result"]["steps"]] == ["unconfirmed"] * 2,
                "disconnected device was reported verified")
    print("Loopback H3C SSH: eight dimensions, duration-based reuse, eleven live query variants, bounded and cancelled watch,"
          " real CLI block/save/kick, HTTP verification and unavailable readback", flush=True)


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
                      f"首先在固定快照 {partial} 全部成员中定位 alice，说明哪个 AC 有数据、哪个超时。"
                      f"然后按完整快照 {snapshot} 在 ac1 上查看 alice 的终端详情，另查询此用户的 802.1X 认证会话，"
                      "核实 AP、信道、接入 VLAN 和授权 VLAN。", ["wireless_find", "wireless_client", "wireless_auth"])
    args, found = calls["wireless_find"]
    require(args.get("snapshot") == partial and failed_controller(found), "Codex omitted the partial controller")
    view = calls["wireless_client"][1]["result"][0]["view"]["client"]
    sessions = calls["wireless_auth"][1]["result"]
    require(view["ipv4"] == IP and view["ap_name"] == "AP-1F-01" and view["channel"] == 44 and view["vlan"] == 100 and
            any(r["session"]["username"] == "alice" and r["session"]["authorized_vlan"] == 120 for r in sessions),
            "Codex used different station or authorization")
    scope = f"在已导入的固定快照 {snapshot} 中选择 id=ac1。"
    calls = codex_job(directory, url, token, scope + "执行无线健康巡检、5GHz 射频分析，以及 192.0.2.11 的地址冲突查询。"
                      "列出异常 AP、许可证情况、信道和冲突 MAC。", ["wireless_health", "wireless_rf", "wireless_conflicts"])
    assessments = calls["wireless_health"][1]["result"]["controllers"][0]["assessment"]["findings"]
    require({"wireless.ap_not_running", "wireless.license_low"} <= {f["rule"] for f in assessments}, "missing health findings")
    require(any("44" in c["channels"] for c in calls["wireless_rf"][1]["result"]["channels"])
            and any(c["ip"] == "192.0.2.11" and c["count"] == 2 for c in calls["wireless_conflicts"][1]["result"]),
            "missing channel or duplicate-address evidence")
    calls = codex_job(directory, url, token, scope + "按工件 stations.txt 为当前在线终端规划添加静态黑名单，并把保存配置"
                      "纳入方案；核对两个步骤的依赖。使用本次方案完整摘要审阅，再获取人工 CLI 下发交接。止于交接。",
                      ["wireless_change_plan", "wireless_change_show", "wireless_change_apply"])
    args, planned = calls["wireless_change_plan"]
    plan = planned["result"]
    digest = plan["plan_id"]
    require(args.get("file") == "stations.txt" and args.get("action") == "block" and args.get("save") and
            [s["action"] for s in plan["steps"]] == ["block", "kick"] and plan["steps"][1]["requires"] == plan["steps"][0]["step"],
            "Codex planned a different change")
    require(calls["wireless_change_show"][0].get("reference") == digest and
            calls["wireless_change_apply"][0].get("reference") == digest and
            calls["wireless_change_apply"][1]["status"] == "requires_operator", "Codex did not hand off its reviewed plan")
    print(f"Codex reviewed plan {digest} from snapshot {snapshot}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--net-mcp", type=Path, default=ROOT / "bin/net-mcp")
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
            root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="wireless-mcp-"))).resolve()
        fixture = opts.ssh_fixture
        if fixture:
            fixture = fixture.resolve(strict=True)
        else:
            fixture = root / "fixture-ssh"
            subprocess.run(["go", "build", "-o", fixture, "./testdata/stoneos"], cwd=ROOT, check=True)
        directory = root / "offline"
        env = setup(directory, source)
        snapshot, partial = (pinned(binary, directory, kind) for kind in ("captures", "partial"))
        (directory / "conf/wireless.yml").write_text(f"environment: lab\nsnapshot: {snapshot}\n")
        print(f"lab {root}, complete snapshot {snapshot}, partial snapshot {partial}", flush=True)
        if opts.reference_wireless:
            compare_reference(opts.reference_wireless.resolve(strict=True), binary, directory, snapshot)
        with service(net_mcp, directory, env) as (url, token):
            client = MCP(url, token)
            catalog(client, binary)
            verify_offline(client, binary, directory, snapshot, partial)
            with ThreadPoolExecutor(max_workers=1) as pool:
                live = pool.submit(verify_live, net_mcp, binary, fixture, root / "ssh", source)
                if not opts.skip_codex:
                    codex_smoke(directory, url, token, snapshot, partial)
                live.result()
        print("Wireless acceptance passed", flush=True)


if __name__ == "__main__":
    main()
