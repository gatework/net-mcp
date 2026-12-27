#!/usr/bin/env python3
"""Compare the same two-controller observation through managed HTTP and loopback SSH."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import contextlib
import http.client
import json
import os
from pathlib import Path
import runpy
import select
import socket
import sqlite3
import subprocess
import tempfile
import time
from urllib.parse import urlsplit

import lab_layout

ROOT = Path(__file__).resolve().parents[1]
wireless = runpy.run_path(str(ROOT / "scripts/verify-wireless.py"))
require = wireless["require"]


@contextlib.contextmanager
def controllers(directory, fixture, source):
    wireless["setup"](directory, source, live=True)
    profile = lab_layout.config(directory)
    hosts = ("127.0.0.1", "::1")
    (profile / "devices.yml").write_text("devices:\n" + "".join(
        f'  - {{id: ac{i}, platform: h3c_wireless, mgmt: "{host}"}}\n' for i, host in enumerate(hosts)))
    with contextlib.ExitStack() as stack:
        port, keys, logs = 0, [], []
        for i, host in enumerate(hosts):
            addr = f"[{host}]:{port}" if i else f"{host}:0"
            logs.append(directory / f"controller{i}.log")
            log = stack.enter_context(logs[-1].open("w"))
            process = subprocess.Popen([fixture, "--wireless", wireless["artifact_dir"](directory) / "captures/127.0.0.1"],
                                       env={**os.environ, "NET_MCP_FIXTURE_LISTEN": addr},
                                       stdout=subprocess.PIPE, stderr=log, text=True)
            stack.callback(process.wait, timeout=10)
            stack.callback(process.terminate)
            require(select.select([process.stdout], [], [], 10)[0], "loopback controller did not start")
            actual, key = process.stdout.readline().strip().split(" ", 1)
            actual_port = int(actual.rsplit(":", 1)[1])
            require((not port or actual_port == port) and actual.startswith("[" + host + "]:" if i else host + ":"),
                    "expected independent IPv4 and IPv6 loopback controllers")
            port = actual_port
            keys.append(f"[{host}]:{port} {key}\n")
        (profile / "known_hosts").write_text("".join(keys))
        (profile / "environment.yml").write_text(f"inventory: devices.yml\nssh: {{port: {port}, known_hosts: known_hosts}}\n")
        env = wireless["env_for"](directory)
        env.update(NC_DEVICE_USERNAME="fixture", NC_DEVICE_PASSWORD="fixture")
        yield env, logs


def samples(path):
    return path.read_text().count('received "display wlan client verbose"')


def wait_for(check, seconds=10):
    stop = time.monotonic() + seconds
    while time.monotonic() < stop:
        if check():
            return
        time.sleep(0.025)
    raise RuntimeError("timed out waiting for device evidence")


def watch(client, host, rounds):
    return wireless["call"](client, "watch", {"interval": "30s", "rounds": rounds, "select": ["ip=" + host]})


def denied(doc):
    return any(i.get("code") == "rate_limited" for i in doc["issues"])


def cancel_and_reuse(client, log):
    u = urlsplit(client.url)
    conn = http.client.HTTPConnection(u.hostname, u.port, timeout=12)
    params = {"name": "wireless_watch", "arguments": {"rounds": 3, "interval": "30s", "select": ["ip=127.0.0.1"]},
              "_meta": {"progressToken": "reuse"}}
    before = samples(log)
    try:
        conn.request("POST", u.path, body=json.dumps({"jsonrpc":"2.0","id":200,"method":"tools/call","params":params}),
                     headers=client.headers)
        sock = conn.sock
        resp = conn.getresponse()
        events = []
        for line in resp:
            if not line.startswith(b"data:") or not line[5:].strip():
                continue
            message = json.loads(line[5:])
            require(message.get("method") == "notifications/progress", "watch ended before first round")
            event = message["params"]["_meta"]["gatework.dev/progress"]
            events.append(event)
            if event["kind"] == "round":
                break
        else:
            raise RuntimeError("no completed round received")
        refs = [e["collection_id"] for e in events if e["kind"] == "collection_committed"]
        require(refs and any(e["kind"] == "batch" and e["completed"] == e["total"] == 1 for e in events),
                "missing native controller progress or durable collection reference")
        database = lab_layout.lab(log.parent) / "data/environment.sqlite"
        with contextlib.closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
            saved = db.execute("SELECT module FROM v1_collections WHERE collection_id=?", (refs[-1],)).fetchone()
        require(saved == ("wireless",), "progress referred to a missing collection")
        require(denied(watch(client, "127.0.0.1", 1)), "overlap on a collecting controller was admitted")
        started = time.perf_counter()
        sock.shutdown(socket.SHUT_RDWR)
        resp.close()
    finally:
        conn.close()

    def reused():
        reply = watch(client, "127.0.0.1", 1)
        if denied(reply):
            return False
        require(reply["status"] == "ok", "capacity reuse failed")
        return True
    wait_for(reused)
    require(samples(log) == before + 2, "unexpected post-cancel controller reads")
    return round(1000 * (time.perf_counter() - started))


def measure(binary, fixture, source, directory, expected_overlap):
    with controllers(directory, fixture, source) as (env, logs), wireless["service"](binary, directory, env) as (url, token):
        first, second = (wireless["MCP"](url, token) for _ in range(2))
        started = time.perf_counter()
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(watch, first, "127.0.0.1", 2)
            wait_for(lambda: samples(logs[0]) == 1)
            response = watch(second, "::1", 2)
            blocked = denied(response)
            primary = future.result()
            if blocked:
                response = watch(second, "::1", 2)
        elapsed = time.perf_counter() - started
        require(blocked != expected_overlap, "unexpected admission outcome")
        require(all(d["status"] == "ok" and d["result"]["rounds"] == 2 for d in (primary, response)),
                "both controllers must complete two rounds")
        counts = [samples(path) for path in logs]
        require(counts == [2, 2], "unexpected controller sample counts")
        sessions = [path.read_text().count('received "screen-length disable"') for path in logs]
        require(sessions == [2, 2], "unexpected SSH session counts")
        result = {"wall_seconds": round(elapsed, 3), "controller_samples": counts,
                  "ssh_sessions": sessions, "rate_limited": blocked}
        if expected_overlap:
            result["cancel_to_completed_reuse_ms"] = cancel_and_reuse(first, logs[0])
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--net-mcp", type=Path, required=True)
    parser.add_argument("--before", type=Path, help="pre-optimization full HTTP binary for serial comparison")
    parser.add_argument("--ssh-fixture", type=Path, help="prebuilt testdata/stoneos with IPv6 loopback binding")
    parser.add_argument("--wireless-source", type=Path, default=ROOT.parent / "wireless")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="mcp-online-") as tmp:
        directory = Path(tmp)
        fixture = args.ssh_fixture
        if not fixture:
            fixture = directory / "fixture-ssh"
            subprocess.run(["go", "build", "-o", fixture, "./testdata/stoneos"], cwd=ROOT, check=True)
        for label, binary in [("before", args.before), ("after", args.net_mcp)]:
            if binary:
                report = measure(binary.resolve(), fixture.resolve(), args.wireless_source, directory / label, label == "after")
                print(json.dumps({"build": label, **report}), flush=True)


if __name__ == "__main__":
    main()
