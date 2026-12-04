#!/usr/bin/env python3
"""Measure managed discovery and offline reads with 1,000 actors and 32 loopback clients."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import math
import os
from pathlib import Path
import sqlite3
import statistics
import subprocess
import tempfile
import threading
import time
from urllib.parse import urlsplit


CLIENTS = 32
WARMUP = 2
ROUNDS = 20
INTERVAL = 0.29


def provision(directory):
    config = directory / "conf"
    profiles = config / "environments"
    profiles.mkdir(parents=True)
    (config / "netops.yml").write_text("environment: lab\n")
    (profiles / "lab.yml").write_text("inventory: devices.yml\n")
    (profiles / "devices.yml").write_text(
        "devices:\n  - {id: edge, mgmt: 192.0.2.10, platform: cisco_nxos, site: west}\n")
    policy = directory / "policy.yml"
    actors = (f"  u{i:04d}: [{{role: viewer, modules: [fabric, netops]}}]\n" for i in range(1000))
    policy.write_text(f"environment: lab\nmaintainers: ['{os.getuid()}']\nactors:\n" + "".join(actors))
    env = {"HOME": str(directory), "PATH": os.environ["PATH"], "GATEWORK_ENVIRONMENT": "lab",
           "GATEWORK_CONFIG_HOME": str(config), "GATEWORK_DATA_HOME": str(directory / "data"),
           "GOMAXPROCS": "4"}
    return policy, env


def clients(binary, sock, port, env):
    result = []
    for i in range(CLIENTS):
        reply = subprocess.check_output(
            [binary, "token", "issue", "--socket", sock, "--actor", f"u{i:04d}"], env=env)
        headers = {"Authorization": "Bearer " + json.loads(reply)["secret"],
                   "Accept": "application/json, text/event-stream", "Content-Type": "application/json",
                   "MCP-Protocol-Version": "2025-11-25"}
        result.append((http.client.HTTPConnection("127.0.0.1", port, timeout=20), headers))
    return result


def request(client, index, round_number, barrier):
    conn, headers = client
    task = "read" if (index + round_number) % 2 == 0 else "list"
    if task == "read":
        method, params = "tools/call", {"name": "netops_inventory_list", "arguments": {}}
    else:
        method, params = "tools/list", {}
    payload = json.dumps({"jsonrpc": "2.0", "id": index + 1, "method": method, "params": params})
    barrier.wait(timeout=15)
    start = time.perf_counter_ns()
    conn.request("POST", "/mcp/netops", payload, headers)
    response = conn.getresponse()
    data = response.read()
    elapsed = (time.perf_counter_ns() - start) / 1_000_000
    if response.status == 429:
        return task, elapsed, response.getheader("X-Request-ID"), 0, response.status
    if response.status != 200:
        raise RuntimeError(f"{task} failed with HTTP {response.status}")
    wire = next((line[6:] for line in data.splitlines() if line.startswith(b"data: ")), data)
    result = json.loads(wire)["result"]
    if task == "read":
        if result.get("isError") or "edge" not in str(result.get("structuredContent")):
            raise RuntimeError("offline read did not return the fixture device")
    elif "netops_inventory_list" not in {tool["name"] for tool in result["tools"]}:
        raise RuntimeError("discovery did not return the authorized inventory tool")
    return task, elapsed, response.getheader("X-Request-ID"), len(wire), response.status


def percentiles(samples):
    values = sorted(samples)
    return {"p50": round(statistics.median(values), 3),
            "p95": round(values[math.ceil(.95 * len(values)) - 1], 3),
            "p99": round(values[math.ceil(.99 * len(values)) - 1], 3)}


def measure(binary, directory):
    policy, env = provision(directory)
    sock = directory / "control.sock"
    args = [binary, "serve", "--policy", policy, "--socket", sock, "--listen", "127.0.0.1:0"]
    with subprocess.Popen(args, env=env, stderr=subprocess.PIPE, text=True) as svc:
        logs, connections = [], []
        try:
            startup = json.loads(svc.stderr.readline())
            port = urlsplit(startup["endpoints"][0]).port
            logger = threading.Thread(target=lambda: logs.extend(map(json.loads, svc.stderr)), daemon=True)
            logger.start()
            connections = clients(binary, sock, port, env)
            measurements = {"list": [], "read": []}
            ids = set()
            sizes = {}
            rejected = 0
            expected = 0
            with ThreadPoolExecutor(max_workers=CLIENTS) as pool:
                for round_number in range(WARMUP + ROUNDS):
                    started = time.monotonic()
                    if round_number == WARMUP:
                        measured_start = started
                    gate = threading.Barrier(CLIENTS)
                    pending = [pool.submit(request, conn, i, round_number, gate)
                               for i, conn in enumerate(connections)]
                    for future in pending:
                        task, elapsed, request_id, size, status = future.result()
                        if status == 429:
                            if round_number >= WARMUP:
                                rejected += 1
                            continue
                        if task == "read":
                            expected += 1
                        if round_number >= WARMUP:
                            measurements[task].append(elapsed)
                            ids.add(request_id)
                            sizes[task] = size
                    # Keep paired bursts below the service-wide rate limit.
                    time.sleep(max(0, started + INTERVAL - time.monotonic()))
                measured_seconds = time.monotonic() - measured_start
        finally:
            for connection, _ in connections:
                connection.close()
            svc.terminate()
            svc.wait(timeout=20)
        logger.join(timeout=5)
    with sqlite3.connect(next((directory / "data").rglob("security.sqlite"))) as db:
        audit = dict(db.execute("SELECT decision,count(*) FROM events WHERE operation=? GROUP BY decision",
                                ("netops.inventory.list",)))
    if audit != {"started": expected, "finished": expected}:
        raise RuntimeError(f"audit counts differ from acknowledged reads: {audit}")
    output = {"binary": str(binary), "actors": 1000, "clients": CLIENTS, "audit": audit,
              "requests_per_second": round((ROUNDS * CLIENTS - rejected) / measured_seconds, 2), "http_429": rejected}
    for task, times in measurements.items():
        output[task] = {"n": len(times), "bytes": sizes.get(task),
                        "milliseconds": percentiles(times) if times else None}
    for key in ("auth_us", "policy_us", "view_us", "native_us", "result_us", "audit_us", "audit_wait_us", "audit_commit_us"):
        stages = [r[key] for r in logs if r.get("request_id") in ids and key in r]
        if stages:
            output[key] = percentiles(stages)
    print(json.dumps(output, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", nargs="+", type=Path, help="integrated net-mcp binaries in comparison order")
    for candidate in parser.parse_args().binary:
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="nm-bench-") as temporary:
            measure(candidate.resolve(), Path(temporary))
