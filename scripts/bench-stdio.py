#!/usr/bin/env python3
"""Measure process startup, decoded tools/list and first verified evidence on isolated stdio."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time


def sample(command, env, list_first):
    with tempfile.TemporaryFile() as log:
        start = time.perf_counter_ns()
        proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log, env=env)
        def rpc(method, params, seq=None):
            message = {"jsonrpc": "2.0", "method": method, "params": params}
            if seq is not None:
                message["id"] = seq
            proc.stdin.write(json.dumps(message).encode() + b"\n")
            proc.stdin.flush()
            if seq is not None:
                line = proc.stdout.readline()
                if not line:
                    raise RuntimeError("server closed stdout before replying to " + method)
                reply = json.loads(line)
                if reply.get("id") != seq:
                    raise RuntimeError("unexpected JSON-RPC reply")
                return reply["result"], len(line)
        def elapsed():
            return (time.perf_counter_ns() - start) / 1e6
        try:
            rpc("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                               "clientInfo": {"name": "startup-bench", "version": "1"}}, 1)
            row = {"initialize_ms": elapsed()}
            rpc("notifications/initialized", {})
            if list_first:
                result, length = rpc("tools/list", {}, 2)
                tools = len(result["tools"])
                while result.get("nextCursor"):
                    result, page_length = rpc("tools/list", {"cursor": result["nextCursor"]}, 2)
                    length += page_length
                    tools += len(result["tools"])
                row.update(directory_ms=elapsed(), directory_bytes=length, tools=tools)
            begin = elapsed()
            result, _ = rpc("tools/call", {"name": "netops_locate", "arguments":
                            {"environment": "lab", "target": "192.0.2.71", "collection": "swtele-fixture"}}, 3)
            row["evidence_ms"] = elapsed()
            row["first_call_ms"] = row["evidence_ms"] - begin
            if not any(r["location"] == "Ethernet1/7" for r in result["structuredContent"]["result"]):
                raise RuntimeError("seeded observation missing")
            return row
        finally:
            proc.stdin.close()
            proc.stdout.close()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def summarize(rows):
    result = {}
    for key in rows[0]:
        values = sorted(r[key] for r in rows)
        result[key] = [round(values[math.ceil(len(rows)*p) - 1], 3) for p in (0.50, 0.95, 0.99)]
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--before", required=True, type=Path)
    p.add_argument("--after", required=True, type=Path)
    p.add_argument("--fixture", required=True, type=Path)
    p.add_argument("--runs", type=int, default=40)
    args = p.parse_args()
    if args.runs < 1:
        p.error("--runs must be positive")
    with tempfile.TemporaryDirectory(prefix="stdio-bench-") as directory:
        root = Path(directory)
        env = {"HOME": directory, "PATH": os.defpath, "GATEWORK_ENVIRONMENT": "lab",
               "GATEWORK_CONFIG_HOME": str(root / "conf"), "GATEWORK_DATA_HOME": str(root / "data")}
        profiles = root / "conf/environments"
        profiles.mkdir(parents=True)
        (profiles / "lab.yml").write_text("inventory: devices.yml\n")
        (profiles / "devices.yml").write_text("devices: [{id: LAB-EDGE, mgmt: 127.0.0.1}]\n")
        subprocess.run([args.fixture.resolve(), "routing", root / "data"], check=True, env=env)
        before = shutil.copy2(args.before, root / "before")
        after = shutil.copy2(args.after, root / "after")
        arms = {"before_full": [before], "after_compact": [after, "--catalog", "compact"]}
        hashes = {}
        for name, command in arms.items():
            with command[0].open("rb") as binary:
                hashes[name] = hashlib.file_digest(binary, "sha256").hexdigest()
        for listed in (True, False):
            rows = {name: [] for name in arms}
            for iteration in range(args.runs):
                for name in (list(arms) if iteration % 2 == 0 else reversed(arms)):
                    rows[name].append(sample(arms[name], env, listed))
            print(json.dumps({"runs_per_arm": args.runs, "list_first": listed, "percentiles": [50, 95, 99], "sha256": hashes,
                              **{arm: summarize(series) for arm, series in rows.items()}}), flush=True)


if __name__ == "__main__":
    main()
