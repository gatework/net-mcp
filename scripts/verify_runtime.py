#!/usr/bin/env python3
"""Check CLI/stdio runtime diagnostics in a private v4 home, with no devices."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

import lab_layout
from stdio_client import Session
from verify_suite import check


def cli(binary, argv, env, directory):
    result = subprocess.run([binary, *argv, "--json"], cwd=directory, env=env, timeout=15,
                            capture_output=True, text=True, check=True)
    return json.loads(result.stdout)


def inspect(document, operation, limit):
    check(document["operation"] == operation and document["schema"] == "gatework.operation.v2"
          and document["request_id"] and document["status"] == "ok", operation)
    result = document["result"]
    output = json.dumps(result)
    check(not any(x in output for x in ("private-sentinel", "job_id", "publication", "secrets/")),
          "runtime diagnostics disclosed private data")
    if operation == "netops.settings.explain":
        check(result["environment"] == "lab" and len(result["modules"]) == 1, "environment")
        policy = result["modules"][0]
        check(policy["module"] == "wireless" and policy["module_parallel"] == 10
              and policy["requested"] == 10 and policy["effective"] == limit
              and policy["max_parallel"] == 50, "effective limit")
        check(policy["source"] == "environment.yml:collect.modules.wireless", "source")
    else:
        check(result == {"module": "wireless", "active": 0, "commands": 0, "running": 0,
                         "in_flight": 0, "waiting": 0}, "job summary")


def verify(directory):
    with tempfile.TemporaryDirectory() as tmp:
        config = lab_layout.init(tmp)
        (config / "environment.yml").write_text(
            "inventory: private-sentinel.yml\ncollect: {max_parallel: 50, modules: {wireless: {parallel: 10}}}\n")
        (config / "private-sentinel.yml").write_text("devices: []\n")
        env = {"PATH": os.environ["PATH"], "HOME": tmp, "GATEWORK_HOME": str(lab_layout.root(tmp))}
        binary = directory / "netops"
        actions = {"netops.settings.explain", "netops.jobs.status"}
        for operation in sorted(actions):
            inspect(cli(binary, [*operation.split(".")[1:], "--module", "wireless"], env, tmp),
                    operation, 10)
        for profile in ("compact", "full"):
            with subprocess.Popen([directory / "net-mcp", "--catalog", profile], cwd=tmp, env=env,
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as proc:
                try:
                    session = Session(proc)
                    view = session.rpc("resources/read", {"uri": "gatework://capabilities/suite"})
                    rows = json.loads(view["contents"][0]["text"])["operations"]
                    routes = {row["operation"]: row["tool"] for row in rows}
                    for row in rows:
                        check(row["effect"] not in {"collect", "watch", "deploy", "collect+plan"},
                              "ungranted online operation")
                    for operation in sorted(actions):
                        tool = routes[operation]
                        inputs = {"module": "wireless"}
                        if tool == "netops_operation_read":
                            inputs = {"operation": operation, "arguments": inputs}
                        reply = session.rpc("tools/call", {"name": tool, "arguments": inputs})
                        inspect(reply["structuredContent"], operation, 8)
                finally:
                    proc.stdin.close()
                    proc.wait(timeout=15)
                check(proc.returncode == 0, "stdio exited abnormally")
        check(not (lab_layout.lab(tmp) / "run" / "admission").exists(), "query created jobs")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    verify(parser.parse_args().bin_dir.resolve())
    print("CLI and MCP runtime diagnostics passed in an isolated environment.")
