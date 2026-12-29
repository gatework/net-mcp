#!/usr/bin/env python3
"""Exercise named-token HTTP, peer confirmation, native receipts, and readback on loopback device fixtures."""
import argparse
import contextlib
import errno
import json
import os
from pathlib import Path
import pty
import re
import runpy
import select
import subprocess
import tempfile
import threading
import time

import lab_layout

ROOT = Path(__file__).resolve().parents[1]
fabric = runpy.run_path(str(ROOT / "scripts/verify-fabric.py"))
MCP, require = fabric["MCP"], fabric["require"]


def module_source(name):
    path = subprocess.check_output(
        ["go", "list", "-m", "-f", "{{.Dir}}", "github.com/gatework/" + name],
        cwd=ROOT, text=True,
    ).strip()
    return Path(path)


def build(directory, package, filename):
    path = directory / filename
    subprocess.run(["go", "build", "-o", path, package], check=True, cwd=ROOT)
    return path


def verify_handoff_only(directory, binary=None):
    """Check the startup boundary of a historical handoff-only build."""
    binary = binary or build(directory, "./cmd/net-mcp", "net-mcp")
    env = fabric["setup"](directory / "lab", module_source("fabric"))
    policy, socket = lab_layout.service_paths(env)
    policy.write_text(json.dumps({"environment": "lab", "maintainers": [str(os.getuid())],
                                  "actors": {"noc": [{"role": "admin", "modules": ["fabric"]}]}}))
    policy.chmod(0o600)
    for permission in ("deploy", "rollback"):
        proc = subprocess.run([binary, "serve", "--listen", "127.0.0.1:0", "--socket", socket,
                               "--policy", policy, "--allow", permission], cwd=directory, env=env,
                              capture_output=True, text=True, timeout=20)
        require(proc.returncode == 1 and "this build has no reviewed device executors" in proc.stderr
                and not socket.exists(), f"{permission}: expected startup refusal, got {proc.stderr}")
    print("Published providers reject both deploy and rollback before opening the service.")


@contextlib.contextmanager
def service(binary, env, directory, module="fabric"):
    uid = str(os.getuid())
    path, sock = lab_layout.service_paths(env)
    path.write_text(json.dumps({"environment": "lab", "maintainers": [uid], "users": {uid: "alice"},
        "actors": {"alice": [{"role": "admin", "modules": [module]}],
                   "reader": [{"role": "viewer", "modules": [module]}]}}))
    cmd = [binary, "serve", "--policy", path, "--socket", sock, "--listen", "127.0.0.1:0", "--allow", "deploy,verify"]
    proc = subprocess.Popen(cmd, cwd=directory, env=env, stderr=subprocess.PIPE, text=True)
    try:
        require(select.select([proc.stderr], [], [], 45)[0], "service startup timed out")
        line = proc.stderr.readline()
        match = re.search(r"http://127\.0\.0\.1:\d+", line)
        require(match, "service startup failed: " + line)
        threading.Thread(target=lambda: sum(1 for _ in proc.stderr), daemon=True).start()
        def token(actor, *extra):
            res = subprocess.check_output([binary, "token", "issue", "--socket", sock, "--actor", actor, *extra], env=env)
            return json.loads(res)["secret"]
        yield (match[0] + "/mcp/" + module, sock, token)
    finally:
        proc.terminate()
        proc.wait(timeout=20)


def confirm(binary, sock, change, target):
    pid, fd = pty.fork()
    if pid == 0:
        # The approver has socket access only, without service configuration.
        os.execve(binary, [str(binary), "change", "approve", "--socket", str(sock), "--id", change["change_id"]], {})
    body = b""
    try:
        deadline = time.monotonic() + 15
        while "并回车".encode() not in body:
            remaining = deadline - time.monotonic()
            require(remaining > 0 and select.select([fd], [], [], remaining)[0], "approval prompt timed out")
            body += os.read(fd, 65536)
        require(change["digest"].encode() in body and target.encode() in body, "approval omitted digest or target")
        os.write(fd, change["digest"].encode() + b"\n")
        while select.select([fd], [], [], 5)[0]:
            try:
                if not os.read(fd, 65536):
                    break
            except OSError as err:
                if err.errno != errno.EIO:
                    raise
                break
        _, status = os.waitpid(pid, 0)
        require(os.waitstatus_to_exitcode(status) == 0, "independent terminal confirmation failed")
    finally:
        os.close(fd)


def verify_device_boundary(directory, module, binary=None):
    """Device domains have no remote prepare or execution path, even as admin."""
    binary = binary or build(directory, "./cmd/net-mcp", "net-mcp")
    env = fabric["setup"](directory / "lab", module_source("fabric"))
    forbidden = {module + "_change_prepare", module + "_change_execute"}
    if module != "netops":
        forbidden.add(module + "_cache_import")
    with service(binary, env, directory, module) as (url, _, token):
        for actor in ("alice", "reader"):
            bearer = token(actor)
            for endpoint in (url, url.rsplit("/", 1)[0]):
                client = MCP(endpoint, bearer)
                tools = client.tools()
                if endpoint == url:
                    require(any(name.startswith(module + "_") for name in tools), "empty domain projection")
                else:
                    require("netops_operation_search" in tools, "missing unified catalog")
                    for op in forbidden:
                        key = op.replace("_", ".")
                        reply = client.send("tools/call", {"name": "netops_operation_search",
                                                           "arguments": {"query": key}})
                        hits = reply["structuredContent"]["matches"]
                        require(all(row.get("id") != key for row in hits), "local action listed in compact search")
                        try:
                            denied = client.send("tools/call", {"name": "netops_operation_run",
                                                                "arguments": {"operation": key, "arguments": {}}})
                        except RuntimeError as error:
                            require("tool unavailable" in str(error), "unexpected MCP routing failure")
                        else:
                            require(denied.get("isError"), "local action reached compact dispatch")
                require(not forbidden.intersection(tools), "device write exposed to MCP")
    print(module, "operator-only execution verified for both HTTP endpoints", flush=True)


def execute_fixture(binary, module, directory, env, reference, target, trace, terminal, manual_step=None):
    credentials = directory / "fixture-deploy.env"
    prefix = "NETOPS" if module == "netops" else "NC"
    credentials.write_text(f"{prefix}_DEVICE_USERNAME=fixture\n{prefix}_DEVICE_PASSWORD=fixture\n")
    credentials.chmod(0o600)
    env = {**env, "GATEWORK_DEPLOY_ENV_FILE": str(credentials)}
    with service(binary, env, directory, module) as (url, sock, token):
        client = MCP(url, token("alice"))
        client.tools()
        prep = client.call(module + "_change_prepare", {"reference": reference})["result"]
        require(prep["status"] == "pending" and prep["reference"] == reference, "unbound preparation")
        args = {"change_id": prep["change_id"]}
        before = trace.stat().st_size
        refused = client.send("tools/call", {"name": module + "_change_execute", "arguments": args})
        require(refused.get("isError") and trace.stat().st_size == before, "execution reached device before approval")
        confirm(binary, sock, prep, target)
        def execute():
            result = client.send("tools/call", {"name": module + "_change_execute", "arguments": args})
            return result["structuredContent"]["result"]
        run = execute()
        require(run.get("receipt") and run["status"] in terminal, f"{module} execution: {run}")
        size = trace.stat().st_size
        replay = execute()
        require(size == trace.stat().st_size and replay == run, "retry changed the receipt or reached the device")
        if manual_step:
            require(size == before, "manual-only execution opened a device session")
            manual_step(client, run["receipt"])
        else:
            require(size > before, "execution never reached the fixture")
        proof = client.call(module + "_change_verify", {"reference": run["receipt"]})
        return run, proof


def verify_module(directory, module, mcp=None):
    if module != "firemon":
        verify_device_boundary(directory, module, mcp)
        return
    fixture = runpy.run_path(str(ROOT / "scripts/verify-firemon.py"))
    mcp = mcp or build(directory, "./cmd/net-mcp", "net-mcp")
    package = module
    cli = build(directory, f"github.com/gatework/{package}/cmd/{module}", module)
    ssh = build(directory, "./testdata/stoneos", "device")
    lab = directory / "lab"

    def managed(env, ref, trace):
        _, proof = execute_fixture(mcp, module, directory, env, ref, "LAB", trace, {"unconfirmed"})
        return proof

    fixture["check_live"](mcp, cli, ssh, lab, managed=managed)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--net-mcp", type=Path, help="test this installed or extracted net-mcp executable")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--handoff-only", action="store_true", help="verify an older build without a device executor rejects managed writes")
    mode.add_argument("--module", choices=["fabric", "wireless", "baseline", "swtele", "firemon", "netops"], default="fabric")
    args = parser.parse_args()
    binary = args.net_mcp.resolve(strict=True) if args.net_mcp else None
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="managed-") as temp:
        if args.handoff_only:
            verify_handoff_only(Path(temp), binary)
        else:
            verify_module(Path(temp), args.module, binary)
