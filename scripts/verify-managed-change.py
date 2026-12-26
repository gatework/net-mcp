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

ROOT = Path(__file__).resolve().parents[1]
fabric = runpy.run_path(str(ROOT / "scripts/verify-fabric.py"))
switch = runpy.run_path(str(ROOT / "scripts/verify-swtele.py"))["switch"]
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
    policy = directory / "policy.yml"
    policy.write_text(json.dumps({"environment": "lab", "maintainers": [str(os.getuid())],
                                  "actors": {"noc": [{"role": "admin", "modules": ["fabric"]}]}}))
    policy.chmod(0o600)
    socket = directory / "control.sock"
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
    sock = directory / "control.sock"
    path = directory / "policy.yml"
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
        os.execv(binary, [str(binary), "change", "approve", "--socket", str(sock), "--id", change["change_id"]])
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


def exercise(directory, mcp=None):
    mcp = mcp or build(directory, "./cmd/net-mcp", "net-mcp")
    cli = build(directory, "github.com/gatework/fabric/cmd/fabric", "fabric")
    ssh = build(directory, "./testdata/stoneos", "device")
    workspace = directory / "lab"
    env = fabric["setup"](workspace, module_source("fabric"), live=True)
    artifacts = fabric["artifact_dir"](workspace)
    captures = artifacts / "captures"
    capture = captures / "127.0.0.1"
    native = fabric["native"]
    snapshot = native(cli, workspace, "cache", "import", str(captures))["snapshot"]
    fabric["settings"](workspace, snapshot)
    ref = native(cli, workspace, "assign", "--save", "--file", str(artifacts / "wiring.yaml"))["plan_id"]
    for i, (cmd, value) in enumerate([("show bgp ipv4 unicast summary vrf all", "BGP summary information for VRF PROD"),
                                      ("show ip route summary vrf all", "IP Route Table for VRF PROD")], 20):
        (capture / f"{i}.json").write_text(json.dumps({"command": cmd}))
        (capture / f"{i}.txt").write_text(value)
    deploy = directory / "fixture-deploy.env"
    deploy.write_text("NC_DEVICE_USERNAME=fixture\nNC_DEVICE_PASSWORD=fixture\n")
    deploy.chmod(0o600)
    env["GATEWORK_DEPLOY_ENV_FILE"] = str(deploy)
    with switch(workspace, ssh, capture, env, mode="--nxos-wiring") as trace, service(mcp, env, directory) as (url, sock, token):
        bearer = token("alice")
        admin = MCP(url, bearer)
        unified = MCP(url.rsplit("/", 1)[0], bearer)
        reader = MCP(url.rsplit("/", 1)[0], token("reader"))
        require("fabric_change_prepare" in admin.tools() and "fabric_change_execute" not in reader.tools(), "catalog role isolation failed")
        restricted = MCP(url, token("alice", "--scope", "id=unauthorized"))
        reply = restricted.send("tools/call", {"name": "fabric_change_prepare", "arguments": {"reference": ref}})
        require(reply.get("isError"), "out-of-scope target reached preparation")
        prepared = unified.call("fabric_change_prepare", {"reference": ref})["result"]
        require(prepared["status"] == "pending" and prepared["reference"] == ref, "missing immutable prepared plan")
        args = {"change_id": prepared["change_id"]}
        early = admin.send("tools/call", {"name": "fabric_change_execute", "arguments": args})
        require(early.get("isError") and trace.stat().st_size == 0, "device contacted before confirmation")
        confirm(mcp, sock, prepared, fabric["LIVE_SWITCH"])
        delegated = unified.send("tools/call", {"name": "netops_operation_run", "arguments":
            {"operation": "fabric.change.execute", "arguments": args}})
        require(delegated.get("isError") and trace.stat().st_size == 0, "generic dispatch reached a confirmed write")
        executed = unified.call("fabric_change_execute", args)["result"]
        require(executed["status"] == "completed" and executed["receipt"], f"native execution failed: {executed}")
        mark = trace.stat().st_size
        duplicate = admin.call("fabric_change_execute", args)["result"]
        require(mark > 0 and trace.stat().st_size == mark and executed == duplicate, "retry wrote a second time")
        proof = unified.call("netops_operation_run", {"operation": "fabric.change.verify",
            "arguments": {"reference": executed["receipt"]}})["result"]
        require(proof["switches"][0]["status"] == "verified", "readback failed")
        audit = subprocess.check_output([mcp, "audit", "export", "--socket", sock, "--change", prepared["change_id"]])
        require(b"change.receipt" in audit and b"change.result" in audit and b"fabric.change.verify" in audit, "missing durable native audit link")
    print("Fabric verified: scoped discovery, independent approval, single SSH write, native readback and audit.")


def execute_fixture(binary, module, directory, env, reference, target, trace, terminal, manual_step=None):
    credentials = directory / "fixture-deploy.env"
    prefix = "NETOPS" if module == "netops" else "NC"
    credentials.write_text(f"{prefix}_DEVICE_USERNAME=fixture\n{prefix}_DEVICE_PASSWORD=fixture\n")
    credentials.chmod(0o600)
    env = {**env, "GATEWORK_DEPLOY_ENV_FILE": str(credentials)}
    with service(binary, env, directory, module) as (url, sock, token):
        client = MCP(url, token("alice"))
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
    fixture_name = "baseline" if module == "netops" else module
    fixture = runpy.run_path(str(ROOT / f"scripts/verify-{fixture_name}.py"))
    mcp = mcp or build(directory, "./cmd/net-mcp", "net-mcp")
    package = "netops-cli" if module == "netops" else module
    cli = build(directory, f"github.com/gatework/{package}/cmd/{module}", module)
    ssh = build(directory, "./testdata/stoneos", "device")
    lab = directory / "lab"
    if module == "firemon":
        def managed(env, ref, trace):
            _, proof = execute_fixture(mcp, module, directory, env, ref, "LAB", trace, {"unconfirmed"})
            return proof
        fixture["check_live"](mcp, cli, ssh, lab, managed=managed)
        return
    source = module_source(fixture_name)
    fixture["setup"](lab, source, live=True)
    trace = lab / "ssh.log"
    if module == "wireless":
        snapshot = fixture["pinned"](cli, lab, "captures")
        with fixture["controller"](ssh, lab) as (_, env):
            planned = fixture["native"](cli, lab, ["change", "--plan", "--action", "block", "--save",
                        "--snapshot", snapshot, "--file", str(fixture["artifact_dir"](lab) / "stations.txt")], env)
            _, proof = execute_fixture(mcp, module, directory, env, planned["result"]["plan_id"],
                                    "ac1", trace, {"completed"})
            steps = proof["result"]["steps"]
            require([r["status"] for r in steps] == ["verified", "verified"], f"wireless readback: {steps}")
    elif module == "netops":
        host = fixture["HOST"]
        native = fixture["native"]
        with fixture["switch"](ssh, lab, source) as (_, env):
            env = {k: v for k, v in env.items() if not k.startswith("NETOPS_")}
            env.update(NETOPS_DEVICE_USERNAME="fixture", NETOPS_DEVICE_PASSWORD="fixture", EXPECT_RECORD="off")
            backup = lab / "backup"
            backup.mkdir()
            # NetOps Config returns the command body without its framing terminal newline.
            captured = (lab / "switch/initial.txt").read_bytes().removesuffix(b"\n")
            (backup / f"{host}-127.0.0.1.txt").write_bytes(captured)
            snapshot = native(cli, lab, "cache", "import", str(backup), env=env, codes=(0,))["result"]["snapshot"]
            line = "ntp-service unicast-server 198.51.100.50"
            script = directory / "reviewed.txt"
            script.write_text(f"system-view\n{line}\nreturn\n")
            plan = native(cli, lab, "change", "--plan", "--kind", "deploy", "--snapshot", snapshot, "--select", host,
                          "--script", str(script), env=env, codes=(0,))["result"]
            _, proof = execute_fixture(mcp, module, directory, env, plan["digest"], host, trace, {"completed"})
            require(proof["result"]["state"] == "verified" and fixture["commands"](lab).count(line) == 1,
                    "NetOps script was not verified exactly once")
    else:
        host = fixture["HOST"]
        with fixture["switch"](ssh, lab, source) as (_, env):
            backup = lab / "backup"
            backup.mkdir()
            (backup / f"{host}-127.0.0.1.txt").write_bytes((lab / "switch/running.txt").read_bytes())
            snapshot = fixture["native"](cli, lab, "cache", "import", str(backup), env=env)["result"]["snapshot"]
            plan = fixture["native"](cli, lab, "change", "--plan", "--snapshot", snapshot,
                                     "--select", host, "--check", "ntp.servers", env=env)["result"]
            # This release has no qualified automatic writers. A confirmed
            # manual plan registers an attempt and never writes the switch.
            require(plan["waves"] == 0 and plan["actions"] == {"manual": 1}, "expected a manual-only NTP plan")

            def manual_step(client, receipt):
                recorded = fixture["native"](cli, lab, "change", "--show", receipt, env=env, codes=(0,))["result"]
                require(recorded["plan"] == plan["digest"] and recorded["status"] == "incomplete"
                        and recorded["action_counts"] == {"manual": 1}, "unexpected manual receipt")
                review = fixture["native"](cli, lab, "change", "--show", plan["digest"], env=env, codes=(0,))["result"]
                device, = review["devices"]
                require(device["device"]["mgmt"] == "127.0.0.1" and review["snapshot"] == snapshot
                        and review["environment"] == "lab", "manual action not bound to the fixture")
                action, = device["actions"]
                prior = client.call("baseline_change_verify", {"reference": receipt})["result"]
                require(prior["source_execution_id"] == receipt and prior["status"] == "incomplete" and
                        not prior["devices"][host]["config_verified"], "uncorrected switch reported verified")
                fixture["manual_ntp"](lab, action)

            run, proof = execute_fixture(mcp, module, directory, env, plan["digest"], host, trace,
                                         {"unconfirmed"}, manual_step)
            require(proof["result"]["source_execution_id"] == run["receipt"] and
                    proof["result"]["devices"][host]["config_verified"] and proof["result"]["devices"][host]["business_verified"],
                    "baseline readback failed")
            reads = fixture["commands"](lab)
            require(reads.count("display current-configuration") >= 2 and
                    all(c.startswith(("display ", "screen-length ")) or c == "quit" for c in reads),
                    "manual verification must be read-only")
            print("baseline verified: peer approval, manual-only receipt, fixture correction and read-only verification")
            return
    print(module, "verified through independent peer confirmation, one device write, and readback", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--net-mcp", type=Path, help="test this installed or extracted net-mcp executable")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--handoff-only", action="store_true", help="verify an older build without a device executor rejects managed writes")
    mode.add_argument("--module", choices=["fabric", "wireless", "baseline", "firemon", "netops"], default="fabric")
    args = parser.parse_args()
    binary = args.net_mcp.resolve(strict=True) if args.net_mcp else None
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="managed-") as temp:
        if args.handoff_only:
            verify_handoff_only(Path(temp), binary)
        elif args.module == "fabric":
            exercise(Path(temp), binary)
        else:
            verify_module(Path(temp), args.module, binary)
