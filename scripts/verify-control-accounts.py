#!/usr/bin/env python3
"""Exercise service and operator UIDs with an isolated Linux socket mount."""
import argparse
import json
from pathlib import Path
import subprocess
import uuid

# All state belongs to the disposable volume. Only the socket inode is
# projected into either client. No device, published port, network or token.
SERVER = """set -eu
umask 077
cd /gw
mkdir -p environments/lab/config/net-mcp
printf 'layout_version: 4\ndefault_environment: lab\n' >gatework.yml
cd environments/lab/config
printf 'inventory: inventory.yml\n' >environment.yml
printf 'devices: []\n' >inventory.yml
printf 'version: 1\npolicy: net-mcp/policy.yml\n' >net-mcp.yml
printf "environment: lab\nmaintainers: ['10002']\nactors: {alice: [{role: viewer, modules: [fabric]}]}\n" >net-mcp/policy.yml
export GATEWORK_HOME=/gw
exec /net-mcp serve --listen 127.0.0.1:0
"""
SOCKET = "environments/lab/run/net-mcp/control.sock"


def docker(*args, check=True):
    return subprocess.run(["docker", *args], check=check, capture_output=True, text=True, timeout=60)


def verify(binary, image):
    name = "gateway-test-" + uuid.uuid4().hex
    if not binary.is_file():
        raise ValueError("provide a Linux net-mcp executable")
    base = ["run", "--pull=never", "--network=none", "--read-only", "--cap-drop=ALL",
            "--security-opt=no-new-privileges", "--tmpfs=/tmp:rw,nosuid,nodev,mode=1777",
            "--mount", f"type=bind,src={binary.resolve()},dst=/net-mcp,readonly",
            "--entrypoint=/bin/sh"]
    volume = f"type=volume,src={name},dst=/gw,volume-nocopy"
    docker("volume", "create", name)
    try:
        docker(*base, "--rm", "--cap-add=CHOWN", "--mount", volume, image, "-c",
               "chmod 0700 /gw && chown 10001:10001 /gw")
        docker(*base, "--detach", "--name", name, "--user=10001:10001", "--mount", volume, image, "-c", SERVER)
        ready = docker("exec", name, "/bin/sh", "-c",
                       f"for n in $(seq 1 100); do test -S /gw/{SOCKET} && exit 0; sleep 0.1; done; exit 1", check=False)
        if ready.returncode:
            raise RuntimeError(docker("logs", name).stderr)
        docker(*base, "--rm", "--user=10002:10002", "--mount", volume + ",readonly",
               image, "-c", "test ! -x /gw && test ! -r /gw/gatework.yml")
        for uid in [10002, 10003]:
            projection = f"type=volume,src={name},dst=/admin/control.sock,volume-subpath={SOCKET},readonly,volume-nocopy"
            result = docker(*base, "--rm", f"--user={uid}:{uid}", "--mount", projection, image, "-c",
                            "test ! -e /gw && test -S /admin/control.sock && "
                            "exec /net-mcp token list --socket /admin/control.sock --json", check=False)
            if not result.stdout:
                raise RuntimeError(result.stderr)
            doc = json.loads(result.stdout)
            if uid == 10002:
                assert result.returncode == 0 and doc["status"] == "ok", doc
            else:
                assert result.returncode != 0 and doc["status"] == "error", doc
                assert doc["issues"][0]["code"] == "permission_denied", doc
        print("Private service root and operator-only socket access verified")
    finally:
        docker("rm", "--force", name, check=False)
        docker("volume", "rm", name)


if __name__ == "__main__":
    args = argparse.ArgumentParser()
    args.add_argument("--net-mcp", required=True, type=Path)
    args.add_argument("--image", default="golang:1.27.3", help="already available Linux image with /bin/sh")
    options = args.parse_args()
    verify(options.net_mcp, options.image)
