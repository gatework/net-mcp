#!/usr/bin/env python3
"""Exercise the managed BAM object-save path against a conditional HTTPS fixture."""

import argparse
import contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import runpy
import ssl
import subprocess
import tempfile
from threading import Thread
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
managed = runpy.run_path(str(HERE / "verify-managed-change.py"))
bam = runpy.run_path(str(HERE / "verify-bam.py"))
require = managed["require"]
page = bam["page"]
CONFIG = {"id": 1}
SERVER = {"id": 200, "name": "bdds", "type": "Server", "profile": "BLUECAT_CORE", "configuration": CONFIG}
INTERFACE = {"id": 101, "type": "NetworkInterface", "server": {"id": 200}, "managementAddress": "192.0.2.10", "configuration": CONFIG}
ROLE = {"id": 70, "type": "DHCPDeploymentRole", "roleType": "PRIMARY", "configuration": CONFIG}


class StagedBAM(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, value, tag=None):
        body = json.dumps(value).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Type", "application/json")
        if tag:
            self.send_header("ETag", tag)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path.removeprefix("/api/v2/")
        api = self.server
        if self.headers.get("Authorization") not in {"Bearer fixture-token", "Bearer deploy-fixture"}:
            self.send_error(401)
            return
        if path in api.objects:
            tag = api.tags[path]
            if self.headers.get("If-Match", tag) != tag:
                self.send_error(412)
                return
            self.reply(api.objects[path], tag)
            return
        data = {"configurations/1/servers": page({**SERVER, "_embedded": {"interfaces": [INTERFACE]}}),
                "networks": page(api.objects["networks/61"]), "networks/61/deploymentRoles": page(ROLE),
                "deploymentRoles/70/interfaces": page({"id": 101, "type": "NetworkInterface"}),
                "interfaces/101": INTERFACE, "servers/200": SERVER,
                "views/10": {"id": 10, "type": "View", "configuration": CONFIG},
                "zones": page({"id": 81, "type": "Zone", "absoluteName": "example.test", "view": {"id": 10}})}
        if path not in data:
            self.send_error(404)
            return
        self.reply(data[path])

    def do_PUT(self):
        path = urlsplit(self.path).path.removeprefix("/api/v2/")
        api = self.server
        if path not in api.objects or self.headers.get("Authorization") != "Bearer deploy-fixture":
            self.send_error(403)
            return
        if self.headers.get("If-Match") != api.tags[path]:
            self.send_error(412)
            return
        payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        original = api.objects[path]
        field = "ttl" if path.startswith("resourceRecords/") else "name"
        expected = {k: v for k, v in original.items() if k != "_links"}
        expected[field] = 120 if field == "ttl" else "reviewed"
        if payload != expected:
            self.send_error(400)
            return
        original[field] = payload[field]
        api.tags[path] = '"second"'
        api.writes.append(path)
        self.reply(original, api.tags[path])

    def do_POST(self):
        self.server.posts.append(self.path)
        self.send_error(405)


@contextlib.contextmanager
def backend(directory):
    key, cert = directory / "key.pem", directory / "cert.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-keyout", key, "-out", cert], check=True, capture_output=True)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    with ThreadingHTTPServer(("127.0.0.1", 0), StagedBAM) as api:
        api.socket = tls.wrap_socket(api.socket, server_side=True)
        api.objects = {
            "networks/61": {"id": 61, "type": "IPv4Network", "name": "original",
                            "range": "192.0.2.0/24", "configuration": CONFIG},
            "ranges/62": {"id": 62, "type": "IPv4DHCPRange", "name": "original",
                          "range": "192.0.2.30-192.0.2.40", "configuration": CONFIG,
                          "_links": {"up": {"href": "/api/v2/networks/61"}}},
            "resourceRecords/82": {"id": 82, "type": "TXTRecord", "ttl": 300, "text": "fixture",
                                   "absoluteName": "txt.example.test", "configuration": CONFIG,
                                   "view": {"id": 10}, "_links": {"up": {"href": "/api/v2/zones/81"}}},
        }
        api.tags = dict.fromkeys(api.objects, '"first"')
        api.writes, api.posts = [], []
        thread = Thread(target=api.serve_forever)
        thread.start()
        try:
            yield api, cert
        finally:
            api.shutdown()
            thread.join()


def exercise(directory, binary=None):
    binary = binary or managed["build"](directory, "./cmd/net-mcp", "net-mcp")
    cli = managed["build"](directory, "github.com/gatework/bam-cli/cmd/bam", "bam")
    with backend(directory) as (api, cert):
        port = api.server_address[1]
        env = bam["lab"](directory, port)
        conf = Path(env["GATEWORK_CONFIG_HOME"])
        (conf / "bam.yml").write_text(f"bam: {{url: https://127.0.0.1:{port}, configuration_id: 1, ca_file: {cert}}}\n")
        (conf / "environments/devices.yml").write_text("devices:\n  - {id: bam, mgmt: 127.0.0.1, platform: bam}\n  - {id: bdds, mgmt: 192.0.2.10, platform: bdds}\n")
        creds = directory / "deploy.env"
        creds.write_text("BAM_BEARER_TOKEN=deploy-fixture\n")
        creds.chmod(0o600)
        env["GATEWORK_DEPLOY_ENV_FILE"] = str(creds)
        specs = [("ipam-network-name", 61, "192.0.2.0/24", "reviewed", []),
                 ("dhcp-range-name", 62, "192.0.2.0/24", "reviewed", []),
                 ("dns-txt-ttl", 82, "example.test", "120", ["--view", "10"])]
        with managed["service"](binary, env, directory, "bam") as (url, socket, token):
            admin = managed["MCP"](url, token("alice"))
            limited = managed["MCP"](url, token("alice", "--scope", "id=bam"))
            for index, (kind, oid, scope, value, extra) in enumerate(specs):
                plan = bam["native"](cli, env, "change", "--environment", "lab", "--plan", "--object", kind,
                                     "--object-id", str(oid), "--scope", scope, "--value", value, *extra)["result"]
                arg = {"reference": plan["reference"]}
                blocked = limited.send("tools/call", {"name": "bam_change_prepare", "arguments": arg})
                require(blocked.get("isError"), "API-only scope reached a BDDS plan")
                prep = admin.call("bam_change_prepare", arg)["result"]
                call = {"change_id": prep["change_id"]}
                early = admin.send("tools/call", {"name": "bam_change_execute", "arguments": call})
                require(early.get("isError") and len(api.writes) == index, "unapproved object saved")
                managed["confirm"](binary, socket, prep, "bdds")
                result = admin.call("bam_change_execute", call)["result"]
                require(result["status"] == "completed" and len(api.writes) == index + 1, f"{kind}: {result}")
                replay = admin.call("bam_change_execute", call)["result"]
                require(replay == result and len(api.writes) == index + 1, "duplicate object save")
                proof = admin.call("bam_change_verify", {"reference": result["receipt"]})["result"]
                require(proof["object"] == "verified" and proof["service_deployment"] == "requires_operator", "missing object readback")
            require(not api.posts, "unexpected service deployment")
    print("BAM verified: three scoped conditional HTTPS saves, independent PTY approval, replay and object readback.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--net-mcp", type=Path, help="test this installed or extracted net-mcp executable")
    args = parser.parse_args()
    binary = args.net_mcp.resolve(strict=True) if args.net_mcp else None
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="managed-bam-") as directory:
        exercise(Path(directory), binary)
