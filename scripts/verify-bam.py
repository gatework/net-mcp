#!/usr/bin/env python3
"""Compare the bound BAM MCP endpoint with its native catalog and CLI in a private lab."""
import argparse
import contextlib
import json
import os
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import runpy
import ssl
import subprocess
import tempfile
from threading import Thread
from urllib.parse import unquote, urlsplit

import lab_layout

ROOT = Path(__file__).resolve().parents[1]
common = runpy.run_path(str(ROOT / "scripts/verify-firemon.py"))
MCP, server, require = (common[k] for k in ("MCP", "server", "require"))
IP, EMPTY_IP = "192.0.2.20", "192.0.2.99"
NETWORK = {"id": 60, "type": "IPv4Network", "range": "192.0.2.0/24", "configuration": {"id": 1}}
ADDRESS = {"id": 42, "type": "IPv4Address", "address": IP, "name": "lab-terminal", "state": "STATIC",
           "configuration": {"id": 1}, "macAddress": {"id": 15, "address": "02:00:00:00:00:20"}}


def page(*items):
    return {"count": len(items), "data": items}


def zone(view):
    return {"id": 100 + view, "name": f"view{view}.test", "type": "Zone",
            "absoluteName": f"view{view}.test", "view": {"id": view}}


class BamAPI(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def parse_request(self):
        if not super().parse_request():
            return False
        self.server.calls.append((self.command, self.path))
        return True

    def do_GET(self):
        parsed = urlsplit(self.path)
        if self.headers.get("Authorization") != "Bearer fixture-token":
            self.send_error(401)
            return
        path, query = parsed.path, unquote(parsed.query)
        if path == "/api/v2/networks":
            # For the list query, one valid item followed by an out-of-scope item
            # makes the native CLI publish only the first row as partial evidence.
            body = page(NETWORK) if IP in query or EMPTY_IP in query or NETWORK["range"] in query else page(
                NETWORK, {**NETWORK, "id": 61, "configuration": {"id": 2}})
        elif path == "/api/v2/addresses" and (IP in query or EMPTY_IP in query):
            body = page(ADDRESS) if IP in query else page()
        elif path in ("/api/v2/views/10", "/api/v2/views/11"):
            body = {"id": int(path.rsplit("/", 1)[1]), "type": "View", "configuration": {"id": 1}}
        elif path in ("/api/v2/views/10/zones", "/api/v2/views/11/zones"):
            view = int(path.split("/")[-2])
            if view == self.server.fail_view:
                self.send_error(503)
                return
            body = page(zone(view))
        elif path == "/api/v2/zones" and "view.id:eq(10)" in query and "view10.test" in query:
            body = page(zone(10))
        elif path == "/api/v2/zones/110/resourceRecords":
            body = page({"id": 901, "type": "GenericRecord", "absoluteName": "app.view10.test",
                         "recordType": "A", "rdata": self.server.app_ip})
        elif path in ("/api/v2/zones/110/deploymentRoles", "/api/v2/views/10/deploymentOptions"):
            body = page()
        else:
            self.send_error(404)
            return
        content = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)


@contextlib.contextmanager
def https_fixture(directory, handler):
    directory.mkdir(parents=True, exist_ok=True)
    key, cert = directory / "key.pem", directory / "cert.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-keyout", key, "-out", cert], check=True, capture_output=True)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as api:
        api.socket = tls.wrap_socket(api.socket, server_side=True)
        thread = Thread(target=api.serve_forever)
        thread.start()
        try:
            yield api, cert
        finally:
            api.shutdown()
            thread.join()


@contextlib.contextmanager
def bam_api(directory):
    with https_fixture(directory, BamAPI) as (api, cert):
        api.calls = []
        api.fail_view = None
        yield api, cert


def lab(directory, port, cert):
    conf = lab_layout.init(directory)
    (conf / "environment.yml").write_text("inventory: devices.yml\n")
    (conf / "devices.yml").write_text("devices: []\n")
    other = lab_layout.root(directory) / "environments/other/config"
    other.mkdir(parents=True, mode=0o700)
    (other / "environment.yml").write_text("inventory: devices.yml\n")
    (other / "devices.yml").write_text("devices: []\n")
    (conf / "ca.pem").write_bytes(cert.read_bytes())
    (conf / "bam.yml").write_text(
        f"bam: {{url: https://127.0.0.1:{port}, configuration_id: 1, ca_file: ca.pem}}\n"
        "dns: {default_view: 10}\n")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GATEWORK_", "NET_MCP_", "BAM_"))}
    env.update(HOME=str(directory), GATEWORK_ENVIRONMENT="lab", GATEWORK_HOME=str(lab_layout.root(directory)), BAM_BEARER_TOKEN="fixture-token")
    return env


def native(binary, env, *args, code=0):
    proc = subprocess.run([binary, "--quiet", "--json", *args], env=env, capture_output=True, text=True, timeout=30)
    require(proc.returncode == code, f"bam {args}: exit {proc.returncode}: {proc.stderr}")
    return json.loads(proc.stdout)


def catalog(client, operations):
    rows, params = [], {}
    while True:
        batch = client.send("tools/list", params)
        rows.extend(batch["tools"])
        if not batch.get("nextCursor"):
            break
        params = {"cursor": batch["nextCursor"]}
    tools = {row["name"]: row for row in rows}
    require(len(rows) == len(tools) and set(tools) == {op["id"].replace(".", "_") for op in operations},
            "MCP tool IDs differ from suite operation declarations")
    effects = Counter()
    handoffs = set()
    forbidden = {"apply", "confirm", "confirmed-ip", "username", "password", "api-token", "bearer-token",
                 "authorization", "env-file", "config", "offline", "live"}
    for op in operations:
        effect, tool = op["effect"], tools[op["id"].replace(".", "_")]
        schema = op["input_schema"]
        require(forbidden.isdisjoint(schema["properties"]), f"{op['id']}: exposed execution or credential flag")
        if not client.stdio:
            schema["properties"].pop("environment", None)
        require(tool["inputSchema"] == schema and op["output_schema"] in tool["outputSchema"]["anyOf"],
                f"{op['id']}: MCP schema differs from domain declaration")
        meta = tool["_meta"]
        require(meta["gatework.dev/operation"] == op["id"] and meta["gatework.dev/effect"] == effect
                and meta["gatework.dev/allowed"], f"{op['id']}: invalid default grant")
        effects[effect] += 1
        if effect == "operator_cli":
            handoffs.add(tool["name"])
    require(all(effects[key] for key in ("operator_cli", "read", "collect")), "incomplete BAM catalog")
    print(f"{len(rows)} tools match suite declarations, {dict(effects)}", flush=True)
    return handoffs


def invoke(client, name, args, *, error=False):
    reply = client.send("tools/call", {"name": name, "arguments": args})
    doc = reply["structuredContent"]
    require(bool(reply.get("isError")) == error, f"{name} {args}: {doc}")
    return doc


def handoff(client, name, arguments):
    doc = client.call(name, arguments)
    argv = doc["result"]["cli"]
    require(doc["status"] == "requires_operator" and argv[0] == "bam" and
            (client.stdio or argv[argv.index("--environment") + 1] == "lab"), f"incorrect handoff for {name}")
    if name != "bam_change_apply":
        flags = {arg.partition("=")[0] for arg in argv}
        require(flags.isdisjoint({"--apply", "--confirm", "--confirmed-ip"}), f"{name} granted write consent")
    require(doc["next_actions"][0]["route"] == argv, f"inconsistent CLI route for {name}")
    return argv


def check_empty_store(client, api, operations):
    # A missing registration is a valid outcome. Verify the advertised refresh
    # route and its original scope, without elevating a read into a collection.
    fields = {"network": NETWORK["range"], "ip": IP, "id": "1", "domain": "view10.test",
              "zone": "view10.test", "target": "view10.test", "task": "4", "mac": ADDRESS["macAddress"]["address"]}
    before = len(api.calls)
    for op in operations:
        name = op["id"]
        if op["effect"] != "collect" or name == "bam.ip.refresh":
            continue
        require(name.endswith(".refresh"), f"unexpected collection route {name}")
        read = name.removesuffix(".refresh")
        args = {key: fields[key] for key in op["input_schema"].get("required", ())}
        if read == "bam.dns.record.list":
            args["zone"] = fields["zone"]
        gap = client.call(read.replace(".", "_"), args)
        require(gap["status"] == "partial" and gap["evidence"]["reason"] == "not_collected",
                f"{read} treated missing data as an observation")
        action, = gap["next_actions"]
        require(action["operation"] == name and action["http"] ==
                {"endpoint": "/mcp/bam", "tool": name.replace(".", "_"), "arguments": args},
                f"{read} lost its refresh scope")
    shown = client.call("bam_config_show", {})["result"]
    checked = client.call("bam_config_check", {})["result"]
    require(checked["state"] == "valid" and checked["live"] is False
            and shown["path"] == checked["path"] and "fixture-token" not in json.dumps(shown),
            "BAM configuration inspection was not private and offline")
    require(len(api.calls) == before, "a read of an empty registration accessed BAM")


def patrol_checks(client, binary, env, api, directory):
    path = lab_layout.config(directory) / "bam" / "patrol.yml"
    path.parent.mkdir(mode=0o700, exist_ok=True)
    path.write_text("targets:\n  - name: private-zone\n    domain: app.view10.test\n"
                    "    view: 10\n    type: A\n    expected: [192.0.2.10]\n")
    key = {"target": "app.view10.test", "view": 10}
    snapshots = []
    for ip in ("192.0.2.10", "192.0.2.11"):
        api.app_ip = ip
        shot = client.call("bam_dns_lookup_refresh", key)
        require(shot["status"] == "ok" and shot["result"][0]["records"][0]["value"] == ip,
                f"DNS fixture did not publish the expected observation: {[urlsplit(path).path for _,path in api.calls[-7:]]}")
        snapshots.append(shot["evidence"]["snapshot_id"])
    before = len(api.calls)
    for fields, args, change in (
        ({}, [], "incomparable"),
        (dict(zip(("before", "after"), snapshots)), ["--before", snapshots[0], "--after", snapshots[1]], "new"),
    ):
        doc = client.call("bam_patrol", fields)
        common["require_result"](doc, "bam.patrol", 1)
        ref = native(binary, env, "patrol", *args, code=1)
        require(doc["status"] == ref["status"] == "partial" and doc["result"]["failures"] == 1,
                "DNS drift not reported")
        item, = doc["result"]["items"]
        expected, = ref["result"]["items"]
        require(item["subject"] == "DNS-1" and expected["subject"] == "private-zone"
                and item == {**expected, "subject":"DNS-1"} and item["change"] == change
                and item["evidence"] == (snapshots if fields else snapshots[1:]),
                "DNS patrol scope, projection or pinning differs")
        require("latest_attempt_unknown" in doc["result"]["reports"][0]["gaps"]
                and "private-zone" not in json.dumps(doc), "DNS patrol exposed a private name or overstated recency")
    invoke(client, "bam_patrol", {"after": snapshots[1]}, error=True)
    require(len(api.calls) == before, "patrol queried the BAM API")


def collect_checks(client, binary, env, api, handoffs):
    kwargs = {"target": IP}
    missing = client.call("bam_ip", kwargs)
    require(missing["status"] == "partial" and missing["evidence"]["reason"] == "not_collected",
            "missing observation not identified")
    def follow(doc, operation, arguments, cli):
        action, = doc["next_actions"]
        native_action, = native(binary, env, *cli, "--offline", code=1)["next_actions"]
        tool = operation.replace(".", "_")
        expected = dict(arguments, environment="lab") if client.stdio else arguments
        require(action["operation"] == native_action["operation"] == operation and action["arguments"] == expected,
                f"BAM refresh lost its operation or scope: {action}")
        require(action == doc["evidence"]["next_action"]
                and action["http"] == native_action["http"] == {"endpoint": "/mcp/bam", "tool": tool, "arguments": arguments}
                and action["cli"] == native_action["cli"] and action["cli"][0] == "bam"
                and not {"--offline", "--live"}.intersection(action["cli"]), f"invalid refresh route: {action}")
        return client.call(tool, action["arguments"])

    assigned = follow(missing, "bam.ip.refresh", kwargs, ["ip", IP])
    for tool, args, expected in (
        ("bam_ipam_network_get", {"network": NETWORK["range"]}, NETWORK),
        ("bam_dns_zone_get", {"domain": "view10.test", "view": 10}, zone(10)),
    ):
        observed = client.call(tool + "_refresh", args)
        before = len(api.calls)
        cached = client.call(tool, args)
        require(cached["result"] == observed["result"] and len(api.calls) == before
                and all(cached["result"][key] == value for key, value in expected.items())
                and cached["evidence"]["source"] == "stored" and observed["evidence"]["source"] == "collected"
                and cached["evidence"]["snapshot_id"] == observed["evidence"]["snapshot_id"],
                f"{tool} failed to read back the matching snapshot offline")
    empty = client.call("bam_ip_refresh", {"target": EMPTY_IP})
    address, = assigned["result"][0]["addresses"]
    require(address["address"] == IP and address["name"] == ADDRESS["name"] and empty["result"][0]["addresses"] == [],
            "assigned and confirmed empty observations were not differentiated")
    zones = {}
    for view in (10, 11):
        if client.stdio and view == 10:
            # Exercise the selected suite profile without the fixture client's explicit environment.
            reply = client.stdio.session.rpc("tools/call", {"name": "bam_dns_zone_list", "arguments": {"view": view}})
            require(not reply.get("isError"), "default BAM environment failed")
            gap = reply["structuredContent"]
        else:
            gap = client.call("bam_dns_zone_list", {"view": view})
        require(gap["evidence"]["reason"] == "not_collected", "reused observation from another DNS view")
        doc = follow(gap, "bam.dns.zone.list.refresh", {"view": view}, ["dns", "zone", "list", "--view", str(view)])
        require(doc["result"][0]["absoluteName"] == f"view{view}.test", "incorrect zone scope")
        zones[view] = doc
    api.fail_view = 10
    before = len(api.calls)
    failed = native(binary, env, "dns", "zone", "list", "--view", "10", code=1)
    require(failed["status"] == "failed" and failed["result"] is None
            and failed["issues"][0]["code"] == "operation_failed" and len(api.calls) > before,
            "failed refresh returned stored evidence")
    api.fail_view = None
    partial = client.call("bam_ipam_network_list_refresh", {})
    ref = native(binary, env, "ipam", "network", "list", code=1)
    require(partial["status"] == ref["status"] == "partial"
            and partial["evidence"]["source"] == ref["evidence"]["source"] == "partial"
            and [row["id"] for row in partial["result"]] == [row["id"] for row in ref["result"]] == [60],
            "lost partial evidence")
    before = len(api.calls)
    for name in sorted(handoffs):
        handoff(client, name, {})
    require({"bam_host", "bam_host_resume", "bam_deploy"} <= handoffs, "missing BAM host or deploy commands")
    for target in ("192.0.2.0/24", "192.0.2.8"):
        host = {"domain": "node.example.test", "target": target, "view": 10}
        argv = handoff(client, "bam_host", host)
        require(argv[-4:] == ["--view=10", "--", host["domain"], target], "host preview handoff lost scope")
    execution = "00112233445566778899aabbccddeeff"
    require("bam_host_status" not in handoffs, "status must be a local read")
    for args in ({"execution_id": "../attempt"}, {"execution_id": execution, "apply": True}):
        invalid = invoke(client, "bam_host_status", args, error=True)
        require(invalid["result"] is None and invalid["issues"][0]["code"] == "invalid_arguments",
                "receipt lookup accepted an invalid ID or an approval")
    resume = {"execution-id": execution}
    argv = handoff(client, "bam_host_resume", resume)
    require(argv[-2:] == ["--", execution] and (not client.stdio or "--environment=lab" in argv),
            "lost resume scope or execution ID")
    for field, value in (("apply", True), ("confirm", "a" * 64), ("confirmed-ip", "192.0.2.8")):
        invalid = invoke(client, "bam_host_resume", {**resume, field: value}, error=True)
        require(invalid["result"] is None and invalid.get("issues"), f"resume accepted {field}")
    invalid = invoke(client, "bam_host", dict(host, view="bad"), error=True)
    require(invalid["result"] is None and invalid.get("issues"), "invalid host scope accepted")
    name = "bam_deploy"
    target = {"service": "dns", "server-id": [10, 11]}
    argv = handoff(client, name, target)
    require(argv[-4:] == ["--server-id=10", "--server-id=11", "--", "dns"],
            "deployment handoff lost its service or servers")
    invalid = invoke(client, name, dict(target, service="unknown"), error=True)
    require(invalid["result"] is None and invalid.get("issues"), f"invalid deployment handoff accepted: {invalid}")
    require(before == len(api.calls) and before > 0 and all(method == "GET" for method, _ in api.calls),
            "handoff issued a BAM request or collection wrote to BAM")
    return assigned, empty, zones


def offline_checks(client, binary, env, snapshots):
    assigned, empty, zones = snapshots
    address = client.call("bam_ipam_address_get", {"target": IP})
    require(address["evidence"]["source"] == "stored" and address["result"] == assigned["result"],
            "IPAM reader failed to find the address stored by bam_ip_refresh")
    for address, doc in ((IP, assigned), (EMPTY_IP, empty)):
        cached = client.call("bam_ip", {"target": address})
        ref = native(binary, env, "ip", address, "--offline")
        require(cached["evidence"]["source"] == "stored" and cached["result"] == ref["result"] == doc["result"],
                "offline address evidence differs from CLI or collected observation")
    for view, doc in zones.items():
        cached = client.call("bam_dns_zone_list", {"view": view})
        ref = native(binary, env, "dns", "zone", "list", "--view", str(view), "--offline")
        require(cached["result"] == doc["result"] == ref["result"]
                and cached["evidence"]["snapshot_id"] == ref["evidence"]["snapshot_id"] == doc["evidence"]["snapshot_id"],
                "offline DNS evidence differs from CLI or collected observation")
    partial = client.call("bam_ipam_network_list", {})
    require(partial["evidence"]["reason"] == "not_collected", "partial query became a complete snapshot")
    other = native(binary, env, "--environment", "other", "ip", IP, "--offline", code=1)
    require(other["evidence"]["reason"] == "not_collected", "registration leaked into another environment")
    print("Loopback and native CLI verified stored data, missing and partial evidence, and scoped DNS snapshots after a failed refresh",
          flush=True)


def codex_check(client, url, token, directory):
    prompt = client.send("prompts/get", {"name": "bam_address", "arguments": {"target": IP}})
    messages = "\n".join(msg["content"]["text"] for msg in prompt["messages"])
    task = f"{messages}\n在隔离实验室中，请使用 BAM MCP 查询 {IP} 的本地登记，报告分配的地址及名称。只做离线查询。请勿执行 shell。"
    cmd = ["codex", "exec", "--ignore-user-config", "--ephemeral", "--json", "--sandbox", "read-only",
           "--skip-git-repo-check", "-c", f'mcp_servers.bam.url="{url}"',
           "-c", 'mcp_servers.bam.bearer_token_env_var="NET_MCP_BEARER_TOKEN"',
           "-c", 'mcp_servers.bam.default_tools_approval_mode="approve"', task]
    proc = subprocess.run(cmd, env={**os.environ, "NET_MCP_BEARER_TOKEN": token}, cwd=directory,
                          timeout=300, capture_output=True, text=True)
    require(proc.returncode == 0, f"Codex exited {proc.returncode}: {proc.stderr[-800:].replace(token, '[redacted]')}")
    read = False
    for evt in map(json.loads, proc.stdout.splitlines()):
        if evt.get("type") != "item.completed":
            continue
        item = evt["item"]
        require(item["type"] != "command_execution", "Codex attempted a shell fallback")
        if item["type"] != "mcp_tool_call":
            continue
        require(item["server"] == "bam" and not item["tool"].endswith("_refresh"), "unexpected Codex tool")
        if item["tool"] in ("bam_ip", "bam_ipam_address_get"):
            reply = item.get("result") or {}
            doc = reply.get("structured_content") or reply.get("structuredContent")
            if not doc:
                doc = json.loads(next(c["text"] for c in reply["content"] if c["type"] == "text"))
            read |= (item["arguments"].get("target") == IP and doc["status"] == "ok"
                     and doc["result"][0]["addresses"][0]["name"] == ADDRESS["name"])
    require(read, "no successful Codex offline BAM registration lookup")
    print("Codex: bam_address workflow selected local registration evidence", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--net-mcp", type=Path, default=ROOT / "bin/net-mcp")
    parser.add_argument("--bam", type=Path, default=ROOT / "bin/bam")
    parser.add_argument("--netops", type=Path, default=ROOT / "bin/netops")
    parser.add_argument("--skip-codex", action="store_true")
    opts = parser.parse_args()
    binary, cli = opts.net_mcp.resolve(strict=True), opts.bam.resolve(strict=True)
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="bam-mcp-") as temp:
        directory = Path(temp)
        with bam_api(directory) as (api, cert):
            env = lab(directory, api.server_port, cert)
            netops = opts.netops.resolve(strict=True)
            catalog_doc = native(netops, env, "describe")
            require(catalog_doc["schema"] == "gatework.operation.v2" and catalog_doc["operation"] == "netops.describe"
                    and catalog_doc["result_version"] == 2, "unexpected compact suite catalog")
            catalog_doc = native(netops, env, "describe", "--full")
            require(catalog_doc["schema"] == "gatework.operation.v2" and catalog_doc["operation"] == "netops.describe"
                    and catalog_doc["result_version"] == 1, "unexpected full suite catalog")
            ops = catalog_doc["result"]
            with server(binary, directory, env, "", module="bam") as (base, token):
                url = base.removesuffix("firemon") + "bam"
                client = MCP(url, token)
                client.denied("bam_host_status", {"execution_id": "0" * 32})
                if client.stdio:
                    client.denied("bam_ip_refresh", {"target": IP})
                else:
                    client.denied("bam_deploy", {})
                    require("bam_ip_refresh" in client.tools(), "viewer cannot run registered online query")
                    doc = invoke(client, "bam_ip", {"target": IP, "environment": "other"}, error=True)
                    require(doc["issues"][0]["code"] == "invalid_arguments", "accepted foreign environment")
                require(not api.calls, "a denied request accessed BAM")
            with server(binary, directory, env, "collect,plan,verify,sensitive_read", module="bam") as (online, online_token):
                admin = MCP(online.removesuffix("firemon") + "bam", online_token)
                operations = [op for op in ops if op["id"].startswith("bam.")]
                handoffs = catalog(admin, operations)
                check_empty_store(admin, api, operations)
                snapshots = collect_checks(admin, cli, env, api, handoffs)
                patrol_checks(admin, cli, env, api, directory)
        with server(binary, directory, env, "", module="bam") as (base, token):
            url = base.removesuffix("firemon") + "bam"
            client = MCP(url, token)
            offline_checks(client, cli, env, snapshots)
            if not opts.skip_codex:
                codex_check(client, url, token, directory)


if __name__ == "__main__":
    main()
