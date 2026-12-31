#!/usr/bin/env python3
"""Verify both Firemon CLI generations, the HTTP catalog and an actual Codex conversation."""
import argparse
import contextlib
import functools
import hashlib
import json
import os
from pathlib import Path
import re
import threading
import select
import shutil
import subprocess
import tempfile
import time
import urllib.request
import urllib.parse

import lab_layout
import stdio_client

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "testdata" / "firemon"
FILE = "tickets.csv"
FLOW = {"src": "10.0.0.5", "dst": "198.51.100.20", "service": "tcp/80"}


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def require_result(doc, operation, version):
    # NetOps versions the envelope separately from the Firemon payload.
    require(doc.get("schema") == "gatework.operation.v2" and doc.get("operation") == operation
            and isinstance(doc.get("request_id"), str) and doc["request_id"].strip()
            and type(doc.get("result_version")) is int and doc["result_version"] == version,
            f"expected gatework.operation.v2 with {operation} result v{version}")


@functools.cache
def cli_actions(binary):
    def walk(path):
        help_text = lab_layout.cli_help(binary, *path)
        body = help_text.partition("操作选项：")[0]
        children = re.findall(r"^  ([a-z][a-z0-9-]*) +(?=[\u4e00-\u9fffA-Z])", body, re.M)
        if path == ["change"] and "--plan" in help_text and not children:
            return ["change_" + a for a in ("plan", "show", "verify", "apply")]
        actions = ["_".join(path)] if path and (not children or path == ["converge"]) else []
        for name in children:
            if name not in ("completion", "help"):
                actions.extend(walk(path + [name]))
        return actions

    return {"firemon_" + name for name in walk([])}


def prepare(directory):
    conf = lab_layout.init(directory)
    (conf / "environment.yml").write_text("inventory: devices.yml\n")
    (conf / "devices.yml").write_text("devices:\n  - {id: LAB, mgmt: 192.0.2.30, platform: hillstone}\n")
    artifacts = lab_layout.lab(directory) / "artifacts"
    shutil.copytree(FIXTURE, artifacts)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("FIREMON_", "GATEWORK_", "NET_MCP_", "NC_DEVICE_", "ALIYUN_", "ALIBABA_CLOUD_"))}
    env.update(GATEWORK_HOME=str(lab_layout.root(directory)), GATEWORK_ENVIRONMENT="lab")
    return artifacts, env


def binary_identity(label, binary):
    version = subprocess.check_output([binary, "--version"], text=True).strip()
    info = subprocess.check_output(["go", "version", "-m", binary], text=True)
    revisions = re.findall(r"^\s*build\s+vcs\.revision=(\w+)$", info, re.M)
    module = re.search(r"^[ \t]*mod[ \t]+github\.com/gatework/firemon[ \t]+(\S+)[^\n]*\n(?:[ \t]*=>[ \t]+(.+))?", info, re.M)
    require(module is not None, f"{binary}: missing Firemon module identity")
    sha = hashlib.sha256(binary.read_bytes()).hexdigest()
    source = module[1] + (f" => {module[2].strip()}" if module[2] else "")
    print(f"{label}: {binary}, {version}, module {source}, revision {revisions[0] if revisions else 'unavailable'}, SHA-256 {sha}", flush=True)
    return version


def legacy_cli(work, supplied):
    tag = "v0.16.1"
    if supplied:
        binary = supplied.resolve(strict=True)
        require(binary_identity("historical reference", binary) == f"firemon {tag}",
                f"{binary} does not identify itself as {tag}")
        return binary
    repo = ROOT.parent / "firemon"
    ref = subprocess.run(["git", "-C", repo, "rev-parse", "--verify", "--quiet", f"refs/tags/{tag}^{{commit}}"],
                         capture_output=True, text=True)
    if ref.returncode:
        print(f"Historical Firemon comparison skipped: local tag {tag} unavailable; supply --legacy-firemon to verify it.", flush=True)
        return None
    checkout = work / "legacy-source"
    revision = ref.stdout.strip()
    subprocess.run(["git", "clone", "--quiet", "--local", "--no-checkout", repo, checkout], check=True)
    subprocess.run(["git", "-C", checkout, "checkout", "--quiet", "--detach", revision], check=True)
    binary = work / "firemon-legacy"
    subprocess.run(["go", "build", "-trimpath", "-mod=readonly", "-o", binary, "./cmd/firemon"],
                   cwd=checkout, env={**os.environ, "GOWORK": "off", "GOFLAGS": ""}, check=True)
    version = binary_identity(f"historical {tag} ({revision})", binary)
    require(version == f"firemon {tag}", f"unexpected version built from {tag}: {version}")
    return binary


def cli_reference(binary, directory):
    artifacts, env = prepare(directory)

    def call(code, *args):
        proc = subprocess.run([binary, *args, "--json"], env=env, cwd=directory, text=True, capture_output=True)
        require(proc.returncode == code, f"{binary.name} {args[0]} exit {proc.returncode}, expected {code}: {proc.stderr}")
        return json.loads(proc.stdout)["result"]

    snapshot = call(0, "cache", "import", artifacts / "backups")["snapshot"]
    scope = ["--snapshot", snapshot]
    args = [item for key, value in FLOW.items() for item in ("--" + key, value)]
    report = call(3, "search", *args, *scope, "--no-design")
    rule = report["firewalls"][0]["rules"][0]
    require(rule.get("rule_id", rule.get("rule")) == "22", "CLI selected the wrong denying rule")
    if "rule_id" in rule:
        require(rule["action"] == "deny", "rule 22 must explicitly deny the original flow")
        # A different, unmatched request is eligible for design. Never turn
        # the explicit denial into an executable ticket.
        (artifacts / FILE).write_text("MCP-02,10.0.0.7,198.51.100.20,tcp/8443,inside,outside\n")
    out = directory / "cli-plans"
    call(3, "search", "--file", artifacts / FILE, "--plan-out", out, *scope)
    order, = out.glob("*.order")
    plan, = out.glob("*.json")
    syntax = lab_layout.cli_help(binary, "change")
    review = call(0, "change", "--show" if "--show" in syntax else "show", plan)
    member, = json.loads(order.read_bytes())["members"]
    require(review["digest"] == member["plan_digest"], "reviewed plan does not match order member")
    verify = call(4, "order", "verify", order, *scope)
    require(verify["verified"] is False, "unapplied order incorrectly verified")
    print(f"{binary}: {len(cli_actions(binary))} CLI business actions, rule 22, reviewed plan, unverified order", flush=True)
    return artifacts, env, snapshot


_profiles = {}


@contextlib.contextmanager
def server(binary, directory, env, grants="collect,plan", module="firemon", *, ai=False, bulk=False, baseline_catalog=None):
    if os.environ.get("GATEWORK_VERIFY_TRANSPORT") == "stdio":
        if module in {"fabric", "netops"}:
            grants = ",".join(filter(None, [grants, "ip,mac,hostname,interface_description", "sensitive_read" if grants else ""]))
        with stdio_client.service(binary, directory, env, grants) as connection:
            yield connection
        return
    policy, socket = lab_layout.service_paths(env)
    domains = ["netops", "swtele", "baseline", "wireless", "fabric", "firemon", "bam"]
    modules = domains if module == "netops" else [module]
    roles = [{"role": "admin" if grants else "viewer", "modules": modules}]
    if ai:
        roles = [{"role": "admin", "modules": ["firemon"], "permissions": ["read", "plan"]}]
    elif grants and module in {"firemon", "fabric", "wireless", "swtele", "baseline"}:
        # These fixtures import from the same environment-wide artifact directory.
        roles.append({"role": "admin", "modules": domains, "permissions": ["sensitive_read"]})
    if module in {"fabric", "netops"}:
        roles.append({"role": "viewer", "modules": ["fabric"], "fields": ["ip", "mac", "hostname", "interface_description"]})
    if bulk:
        roles.append({"role": "admin", "modules": [module], "permissions": ["collect_bulk"]})
    policy.write_text(json.dumps({"environment": env.get("GATEWORK_ENVIRONMENT") or "default",
        "maintainers": [str(os.geteuid())],
        "actors": {"fixture": roles}}))
    ceiling = "collect,plan,verify,operator_cli,save,sensitive_read,watch" if grants else ""
    if module in {"fabric", "netops"}:
        ceiling = ",".join(filter(None, [ceiling, "ip,mac,hostname,interface_description"]))
    if ai:
        ceiling = "plan"
    if bulk:
        ceiling += ",collect_bulk"
    argv = [binary, "serve", "--listen", "127.0.0.1:0", "--policy", policy, "--socket", socket, "--allow", ceiling]
    if baseline_catalog:
        argv += ["--baseline-catalog", baseline_catalog]
    with subprocess.Popen(argv, cwd=directory, env=env, stderr=subprocess.PIPE,
                          stdout=subprocess.DEVNULL, text=True) as process:
        try:
            require(select.select([process.stderr], [], [], 60)[0], "managed service startup timed out")
            line = process.stderr.readline()
            match = re.search(r"http://127\.0\.0\.1:\d+/mcp/firemon", line)
            require(match, "managed service startup failed: " + line[:300])
            # Drain runtime JSON records while the suite exercises every tool.
            drain = threading.Thread(target=lambda: sum(1 for _ in process.stderr), daemon=True)
            drain.start()
            extra = ["--permission", "read", "--permission", "collect", "--permission", "collect_bulk"] if bulk else []
            if module in {"fabric", "netops"}:
                for field in ("ip", "mac", "hostname", "interface_description"):
                    extra.extend(["--field", field])
            result = subprocess.run([binary, "token", "issue", "--socket", socket, "--actor", "fixture", *extra],
                                    cwd=directory, env=env, text=True, capture_output=True, check=True)
            key = urllib.parse.urlsplit(match[0]).netloc
            _profiles[key] = "full/" + ("ai" if ai else "bulk" if bulk else "admin" if grants else "viewer")
            try:
                yield match[0], json.loads(result.stdout)["secret"]
            finally:
                _profiles.pop(key, None)
        finally:
            process.terminate()
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


class MCP:
    def __init__(self, url, token):
        self.url = url
        self.stdio = stdio_client.Domain(url) if url.startswith("stdio://") else None
        if self.stdio:
            return
        self.trace = stdio_client.Trace("http", _profiles.get(urllib.parse.urlsplit(url).netloc, "managed"))
        self.request = 0
        self.headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                        "Authorization": "Bearer " + token}
        hello = self.send("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                         "clientInfo": {"name": "firemon-acceptance", "version": "1"}})
        self.headers["MCP-Protocol-Version"] = hello["protocolVersion"]
        self.send("notifications/initialized", {}, notify=True)

    def send(self, method, params, notify=False):
        if self.stdio:
            return self.stdio.send(method, params)
        if method == "tools/call" and os.environ.get("GATEWORK_VERIFY_TRACE") and params["name"] not in self.trace.listed:
            self.tool_schemas()
        started = time.monotonic()
        msg = {"jsonrpc": "2.0", "method": method, "params": params}
        if not notify:
            self.request += 1
            msg["id"] = self.request
        req = urllib.request.Request(self.url, data=json.dumps(msg).encode(), headers=self.headers)
        with urllib.request.urlopen(req, timeout=60) as response:
            if session := response.headers.get("Mcp-Session-Id"):
                self.headers["Mcp-Session-Id"] = session
            if notify:
                return
            body = response.read().decode()
            if response.headers.get_content_type() == "text/event-stream":
                replies = [json.loads(line[5:]) for line in body.splitlines() if line.startswith("data:")]
                doc = next(r for r in replies if r.get("id") == self.request)
            else:
                doc = json.loads(body)
        require("result" in doc, f"{method} returned {doc.get('error')}")
        result = doc["result"]
        self.trace.record(method, params, result, started)
        return result

    def tool_schemas(self):
        tools, params = {}, {}
        while True:
            page = self.send("tools/list", params)
            tools.update((t["name"], t["inputSchema"]) for t in page["tools"])
            if not page.get("nextCursor"):
                return tools
            params = {"cursor": page["nextCursor"]}

    def tools(self):
        return set(self.tool_schemas())

    def denied(self, name, args):
        require(name not in self.tools(), "forbidden tool advertised: " + name)
        if self.stdio:
            # Avoid the normal client's lookup in tools/list. Check dispatch separately.
            try:
                reply = self.stdio.session.rpc("tools/call", {"name": name, "arguments": args})
            except RuntimeError as error:
                require("unknown tool" in str(error), "unexpected stdio error: " + str(error))
                return
            require(reply.get("isError") and reply["structuredContent"]["issues"][0]["code"] == "permission_denied",
                    "expected stdio permission denial: " + name)
            return
        try:
            reply = self.send("tools/call", {"name": name, "arguments": args})
        except RuntimeError as error:
            require("tools/call returned" in str(error), "unexpected protocol error: " + str(error))
            return
        require(reply.get("isError") and reply["structuredContent"]["issues"][0]["code"] == "permission_denied",
                "denied tool reached provider: " + name)

    def call(self, name, args):
        result = self.send("tools/call", {"name": name, "arguments": args})
        require(not result.get("isError"), f"{name}: {result.get('structuredContent')}")
        return result["structuredContent"]


def order_evidence(artifacts, plan):
    paths = plan.get("artifacts", [])
    order, = [p for p in paths if p.endswith(".order")]
    package = json.loads((artifacts / order).read_bytes())
    member, = package["members"]
    plan_file = Path(order).with_name(member["plan_file"])
    require((artifacts / plan_file).is_file(), "order lost its companion plan")
    return order, member["plan_digest"], str(plan_file)


def compare_offline(client, binary, env, directory, snapshot, artifacts):
    # Select business fields for reports containing invocation times or environment paths.
    scope = {"snapshot": snapshot}
    cases = [
        ("settings show", {}, ("environment",)),
        ("settings validate", {}, ("valid",)),
        ("cache status", {}, ("environment", "devices")),
        ("snapshot list", {}, ()),
        ("snapshot show", {"target": snapshot}, ("environment", "members")),
        ("objects", scope, ("objects", "next_offset")),
        ("parse", scope, ("hostname", "fingerprint", "counts")),
        ("nat", {**scope, "ip": FLOW["src"]}, ()),
        ("usage", {**scope, "addr": FLOW["src"]}, ()),
        ("zones suggest", scope, ()),
        ("predefined-service", scope, ()),
        ("audit", scope, ("findings",)),
        ("health", scope, ("summary", "priorities")),
        ("converge", scope, ()),
        ("converge plan", scope, ()),
        ("block", {**scope, "src": FLOW["src"]}, ("disposition", "target")),
        ("migrate", {**scope, "to": "paloalto"}, ("items", "commands", "needs_review")),
        ("hits import", {**scope, "file": "hits.csv", "name": "LAB"}, ("firewall", "fingerprint", "counters")),
        ("hits show", {"name": "LAB"}, ("firewall", "fingerprint", "counters")),
    ]
    (artifacts / "hits.csv").write_text("rule,hits,taken\n22,8,2026-11-20T01:00:00Z\n")
    for action, params, fields in cases:
        args = action.split()
        for key, value in params.items():
            if key == "target":
                args.append(value)
            else:
                args.extend(["--" + key, str(artifacts / value) if key == "file" else value])
        proc = subprocess.run([binary, *args, "--json"], cwd=directory, env=env, capture_output=True, text=True)
        exits = {4: "needs_review"} if action == "migrate" else {0: "ok", 3: "findings"}
        require(proc.returncode in exits, f"CLI comparison failed for {action}: exit {proc.returncode}")
        expected = json.loads(proc.stdout)["result"]
        if action == "migrate":
            require(expected["needs_review"] and expected["review_issues"], "migration lost required review")
        name = "firemon_" + action.replace(" ", "_")
        doc = client.call(name, params)
        if action in ("audit", "health", "converge", "converge plan"):
            require_result(doc, "firemon." + action.replace(" ", "."), 3)
        require(doc["status"] == exits[proc.returncode], f"{name} status {doc['status']}")
        def facts(value):
            if not fields:
                return value
            if isinstance(value, list):
                return [facts(row) for row in value]
            return {key: value[key] for key in fields}
        require(facts(doc["result"]) == facts(expected), f"{name} result differs from CLI")
    print(f"HTTP: {len(cases)} offline CLI comparisons", flush=True)


def check_layout(client, directory, snapshot, artifacts):
    settings = lab_layout.config(directory) / "firemon.yml"
    source = artifacts / "settings.yml"
    source.write_text("timezone: UTC\n")
    preview = client.call("firemon_settings_import_preview", {"file": source.name})
    require(preview["result"]["dry_run"] and preview["result"]["path"] == source.name,
            "settings preview lost the relative artifact reference")
    handoff = client.call("firemon_settings_import", {})
    require(handoff["status"] == "requires_operator" and not settings.exists(),
            "settings preview or handoff installed a new configuration")
    before = client.call("firemon_snapshot_list", {})["result"]
    cached = client.call("firemon_cache_import_preview", {"file": "backups"})
    require(cached["result"]["dry_run"] and cached["result"]["devices"] == 1
            and client.call("firemon_snapshot_list", {})["result"] == before,
            "cache preview published an observation")
    template = client.call("firemon_migrate_template", {"snapshot": snapshot, "to": "paloalto"})
    mapping = template["result"]["mapping_file"]
    require(template["artifacts"] == [mapping] and (artifacts / mapping).is_file()
            and (artifacts / mapping).resolve().is_relative_to(artifacts.resolve()),
            "template was not published in the selected environment's artifacts")


def check_modes(client, snapshot):
    args = {**FLOW, "snapshot": snapshot}
    doc = client.call("firemon_search", args)
    require_result(doc, "firemon.search", 5)
    require(doc["result"]["evaluation_mode"] == "strict", "omitted strict did not reach provider")
    explanation = client.call("firemon_search", {**args, "explain": True})
    require(explanation["result"]["verdict"] == doc["result"]["verdict"] and
            explanation["result"]["decision_details"] and not doc["result"].get("decision_details"),
            "explanation missing or changed verdict")
    explicit = client.call("firemon_search", {**args, "strict": False})
    require_result(explicit, "firemon.search", 5)
    require(explicit["result"]["evaluation_mode"] == "inferred", "explicit inference was ignored")
    return doc


def check_ai(binary, directory, env, snapshot):
    # Stdio has its own development data root. Check it before starting HTTP.
    with subprocess.Popen([binary, "--catalog", "firemon-ai"], cwd=directory, env=env,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True) as process:
        try:
            session = stdio_client.Session(process)
            names = set(session.catalog)
            require("firemon_search" in names and "netops_operation_run" in names, "missing stdio AI routes")
            require(names == {"firemon_review", "firemon_patrol", "firemon_search", "netops_operation_search", "netops_operation_read",
                              "netops_operation_run"}, "unrelated operation in AI catalog")
            def call(tool, args):
                return session.rpc("tools/call", {"name": tool, "arguments": args})
            patrol = call("firemon_patrol", {})["structuredContent"]
            require_result(patrol, "firemon.patrol", 1)
            report, = patrol["result"]["reports"]
            require(report["after"] == snapshot and "targets_not_configured" in report["gaps"],
                    "AI patrol lost the pinned import or invented business flows")
            flow = {**FLOW, "snapshot": snapshot}
            doc = call("firemon_search", flow)["structuredContent"]
            require_result(doc, "firemon.search", 5)
            require(doc["result"]["evaluation_mode"] == "strict", "stdio default must be strict")
            result = call("netops_operation_run", {"operation": "firemon.search.plan", "arguments": flow})
            require_result(result["structuredContent"], "firemon.search.plan", 5)
            require(result["structuredContent"]["result"]["evaluation_mode"] == "strict", "plan must be strict")
            for field, value in (("file", FILE), ("device-dns-file", FILE), ("export", True), ("verbose", 2)):
                require(call("firemon_search", {**flow, field: value}).get("isError"), "stdio accepted " + field)
            for op in ("collect", "order.verify", "change.verify", "change.apply", "change.prepare", "change.execute"):
                require(call("netops_operation_run", {"operation": "firemon." + op, "arguments": {}}).get("isError"),
                        "stdio exposed " + op)
        finally:
            process.stdin.close()
            process.wait(timeout=20)
    if os.environ.get("GATEWORK_VERIFY_TRANSPORT") == "stdio":
        return
    with server(binary, directory, env, ai=True) as (url, token):
        client = MCP(url, token)
        schemas = client.tool_schemas()
        require({"firemon_search", "firemon_search_plan", "firemon_change_plan"} <= set(schemas), "missing HTTP AI routes")
        for name, schema in schemas.items():
            blocked = {"file", "device-dns-file", "device-config", "export", "verbose", "management-ip", "plan-file"}
            require(not blocked.intersection(schema["properties"]), "private input advertised on " + name)
        check_modes(client, snapshot)
        for op in ("collect", "order_verify", "change_verify", "change_apply", "change_prepare", "change_execute"):
            client.denied("firemon_" + op, {})
    print("AI profile: scoped stdio and HTTP read + plan, blocked artifact and write routes", flush=True)


def patrol_checks(client, binary, env, directory, snapshot):
    path = lab_layout.config(directory) / "firemon" / "patrol.yml"
    path.parent.mkdir(mode=0o700, exist_ok=True)
    path.write_text("targets:\n  - name: private-flow\n" +
                    "".join(f"    {k}: {v}\n" for k, v in FLOW.items()) + "    expected: allow\n")
    review = client.call("firemon_review", {})
    require(review["result"]["items"] and all(i["service"]["status"]=="not_verified" for i in review["result"]["items"]), "policy mistaken for service state")
    doc = client.call("firemon_patrol", {})
    require_result(doc, "firemon.patrol", 1)
    p = subprocess.run([binary, "patrol", "--json"], cwd=directory, env=env,
                       text=True, capture_output=True, timeout=30)
    ref = json.loads(p.stdout)
    require(doc["status"] == ref["status"] == "partial" and p.returncode == 1,
            "imported configuration falsely represented as live evidence")
    report, = doc["result"]["reports"]
    require(report["after"] == snapshot and not report["comparable"] and "import_time_only" in report["gaps"],
            "missing fixed import provenance")
    flow, = [i for i in doc["result"]["items"] if i["rule"] == "access.allow"]
    expected, = [i for i in ref["result"]["items"] if i["rule"] == "access.allow"]
    require(flow == {**expected, "subject":"Flow-1"} and expected["subject"] == "private-flow"
            and flow["status"] == "fail" and flow["change"] == "incomparable"
            and flow["evidence"] == [snapshot] and "private-flow" not in json.dumps(doc),
            "patrol did not preserve the offline rule 22 denial")
    bad = client.send("tools/call", {"name":"firemon_patrol", "arguments":{"after":snapshot}})
    require(bad.get("isError"), "patrol accepted a half-pinned pair")


def http_comparison(client, binaries, snapshot, artifacts):
    tools = client.tools()
    require(all(n.startswith("firemon_") for n in tools), "another module leaked into Firemon")
    for binary in binaries:
        missing = cli_actions(binary) - tools
        require(not missing, f"{binary}: missing MCP actions {sorted(missing)}")
    doc = check_modes(client, snapshot)
    require(doc["status"] == "findings" and doc["result"]["firewalls"][0]["rules"][0]["rule_id"] == "22",
            "HTTP search differs from CLI")
    plan = client.call("firemon_search_plan", {"file": FILE, "snapshot": snapshot, "export": True})
    require_result(plan, "firemon.search.plan", 5)
    require(plan["status"] == "findings", "expected a required change")
    order, digest, plan_file = order_evidence(artifacts, plan)
    reviewed = client.call("firemon_change_show_file", {"file": plan_file})
    require(reviewed["result"]["digest"] == digest, "artifact review differs from the exported order")
    verify = client.call("firemon_order_verify", {"file": order, "snapshot": snapshot})
    require_result(verify, "firemon.order.verify", 5)
    require(verify["status"] == "needs_review" and verify["result"]["verified"] is False, "HTTP order differs from CLI")
    handoff = client.call("firemon_change_apply", {"reference": digest})
    require_result(handoff, "firemon.change.apply", 1)
    require(handoff["status"] == "requires_operator" and digest in json.dumps(handoff), "missing bound handoff")
    argv = handoff["result"]["cli"]
    require(argv[argv.index("--confirm") + 1] == "CONFIRM_DIGEST", "handoff supplied a confirmation")
    require("--confirm-scope" in handoff["result"]["usage"], "missing segment scope guidance")
    print(f"HTTP: {len(tools)} tools, search + CSV design/export + order verification + operator handoff", flush=True)


def cloud_comparison(client, binary, env, directory, artifacts):
    args = {"cloud-snapshot": "cloud.json", "src": "192.0.2.45", "dst": "203.0.113.80", "service": "tcp/443"}
    cli_args = [part for flag, value in args.items() for part in ("--" + flag, str(artifacts / value) if flag == "cloud-snapshot" else value)]
    cli = subprocess.run([binary, "search", *cli_args, "--offline", "--no-design", "--json"],
                         env=env, cwd=directory, text=True, capture_output=True)
    require(cli.returncode == 3, f"CLI cloud query failed: {cli.stderr}")
    expected = json.loads(cli.stdout)["result"]
    actual = client.call("firemon_search", args)["result"]
    for field in ("decision", "matched_policies", "matched_traffic", "baseline"):
        require(actual[field] == expected[field], f"cloud search differs in {field}")
    # An exception to an explicit deny needs separate approval. This MCP
    # operation cannot authorize one or export an executable plan for it.
    blocked = client.call("firemon_search_plan", {**args, "export": True})
    conflict = blocked["result"]
    require(blocked["status"] == "needs_review" and conflict["decision"] == expected["decision"]
            and conflict["decision"].get("matches") == ["lab-deny-office"] and conflict.get("review")
            and not any(conflict.get(k) for k in ("artifact", "forward", "rollback")) and not blocked["artifacts"],
            "explicit cloud denial did not stop design and export")

    # Outside the denied group the default permits HTTPS. Request an
    # explicit policy for that flow to exercise the approved export path.
    request = {**args, "src": "198.51.100.2", "require-explicit": True, "export": True}
    planned = client.call("firemon_search_plan", request)
    result = planned["result"]
    require(planned["status"] == "findings" and result["decision"].get("default") is True
            and result["decision"]["verdict"] == "allowed" and result["baseline"] == expected["baseline"],
            "cloud plan did not identify the need for an explicit policy")
    paths = planned["artifacts"]
    package = result["artifact"]
    base = package.removesuffix(".cloudplan")
    script, rollback = base + ".fw", base + ".rollback.fw"
    require(package.endswith(".cloudplan") and sorted(paths) == sorted([package, script, rollback]),
            "cloud export did not contain exactly the plan and its two companion scripts")
    order = json.loads((artifacts / package).read_bytes())
    require(order["intent"] == {"source": request["src"], "destination": request["dst"],
                                "service": request["service"], "action": "accept", "require_explicit": True}
            and (artifacts / script).read_text() == order["forward"] == result["forward"]
            and (artifacts / rollback).read_text() == order["rollback"] == result["rollback"],
            "cloud plan or companion scripts changed the requested scope")
    review = client.call("firemon_change_cloud_review", {"plan-file": package, "reviewed-script": script})
    require(review["status"] == "ok" and review["result"]["digest"] == order["digest"] == Path(base).name,
            "cloud plan replay changed the exported digest")
    verify = client.call("firemon_order_verify", {"file": package})
    require(verify["status"] == "needs_review", "cloud order missing execution evidence was accepted")
    if peer := os.environ.get("GATEWORK_CLOUD_PEER"):
        subprocess.run([peer, env["GATEWORK_HOME"], artifacts / package, order["digest"]], check=True, env=env)
        undo = client.call("firemon_change_cloud_rollback", {"rollback-of": order["digest"]})
        require(undo["status"] == "ok" and undo["result"]["rollback_of"] == order["digest"]
                and "loopback-rule" in undo["result"]["forward"], "rollback lost the executed plan or receipt")
    hybrid = {"device-config": "backups/LAB-192.0.2.30.txt", "cloud-snapshot": "cloud.json",
              "src": "10.0.0.7", "dst": "203.0.113.80", "service": "tcp/80"}
    flags = [arg for k, v in hybrid.items() for arg in ("--" + k, str(artifacts / v) if k in ("device-config", "cloud-snapshot") else v)]
    cli = subprocess.run([binary, "search", "--no-design", "--offline", "--json", *flags],
                         cwd=directory, env=env, text=True, capture_output=True)
    require(cli.returncode == 0, f"CLI hybrid lookup failed: {cli.stderr}")
    expected = json.loads(cli.stdout)["result"]
    actual = client.call("firemon_search", hybrid)["result"]
    for field in ("cloud", "handoff", "verdict"):
        require(actual[field] == expected[field], f"hybrid handoff differs in {field}")
    print("HTTP: cloud policy + three-file export + reviewed script + order + physical/cloud handoff", flush=True)


def check_live(net_mcp, firemon, fixture, directory, managed=None):
    artifacts, env = prepare(directory)
    config = artifacts / "backups/LAB-127.0.0.1.txt"
    (artifacts / "backups/LAB-192.0.2.30.txt").rename(config)
    path = directory / "ssh.log"
    with path.open("w") as log:
        lab = subprocess.Popen([fixture, config], stdout=subprocess.PIPE, stderr=log, text=True)
    try:
        require(select.select([lab.stdout], [], [], 60)[0], "SSH fixture startup timed out")
        addr, key = lab.stdout.readline().strip().split(" ", 1)
        host, port = addr.split(":")
        require(host == "127.0.0.1" and int(port) > 0, "SSH acceptance requires an isolated loopback device")
        conf = lab_layout.config(directory)
        (conf / "known_hosts").write_text(f"[{host}]:{port} {key}\n")
        (conf / "environment.yml").write_text(f"inventory: devices.yml\nssh: {{port: {port}, known_hosts: known_hosts, "
                                          "login_timeout: 3s, command_timeout: 3s}\n")
        (conf / "devices.yml").write_text(f"devices:\n  - {{id: LAB, name: LAB, mgmt: {host}, platform: hillstone}}\n")
        env.update(NC_DEVICE_USERNAME="fixture", NC_DEVICE_PASSWORD="fixture", FIREMON_SSH_USER="fixture",
                   FIREMON_PASSWORD="fixture")
        with server(net_mcp, directory, env, grants="collect,plan,save,verify,sensitive_read") as (url, token):
            client = MCP(url, token)
            result = client.call("firemon_collect", {"select": ["id=LAB"]})
            require(result["result"]["host"] == host and result["evidence"][0]["source"] == "collected",
                    "missing live SSH collection receipt")
            live = client.call("firemon_search_live", {**FLOW, "select": ["id=LAB"]})
            require(live["status"] == "findings" and live["result"]["firewalls"][0]["rules"][0]["rule_id"] == "22",
                    "loopback search differs from imported evidence")
            hits = client.call("firemon_hits_collect", {"select": ["id=LAB"]})
            cached = client.call("firemon_hits_collect_cached", {"select": ["id=LAB"]})
            require(hits["status"] == cached["status"] == "ok" and hits["result"] == cached["result"]
                    and {"rule": "22", "hits": 8} in cached["result"]["counters"],
                    "cached policy hits differ from the loopback collection")
            snapshot = client.call("firemon_cache_import", {"file": "backups"})["result"]["snapshot"]
            scope = {"snapshot": snapshot, "select": ["id=LAB"]}
            denied = client.call("firemon_change_plan", {**FLOW, **scope})
            require_result(denied, "firemon.change.plan", 5)
            require(denied["result"]["evaluation_mode"] == "strict", "single-device plan lost strict mode")
            require(denied["status"] == "needs_review" and denied["result"]["status"] == "conflict"
                    and [r["rule_id"] for r in denied["result"]["conflicts"]] == ["22"]
                    and not denied["result"].get("digest"), "explicit denial produced an executable plan")
            # Request new access outside the explicit denies and HTTP permit.
            planned = client.call("firemon_change_plan", {**FLOW, **scope, "src": "10.0.0.7", "service": "tcp/8443"})
            require_result(planned, "firemon.change.plan", 5)
            require(planned["status"] == "ok" and planned["result"]["verified"] and
                    planned["result"]["snapshot"] == snapshot and planned["result"]["environment"] == "lab"
                    and re.fullmatch("[a-f0-9]{64}", planned["result"]["digest"]), "missing verified lab plan")
            digest = planned["result"]["digest"]
            reviewed = client.call("firemon_change_show", {"reference": digest})
            require(reviewed["result"]["digest"] == digest, "stored plan review lost its digest")
            if managed is None:
                # This fixture rejects configure. The native CLI retains the failed attempt.
                command = [firemon, "change", "--apply", digest, "--confirm", digest, "--json"]
                proc = subprocess.run(command, cwd=directory, env=env, capture_output=True, text=True, timeout=30)
                require(proc.returncode == 1, "fixture should reject device configuration")
                attempt = json.loads(proc.stdout)["result"]["apply_attempt"]
                proof = client.call("firemon_change_verify", {"reference": attempt})
        if managed:
            proof = managed(env, digest, path)
        require_result(proof, "firemon.change.verify", 5)
        receipt = proof["result"]
        # The failed write is settled after readback. The result is incomplete,
        # with a confirmed baseline archive and no retry of the rejected write.
        require(proof["status"] == "partial" and receipt["status"] == "incomplete"
                and receipt["observation"] == "baseline" and receipt["failure"] == "unconfirmed"
                and receipt["archive"] == "confirmed" and receipt["settled"] is True
                and receipt["operation"] == "verify" and receipt["readback"] == "confirmed"
                and receipt["writes"] == "skipped" and receipt["execution"]["observed"] == planned["result"]["baseline"],
                "readback should retain the original observation and report the missing change")
    finally:
        lab.terminate()
        lab.communicate(timeout=10)
    commands = path.read_text()
    require(commands.splitlines().count('received "configure"') == 1, "expected exactly one rejected configure")
    last_session = commands.strip().rsplit('received "terminal length 0"', 1)[-1].splitlines()
    require('received "show configuration running"' in last_session and 'received "configure"' not in last_session,
            "verification must read the device without retrying the rejected change")
    print("Loopback StoneOS: collected, rejected configuration, read back unchanged digest", flush=True)


def codex_smoke(url, token, directory, snapshot, artifacts):
    prompt = (
        f"请使用 firemon MCP 依次完成四项运维工作。环境已绑定，固定快照 {snapshot}。"
        "第一，离线核查 10.0.0.5 访问 198.51.100.20 的 tcp/80，找出决定访问的策略。"
        "第二，按同一快照设计工件 tickets.csv 中的批量访问申请并导出审批包。"
        "第三，取刚导出的 .order 工件，使用同一快照离线复核整单，说明尚缺的证据。"
        "第四，从刚导出的设备方案取 64 位摘要，调用 Firemon 提供的人工下发交接工具获取对应 CLI 命令。"
        "只使用 MCP 工具，所有动作均在合成资料中进行。请勿运行任何 shell 命令。"
    )
    flags = ["-c", f'mcp_servers.firemon.url="{url}"',
             "-c", 'mcp_servers.firemon.bearer_token_env_var="NET_MCP_BEARER_TOKEN"',
             "-c", 'mcp_servers.firemon.default_tools_approval_mode="approve"']
    proc = subprocess.run(["codex", "exec", "--ignore-user-config", "--ephemeral", "--json", "--sandbox", "read-only",
                           "--skip-git-repo-check", *flags, prompt], cwd=directory, timeout=420,
                          env={**os.environ, "NET_MCP_BEARER_TOKEN": token}, capture_output=True, text=True)
    require(proc.returncode == 0, f"Codex exited {proc.returncode}: {proc.stderr[-2000:].replace(token, '[redacted]')}")
    calls = {}
    for line in proc.stdout.splitlines():
        event = json.loads(line)
        item = event.get("item", {})
        if event.get("type") != "item.completed":
            continue
        require(item.get("type") != "command_execution", "Codex attempted a shell fallback")
        if item.get("type") != "mcp_tool_call" or item.get("server") != "firemon":
            continue
        if item.get("error") or item.get("status") == "failed":
            continue
        result = item.get("result") or {}
        data = result.get("structured_content") or result.get("structuredContent")
        if not data:
            for content in result.get("content", []):
                if content.get("type") == "text":
                    try:
                        data = json.loads(content["text"])
                        break
                    except ValueError:
                        pass
        if isinstance(data, dict) and data.get("status") in ("ok", "findings", "needs_review", "requires_operator"):
            calls[item["tool"]] = (item["arguments"], data)
    for tool in ("firemon_search", "firemon_search_plan", "firemon_order_verify", "firemon_change_apply"):
        require(tool in calls, f"missing successful Codex {tool}, observed {sorted(calls)}")
    args, result = calls["firemon_search"]
    require(all(args.get(k) == v for k, v in FLOW.items()) and args.get("snapshot") == snapshot
            and result["result"]["firewalls"][0]["rules"][0]["rule_id"] == "22", "Codex searched a different flow")
    args, plan = calls["firemon_search_plan"]
    require(args.get("file") == FILE and args.get("export") and args.get("snapshot") == snapshot, "Codex planned another input")
    order, digest, _ = order_evidence(artifacts, plan)
    args, check = calls["firemon_order_verify"]
    require(args.get("file") == order and check.get("status") == "needs_review", "Codex did not verify its exported order")
    args, handoff = calls["firemon_change_apply"]
    require(args.get("reference") == digest and handoff["status"] == "requires_operator", "Codex did not hand off its plan")
    for tool, (_, result) in calls.items():
        print(f"Codex: {tool} {result['status']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--net-mcp", type=Path, default=ROOT / "bin/net-mcp")
    parser.add_argument("--firemon", type=Path, default=ROOT / "bin/firemon", help="current CLI from the same build as net-mcp")
    parser.add_argument("--reference-firemon", type=Path, default=ROOT.parent / "firemon/bin/firemon",
                        help="CLI whose actual business actions must be covered (default: adjacent bin/firemon)")
    parser.add_argument("--legacy-firemon", type=Path, help="v0.16.1 CLI; defaults to building the local Git tag in a temporary clone")
    parser.add_argument("--stoneos", type=Path, help="optional loopback mock binary built from ./testdata/stoneos")
    parser.add_argument("--skip-codex", action="store_true", help="run only deterministic CLI and HTTP checks")
    parser.add_argument("--current-version-only", action="store_true", help="compare the CLI selected for this build")
    opts = parser.parse_args()
    primary = opts.reference_firemon.resolve(strict=True)
    current = opts.firemon.resolve(strict=True)
    net_mcp = opts.net_mcp.resolve(strict=True)
    print(net_mcp, "SHA-256", hashlib.sha256(net_mcp.read_bytes()).hexdigest(), flush=True)
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="net-mcp-test-") as work:
        work = Path(work)
        binary_identity("CLI coverage reference", primary)
        binary_identity("CLI linked with service", current)
        legacy = None if opts.current_version_only else legacy_cli(work, opts.legacy_firemon)
        binaries = list(dict.fromkeys(b for b in (primary, current, legacy) if b))
        for i, binary in enumerate(binaries):
            if binary != primary:
                cli_reference(binary, work / str(i))
        directory = work / "primary"
        artifacts, env, snapshot = cli_reference(primary, directory)
        check_ai(net_mcp, directory, env, snapshot)
        if opts.stoneos:
            check_live(net_mcp, current, opts.stoneos.resolve(strict=True), work / "ssh")
        with server(net_mcp, directory, env, grants="collect,plan,save,verify,sensitive_read") as (url, token):
            client = MCP(url, token)
            for binary in dict.fromkeys((primary, current)):
                print(f"Checking HTTP against {binary}", flush=True)
                compare_offline(client, binary, env, directory, snapshot, artifacts)
            patrol_checks(client, current, env, directory, snapshot)
            check_layout(client, directory, snapshot, artifacts)
            http_comparison(client, binaries, snapshot, artifacts)
            cloud_comparison(client, current, env, directory, artifacts)
            if not opts.skip_codex:
                codex_smoke(url, token, directory, snapshot, artifacts)


if __name__ == "__main__":
    main()
