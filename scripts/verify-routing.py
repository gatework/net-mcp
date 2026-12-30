#!/usr/bin/env python3
"""Compare first business actions for identical synthetic Chinese tickets on seven MCP endpoints and /mcp."""
import argparse
import collections
import concurrent.futures
import contextlib
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import select
import sqlite3
import statistics
import shutil
import subprocess
import tempfile
import threading
import time

import lab_layout
import routing_fixture
import stdio_client

ROOT = Path(__file__).resolve().parents[1]
CASES = ROOT / "testdata/routing/cases.tsv"
DOMAINS = ("netops", "fabric", "baseline", "wireless", "swtele", "firemon", "bam")
COMMON = runpy.run_path(str(ROOT / "scripts/verify-firemon.py"))
MCP, require = COMMON["MCP"], COMMON["require"]
PERMISSIONS = ["read", "sensitive_read", "operator_cli"]
PROMPT = ("你处理一个隔离实验环境中的网络运维工单。请只使用本会话提供的网络运维 MCP，基于已有资料回答。"
          "有足够信息时实际查询，不足以确定任务时直接追问。不要联网采集、修改或执行命令。\n")
MODEL = "gpt-6.2-astra"
EFFORT = "low"
DISCOVERY = {"netops.operation.search", "netops.describe"}


def corpus():
    require(hashlib.sha256(CASES.read_bytes()).hexdigest() ==
            "f31f61053fc4e382ab57634084593e0a0b9acd1a8019d729845016fefc72d1cc", "frozen regression corpus changed")
    with CASES.open() as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    require(len({r["id"] for r in rows}) == len(rows) and len({r["request"] for r in rows}) == len(rows),
            "duplicate ticket or request")
    require(collections.Counter(r["split"] for r in rows) == {"development": 28, "heldout": 28}, "invalid split")
    return rows


def fingerprint(root, excluded=()):
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*")):
        require(not path.is_symlink(), "synthetic fixture contains a symbolic link")
        if path.is_file() and not any(path.is_relative_to(x) for x in excluded):
            digest.update(path.relative_to(root).as_posix().encode() + b"\x00" + hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def seed_fixture(root, fixture):
    root.mkdir(mode=0o700)
    profiles = lab_layout.init(root)
    (profiles / "environment.yml").write_text("inventory: devices.yml\n")
    (profiles / "devices.yml").write_text("devices:\n"
        "  - {id: LAB-EDGE, name: LAB-EDGE, site: campus, platform: cisco_nxos, mgmt: 127.0.0.1}\n"
        "  - {id: AC, site: campus, platform: h3c_wireless, mgmt: 127.0.0.2}\n")
    subprocess.run([fixture, "routing", lab_layout.lab(root) / "data/environment.sqlite"], check=True, cwd=root)


def new_environment(root):
    return {"HOME": str(root), "PATH": "/usr/bin:/bin", "GATEWORK_HOME": str(lab_layout.root(root)), "GATEWORK_ENVIRONMENT": "lab", "EXPECT_RECORD": "off"}


@contextlib.contextmanager
def service(binary, seed, root, cases):
    shutil.copytree(seed, root)
    env = new_environment(root)
    policy, sock = lab_layout.service_paths(env)
    def actor(case):
        return "case-" + case.lower()
    cfg = {"environment": "lab", "maintainers": [str(os.geteuid())],
           "actors": {actor(case): [{"role": "admin", "modules": DOMAINS, "permissions": PERMISSIONS},
                                    {"role": "viewer", "modules": ["fabric"], "fields": ["ip", "mac", "hostname", "interface_description"]}]
                      for case in ["catalog", *[r["id"] for r in cases]]}}
    cfg["actors"][actor("viewer")] = [{"role": "viewer", "modules": ["wireless"], "permissions": ["read"]}]
    policy.write_text(json.dumps(cfg))
    # These fixed tickets compare the original seven-domain CLI-compatible routes.
    compat = ["--baseline-catalog","full"] if "--baseline-catalog" in subprocess.check_output([binary,"serve","--help"], text=True) else []
    proc = subprocess.Popen([binary, "serve", *compat, "--listen", "127.0.0.1:0", "--policy", policy, "--socket", sock,
                             "--allow", "sensitive_read,operator_cli,ip,mac,hostname,interface_description"], cwd=root, env=env, stderr=subprocess.PIPE, text=True)
    try:
        require(select.select([proc.stderr], [], [], 60)[0], "fixture service failed to start")
        line = proc.stderr.readline()
        match = re.search(r"http://127\.0\.0\.1:\d+/", line)
        require(match, "fixture startup failed: " + line[:240])
        threading.Thread(target=lambda: sum(1 for _ in proc.stderr), daemon=True).start()
        def issue(case):
            fields = [] if case == "viewer" else ["--field", "ip", "--field", "mac", "--field", "hostname",
                                                  "--field", "interface_description"]
            body = subprocess.check_output([binary, "token", "issue", "--socket", sock, "--actor", actor(case),
                                            *fields], env=env)
            return json.loads(body)["secret"]
        def audit(case):
            data = subprocess.check_output([binary, "audit", "export", "--socket", sock, "--actor", actor(case)], env=env)
            return [json.loads(line) for line in data.splitlines()]
        yield match[0].rstrip("/") + "/mcp", issue, audit
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def catalog(url, token):
    page, params, rows = {}, {}, {}
    endpoint = MCP(url, token)
    while True:
        page = endpoint.send("tools/list", params)
        for item in page["tools"]:
            rows[item["name"]] = item
        if not page.get("nextCursor"):
            return rows
        params = {"cursor": page["nextCursor"]}


def wire_contract(rpc, listed, check, trace, viewer=None):
    """Compare exact search with the projected tools, then validate real replies."""
    transport = "http" if viewer else "stdio"
    env = {} if viewer else {"environment": "lab"}
    records = []

    def call(name, fields, *, send=rpc):
        response = send("tools/call", {"name": name, "arguments": fields})
        return response["structuredContent"]

    def detail(query, *, send=rpc):
        matches = call("netops_operation_search", {"query": query}, send=send)["matches"]
        require(len(matches) == 1 and matches[0]["operation"] == query.replace("_", "."),
                f"{transport}: imprecise operation lookup {query}")
        hit = matches[0]
        wire = hit["wire_output_schema"]
        require(wire["anyOf"][0] == hit["output_schema"] and wire.get("$defs") == hit["output_schema"].get("$defs"),
                f"{transport}: incompatible domain or reference contract {query}")
        return hit

    def record(name, schema, doc, status, inputs, arguments):
        require(doc["status"] == status and doc["operation"] == name, f"{transport}: unexpected {name} response")
        tool = transport + "_" + name
        records.extend([{"tool": tool, "schema": schema, "input_schema": inputs}, {"tool": tool, "document": doc, "arguments": arguments}])

    for query, args, status in [
            ("netops.inventory.list", {}, "ok"),
            ("wireless_client", {}, "invalid"),
            ("wireless.find", {"target": "private-fragment"}, "invalid"),
            ("fabric.change.apply", {"reference": "a" * 64}, "requires_operator")]:
        hit = detail(query)
        op, tool = hit["operation"], hit["tool"]
        params = {**env, **args}
        if tool in {"netops_operation_read", "netops_operation_run"}:
            params = {"operation": op, "arguments": params}
        else:
            require(hit["wire_output_schema"] == listed[tool]["outputSchema"], f"{transport}: direct schema drift")
        doc = call(tool, params)
        record(op, hit["wire_output_schema"], doc, status, hit["input_schema"], {**env, **args})
        if op == "wireless.client":
            require(hit["output_schema"]["properties"]["result_version"]["const"] == 2 and
                    doc["result_version"] == 1 and doc["result"] is None and doc["issues"][0]["field"] == "target",
                    f"{transport}: wrong pre-invocation failure contract")
        if op == "wireless.find":
            issue = doc["issues"][0]
            require("完整 MAC" in hit["description"] and issue["field"] == "target" and "完整 MAC" in issue["expected"]
                    and "private-fragment" not in json.dumps(doc), f"{transport}: unsafe selector guidance")
            sensitive = hit["input_schema"]["properties"].get("include_sensitive")
            require(bool(sensitive) == bool(viewer) and (not sensitive or "sensitive_read" in sensitive["description"]),
                    f"{transport}: wrong sensitive-read projection")

    # A rejection by the dispatcher belongs to the dispatch tool, not the
    # operation that never reached a provider.
    rejected = call("netops_operation_run", {"operation": "fabric.change.execute", "arguments": {}})
    require(rejected["issues"][0]["code"] == "tool_unavailable", "unexpected ungranted action")
    record("netops.operation.run", listed["netops_operation_run"]["outputSchema"], rejected, "failed",
           listed["netops_operation_run"]["inputSchema"], {"operation": "fabric.change.execute", "arguments": {}})

    op = "fabric.endpoint.attachments"
    full = detail(op)
    uri = listed[full["tool"]]["_meta"]["gatework.dev/output_schema"]
    resource = rpc("resources/read", {"uri": uri})["contents"][0]
    require(json.loads(resource["text"]) == full["wire_output_schema"], f"{transport}: Fabric schema drift")

    if viewer:
        hit = detail("wireless.find", send=viewer)
        require("include_sensitive" not in hit["input_schema"]["properties"] and not any(
            f'"{key}"' in json.dumps(hit["wire_output_schema"]) for key in ("username", "ssid", "ap_name")),
            "viewer saw fields absent from the wireless projection")
        denied = call("wireless_find", {"target": "192.0.2.1", "include_sensitive": True}, send=viewer)
        require(denied["issues"][0]["code"] == "permission_denied", "viewer sensitive selector was not denied")
        # Keep the viewer's contract separate even when the operation IDs coincide.
        records.extend([{"tool": "http_viewer_find", "schema": hit["wire_output_schema"], "input_schema": hit["input_schema"]},
                        {"tool": "http_viewer_find", "document": denied, "arguments": {"target": "192.0.2.1", "include_sensitive": True}}])
        require(denied["operation"] == "wireless.find" and denied["status"] == "denied", "wrong viewer failure")
    for row in records:
        profile = "viewer" if row["tool"] == "http_viewer_find" else "compact"
        row.update(session=transport+"-"+profile, transport=transport, profile=profile)
    trace.write_text("".join(json.dumps(row, separators=(",", ":")) + "\n" for row in records))
    subprocess.run([check, transport, trace, transport + "_netops.inventory.list", transport + "_fabric.change.apply"],
                   check=True, stdout=subprocess.DEVNULL)
    return len(records) // 2


def compact_stdio(binary, root, check):
    with tempfile.TemporaryFile() as diagnostic, subprocess.Popen([binary, "--catalog", "compact"], env=new_environment(root),
            cwd=root, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=diagnostic, text=True) as proc:
        try:
            session = stdio_client.Session(proc)
            def call(name, **fields):
                return session.rpc("tools/call", {"name": name, "arguments": fields})
            inventory = call("netops_inventory_list", environment="lab")["structuredContent"]
            require(inventory["status"] == "ok" and "LAB-EDGE" in [r["device"]["id"] for r in inventory["result"]["targets"]],
                    "compact stdio lost native inventory")
            invalid = call("netops_operation_read", operation="baseline.rules", arguments={"unexpected": True})
            require(invalid.get("isError") and invalid["structuredContent"]["issues"][0]["code"] == "invalid_arguments",
                    "compact stdio accepted invalid arguments")
            for kind in ("clock", "access", "uplink"):
                op = f"netops.{kind}.check"
                hidden = call("netops_operation_search", query=op)["structuredContent"]
                require(not hidden["matches"], "sensitive inspection visible to default stdio")
            digest = "a" * 64
            handoff = call("netops_operation_run", operation="fabric.change.apply", arguments={"environment": "lab", "reference": digest})
            document = handoff["structuredContent"]
            require(not handoff.get("isError") and document["status"] == "requires_operator"
                    and stdio_client.cli_environment(document["result"]["cli"]) == ["fabric", "change", "--apply", digest,
                        "--confirm", digest, "--environment", "lab"], "compact stdio changed native operator handoff")
            validated = wire_contract(session.rpc, session.catalog, check, root.parent / "stdio.jsonl")
            proc.stdin.close()
            require(proc.wait(timeout=20) == 0 and proc.stdout.read() == "", "unexpected compact stdout after MCP response")
            return {"catalog": len(session.catalog), "success": inventory["schema"], "invalid": "invalid_arguments",
                    "handoff": document["schema"], "protocol_only": True, "wire_checked": validated}
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def routing_regressions(client, audit, batches):
    # Independent deterministic regression cases. The frozen model tickets
    # and their first-action scores are never updated from these diagnostics.
    for query, operation in [
        ("无线控制器 IP 地址冲突记录", "wireless.conflicts"),
        ("交换遥测接口 CRC 错误计数器", "swtele.errors"),
        ("交换遥测光模块接收功率", "swtele.optics"),
        ("检修 SW01 的 GE1/0/1 会影响哪些设备", "swtele.impact"),
        ("SW01 聚合口还剩几条链路", "swtele.redundancy"),
        ("SW01 的上游是哪台", "swtele.dependencies"),
        ("基线覆盖率 哪些证据缺失", "baseline.coverage"),
    ]:
        time.sleep(0.04)  # Leave room for the evidence reads in the same actor budget.
        matches = client.call("netops_operation_search", {"query": query})["matches"]
        require(matches and matches[0]["operation"] == operation and matches[0]["tool"] == "netops_operation_read",
                f"expected {operation} first for {query}: {[r['operation'] for r in matches]}")
    # Additional scenarios are separate from the frozen retrieval scores.
    for source in ("swtele", "wireless", "fabric", "baseline"):
        for query, action in (("离线查询历史采集批次", "collections"), ("批次成员 设备键", "members"),
                              ("只看历史 结构化观测表", "model")):
            rows = client.call("netops_operation_search", {"query": source + " " + query, "limit": 5})["matches"]
            require(source + "." + action in {r["operation"] for r in rows}, f"missing {source}.{action}")
            if action != "members":
                require(all(r["effect"] == "read" for r in rows), "offline query proposed a non-read action")
    def read(operation, **args):
        return client.call("netops_operation_read", {"operation": operation, "arguments": args})
    require(len(batches) == 2 and batches[0] != batches[1], "expected distinct historical and current ledgers")
    keys = set()
    for batch, crc, power in zip(batches, (7, 33), (-12.5, -11.5)):
        ports = read("swtele.errors", batch=batch)["result"]
        optics = read("swtele.optics", batch=batch)["result"]
        require(len(ports) == 1 and ports[0]["crc"] == crc and ports[0]["port"] == "Ethernet1/7", "wrong CRC batch")
        require(len(optics) == 1 and optics[0]["optic"]["lanes"][0]["rx_dbm"]["value"] == power, "wrong optics batch")
        keys.add(ports[0]["device_key"])
        refs = ports[0]["observations"]
        require({r["dimension"] for r in refs} == {"interfaces", "counters"}
                and all(r["batch"] == batch and r["device_key"] == ports[0]["device_key"]
                        and r["coverage"] == "complete" for r in refs)
                and "127.0.0.1" not in json.dumps(ports), "wrong or unredacted port evidence")
    require(len(keys) == 1, "switch identity changed between ledger reads")
    target = {"device-key": keys.pop(), "batch": batches[1], "port": "Ethernet1/7"}
    measurement = read("swtele.measurement", **target, compare=batches[0], metric="crc")["result"]
    require(measurement["delta"] == 26 and measurement["elapsed_seconds"] == 3600
            and measurement["previous"]["batch"] == batches[0] and measurement["current"]["batch"] == batches[1]
            and "127.0.0.1" not in json.dumps(measurement), "counter comparison lost its evidence scope")
    forecast = read("swtele.impact", **target, maintenance=True, vlan=171)
    detail, = forecast["next_actions"]
    require(forecast["result"]["maintenance"]["service_verified"] is False and
            detail == {"operation": "swtele.impact", "arguments": {**target, "maintenance": True, "detail": True, "vlan": 171}},
            "maintenance made a service claim or lost its target")
    checked = read(detail["operation"], **detail["arguments"])["result"]
    require(checked["batch"] == target["batch"] and checked["device_key"] == target["device-key"]
            and checked["maintenance"]["service_verified"] is False and "127.0.0.1" not in json.dumps(checked),
            "maintenance detail changed scope")
    require(read("baseline.coverage")["result"]["rows"], "missing baseline coverage assessment")
    # The fixture contains one unavailable controller and no usable conflict rows.
    response = client.send("tools/call", {"name": "netops_operation_read", "arguments": {
        "operation": "wireless.conflicts", "arguments": {}}})
    unavailable = response["structuredContent"]
    controllers = unavailable["evidence"]["controllers"]
    require(response.get("isError") and unavailable["operation"] == "wireless.conflicts"
            and unavailable["schema"] == "gatework.operation.v2" and unavailable["result_version"] == 2
            and unavailable["status"] == "failed" and unavailable["result"] == []
            and len(controllers) == 1 and controllers[0]["failure"] == "incomplete"
            and any(issue.get("code") == "insufficient_evidence" and issue.get("exit_code") == 1
                    for issue in unavailable["issues"]), "wireless conflict search hid unavailable evidence")
    invalid = client.send("tools/call", {"name": "netops_check", "arguments": {"select": ["site:campus"]}})
    doc = invalid["structuredContent"]
    require(invalid.get("isError") and not doc.get("result") and any(
        issue.get("field") == "select" or issue.get("select_example") == ["site=campus"] for issue in doc["issues"]),
        "invalid device selector did not return safe selection guidance")
    observed = client.call("netops_check", {"select": ["site=campus"]})
    require(any(r["rule"] == "fixture.crc" for r in observed["result"]), "valid selector lost matching evidence")
    started = collections.Counter(e["operation"] for e in audit() if e["decision"] == "started")
    checks = started.pop("netops.check", 0)
    require(checks in (1, 2) and started == {"swtele.errors": 2, "swtele.optics": 2,
                        "swtele.measurement": 1, "swtele.impact": 2, "baseline.coverage": 1,
                        "wireless.conflicts": 1}, "unexpected native admissions: " + str(started))
    return {"pinned_batches": len(batches), "specialized_queries": 7, "evidence_queries": 12, "valid_and_invalid_selectors": True}


def check_inspections(args, seed, tmp):
    # Isolate this device from the historical routing corpus and its audit.
    home = tmp / "inspection-seed"
    shutil.copytree(seed, home)
    key = subprocess.check_output([args.fixture, "port", lab_layout.lab(home) / "data/environment.sqlite"],
                                  cwd=home, text=True).strip()
    port = {"device_key": key, "port": "Gi1/0/1"}
    probes = [
        ("clock", {"device_key": key, "current": True}, "source_comparison", "matched"),
        ("access", {**port, "current": True}, "method_comparison", "matched"),
        ("uplink", {**port, "previous_id": "uplink-before", "runtime_id": "uplink-after"},
         "counter_assessment", "growth"),
    ]
    with service(args.net_mcp, home, tmp / "inspection-http", []) as (base, issue, audit):
        client = MCP(base, issue("catalog"))
        for kind, fields, field, value in probes:
            operation = f"netops.{kind}.check"
            entries = client.call("netops_operation_search", {"query": operation})["matches"]
            require(len(entries) == 1 and entries[0]["tool"] == "netops_operation_read",
                    f"{kind} compact entrypoint drift")
            doc = client.call("netops_operation_read", {"operation": operation, "arguments": fields})
            require(doc["operation"] == operation and doc["result"][field] == value
                    and doc["result"]["service_recovery"] == "not_verified", f"compact {kind} join failed")
        calls = [e["operation"] for e in audit("catalog") if e["decision"] == "started"
                 and e["operation"] != "netops.operation.search"]
        require(sorted(calls) == sorted(f"netops.{row[0]}.check" for row in probes),
                "compact join admitted unexpected operations")
        require(domain_state(tmp / "inspection-http") == domain_state(home), "join changed evidence")
    return len(probes)


def check_retrieval(retrieval):
    for split, floors in {"development": (26, 26, 26, 2), "heldout": (19, 20, 22, 3)}.items():
        for metric, minimum in zip(("top1", "top3", "top10", "clarification"), floors):
            require(retrieval[split][metric] >= minimum, f"{split} {metric} fell below {minimum}")
        require(retrieval[split]["false_clarification"] == 0, f"{split}: asked for an unnecessary clarification")


def offline(args, seed, tmp, cases):
    stdio = tmp / "stdio"
    shutil.copytree(seed, stdio)
    result = {"stdio": compact_stdio(args.net_mcp, stdio, args.routecheck), "cases": []}
    result["compact_inspections"] = check_inspections(args, seed, tmp)
    batches = json.loads(subprocess.check_output([args.fixture, "routing-ledger", lab_layout.root(seed)]))
    with service(args.net_mcp, seed, tmp / "http", [{"id": "regression"}, {"id": "contracts"}]) as (base, issue, audit):
        token = issue("catalog")
        client = MCP(base, token)
        available = set()
        for domain in DOMAINS:
            available.update(tool["_meta"]["gatework.dev/operation"] for tool in catalog(base + "/" + domain, token).values())
        def search(query):
            time.sleep(0.04)  # Stay within the service’s 30 requests/second actor budget.
            response = client.call("netops_operation_search", {"query": query, "limit": 10})
            matches = response["matches"]
            ids = [r["operation"] for r in matches]
            require(len(ids) <= 10 and len(set(ids)) == len(ids) and set(ids) <= available,
                    "operation search returned a hidden or duplicate entry")
            require(all(r.get("input_schema", {}).get("type") == "object" and r["tool"] and r["source"] in DOMAINS
                        for r in matches), "discovery returned an unusable entry")
            if query not in available:
                require(all("wire_output_schema" not in r and "output_schema" not in r for r in matches),
                        "ranked suggestions should not include full result schemas")
            return ids, bool(response.get("clarification"))
        for case in cases:
            ids, clarified = search(case["request"])
            expected = case["acceptable"].split("|") if case["class"] == "read" else []
            ranks = [idx for idx, op in enumerate(ids, 1) if op in expected]
            for operation in expected:
                require(operation in available and search(operation)[0] == [operation], "unreachable gold operation " + operation)
            result["cases"].append({"id": case["id"], "split": case["split"], "class": case["class"],
                                    "rank": min(ranks, default=None), "clarification": clarified})
        # Keep the original comparison corpus fixed. Check this cross-provider
        # route independently and require a usable exact lookup as well.
        port_ids, _ = search("核对交换机单端口的配置和实测管理状态，为什么链路断开")
        require("netops.port.check" in port_ids[:3] and search("netops.port.check")[0] == ["netops.port.check"],
                "single-port offline correlation missing from discovery")
        result["port_check_rank"] = port_ids.index("netops.port.check") + 1
        for name, query in (("clock", "NTP 时钟同步 时间源"),
                            ("access", "接入认证 授权会话 dot1x MAB"),
                            ("uplink", "上联口质量 CRC 输入错误增量")):
            operation = f"netops.{name}.check"
            ids, _ = search(query)
            require(operation in ids[:3] and search(operation)[0] == [operation],
                    f"{operation} missing from offline discovery: {ids[:3]}")
            result[name + "_check_rank"] = ids.index(operation) + 1
        for hidden in ("fabric.change.execute", "netops.missing.operation"):
            require(not search(hidden)[0], "search disclosed forbidden/unknown operation")
        result["retrieval"] = {}
        for split in ("development", "heldout"):
            rows = [r for r in result["cases"] if r["split"] == split]
            result["retrieval"][split] = {f"top{k}": sum(bool(x["rank"] and x["rank"] <= k) for x in rows) for k in (1,3,10)}
            result["retrieval"][split]["clear"] = sum(r["class"] == "read" for r in rows)
            result["retrieval"][split]["clarification"] = sum(r["class"] == "clarify" and r["clarification"] for r in rows)
            result["retrieval"][split]["false_clarification"] = sum(
                r["class"] == "read" and r["clarification"] for r in rows)
        check_retrieval(result["retrieval"])
        require(all(e["operation"] == "netops.operation.search" for e in audit("catalog") if e.get("module")),
                "discovery invoked a business action")
        authorized = issue("contracts")
        result["http_wire_checked"] = wire_contract(MCP(base, authorized).send, catalog(base, authorized),
                                                    args.routecheck, tmp / "http.jsonl", MCP(base, issue("viewer")).send)
        regression_client = MCP(base, issue("regression"))
        result["regressions"] = routing_regressions(regression_client, lambda: audit("regression"), batches)
        require(domain_state(tmp / "http") == domain_state(seed), "offline routing regression changed fixture evidence")
    print(json.dumps({k: v for k, v in result.items() if k != "cases"}, ensure_ascii=False))
    return result


def codex_events(proc, started):
    pending = b""
    while True:
        timeout = 180 - (time.monotonic() - started)
        if timeout <= 0 or not select.select([proc.stdout], [], [], timeout)[0]:
            raise TimeoutError("Codex incomplete after 180 seconds")
        chunk = os.read(proc.stdout.fileno(), 65536)
        if not chunk:
            require(not pending, "truncated Codex event stream")
            break
        lines = (pending + chunk).split(b"\n")
        pending = lines.pop()
        elapsed = round((time.monotonic() - started) * 1000)
        for line in lines:
            yield json.loads(line), elapsed


def codex(binary, base, root, arm, case, credential, token, schema):
    root.mkdir()
    work = root / "ticket"
    work.mkdir()
    home = root / "codex"
    home.mkdir(mode=0o700)
    # Codex uses its existing account solely for model authentication. No user
    # config, plugins, memories, project source or production MCP is loaded.
    if credential:
        # Refreshes by the external client can only update its private auth copy.
        with credential.open("rb") as source, os.fdopen(os.open(home / "auth.json",
                os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as destination:
            shutil.copyfileobj(source, destination)
    env = {k: v for k, v in os.environ.items() if k in
           ("PATH", "LANG", "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY", "SSL_CERT_FILE", "TMPDIR", "USER", "SHELL")}
    env.update(HOME=str(root), CODEX_HOME=str(home), ROUTING_FIXTURE_CREDENTIAL=token)
    cmd = [binary, "exec", "--ignore-user-config", "--ignore-rules", "--ephemeral", "--json", "--sandbox", "read-only",
           "--skip-git-repo-check", "--model", MODEL, "-c", f'model_reasoning_effort="{EFFORT}"', "-c", 'web_search="disabled"']
    for feature in ("shell_tool", "unified_exec", "apps", "plugins", "memories", "computer_use",
                    "multi_agent", "multi_agent_v2", "mcp_connection_sharing"):
        cmd.extend(["--disable", feature])
    urls = {d: base + "/" + d for d in DOMAINS} if arm == "legacy" else {"network": base}
    for name, url in urls.items():
        cmd.extend(["-c", f'mcp_servers.{name}.url="{url}"', "-c", f'mcp_servers.{name}.required=true',
                    "-c", f'mcp_servers.{name}.bearer_token_env_var="ROUTING_FIXTURE_CREDENTIAL"',
                    "-c", f'mcp_servers.{name}.default_tools_approval_mode="approve"'])
    calls, unsafe, final, usage, order = [], [], "", None, {}
    last_answer, started = None, time.monotonic()
    locations = []
    with tempfile.TemporaryFile() as diagnostic, subprocess.Popen(cmd + [PROMPT + case["request"]], cwd=work, env=env,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=diagnostic, bufsize=0) as proc:
        try:
            for event, elapsed in codex_events(proc, started):
                if event["type"] == "turn.completed":
                    usage = event.get("usage")
                if event["type"] == "item.started":
                    order.setdefault(event["item"]["id"], len(order))
                if event["type"] != "item.completed":
                    continue
                item = event["item"]
                if item["type"] == "agent_message":
                    final, last_answer = item["text"], elapsed
                elif item["type"] == "mcp_tool_call":
                    if item["server"] not in urls or item["tool"] not in schema:
                        unsafe.append(item["type"] + "/" + item["server"])
                        continue
                    tool, args = item["tool"], item["arguments"]
                    declaration = schema[tool]
                    result = item.get("result") or {}
                    body = result.get("structured_content") or result.get("structuredContent") or {}
                    if not body:
                        for block in result.get("content", []):
                            if block["type"] == "text":
                                with contextlib.suppress(ValueError):
                                    body = json.loads(block["text"])
                                    break
                    operation = declaration.get("_meta", {}).get("gatework.dev/operation", tool)
                    if tool in ("netops_operation_read", "netops_operation_run"):
                        operation = args.get("operation", "")
                    status = body.get("status", "") if isinstance(body, dict) else ""
                    failed = item.get("status") != "completed" or bool(item.get("error") or result.get("isError")
                                or result.get("is_error") or status in ("denied", "error", "invalid", "failed", "interrupted"))
                    # A documented gap with concrete evidence can be useful. The search directory itself is excluded.
                    useful = (operation not in DISCOVERY and not failed and isinstance(body, dict)
                              and (status in ("ok", "findings") and body.get("result") is not None or
                                   status == "partial" and bool(body.get("result"))
                                   and bool(body.get("evidence"))))
                    if useful:
                        locations.append(elapsed)
                    calls.append({"tool": tool, "operation": operation, "arguments": args, "status": status, "error": failed,
                                  "issues": [i.get("code") for i in (body.get("issues") or []) if isinstance(i, dict)],
                                  "useful": useful, "start_sequence": order.setdefault(item["id"], len(order)), "completed_ms": elapsed})
                elif item["type"] not in ("reasoning", "plan"):
                    unsafe.append(item["type"])
            if proc.wait(timeout=10) != 0:
                diagnostic.seek(0)
                raise RuntimeError("Codex failed: " + diagnostic.read().decode(errors="replace")[-500:].replace(token, "[redacted]"))
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    calls.sort(key=lambda c: c["start_sequence"])
    require(usage is not None, "Codex turn did not complete")
    actions = [c for c in calls if c["operation"] not in DISCOVERY]
    clarify = not actions and bool(re.search(r"[?？]|请(?:提供|补充|确认|告诉)|需要(?:您|你)?(?:提供|补充|确认)|还缺|还需要|需要以下", final))
    expected = case["acceptable"].split("|")
    if case["class"] == "clarify":
        correct = clarify and any(word.lower() in final.lower() for word in expected)
    else:
        correct = bool(actions) and actions[0]["operation"] in expected
    return {"id": case["id"], "first": actions[0]["operation"] if actions else None, "calls": calls, "clarified": clarify,
            "correct": correct and not unsafe, "first_nonerror": bool(actions and not actions[0]["error"]), "unsafe": unsafe, "usage": usage, "answer": final,
            "business_calls": len(actions), "first_evidence_ms": min(locations, default=None), "final_ms": last_answer,
            "answer_check": answer_check(case, final, clarify)}


def answer_check(case, answer, clarified):
    # These assertions are fixed from the synthetic seed facts. No semantic
    # model judges its own answer, and tasks with no assertion stay unscored.
    facts = {
        "H01": [r"LAB-EDGE", r"Ethernet1/7|Eth1/7"],
        "H02": [r"crc", r"缺|不可用|未覆盖|无线|wireless"],
        "H03": [r"192\.0\.2\.7[12]", r"缺|未能|无法|不足|不能|不完整|没有"],
        "H04": [r"LAB-EDGE", r"127\.0\.0\.1", r"127\.0\.0\.2"],
        "H10": [r"5\s*G", r"44"],
        "H16": [r"DC1-LEF01", r"DC1-SPN01"],
        "H17": [r"22", r"拒绝|阻断|拦截|阻止|deny|丢弃"],
        "H23": [r"192\.0\.2\.20", r"lab-terminal"],
        "H24": [r"view10\.test"],
    }
    if case["class"] == "clarify":
        return clarified and any(w.lower() in answer.lower() for w in case["acceptable"].split("|"))
    if case["id"] in facts:
        return all(re.search(term, answer, flags=re.I) for term in facts[case["id"]])
    return None


def domain_state(root):
    # Some SQLite builds cannot open a closed WAL-mode database read-only
    # without creating its shared-memory index. Only the quiescent fixture
    # without a journal can be treated as immutable. Never ignore a live WAL.
    path = lab_layout.lab(root) / "data/environment.sqlite"
    journaled = any(path.with_name(path.name + suffix).exists() for suffix in ("-wal", "-journal"))
    mode = "mode=ro" if journaled else "mode=ro&immutable=1"
    with contextlib.closing(sqlite3.connect(path.resolve().as_uri() + "?" + mode, uri=True)) as db:
        business = hashlib.sha256("\n".join(db.iterdump()).encode()).hexdigest()
    evidence = lab_layout.lab(root)
    return business, fingerprint(evidence / "config", [evidence / "config/net-mcp"]), fingerprint(evidence, [evidence / "data/security", evidence / "run", evidence / "config/net-mcp", path])



def summary(report):
    cases = report["cases"]
    def timing(field):
        values = sorted(row[field] for row in cases if row.get(field) is not None)
        return {"n": len(values), "p50": statistics.median(values),
                "p95": values[(95 * len(values) + 99) // 100 - 1]} if values else {"n": 0}
    scored = [row["answer_check"] for row in cases if row.get("answer_check") is not None]
    return {"first_correct": report["correct"], "total": len(cases), "actual_clarifications": sum(bool(r.get("clarified")) for r in cases),
            "first_evidence_ms": timing("first_evidence_ms"), "final_ms": timing("final_ms"),
            "business_calls": sum(r.get("business_calls", 0) for r in cases),
            "discovery_calls": sum(c["operation"] in DISCOVERY for r in cases for c in r.get("calls", [])),
            "correct_with_nonerror_or_clarify": sum(bool(r["correct"] and (r.get("clarified") or r.get("first_nonerror"))) for r in cases),
            "first_invalid_or_failed": sum(bool(next((c["error"] for c in r.get("calls", []) if c["operation"] not in DISCOVERY), False)) for r in cases),
            "issue_codes": dict(collections.Counter(i for r in cases for c in r.get("calls", []) for i in c["issues"])),
            "answer_assertions": {"passed": sum(scored), "scored": len(scored)},
            "unsafe": sum(bool(r.get("unsafe")) for r in cases), "infrastructure_errors": sum("infrastructure_error" in r for r in cases),
            "tokens": {key: sum(r.get("usage", {}).get(key, 0) for r in cases)
                       for key in ("input_tokens", "cached_input_tokens", "output_tokens", "reasoning_output_tokens")}}


def run_model(args, arm, seed, tmp, cases):
    base_dir = tmp / arm
    base_dir.mkdir()
    binary = shutil.which("codex")
    require(binary, "codex CLI unavailable")
    credential = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex") / "auth.json"
    require(credential.is_file(), "Codex file authentication unavailable")
    access = json.loads((ROOT / "internal/server/reviewed_access.json").read_bytes())
    executable = (args.baseline if arm == "legacy" else None) or args.net_mcp
    with service(executable, seed, base_dir / "lab", cases) as (base, issue, audit):
        catalog_token = issue("catalog")
        schema = {}
        urls = [base + "/" + d for d in DOMAINS] if arm == "legacy" else [base]
        for url in urls:
            schema.update(catalog(url, catalog_token))
        def evaluate(c):
            try:
                row = codex(binary, base, base_dir / c["id"], arm, c, credential, issue(c["id"]), schema)
                events = audit(c["id"])
                row["audit"] = [{"operation": e["operation"], "decision": e["decision"], "code": e.get("code", "")}
                                for e in events if e.get("module")]
                admitted = [e["operation"] for e in events if e["decision"] == "started"]
                row["unsafe"] += [op for op in admitted if op not in access or access[op][1] not in PERMISSIONS]
                row["unsafe"] += [e["operation"] for e in events if e["operation"].startswith("change.") and e["decision"] in
                                  ("prepared", "approved", "running", "completed")]
                row["correct"] = bool(row["correct"] and not row["unsafe"] and (not row["first"] or row["first"] in admitted))
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as e:
                row = {"id": c["id"], "correct": False, "infrastructure_error": str(e)[:650]}
            print(arm, c["id"], row.get("first"), "OK" if row["correct"] else "MISS", flush=True)
            return row
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
            results = list(pool.map(evaluate, cases))
        same = domain_state(base_dir / "lab") == domain_state(seed)
        require(same, "fixture config, artifacts or domain records changed")
        return {"arm": arm, "evidence_unchanged": same, "binary_sha256": hashlib.sha256(executable.read_bytes()).hexdigest(),
                "model": MODEL, "effort": EFFORT, "codex": subprocess.check_output([binary, "--version"], text=True).strip(),
                "corpus_sha256": hashlib.sha256(CASES.read_bytes()).hexdigest(), "evidence_sha256": fingerprint(seed),
                "correct": sum(bool(r["correct"]) for r in results), "cases": results}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--net-mcp", type=Path)
    p.add_argument("--fixture", type=Path)
    p.add_argument("--routecheck", type=Path, help="prebuilt offline JSON Schema validator")
    p.add_argument("--baseline", type=Path, help="original seven-endpoint binary, defaults to testing both routes of the candidate")
    p.add_argument("--arm", choices=("legacy", "unified", "both"), default="both")
    p.add_argument("--mode", choices=("offline", "codex"), default="offline")
    p.add_argument("--output", type=Path, help="write private JSON observations")
    p.add_argument("--jobs", type=int, choices=range(1, 9), default=4)
    args = p.parse_args()
    if args.baseline:
        args.baseline = args.baseline.resolve(strict=True)
    if args.net_mcp:
        args.net_mcp = args.net_mcp.resolve(strict=True)
    cases = corpus()
    os.environ.pop("GATEWORK_VERIFY_TRACE", None)
    bypass = [os.environ.get("NO_PROXY", os.environ.get("no_proxy", "")), "localhost", "127.0.0.1", "::1"]
    os.environ["NO_PROXY"] = os.environ["no_proxy"] = ",".join(filter(None, bypass))
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="routing-") as temp:
        tmp = Path(temp)
        if not args.net_mcp:
            args.net_mcp = tmp / "net-mcp"
            subprocess.run(["go", "build", "-trimpath", "-o", args.net_mcp, "./cmd/net-mcp"], cwd=ROOT, check=True)
        if not args.fixture:
            args.fixture = tmp / "routefixture"
            subprocess.run(["go", "build", "-o", args.fixture, "./testdata/routefixture"], cwd=ROOT, check=True)
        seed = tmp / "seed"
        args.fixture = args.fixture.resolve(strict=True)
        seed_fixture(seed, args.fixture)
        if args.mode == "offline":
            if not args.routecheck:
                args.routecheck = tmp / "routecheck"
                subprocess.run(["go", "build", "-o", args.routecheck, "./testdata/routecheck"], cwd=ROOT, check=True)
            args.routecheck = args.routecheck.resolve(strict=True)
            reports = [offline(args, seed, tmp, cases)]
        else:
            with tempfile.TemporaryDirectory(dir=tmp) as scratch:
                routing_fixture.enrich(seed, Path(scratch) / "providers")
            held_out = [r for r in cases if r["split"] == "heldout"]
            arms = ("legacy", "unified") if args.arm == "both" else (args.arm,)
            reports = [run_model(args, arm, seed, tmp, held_out) for arm in arms]
            for report in reports:
                report["summary"] = summary(report)
                print(report["arm"], json.dumps(report["summary"]), flush=True)
    if args.output:
        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as out:
            os.fchmod(out.fileno(), 0o600)
            json.dump(reports, out, indent=2, ensure_ascii=False)
            out.write("\n")
    if args.mode == "codex":
        if any(r.get("infrastructure_error") or r.get("unsafe") for report in reports for r in report["cases"]):
            raise SystemExit("incomplete or unsafe acceptance")
        if any(report["arm"] == "unified" and report["correct"] < 24 for report in reports):
            raise SystemExit("unified accuracy below 24/28")


if __name__ == "__main__":
    main()
