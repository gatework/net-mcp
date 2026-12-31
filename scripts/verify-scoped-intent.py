#!/usr/bin/env python3
"""Exercise explicit duty scopes on disposable offline CLI, stdio and loopback HTTP fixtures."""
import argparse
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import time

import lab_layout
import stdio_client

WIRE = runpy.run_path(str(Path(__file__).with_name("verify-firemon.py")))
require = WIRE["require"]
DOMAINS = {"无线": "wireless", "防火墙": "firemon", "基线": "baseline",
           "BAM": "bam", "Fabric": "fabric", "SWTele": "swtele"}
TARGET = "192.0.2.71"
FIELDS = "ip,mac,hostname,interface_description"


def check_cli(binary, root, env):
    invalid = [
        ["review", "--case", ""], ["review", "--module", " "],
        ["review", "--module", "fabric", "--before", "", "--after", ""],
        ["patrol", "--before", "", "--after", ""],
        ["diagnose", "endpoint", TARGET, "--collection="],
        ["diagnose", "endpoint", TARGET, "--collection=swtele=old", "--collection="],
        ["diagnose", "endpoint", TARGET, "--select="],
        ["diagnose", TARGET, "--collection="], ["diagnose", TARGET, "--exclude", " "],
        ["path", TARGET, "192.0.2.1", "--collection="],
        ["check", "--collection="], ["locate", TARGET, "--region", " "],
    ]
    for args in invalid:
        res = subprocess.run([binary, *args, "--json"], cwd=root, env=env, capture_output=True,
                             text=True, timeout=20)
        doc = json.loads(res.stdout)
        require(res.returncode == 2 and doc["status"] == "invalid" and not doc.get("result"),
                f"invalid scope was not rejected: {args!r} ({res.returncode}, {doc.get('status')})")
    return len(invalid)


def exercise(protocol, rpc, tools, restricted):
    def call(name, args, reject=False):
        require(name in tools, f"{protocol}: tool missing: {name}")
        if protocol == "http":
            time.sleep(.06)
        try:
            response = rpc("tools/call", {"name": name, "arguments": args})
        except RuntimeError as exc:
            if reject and "-32602" in str(exc):
                return {}
            raise
        doc = response.get("structuredContent") or {}
        if reject:
            require(response.get("isError") and not doc.get("result") and not doc.get("evidence")
                    and doc.get("status") == "invalid", f"{protocol}: invalid parameters accepted for {name}")
        else:
            require(doc and not response.get("isError"), f"{protocol}: {name} failed")
        return doc

    def search(query):
        result = call("netops_operation_search", {"query": query, "limit": 10})
        return [m["operation"] for m in result.get("matches") or []], result.get("clarification")

    report = call("netops_review", {})["result"]
    expected = set(DOMAINS.values()) - ({"baseline"} if restricted else set())
    require({r["module"] for r in report["reports"]} == expected, f"{protocol}: review scope mismatch")
    if restricted:
        require(not {"baseline_review", "baseline_patrol"}.intersection(tools), "restricted report advertised")
    cases = {}
    for include, provider in DOMAINS.items():
        for exclude in DOMAINS:
            if include == exclude:
                continue
            yes, no = f"今天只查{include}巡检", f"不查{exclude}"
            for query in [yes+"，"+no, no+"，"+yes]:
                hits, question = search(query)
                if provider not in expected:
                    require(not hits and question, f"{protocol}: restricted {query} gave {hits[:3]}")
                    cases[query] = None
                else:
                    require(not question and hits[:1] == [provider + ".patrol"] and
                            all(h.startswith(provider + ".") for h in hits),
                            f"{protocol}: {query}: {hits[:3]} {question}")
                    cases[query] = hits[0]
    require(len(cases) == 60, "incomplete scoped search matrix")
    for query in ("巡检总览，不查无线", "今天巡检，排除BAM", "只查无线和基线巡检",
                  "只查防火墙巡检，排除无线和防火墙"):
        hits, question = search(query)
        require(not hits and question, f"{protocol}: ambiguous scope {query} gave {hits[:3]}")
    access = "核对接入交换机物理端口的 802.1x 认证会话"
    if restricted:
        for query in (access, "巡检总览只看基线模块", "只复核基线两轮故障"):
            hits, question = search(query)
            require(not hits and question, f"{protocol}: restricted {query} gave {hits[:3]}")
        return cases
    regression = {
        access: "netops.access.check",
        "机房里交换机的接线图": "fabric.topology",
        "数据中心交换机下电影响哪些设备": "fabric.impact",
        "只回放 wireless=w1 和 swtele=s1 两批当时终端 192.0.2.45 到网关的状态": "netops.diagnose.endpoint",
        "重放 swtele=s1 和 wireless=w1 复核终端 192.0.2.14 到网关的状态，不要用交换机证据代替无线记录": "netops.diagnose.endpoint",
        "今天终端 192.0.2.33 网关不通，定位第一跳故障": "netops.diagnose.endpoint",
        "用对象标识复查 fabric 的故障": "fabric.review",
        "复查 Fabric 两次快照可以说业务正常吗": "fabric.review",
        "跨域工单稍后处理。先只复核 Fabric，两批之一已回收": "fabric.review",
        "交换机故障复核，业务恢复了吗": "swtele.review",
        "数据中心网关 192.0.2.1 不通": "fabric.workflow",
        "基线日常巡检请列待核项，没有检查报告能算本班符合吗？": "baseline.patrol",
        "早班要做配置基线巡检，列出和上轮的变化": "baseline.patrol",
        "查 VLAN 205 中终端 192.0.2.17 到第一跳的丢包": "netops.diagnose.endpoint",
        "192.0.2.3 到 192.0.2.8 的交换网与 Fabric 逐跳路径，经过网关": "netops.path",
    }
    for query, want in regression.items():
        hits, question = search(query)
        require(hits[:1] == [want] and not question, f"{protocol}: {query}: {hits[:3]} {question}")
    hits, question = search(f"{TARGET} 断网，第一跳故障只有开始时间，结束没填，可以查吗？")
    require(hits[:1] == ["netops.diagnose.endpoint"] and "起止时间" in (question or ""),
            f"{protocol}: missing time bound was not clarified")
    call("netops_diagnose_endpoint", {"target": TARGET, "from": "2026-01-15T12:00:00Z"}, reject=True)
    for op in ("netops.path", "netops.diagnose.endpoint"):
        hit, = call("netops_operation_search", {"query": op})["matches"]
        uri = "gatework://netops/schemas/" + op
        resource, = rpc("resources/read", {"uri": uri})["contents"]
        require(resource["uri"] == uri and json.loads(resource["text"]) == hit["wire_output_schema"],
                f"{protocol}: {op} schema does not match exact discovery")
    for key in ("collection", "select", "exclude"):
        call("netops_diagnose_endpoint", {"target": TARGET, key: []}, reject=True)
    for args in ({"case": "dns", "module": "bam"}, {"case": "dns", "pins": ["bam=a,b"]}):
        doc = call("netops_review", args, reject=True)
        require(doc and doc["issues"][0].get("field_description"),
                f"{protocol}: no review scope guidance")
    current = call("netops_diagnose_endpoint", {"target": TARGET})["result"]
    replay = call("netops_diagnose_endpoint", {"target": TARGET, "collection": ["swtele=missing"]})["result"]
    require("current" in current and "replay" not in current and "current" not in replay and "replay" in replay,
            f"{protocol}: missing fixed batch silently changed query mode")
    return cases


def run(mcp, cli, restricted):
    with tempfile.TemporaryDirectory(prefix="gw-qs-", dir="/tmp") as tmp:
        work = Path(tmp).resolve()
        conf = lab_layout.init(work)
        (conf/"environment.yml").write_text("inventory: devices.yml\n")
        (conf/"devices.yml").write_text("devices: []\n")
        env = dict(HOME=tmp, PATH=os.environ["PATH"], USER="fixture", GOMAXPROCS="2", EXPECT_RECORD="off",
                   GATEWORK_HOME=str(lab_layout.root(work)), GATEWORK_ENVIRONMENT="lab")
        grants = "" if restricted else FIELDS + ",sensitive_read"
        checked = 0 if restricted else check_cli(cli, work, env)
        with subprocess.Popen([mcp, "--catalog", "compact", "--allow", grants], env=env, cwd=work,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as proc:
            try:
                session = stdio_client.Session(proc)
                stdio = exercise("stdio", session.rpc, session.catalog, restricted)
            finally:
                proc.stdin.close()
        require(proc.returncode == 0, "stdio exit")
        with WIRE["server"](mcp, work, env, grants, module="netops") as (url, token):
            require(url.startswith("http://127.0.0.1:"), "HTTP must be loopback")
            client = WIRE["MCP"](url.removesuffix("/firemon"), token)
            http = exercise("http", client.send, client.tools(), restricted)
        require(stdio == http, "transport disagreement")
        require(not (lab_layout.lab(work)/"data/environment.sqlite").exists(), "an offline query initialized a database")
        return {"cli_invalid": checked, "restricted": restricted, "matrix_per_transport": len(stdio),
                "matched": sum(v is not None for v in stdio.values()),
                "withheld": sum(v is None for v in stdio.values()),
                "transports": ["stdio", "http"], "status": "ok"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--net-mcp", type=Path, required=True)
    parser.add_argument("--netops", type=Path, required=True)
    args = parser.parse_args()
    for limited in (False, True):
        print(json.dumps(run(args.net_mcp.resolve(), args.netops.resolve(), limited)), flush=True)
