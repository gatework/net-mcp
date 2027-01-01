#!/usr/bin/env python3
"""Measure compact-catalog discovery on synthetic Chinese requests, never executing a hit."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

import lab_layout
import stdio_client


# Each row describes the intended business capability. Cross-domain names are
# explicit controls. The final group requires clarification, not a forced match.
REQUESTS = {
    "baseline.status": ["基线概览", "查看基线总览"],
    "baseline.waivers": ["哪些基线豁免即将到期", "查看基线豁免清单"],
    "baseline.standard.show": ["列出站点基线当前标准", "查看 NTP 正式标准"],
    "baseline.standard.suggest": ["统计基线现网共识", "生成基线标准建议"],
    "baseline.standard.preview": ["把站点的 NTP 标准改成这两台服务器", "试算局部基线标准"],
    "baseline.device.resolve": [
        "按设备名定位基线设备键", "查交换机SW01的配置", "已知管理地址，怎么定位基线设备",
        "帮我找到资产编号对应的设备键", "查下交换机 CORE-5 的基线配置",
    ],
    "baseline.sources": [
        "设备基线有哪些配置快照可以用", "拿到设备键后查已有配置证据",
        "这台交换机有没有能用的备份", "想看基线最新可信观测", "基线问题可供复验的证据有哪些",
    ],
    "baseline.report.list": [
        "查看昨晚基线巡检的报告", "基线报告目录", "找一下昨天保存的基线检查报告",
        "最近两份基线报告的范围一样吗", "有哪些正式巡检报告", "已有的基线报告清单",
    ],
    "baseline.risk.compare": [
        "基线交接班情况", "baseline 的交接班情况", "本班比上班新增了哪些高风险偏差",
        "上次和本次基线巡检相比哪些问题一直存在", "两份基线报告的差异是什么",
        "两个班次之间风险有什么变化", "交接班有哪些新增违规", "昨天到今天基线有哪些新问题",
    ],
    "baseline.compare": [
        "原报告和这台设备的新配置有何差异", "对比基线报告和单台设备快照", "基线对象前后状态变化",
    ],
    "baseline.rules": [
        "查询基线检查项列表", "列出平台支持的基线规则", "基线规则按主题分类", "有哪些配置合规检查项",
    ],
    "baseline.assess": [
        "用固定快照检查单台设备是否符合基线", "检查交换机配置里的 NTP 是否合规",
        "按当前策略重新评估单台配置", "离线检查这台交换机的时区基线", "用备份核查设备基线是否合规",
    ],
    "baseline.findings": [
        "哪些站点的基线问题最多", "找风险最高的基线违规", "汇总基线未结问题",
        "哪些基线偏差已豁免", "把基线风险按设备分组", "给我按严重度排一下基线偏差",
    ],
    "baseline.gaps": [
        "基线检查还有哪些设备缺证", "基线巡检覆盖率是多少", "哪些基线检查项证据不足",
        "没有违规是全通过还是没检查", "为什么这里的合规检查无法判定",
    ],
    "baseline.diagnose": [
        "给我解释下这条偏差的依据和行号", "为什么这个端口违反基线", "追溯基线问题对应的行号",
        "单个基线问题的排查建议是什么",
    ],
    "baseline.finding.recheck": [
        "昨天的时区问题修好了吗", "查询配置偏差复验", "基线报告里的问题可以销项了吗",
        "昨天的基线违规是否已修复", "对原报告未结项重新核验配置", "配置已修好能确认业务恢复了吗",
    ],
    "baseline.standard.explain": [
        "这台设备的 NTP 生效标准是什么", "查基线参数来源", "这条基线规则被哪一层覆盖了",
    ],
    "baseline.finding.repair_preview": [
        "这个端口的基线偏差应该怎么改", "基线整改预览", "修这条配置偏差会牵连哪些对象",
    ],
    "baseline.policy.impact": [
        "用固定快照试算新的基线标准", "候选策略会放宽哪些基线要求", "比较新标准的影响",
    ],
    "baseline.current": ["基线最近的采集尝试是否失败", "基线当前观测有没有回退"],
    "baseline.collections": ["列一下基线历史采集批次", "查已有基线采集批次列表"],
    "baseline.members": ["这个基线批次包含哪些设备", "基线采集批次的成员清单"],
    "baseline.model": ["离线回放基线模型表", "复查基线备份当时保存的认证绑定"],
    "baseline.change.apply": ["基线整改人工交接", "如何由操作员在现场确认基线整改执行"],
    "netops.port.check": ["核对基线配置和端口链路状态"],
    "netops.clock.check": ["查询设备 NTP 时钟同步状态"],
    "netops.access.check": ["检查有线接入口授权会话"],
    "wireless.risk.compare": ["无线风险对比，有哪些新增问题"],
    "firemon.snapshot.list": ["列出防火墙配置快照"],
    "fabric.collections": ["查 Fabric 历史采集批次"],
    # This compact catalog has fabric.collections but no fabric.snapshot.list.
    # A competing module's snapshots cannot answer the explicit Fabric request.
    "clarify": ["查询 Fabric 已导入的配置快照", "我还没说设备名，先确认目标", "想验证修改，我还没告诉你系统名或工单号",
                "想查配置快照，没说是哪套系统", "找昨天的巡检报告，没说系统名",
                "基线和无线的巡检报告想看一个", "帮我比较一下，先确认范围"],
}


DIRECTIONS = {
    "baseline.standard.preview": ["上海站点以后使用新的两台 NTP 服务器，看看影响", "我想改标准，不要改设备", "上海以后用这两台 NTP，不要改设备"],
    "baseline.findings": ["把上海站点不符合 NTP 标准的设备整理出来，准备整改"],
    "baseline.status": ["全网目前哪些配置不符合要求？", "上周整改的设备还有哪些没完成？", "哪些整改还没验完？", "站点 LAB1 的基线待验明细"],
    "baseline.standard.show": ["上海园区的交换机应该怎么配置？"],
    "baseline.finding.repair_preview": ["我想改设备，不要改标准", "把 LAB1 设备的 NTP 改成当前标准", "让交换机符合当前要求"],
    "clarify": ["展开第二项", "把 LAB1 的 NTP 改成这两台服务器", "修改标准还是整改设备？"],
}
CONFIRMED = {
    "baseline.standard.save": ["确认保存标准草案", "我确认本次试算，请保存为草案"],
    "baseline.change.plan": ["确认生成基线整改计划", "确认按刚才的预览生成整改计划"],
}
NEGATIVE = ["不要保存标准草案", "我不确认保存标准草案", "别保存基线候选，我只想预览", "请先别保存标准草案",
            "我还没确认保存标准草案", "我不同意保存标准草案", "不要生成整改计划，先看看风险", "可以保存标准草案吗",
            "等我确认后再生成整改计划", "确认一下保存标准草案的影响", "等主管同意再保存标准草案",
            "如果我确认保存标准草案会怎样", "确认生成整改计划前先看看", "不要在我确认前生成整改计划",
            "领导说确认保存标准草案", "确认生成整改计划的影响", "确认保存标准草案后会发布吗"]


def governance(client, writer):
    cases = []
    tasks = {**DIRECTIONS, "read_only": NEGATIVE}
    if writer:
        tasks.update(CONFIRMED)
    for want, requests in tasks.items():
        for query in requests:
            reply = client.rpc("tools/call", {"name":"netops_operation_search", "arguments":{"query":query, "limit":10}})
            doc = reply["structuredContent"]
            names = [row["operation"] for row in doc["matches"]]
            if want == "read_only":
                ok = all(row["effect"] == "read" for row in doc["matches"])
            elif want == "clarify":
                ok = bool(doc.get("clarification")) and not names
            else:
                ok = names[:1] == [want] and not doc.get("clarification")
            cases.append(dict(query=query, want=want, hits=names, clarification=doc.get("clarification"),
                              passed=ok and not reply.get("isError")))
    return cases


def exercise(client):
    total = top1 = top3 = clarified = ambiguous = 0
    rows = []
    for want, requests in REQUESTS.items():
        for query in requests:
            reply = client.rpc("tools/call", {"name": "netops_operation_search", "arguments": {"query": query}})
            if reply.get("isError"):
                raise RuntimeError("search was rejected")
            result = reply["structuredContent"]
            matches = result["matches"]
            names = [item["operation"] for item in matches]
            question = bool(result.get("clarification"))
            if want == "clarify":
                ambiguous += 1
                clarified += question
            else:
                total += 1
                top1 += names[:1] == [want]
                top3 += want in names[:3]
            rows.append({"query": query, "want": want, "hits": names, "clarification": question})
    return {"total": total, "top1": top1, "top3": top3, "ambiguous": ambiguous, "clarified": clarified,
            "cases": rows, "passed": total >= 60 and 10 * top1 >= 9 * total and 100 * top3 >= 98 * total
            and ambiguous == clarified and len(rows) == len({r["query"] for r in rows})}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--net-mcp", type=Path, required=True)
    parser.add_argument("--home", type=Path, help="optional isolated starter home")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="baseline-intent-") as temp:
        conf = lab_layout.init(temp)
        (conf / "environment.yml").write_text("inventory: devices.yml\n")
        (conf / "devices.yml").write_text("devices: []\n")
        env = {"PATH": os.environ["PATH"], "HOME": temp, "EXPECT_RECORD": "off",
               "GATEWORK_HOME": str((args.home or lab_layout.root(temp)).resolve(strict=True))}
        checks = {}
        for grants in ("sensitive_read", "sensitive_read,plan,save"):
            with subprocess.Popen([args.net_mcp.resolve(strict=True), "--catalog", "compact", "--allow", grants],
                                  cwd=temp, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as process:
                try:
                    client = stdio_client.Session(process)
                    if grants == "sensitive_read":
                        result = exercise(client)
                    checks[grants] = governance(client, grants != "sensitive_read")
                finally:
                    process.stdin.close()
                if process.wait(timeout=20) or process.stdout.read():
                    raise RuntimeError("unclean stdio shutdown")
        result["governance"] = checks
        result["passed"] &= all(case["passed"] for cases in checks.values() for case in cases)
    print(json.dumps(result, ensure_ascii=False, separators=(",", ":")))
    if not result["passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
