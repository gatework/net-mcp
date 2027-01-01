#!/usr/bin/env python3
"""Replay offline duty cases using synthetic observations and the actual CLI."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


def lab(root, devices, policy="{}\n"):
    home = root / "gatework"
    config = home / "environments/lab/config"
    home.mkdir(mode=0o700, parents=True)
    config.mkdir(mode=0o700, parents=True)
    (home / "gatework.yml").write_text("layout_version: 4\ndefault_environment: lab\n")
    (config / "environment.yml").write_text("inventory: devices.yml\n")
    (config / "devices.yml").write_text("devices:\n" + devices)
    (config / "wireless.yml").write_text(policy)
    return {"GATEWORK_HOME": str(home), "GATEWORK_ENVIRONMENT": "lab", "HOME": str(root),
            "PATH": os.defpath}, config


def query(env, binary, *args):
    result = subprocess.run([binary, *args, "--json"], cwd=env["HOME"], env=env,
                            text=True, capture_output=True, timeout=30)
    if result.returncode not in (0, 1, 3) or "fixture-private-user" in result.stdout + result.stderr:
        raise RuntimeError("离线演示未通过，请核对候选程序和输出脱敏")
    doc = json.loads(result.stdout)
    if not doc.get("result"):
        raise RuntimeError(f"{doc['operation']} 缺少预期的演示证据")
    return doc


def patrol(root, bins):
    env, config = lab(root, """  - {id: ac1, name: AC-1, platform: h3c_wireless, mgmt: 198.51.100.1, site: hq}
  - {id: ac2, name: AC-2, platform: h3c_wireless, mgmt: 198.51.100.2, site: hq}
""", "redundancy: [{mode: dual, devices: [ac1, ac2]}]\n")
    subprocess.run([bins / ".fixtures/wireless", env["GATEWORK_HOME"], config / "devices.yml"],
                   env=env, cwd=root, check=True, timeout=30)
    cli = bins / "wireless"
    first = query(env, cli, "redundancy", "--collection-id", "paired")
    second = query(env, cli, "redundancy", "--collection-id", "conflict")
    args = ["patrol", "--before", "paired", "--after", "conflict", "--focus", "redundancy"]
    review = query(env, cli, *args)
    event, = [row["event"] for row in review["result"]["items"] if row["rule"] == "redundancy.expectation"]
    follow = query(env, cli, *args, "--event", event["ref"])
    if follow["result"]["matched"] != 1 or event["state"] != "needs_verification":
        raise RuntimeError("主备冲突需要单独保留并复核")
    return first, second, follow


def ticket_lab(root, bins, missing=False, movement=False, recovery=False):
    devices = "  - {id: AC, site: campus, platform: h3c_wireless, mgmt: 192.0.2.36}\n"
    if missing:
        devices += "  - {id: AC2, site: campus, platform: h3c_wireless, mgmt: 192.0.2.37}\n"
    policy = "redundancy: [{mode: dual, devices: [AC, AC2]}]\n" if missing else "{}\n"
    env, config = lab(root, devices, policy)
    db = config.parent / "data/environment.sqlite"
    mode = "recovery" if recovery else "incident" if movement else "ticket"
    subprocess.run([bins / ".fixtures/routefixture", mode, db], env=env, cwd=root, check=True, timeout=30)
    return env


def ticket(root, bins, missing=False):
    env = ticket_lab(root, bins, missing)
    return query(env, bins / "netops", "diagnose", "--account", "fixture-private-user", "--symptom", "connect")


def missing_peer(root, bins, as_json):
    report = ticket(root, bins, missing=True)
    result = report["result"]
    coverage = result["controller_coverage"]
    if (report["status"] != "partial" or result["target"] or result["steps"] or coverage["complete"]
            or [a["operation"] for a in report["next_actions"]] != ["wireless.coverage"]):
        raise RuntimeError("缺采时不应自动选择账号对应的终端或建议全站补采")
    if as_json:
        print(json.dumps(report, ensure_ascii=False))
        return
    print("合成数据演示 · 仅查临时环境 · 未连接设备\n")
    print("报障    员工只提供账号，反馈无线连接失败。")
    print(f"覆盖    {coverage['observed']}/{coverage['expected']} 台 AC 有回执，"
          f"{coverage['verified']} 台终端表可核实。")
    print("判断    另一台 AC 缺采，无法确认唯一终端。已暂停后续联查。")
    print("下一步 ", result["next_steps"][0])
    print("只读复查  wireless.coverage，已限定到缺少回执的单台 AC。")


def disconnect(root, bins, as_json):
    env = ticket_lab(root, bins, movement=True)
    cmd = ["diagnose", "192.0.2.10", "--symptom", "disconnect", "--select", "site=campus"]
    current = query(env, bins / "netops", *cmd)
    history = query(env, bins / "netops", *cmd, "--since", "30m")
    result = history["result"]
    window = result["window"]
    if (current["result"]["symptom_assessment"]["state"] != "unverified"
            or window["roams"] != 1 or window["associations"] != 2 or window["incomplete"]
            or result["symptom_assessment"]["state"] != "clues" or history.get("next_actions")
            or "wireless.disconnect_history_unverified" not in result["gaps"]):
        raise RuntimeError("时段内的切换只能作为线索，不能确认掉线或建议补采")
    if as_json:
        print(json.dumps([current, history], ensure_ascii=False))
        return
    print("合成数据演示 · 仅查临时环境 · 未连接设备")
    print("报障    无线用户反馈频繁掉线。")
    print("先问   ", current["result"]["next_steps"][0])
    print("用户    最近 30 分钟。")
    print("只读    netops", *cmd, "--since 30m")
    print(f"采样    {window['rounds']} 批，{window['associations']} 次关联观测。")
    print("判断   ", result["symptom_assessment"]["summary"])
    print("下一步 ", result["next_steps"][0])


def check_recovery(doc):
    result = doc["result"]
    w = result["window"]
    facts = {f["code"] for f in result["facts"]}
    expected = {"wireless.window_seen_again", "wireless.window_session_observed",
                "wireless.window_vlan_match", "wireless.window_ap_echo"}
    if (doc["status"] != "partial" or doc.get("next_actions")
            or w["incomplete"] or w["rounds"] != 3 or w["associations"] != 2
            or w["roams"] or w["reassociations"] or w["presence"]["state"] != "seen_again"
            or w["presence"]["missing_rounds"] != 1 or w["ap_echo"]["lost"] != 2
            or w["ap_echo"]["requests"] != 20 or not expected <= facts
            or result["symptom_assessment"]["state"] != "clues"
            or "wireless.service_recovery_unverified" not in result["gaps"]
            or "wireless.disconnect_history_unverified" not in result["gaps"]):
        raise RuntimeError("未正确区分终端再次出现、保活增量与业务恢复")


def recovery(root, bins, as_json):
    env = ticket_lab(root, bins, recovery=True)
    cmd = ["diagnose", "192.0.2.10", "--symptom", "disconnect", "--since", "30m"]
    doc = query(env, bins / "netops", *cmd)
    check_recovery(doc)
    if as_json:
        print(json.dumps(doc, ensure_ascii=False))
        return
    print("合成数据演示 · 仅查临时环境 · 未连接设备")
    print("报障    刚才断过，现在能看到终端，可以确认业务恢复吗？")
    print("只读    netops", *cmd)
    result = doc["result"]
    print("判断   ", result["symptom_assessment"]["summary"])
    for claim in result["facts"]:
        if claim["code"] != "wireless.window_identity":
            print("观测   ", claim["detail"])
    for claim in result["hypotheses"]:
        print("线索   ", claim["detail"])
    for step in result["next_steps"]:
        print("核对   ", step)


def main():
    parser = argparse.ArgumentParser(description="临时生成合成数据，离线演示无线交班和用户报障。")
    parser.add_argument("--bin-dir", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("--json", action="store_true", help="输出 CLI 原始结果")
    examples = parser.add_mutually_exclusive_group()
    examples.add_argument("--recovery", action="store_true", help="复核终端消失后再次关联及业务恢复证据")
    examples.add_argument("--disconnect", action="store_true", help="按最近 30 分钟回放掉线工单")
    examples.add_argument("--missing-peer", action="store_true", help="仅演示两台 AC 中一台缺采时怎样排查账号工单")
    args = parser.parse_args()
    bins = args.bin_dir.resolve()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="wireless-demo-") as tmp:
        root = Path(tmp).resolve()
        if args.recovery:
            return recovery(root, bins, args.json)
        if args.disconnect:
            return disconnect(root, bins, args.json)
        if args.missing_peer:
            return missing_peer(root, bins, args.json)
        first, second, follow = patrol(root / "patrol", bins)
        report = ticket(root / "ticket", bins)
    if args.json:
        print(json.dumps([first, second, follow, report], ensure_ascii=False))
        return
    a, b = (doc["result"]["rows"][0] for doc in (first, second))
    event = follow["result"]["items"][0]["event"]
    data = report["result"]
    print("合成数据演示 · 仅查临时环境 · 未连接设备\n")
    print("一  交班时核对两台控制器的 AP 登记")
    print(f"上一轮  {a['observations']} 条记录，{a['paired']} 对主备，归并后 {a['objects']} 台 AP")
    print(f"本轮    同一 AP 出现 {b['role_conflicts']} 处角色冲突，保留 {b['observations']} 条记录。")
    print(f"复核    {event['priority']} 影响待核实，按事件引用找回 {follow['result']['matched']} 条。")
    print("下一步  核对主备角色和 AP 服务状态，不能据此认定业务中断。")
    print("\n二  用户反馈无线连接失败")
    for field, title in [("facts", "已确认"), ("exclusions", "可排除"), ("hypotheses", "候选原因")]:
        for item in data[field]:
            print(title, item["detail"])
    print("影响范围", data["impact"]["detail"])
    print(f"待核实    {len(data['gaps'])} 项，完整证据见 --json。")
    for step in data["next_steps"]:
        print("下一步  ", step)


if __name__ == "__main__":
    main()
