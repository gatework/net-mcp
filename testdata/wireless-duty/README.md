# 无线值班和用户报障的工具检索验收

`development.tsv` 含 40 条合成工单，供开发调试。`holdout.tsv` 含独立的 16 条合成工单，验收时单独计数。`challenges.tsv` 保留审查时复现的 20 条难例，作为已知回归集，不能作为独立准确率样本。每行依次为编号、期望的操作 ID、工单原话。不得写入客户账号、设备回显和实际工单。

在仓库根目录运行以下测试。

```sh
go test -count=1 -v ./internal/server -run 'TestWirelessDuty|TestDutySearchRestrictedCatalog|TestExplicitQuestionOutranksSymptom'
```

开发集和留出集各要求首选命中率至少 95%，难例集要求全部首选命中。每组工具检索追问率至多 5%，离线问题不得建议非读取操作。这里的追问只指工具选择，后续诊断仍需确认缺失的终端标识等信息。

A01–A03 和 A13–A15 都有交接班背景。明确指定的表、轨迹或路径优先，其次考虑用户报障现象。要求汇总告警时仍应打开值班视图。另测否定条件、受限目录、固定批次、跨模块及主动补采边界。每次调整后还要跑原有 `verify-routing.py --mode offline` 以检查其他领域。这里验证确定性检索，模型选参、诊断正确性和现场恢复需要单独验收。

## 在公司网络之外试用

在已联编的仓库根目录执行以下命令。二进制目录使用本次联验的 `netops` 和 `wireless` 程序。演示在两个独立临时目录生成合成证据，直接调用 CLI。结束后临时目录自动清理。

```sh
BIN="${BIN:?请将 BIN 设为候选程序的目录}"
mkdir -p "$BIN/.fixtures"
go build -o "$BIN/.fixtures/wireless" ./testdata/wireless
go build -o "$BIN/.fixtures/routefixture" ./testdata/routefixture
python3 -B testdata/wireless-duty/demo.py --bin-dir "$BIN"
python3 -B testdata/wireless-duty/demo.py --bin-dir "$BIN" --json
python3 -B testdata/wireless-duty/demo.py --bin-dir "$BIN" --missing-peer
python3 -B testdata/wireless-duty/demo.py --bin-dir "$BIN" --disconnect
python3 -B testdata/wireless-duty/verify.py --bin-dir "$BIN"
```

第一例中同一台 AP 先有两个相符的主备登记，随后出现双主。预期显示主备冲突并按事件引用复查，不能判定 AP 故障或恢复。第二例中终端接入 VLAN 为 100，认证授权 VLAN 为 120。预期将差异列为事实，将其对接入的影响列为候选原因，保留缺证项并隐藏账号。加 `--json` 可检查两轮主备核查、一次事件复查和一份诊断的原始结果。


`--missing-peer` 可单独演示双机缺采时的账号工单。`verify.py` 使用同一套合成输入启动真实 stdio 和本机 HTTP 服务。AP 查询覆盖空库提示、历史配对、自动选批、双主冲突和指定控制器查对端。文字提示和 JSON 中的覆盖命令均会实际执行并核对设备键。只读用户的批次选择和关联查询分别检查审计记录。默认权限验证自动找批次、同批回放、缺采停止和续页保护。普通及敏感读取权限分别用 IP 和账号复查两台 AC 缺一台的场景，执行返回的覆盖查询并断言只涉及缺失的单台。验证只读，不接触设备。

## 掉线工单验收

`--disconnect` 演示用户最初只提供 IP 和掉线现象，随后明确“最近半小时”。两次关联之间有一次 AP 切换。核对 `symptom_assessment.state` 从 `unverified` 变为 `clues`，保留 `wireless.disconnect_history_unverified`。单次观测中的授权 VLAN 偏差不能直接解释掉线。

`verify.py` 在独立临时目录比对 CLI、stdio 时间范围和固定回放，检查完整结果契约、缺采、无历史、越界输入及账号去标识。时间参数仅在可见 `wireless.timeline` 的诊断目录出现。测试不会向设备发起请求。

## 重新关联与恢复复核

`python3 -B testdata/wireless-duty/demo.py --bin-dir "$BIN" --recovery` 在临时目录回放三轮合成观测。第二轮所有选中 AC 的终端表均未见该终端，第三轮同一 SSID 有关联和在线会话，接入与授权 VLAN 一致。同期同一 AP 的保活请求增加 20，未收到响应增加 2。

`--json` 可检查 `window.presence.state=seen_again`、`window.ap_echo`、`wireless.service_recovery_unverified`。证据不足以确认掉线原因、时长或业务恢复。`verify.py` 将 MCP 结果的起止时间传给 CLI 逐字段对比，检查三轮批次引用、输出契约、去标识和无补采动作。
