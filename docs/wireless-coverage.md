# Wireless CLI 与 MCP 覆盖

`/mcp/wireless` 绑定当前环境的 H3C Comware 无线控制器（平台 `h3c_wireless`）。HTTP 完整目录包含 73 个工具和 12 个工作流提示，个人 stdio 完整目录包含 72 个工具和 11 个提示。两者对照 53 个原生 CLI 动作和 23 项设备范围查询验收。实际可用项由服务、角色和调用范围决定。设备变更均止于人工交接。

交接班用 `wireless_shift_review`，或用 `netops_shift_review` 从总览进入。先检查 `reports[].coverage.latest` 与评估批次的时间和覆盖，再读 `failures` 及其中的 `needs_verification`。历史 AP 清单的 `reference.checks` 不计入当前异常。复查只使用获准的 `next_action.operation` 和原参数。HTTP 固定环境，stdio 保留环境名。只有报告和具体条目都可比较时才判断变化。

普通查询默认只提供定位、诊断需要的设备键、MAC、IP、AP 编号、射频、VLAN、观测和缺口等字段。名称与账户仅在 HTTP 服务及调用者都有 Wireless 全环境 `sensitive_read` 权限、且本次明确传入 `include_sensitive: true` 时开放。该要求也适用于名称筛选与从工件读取变更目标。stdio 使用默认字段。固定批次模型与重投影不接受此开关。普通查询不提供设备原始命令、自由文本、账号扩展属性或本机路径。

| 原生入口 | MCP 工具 | 输入与结果 |
| --- | --- | --- |
| 根查询、`find`、`client` | `lookup`、`find`、`client` | 用 IP 或完整 MAC 查询。`find` 还支持网段。账号、AP 名或 MAC 片段查询须使用具备 `sensitive_read` 的 HTTP 会话，并显式传入 `include_sensitive: true`。保留候选终端、控制器、接入 VLAN、会话和证据缺口。 |
| `ap`、`roam`、`auth` | 同名工具 | AP 列表和详情均可按弱信号筛选。按名称查询需敏感读取授权。漫游支持单个终端和时间窗。认证支持方式、账号、SSID、VLAN，可分别核查初始和授权 VLAN。 |
| `rf`、`conflicts`、`summary`、`health`、`block list` | 同名工具，黑名单为 `block_list` | 查射频排行、地址冲突、全网分布、巡检规则与静态黑名单。以上三行的 11 种查询各有一个 `_live` 工具，HTTP 要求 `online_read`，stdio 要求 `collect`，都必须传非空的 `select` 限定控制器。 |
| `status`、`snapshot list/show`、`cache status` | `status`、`snapshot_list`、`snapshot_show`、`cache_status` | 列表和详情按环境、平台和清单身份过滤。按同范围成员的 `observed_at` 选择快照，在后续读取中传同一 `snapshot`。成员缺测可从逐命令回执检查。 |
| `collect`、`cache refresh`、`health --collect` | `collect_preview`、`collect`、`cache_refresh`、`health_collect` | 交互执行要求非空 `select`，不接受 `all`。可预览采集范围，按维度或新鲜度采集、刷新缓存、采集并巡检。采集支持 `export` 输出运行回显工件。 |
| `cache import/prune`、`settings show/validate/import` | `cache_import_preview`、`cache_prune`、`settings_show`、`settings_validate`、`settings_import_preview`、`settings_import` | 用环境内相对工件路径预览或校验。正式回显导入由操作员通过本地 CLI 完成。清理缓存和正式安装设置返回人工命令。 |
| `watch` | `watch` | 传入非空 `select`，不接受 `all`。HTTP 同步返回已完成和失败的轮数，默认一轮，可显式指定正整数。CLI 机器输出必须传正数 `--rounds`，结束时输出一份 JSON。最短间隔 30 秒。个人 stdio 不提供监听或后台任务控制。 |
| `change --plan/--show` | `change_plan`、`change_show` | 离线设计 `kick`、`block` 或 `unblock`。通过 `target`、`targets` 或相对路径 `file` 提供目标，`all` 仅接受明确的多目标，不能解决身份冲突。黑名单操作的 `save` 表示将持久化列入待审计划。按摘要核对每一步及依赖。 |
| `change --apply/--verify` | `change_apply`、`change_verify` | 以 64 位计划摘要获取含相同确认值的人工 CLI 命令。执行后用 32 位执行 ID 及 `verify` 授权回读。命令细节在本机审阅。运行态、保存应答和启动配置独立核验。仅收到保存应答时仍为 `needs_review`，人工 CLI 退出 4。 |
| `timeline`、`trend` | 同名工具 | 按选定控制器的观测时间回放。采样缺口、身份冲突和离线会中断漫游推断。 |
| 观测与固定批次证据 | `current`、`collections`、`members`、`model`、`reproject`、`refresh` | 前五项只读。按批次和设备键回放或内存重建。显式补采需正向选择器及清单内目标，授权必须覆盖所选设备和采集维度，可指定 `dimension`。 |

规划时核对完整计划 ID、步骤依赖和保存规程摘要。保存已应答但缺启动证据时，只有已审计划中紧随已核实封禁的同控制器、同 MAC、在线身份复核通过的关联踢线可以继续。整单仍待人工复核。保留执行 ID，禁止自动重发。复核时服务再次核实令牌、当前策略及控制器身份。全环境权限变为局部权限时须重新发起复核，并按当前身份核对回执归属。撤权不会抹去已完成的操作。

## 只读排障

有站点限制的 HTTP 用户可直接使用批次选择、AP 主备核对和当批风险汇总提示（`wireless_collection_selection`、`wireless_ap_redundancy`、`wireless_risk_triage`）。服务仅提供当前目录可完成的工作流，按授权清单裁剪控制器、历史成员、条数和证据。每页默认 50 项，最多 100，续页时保持筛选条件并传 `offset=next_offset`。查询仅读本地数据。对象键用于关联，权限仍由服务在每次调用时核验。

| 目标 | 工具 | 操作 |
|---|---|---|
| 日常巡检 | `wireless_patrol` | 仅读取授权范围，先看证据缺口和来源。用 `focus=ap` 或 `focus=redundancy` 聚焦。历史标签只作复核线索。手工对比时同时传 `before` 和 `after`。只有 `comparable=true` 时才判断变化，待核告警不能直接认定为业务中断 |
| 按 AC 核对采集时效 | `wireless_coverage` | 默认当前授权范围，按 `device_key` 限定。区分最近尝试与原始观测，回退也可能过期 |
| 核对主备登记 | `wireless_redundancy` | 可传 `collection_id`。先核对完整性、历史标志和时效。样本按原批次进入 `wireless_ap_peers`，单侧可见不证明失去保护 |
| 确认数据范围 | `wireless_controller_list`、`wireless_controller_get` | 可按管理地址 `mgmt_ip` 精确找到控制器，用同一批次和 `device_key` 核对控制器容量和剩余许可，缺值时报告未知。最近尝试失败时说明回退及实际采样时间 |
| 选择批次 | `wireless_collection_resolve` | 已指定批次时直接沿用，否则传授权查询短名（如 `operation=ap.list`），保留已知的 `device_key`。仅目标为 `risk.summary` 或 `risk.list` 时可传 `rule` 按该规则所需维度选批。只有唯一的 `recommended=true` 行可自动选取。其余情况报告覆盖、时间和 `reasons`，不混用多个批次或自动补采 |
| 查配置 | `wireless_config_aps`、`wireless_config_services` | 固定批次和设备，区分 AP 声明、组成员、模板与静态认证链 |
| 对账 AP | `wireless_ap_check` | 同批次、同一控制器，可选 `ap_key`。核对配置与运行清单、分组和型号。仅在配置中出现不能判定离线，时间不可比时保留独立事实并报告缺口 |
| 核对有效值 | `wireless_radio_check`、`wireless_service_check` | 前者按 AP 键和可选射频编号，后者使用 `wireless_bss_list` 返回的完整 BSSID 作为 `target`。逐项报告差异与缺口 |
| 查 AP | `wireless_ap_list`、`wireless_ap_get`、`wireless_radio_list`、`wireless_bss_list` | 按正整数 `ap_id` 或 `ap_ip` 精确查找。编号仅在控制器内有效。`inventory_only=true` 仅读清单，终端数留空。核对 `evidence_issues[].affected_fields`，缺口仅影响 `clients` 时可沿用身份。确认 `unique=true` 后从 `object.ap_key` 下钻，射频与 BSS 可进一步指定 `radio_id` |
| 核对 AP 主备 | `wireless_ap_peers` | 沿用同一行的 `collection_id`、`device_key`、`ap_key`。按 `relation` 区分主备配对、同角色冲突、共用空闲登记和缺证。仅单边可见不能证明没有对端，单台 AP 的隧道角色不能代表整机角色 |
| 查终端 | `wireless_client_list`、`wireless_client_associations`、`wireless_client_diagnose`、`wireless_auth_sessions` | 按 IP 或 MAC 核对候选。会话查询使用完整 MAC，逐项注明接入和授权 VLAN 的证据。名单可传 `weak=true` |
| 查当批风险 | `wireless_risk_summary`、`wireless_risk_list` | 按当前策略汇总原始发现条数，保留 `confirmation` 筛选查明细。`observed` 表示观测到规则条件，`needs_verification` 表示待核实。条数不能直接当作故障设备数 |
| 复验风险 | `wireless_assessment_list`、`wireless_risk_compare` | 指定两次同范围已保存巡检的批次 ID 为 `before` 和 `after`。缺证、策略变化或对象不再出现均不能证明风险解除 |

射频排障先确认观测范围。指定固定批次时使用 `wireless_radio_list` 读取该批次的利用率、信道和噪声。只有站点权限的用户也从这里开始。环境级 `wireless_rf` 汇总体检不接受批次标识，不能用它替代历史证据。高利用率或高噪声本身无法证明干扰来源。核对配置需要 `wireless_radio_check`。只有明确要求补采且获得授权后才进入采集流程。

统一入口可通过 `netops_operation_search` 查询原生操作 ID，再经 `netops_operation_read` 执行。将示例中的批次和设备键换成授权范围内相应维度的实际值。

```jsonl
{"name":"netops_operation_read","arguments":{"operation":"wireless.controller.list","arguments":{"mgmt_ip":"192.0.2.1"}}}
{"name":"netops_operation_read","arguments":{"operation":"wireless.collection.resolve","arguments":{"operation":"ap.list","device_key":"AC"}}}
{"name":"netops_operation_read","arguments":{"operation":"wireless.ap.list","arguments":{"collection_id":"BATCH","device_key":"AC","ap_id":3,"inventory_only":true}}}
{"name":"netops_operation_read","arguments":{"operation":"wireless.ap.peers","arguments":{"collection_id":"BATCH","device_key":"AC","ap_key":"AP"}}}
{"name":"netops_operation_read","arguments":{"operation":"wireless.ap.check","arguments":{"collection_id":"BATCH","device_key":"AC"}}}
{"name":"netops_operation_read","arguments":{"operation":"wireless.client.associations","arguments":{"collection_id":"BATCH","target":"192.0.2.10"}}}
{"name":"netops_operation_read","arguments":{"operation":"wireless.client.diagnose","arguments":{"collection_id":"BATCH","target":"192.0.2.10"}}}
```

`wireless_current` 仍要求完整环境读取权限。显式补采 `wireless_refresh` 需要覆盖所选设备与维度的采集权限和正向选择器，服务校验清单身份和设备数量。交互采集或监听必须明确指定目标，全量采集走托管任务。升级时先核对 `result_version`，采集和预览为 3，缓存刷新和监听为 2。个人 stdio 仅可按授权同步补采。

站点用户可在授权范围内使用 23 项设备范围查询。原有完整批次查询按原权限执行。定向补采的目标、能力、授权与回执见[采集契约](atomic-evidence.md)。下钻和续页使用返回的 `next_actions`，紧凑入口读取 `_meta["gatework.dev/next_actions"]`。同 IP 多候选须保留原始目标。两次巡检间的 `incomparable` 不能关闭风险。

## 固定版本验收

使用含配套 netops、Wireless、netops-cli 和 net-mcp 代码的联合构建验收无线巡检及 23 项查询，复核 `suite.lock.json` 与授权目录。使用对应 Wireless 源码的 `docs/inspect.md`、`docs/inspect-schema.json` 和 `docs/inspect-mcp.json` 核对字段与样例。独立构建在本仓库根目录执行。

```sh
export GOWORK=off
go test ./...
```

使用临时目录、合成快照和回环 SSH 控制器执行以下验收。脚本分别比对 `wireless inspect`、`netops evidence`、stdio 与 HTTP 的查询页，不调用外部模型。

```sh
python3 -B scripts/verify-routes.py --domains wireless --parallel-transports
```

验收会对照原生 CLI 的状态、版本和允许显示的事实，核对默认字段、单次授权和无写入的人工交接。若只测试已构建的 HTTP 入口，可用 `python3 -B scripts/verify-wireless.py --skip-codex --lab bin/wireless-lab`，保留实验资料的目录须为新目录。

### 离线助手示例

> 在 lab 的部分快照定位 192.0.2.10。列出终端 MAC、控制器、AP 编号、信道、接入 VLAN、授权 VLAN 和缺测控制器。只做离线查询。

使用本次导入返回的快照 ID。合成样本应命中 `02:00:5e:10:00:01`，控制器 `ac1`，AP 编号 3，Radio 1，信道 44。接入 VLAN 为 100，802.1X 授权 VLAN 为 120。`ac2` 的终端命令回执为 `timeout`。单独授权查询才能显示 `alice`、`AP-1F-01` 和 `Corp`。

> 在完整快照仅选择 id=ac1，为 192.0.2.10 设计静态封禁。列出目标 MAC、步骤依赖、审阅摘要和解除封禁方法。只做离线规划。

## 同一批次内排障

具备完整环境读取权限时，先用 `wireless_current` 核对来源和时间，再用 `wireless_collections`、`wireless_members` 确定同一个 `collection_id` 和 `device_key`。用 `wireless_model` 读取 `coverage`、`controller`、`clients` 和 `aps`。通过 `mac` 或 `ip` 精确定位终端，用同设备返回的 `ap_key` 和 `radio_id` 查 `radios`。筛选阈值 `min_usage_percent` 包含边界，`rssi_below` 使用正值原始读数，严格小于阈值。翻页保留全部条件。结果为 `partial` 时保留事实并报告缺口，不能根据空页确认健康。

完整目录示例使用合成终端。将 `BATCH` 和 `AC` 替换为同一批次的标识和成员设备键。请求不会访问控制器。

```json
{"name":"wireless_model","arguments":{"collection_id":"BATCH","device_key":"AC","table":"clients","mac":"0200-5e10-0001","ip":"192.0.2.10","limit":10}}
```

MAC 与 IP 同时指定时取交集。查不到时分别验证输入和 `coverage`，核对采样时间。按 `ap_key` 查射频时，`min_usage_percent: 0` 表示必须有实测值。只想查看全部射频时省略该条件。紧凑目录使用 `netops_operation_read`，将 `operation` 设为 `wireless.model` 并沿用上述 `arguments`。

## 恢复与隔离验证

个人 stdio 和托管 HTTP 使用独立的 `GATEWORK_HOME`。带有托管策略、安全库或部署凭据的根目录不能用于个人 stdio。需要跨入口核对时，使用独立的授权测试环境和相同的合成证据，保留原有服务策略和身份边界。

停止测试环境的写入者并一致备份 SQLite。恢复后先检查数据库完整性，再按原批次、设备、表和筛选条件逐页核对 `rows`、`total`、`observations`、状态及 `result_version`。恢复验收期间不发起补采，发现未决处置先由人工复核。生产环境还需按 [Wireless 上线检查表](https://github.com/gatework/wireless/blob/v0.26.0/docs/production.md) 核对配置、凭据、快照和执行日志。
