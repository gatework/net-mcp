# Baseline 配置巡检与复验

`/mcp/baseline` 绑定当前环境的清单、策略和工件目录。默认使用[原子工具](atomic-evidence.md)。个人 stdio 未授额外权限时有 4 个基线工具，`--allow sensitive_read` 可读 11 项，再授予 `collect` 可补采指定单台。下表对应 `net-mcp --catalog full` 和 `net-mcp serve --baseline-catalog full` 的兼容目录。正式复查使用版本 6 的正式报告和观测时间更晚的独立配置证据。历史报告仅可解释。人工下发时必须提供经批准的工单。实际可用项由服务、角色和调用范围决定。设备变更均止于人工交接。

| 原生入口 | MCP 工具 | 使用方式 |
| --- | --- | --- |
| `snapshot list/show` | `snapshot_list`、`snapshot_show` | 默认枚举配置快照。比较同一设备范围成员的观测时间，记录所用 ID、配置摘要、视图和缺档原因。执行后续查询时传同一个 `snapshot`。 |
| `cache status/import`、`collect` | `cache_status`、`cache_import_preview`、`collect` | 预览工件目录中的备份，按清单导入。采集需要 `collect` 授权，正式导入由本机 CLI 完成。 |
| `checks`、`coverage`、`capabilities` | `checks`、`coverage`、`coverage_live`、`capabilities` | 查专项、规则和厂商维度。规划前核对该平台及规则是否支持检查、脚本、执行和回读。 |
| `check`、`report` | `check`、`report`，各自的 `_live`、`_collect`、`_export` | 按设备、专项、规则和严重度筛选。正式检查使用环境策略。报告按适用目标展示达标情况，保留已豁免、未获支持、策略停用和缺证结果。 |
| 试算候选策略 | `check_trial`、`check_trial_export` | 传相对路径 `policy` 离线试算。报告带试算标识和策略 SHA-256。需要正式销项或制定整改计划时，从环境正式策略重新生成报告。 |
| `survey` | `survey`、`survey_live`、`survey_draft` | 用 `quorum` 设置共识比例，检查分布与覆盖情况。导出的 YAML 草案可以直接传给试算工具。 |
| `explain` | `explain`、`explain_live` | 按 `target` 规则、`device`、`interface` 定位偏离。离线时也可以给 `report` 传入已保存的原生 JSON，查看当次证据。 |
| `recheck` | `recheck`、`recheck_collect`、`recheck_live` | 传原生 JSON 报告，按设备、检查项和对象重新取证。离线复验指定独立配置快照。分别列出配置已修复、仍未关闭、已豁免、对象消失、不适用、策略变化和证据不足。复用和回退不销项，业务恢复另验。 |
| `change` | `change_plan`、`change_show`、`change_show_file`、`change_export`、`change_apply`、`change_verify` | 从正式报告、目标工件或固定快照设计。按摘要或计划工件审阅，导出分阶段脚本。执行交接使用 64 位计划摘要。人工执行后，联机回读使用该次的 32 位执行 ID。 |
| `settings show/validate/import` | `settings_show`、`settings_validate`、`settings_import_preview`、`settings_import` | 查看和校验当前设置、预览候选工件。正式安装通过人工命令完成。 |

未传 `snapshot` 时，离线查询遵循环境设置中的默认配置快照，若未配置则读取本地配置缓存。询问“最新快照”时，先给 `snapshot_list` 传入设备范围，再用 `snapshot_show` 比较相同成员的 `observed_at`，最后向巡检工具显式传入选定 ID。同范围出现时钟交错或持平时，列出无法区分的候选。

配置证据可以来自同一环境中的其他套件。显式选用运行快照时，Baseline 按成员核对完整配置命令及其回执、摘要与视图。缺项或互相矛盾的回显会影响证据覆盖率。协议响应保留缺项原因，巡检时应连同设备和规则一并报告。

JSON 报告可交给 `explain`、`recheck` 和 `change_plan`。内联的 `report-format` 支持 JSON、矩阵、文本和表格，导出的 `format` 另支持 XLSX。采集并导出报告时，在同一次 `check_collect` 或 `report_collect` 调用内设置 `export` 格式，报告对应本轮数据。导出后使用 MCP 返回的相对路径。需要安装候选策略时，先按组织流程审核。

## 在 Codex 中验收

注册端点后，新开 Codex 会话，输入：

> 用 Baseline MCP 在 lab 找到包含 LAB1-10-SW01 的最新配置快照，核查 service.telnet 和 snmp.default_community。列出快照 ID、每项结论、脱敏配置行，以及同一批次缺少配置的设备。只做离线查询。

> 用 Baseline MCP 在 lab 对比 LAB1-10-SW01 两批配置。先从较早快照导出正式 JSON 报告，再用新快照按对象复验 clock.timezone。列出前后观测和仍未关闭的偏离。只做离线复验。

> 用 Baseline MCP 针对 lab 的 LAB1-10-SW01 设计 ntp.servers 整改。先核对策略和平台能力，列出计划摘要、命令、验证和回退条件。只做离线设计。

共享 lab 的合成样例中，较新配置的观测时间为 `2026-01-09T23:16:40Z`，快照 ID 为 `6a586f2d288115d13e30042d5e8375ddd489073ca6b54812a7f39fbfac693354`。预期 `LAB1-10-SW01` 同时存在 Telnet 和弱 SNMP 团体名两项偏离。`LAB9-GONE` 缺少配置。较早的快照为 `03610dd88d4729f100fd72ea4c5fde3abdade5c0cadc7e35a39f68a0cb5ee57b`，其时区偏离可用较新快照复验。

在有相邻套件源码和已登录 Codex CLI 的本地环境中运行验收。脚本生成独立清单、策略、固定时间的配置备份和回环 SSH 交换机。

```sh
make build-local
make check-local
python3 scripts/verify-baseline.py
```


### 自动化调用约束

先校验 `schema=gatework.operation.v2`、`operation`、`result_version` 和 `status`，再读取 `result`。保留 `request_id`、证据来源、观测时间和快照 ID。部分结果允许同时包含确定的违规，不能把规则停用、平台不支持、不适用或豁免解释为缺少采集。固定批次不建议改查实时数据。

`change_plan` 的 `readiness=review_only` 表示只可审阅，`reasons` 列出缺少凭据绑定、人工动作、被阻断动作或没有可执行动作的原因。`change_apply` 返回 `requires_operator`，不执行设备命令。人工核实摘要、审批工单和清单后方能进入本机流程。当前平台自动下发资格数为零。
