# Baseline 配置巡检与复验

`/mcp/baseline` 绑定当前环境的清单、策略和工件目录。默认使用[原子工具](atomic-evidence.md)。个人 stdio 未授额外权限时有 4 个基线工具，`--allow sensitive_read` 增加诊断与复验能力，具体数量以完整分页目录为准，再授予 `collect` 可补采指定单台。下表对应 `net-mcp --catalog full` 和 `net-mcp serve --baseline-catalog full` 的兼容目录。正式复查使用版本 6 的正式报告和观测时间更晚的独立配置证据。历史报告仅可解释。人工下发时必须提供经批准的工单。受管 HTTP 上保存、导出自举草案、签发计划三类请求均止于本机人工交接。实际可用项由服务、角色和调用范围决定。设备变更均止于人工交接。

个人和托管的 Baseline AI 目录仅向有 `sensitive_read` 权限的会话提供 `baseline_patrol`。工具列表保留结果页字段和类型。需要完整输出契约时，使用当前工具的 `_meta["gatework.dev/output_schema"]` 地址读取资源。

| 原生入口 | MCP 工具 | 使用方式 |
| --- | --- | --- |
| `status`、`waivers` | `status`、`waivers` | 查看离线概览、证据缺口和到期豁免。豁免声明按适用清单计算，即使未触发也能显示。 |
| `standard show/suggest` | `standard_show`、`standard_suggest` | 获取现行要求、调查建议和支持度。默认最少 3 台独立设备支持，比例达到 60%。 |
| `standard preview/save` | `standard_preview`、`standard_save` | 单站点或单设备、单检查项限定试算。本机客户端须支持表单。用户明确勾选本次范围后才可保存。 |
| `snapshot list/show` | `snapshot_list`、`snapshot_show` | 默认枚举配置快照。比较同一设备范围成员的观测时间，记录所用 ID、配置摘要、视图和缺档原因。执行后续查询时传同一个 `snapshot`。 |
| `cache status/import`、`collect` | `cache_status`、`cache_import_preview`、`collect` | 预览工件目录中的备份，按清单导入。采集需要 `collect` 授权，正式导入由本机 CLI 完成。 |
| `checks`、`coverage`、`capabilities` | `checks`、`coverage`、`coverage_live`、`capabilities` | 查专项、规则和厂商维度。规划前核对该平台及规则是否支持检查、脚本、执行和回读。 |
| `check`、`report` | `check`、`report`，各自的 `_live`、`_collect`、`_export` | 按设备、专项、规则和严重度筛选。正式检查使用环境策略。报告按适用目标展示达标情况，保留已豁免、未获支持、策略停用和缺证结果。 |
| 试算候选策略 | `check_trial`、`check_trial_export` | 传相对路径 `policy` 离线试算。报告带试算标识和策略 SHA-256。需要正式销项或制定整改计划时，从环境正式策略重新生成报告。 |
| `survey` | `survey`、`survey_live`、`survey_draft` | 用 `quorum` 设置共识比例，检查分布与覆盖情况。导出的 YAML 草案可以直接传给试算工具。 |
| `explain` | `explain`、`explain_live` | 按 `target` 规则、`device`、`interface` 定位偏离。离线时也可以给 `report` 传入已保存的原生 JSON，查看当次证据。 |
| `recheck` | `recheck`、`recheck_collect`、`recheck_live` | 传原生 JSON 报告，按设备、检查项和对象重新取证。离线复验指定独立配置快照。分别列出配置已修复、仍未关闭、已豁免、对象消失、不适用、策略变化和证据不足。复用和回退不销项，业务恢复另验。 |
| `change` | `change_plan`、`change_show`、`change_show_file`、`change_export`、`change_apply`、`change_verify` | 统一目录通过固定的正式报告、完整问题清单与范围摘要设计。旧入口使用本机人工交接。按摘要或计划工件审阅，导出分阶段脚本。执行交接使用 64 位计划摘要。人工执行后，联机回读使用该次的 32 位执行 ID。 |
| `settings show/validate/import` | `settings_show`、`settings_validate`、`settings_import_preview`、`settings_import` | 查看和校验当前设置、预览候选工件。正式安装通过人工命令完成。 |

未传 `snapshot` 时，离线查询遵循环境设置中的默认配置快照，若未配置则读取本地配置缓存。询问“最新快照”时，先给 `snapshot_list` 传入设备范围，再用 `snapshot_show` 比较相同成员的 `observed_at`，最后向巡检工具显式传入选定 ID。同范围出现时钟交错或持平时，列出无法区分的候选。

配置证据可以来自同一环境中的其他套件。显式选用运行快照时，Baseline 按成员核对完整配置命令及其回执、摘要与视图。缺项或互相矛盾的回显会影响证据覆盖率。协议响应保留缺项原因，巡检时应连同设备和规则一并报告。

JSON 报告可交给 `explain`、`recheck` 和 `change_plan`。内联的 `report-format` 支持 JSON、矩阵、文本和表格，导出的 `format` 另支持 XLSX。采集并导出报告时，在同一次 `check_collect` 或 `report_collect` 调用内设置 `export` 格式，报告对应本轮数据。导出后使用 MCP 返回的相对路径。需要安装候选策略时，先按组织流程审核。

## 在 Codex 中验收

注册端点后，新开 Codex 会话，输入：

> 用 Baseline MCP 在 lab 找到包含 LAB1-10-SW01 的最新配置快照，核查 service.telnet 和 snmp.default_community。列出快照 ID、每项结论、脱敏配置行，以及同一批次缺少配置的设备。只做离线查询。

> 用 Baseline MCP 在 lab 对比 LAB1-10-SW01 两批配置。先从较早快照导出正式 JSON 报告，再用新快照按对象复验 clock.timezone。列出前后观测和仍未关闭的偏离。只做离线复验。

> 用 Baseline MCP 针对 lab 的 LAB1-10-SW01 预览 ntp.servers 整改。先核对正式报告和平台能力，说明所有关联问题、验证和回退条件。只做离线设计。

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

## 在对话里区分改标准和改设备

统一目录查找 `baseline.standard.preview`，传入固定的 `snapshot`、`select: ["site=LAB1"]`、`check: "ntp.servers"` 和 `params: {"servers":["192.0.2.80","192.0.2.81"]}`。也可用同一范围的 `recommendation` 替代 `params`。展示范围、受影响数量、放宽、缺证及 `preview_sha256`。续页需同一 `revision`，分页不会改变确认摘要。

### 从列表继续处理

“全网目前哪些配置不符合要求”和“上周整改还有哪些未完成”先查看 `baseline.status`。展示时按当前顺序保存每条 `priority` 的 `group_ref` 和对应的 `next_actions`。用户说“展开第二项”时，沿用上次展示的第二项请求，保持环境、筛选和证据不变。若上次展示经过重排，使用展示后的对应行。没有列表、序号越界或原版本失效时，请用户先确认列表。检索工具只负责查找操作，不能自行恢复会话。

追问“上周整改还有哪些设备没验完”时，在 `baseline.status` 上传入 `pending=true`，令 `since` 和 `until` 分别为上周的 UTC 登记起止日期（YYYY-MM-DD，含首尾两天），展示所用日期。读取 `pending_changes.rows`，每行是一台设备的一次登记，按 `device_key` 区分设备。沿用 `next_actions` 翻页，旧引用过期时重新查询。可用 `reason` 限定待验原因，如 `manual_pending` 或 `runtime_pending`。`tracking` 与明细使用相同的登记日期、原因和设备范围。分别展示 `pending_devices` 台设备、`pending` 次登记和 `pending_rows` 条明细。`complete` 仅统计系统已核验，`manual_accepted` 另计人工验收。外部工单交给人工关闭。若 `tracking.partial` 为真，说明历史读取不完整，不能把空页解释成全部完成。登记编号、工单和设备名称仅供本地核对。

“把站点的 NTP 标准改为这两台服务器”走标准试算。“把设备的 NTP 改成当前标准”走设备整改。只说“把 NTP 换成这两台”时，先问用户要调整今后的检查要求，还是按现行标准整改设备。“等我确认后再生成”、“确认一下保存的影响”和“等主管同意再保存”都只读。检索命中仅代表建议操作，无法授权持久化。专用原子目录不含待验和草案操作，可交由获授权的统一目录或本机处置。

跨页预览时用 `action_summary` 展示全量动作及每类组数。核对 `total` 和所有关联的 `required_findings`。若长选区没有内联续页动作，沿用原参数及 `revision`，把 `next_offset` 传为 `offset`。`split_review_required` 要求拆分并逐批重新预览，不得缩短选择后沿用旧摘要。标准试算返回的 `plans_reviewed=false` 表示没有核对指定计划，不能解释为没有受影响的计划。

### 何时可以保存

本机使用 `net-mcp --catalog compact --allow sensitive_read,plan,save`。完整工具名可通过 `netops_operation_search` 精确查找。请只在用户明确要求保存本轮结果时提交请求。服务会在同一权限目录重新预览，向支持 MCP 表单的 stdio 客户端发送 `elicitation/create`。用户须勾选本次范围并提交。客户端不得自动填写或代答，用户不用手工抄写摘要。每次请求都需新确认。拒绝、取消、未勾选、超时或无法重放时停止，不能自动重试。表单仅表示客户端对本次操作的确认，正式工单和人员审批仍由原有流程负责。

| 工作 | 确认前保留的输入 | 保存结果 |
|---|---|---|
| 调整检查标准 | 沿用 `baseline.standard.preview` 的参数，把 `preview_sha256` 传给 `baseline.standard.save` 的 `confirmed_preview_sha256`，另给唯一 `name` | 仅保存候选，正式标准和设备保持原状 |
| 按正式报告整改 | 用 `baseline.finding.repair_preview` 传 `report_ref` 和 `group_ref` 或 `finding_ids`。逐页核对全部关联项，向 `baseline.change.plan` 传同一 `report_ref`、选定的全部完整 `finding_ids` 和 `scope_sha256` | 仅生成审阅计划，不执行。预览缺少范围摘要时先处理阻塞项 |
| 独立自举草案 | 在 full stdio 目录用 `baseline.survey` 传固定快照及 `draft=true` 只读检查，按相同条件请求 `baseline.survey.draft` | 仅导出独立 YAML 工件，不改变正式设置 |

未支持表单、无只读预览权限、旧式无固定范围的设计或无状态 HTTP 将返回 `requires_operator`。这表示没有保存，`result` 为空。请读取 `issues[0].instructions` 和 `cli_template`，按原参数和返回的引用在本机复核。模板中的占位符需按本机实际参数替换。客户端不应执行模板。权限不足或参数不合法仍会被拒绝。

发布、回退、豁免续期、人工登记限本机 CLI。通过修改标准得到的合规结果不能用于证明设备已修复。配置复验与业务恢复分别记录。
