# 从 MCP 调用批次和模型

## Baseline 默认工作流

同一环境下先按正式报告选择 `device_key`、`rule` 与 `finding_id`。有 `baseline_standard_explain` 时用 `report_ref` 解释历史来源，或用固定快照、批次解释当前标准。按 `baseline_diagnose` 的后续操作调用 `baseline_finding_repair_preview`。向用户列出所有 `required_findings` 和关联影响，等待逐项确认。预览不签发、不批准、不执行。若来自巡检，原样保留设备、规则、批次与 `patrol_ref`，核对失败时不可按第一条结果替代。

统一目录允许检索 `baseline.policy.impact` 时，传入环境工件目录内的 `policy` 与固定 `snapshot`。以相同参数和 `revision` 分别使用 `offset`、`layer-offset` 续读对象和层。策略放宽造成的判定变化不能销项。受控的 `baseline.change.plan` 接受 `report_ref`、`finding_ids` 和可选的 `scope_sha256`，需要独立的计划权限。不得自动把建议范围当成批准。

先读取本次连接已授权的 `tools/list`，一直跟随 `nextCursor` 到末页。按 `_meta["gatework.dev/operation"]` 解析 `next_actions[].operation` 的实际工具名。切换版本后不要复用旧映射。

- 目录包含 `baseline_device_resolve` 时，可按设备名、资产 ID 或管理地址获取设备键，歧义时向用户确认。用 `baseline_sources` 查已有证据。只有用户指定最近可信观测才传 `latest=true`。单项复验筛选同时提供设备键、`report_ref` 和 `finding_id`。
- 目录包含 `baseline_report_list` 时，值班人员可先列出报告。仅在用户明确要求最近两份且范围和顺序唯一时采用配对建议。用 `baseline_risk_compare` 传入 `before_ref`、`after_ref`，核对可比范围及缺证。生成时间只用于选择报告，不能判定修复。
- 支持分组时，用 `group_by` 取得完整范围统计，再将 `group_ref` 和原 `report_ref` 一起交给问题或缺证查询。动态评估返回 `assessment_ref` 时后续步骤保持同一证据和规则，出现 `assessment_changed` 要重新评估。精简视图中的行可以共用结果级设备和证据引用。
- 可用 `python3 -B scripts/verify-baseline-intent.py --net-mcp /path/to/net-mcp` 在配套候选上运行中文检索评测。它使用空白环境，只调用目录检索，分别统计首项、前三项命中和歧义追问，未调用外部模型。

以下操作同时适用于旧原子目录。

1. 从 `baseline_rules` 获取规则。用 `baseline_collections` 查已有批次。若已有离线快照，用 `baseline_members(snapshot_id)` 获取设备键。
2. 向 `baseline_assess` 传 `device_key` 和 `snapshot_id` 或 `collection_id`。向 `baseline_findings`、`baseline_gaps` 传相同条件或正式报告 `report`。报告名相对当前环境的 `artifacts/`。分页续传 `next_offset` 为 `offset`，另带原 `revision`。
3. 向 `baseline_diagnose` 传原输入、`device_key` 和 `finding_id`。只采用结构化依据。缺证时遵循 `next_actions`，不自动刷新。
4. 以原报告和另一份固定证据做 `baseline_compare` 或 `baseline_recheck`。原子目录中后者绑定 `baseline.finding.recheck`。比较通过只表示一次观测。配置销项与服务恢复分开判断。

默认读目录按身份过滤。个人 stdio 默认公开规则、批次、成员和当前证据 4 项。显式指定 `--allow sensitive_read` 后开放证据、诊断和复验，使用 `--allow sensitive_read,collect` 可以同时授权单设备采集。显式授予采集权限且允许采集配置后可见 `baseline_refresh_one`，只接受单个设备键，stdio 还可指定环境。下文通用批量刷新参数仅适用于显式兼容目录的 Baseline 或其他支持的模块。HTTP 批量使用受控采集任务。模式切换后应丢弃旧客户端缓存的工具参数。

默认 stdio 与 `--catalog compact` 均直接展示获权的原子工具。两者和 HTTP 统一入口 `/mcp` 另提供受控操作。先用 `netops_operation_search` 搜索操作 ID，再按返回的 `tool` 传入 `operation` 与 `arguments`。例如用 `netops_operation_read` 调用 `{"operation":"baseline.capabilities","arguments":{}}`。个人 `--catalog baseline-ai` 和默认 HTTP 模块入口 `/mcp/baseline` 只提供原子工具，批量任务需管理员单独启用。

| 用途 | 可按权限检索的操作 |
|---|---|
| 能力和计划审阅 | `baseline.capabilities` 查询能力，`baseline.change.show` 需要 `sensitive_read` |
| 设计与工件导出 | `baseline.change.plan` 需要 `plan`。另授 `save` 后可使用 `baseline.change.export`、`baseline.check.export`、`baseline.report.export` |
| 人工交接 | `baseline.change.apply` 只返回 `requires_operator` 和管理主机命令，网关不会写设备 |

## 发现

在会话建立后使用 `resources/list`、`resources/read`。例如读取 `gatework://capabilities/wireless`。响应的 `gatework.capabilities.v1` 文档为每项操作列出原生 ID、实际工具名、作用、可用参数名、必填项和可选的模型表。资源只描述本次投影可用的操作。实际调用仍经权限、参数、资源限制和审计检查。资源没有设备数据和动态状态。

紧凑入口的每项 `tool` 表示实际调用入口。如果是 `netops_operation_read` 或 `netops_operation_run`，使用 `operation`、`arguments` 两个字段。其他工具直接接收业务参数。按完整 ID 调用 `netops_operation_search` 可以查阅输入和输出 schema。完整目录的工具名把点替换为下划线。个人 stdio 默认使用紧凑目录。完整目录需指定 `--catalog full`，两种模式只展示当前允许的操作。

## 操作顺序

下表的前缀可取 `swtele`、`fabric`、`wireless` 或 `baseline`。HTTP 由服务固定环境，stdio 可以传入 `environment`。

| 操作 | 传入 | 取回 |
|---|---|---|
| `current` | 可选 `device_key`、`dimension` 数组、`limit`、`offset` | 最近尝试、状态、来源与最近有效观测。按 `next_offset` 续页 |
| `collections` | 可选 `limit`、`before` | `result.collections` 中的批次、起止时间、成员数及失败数。按 `next_before` 续页 |
| `members` | `collection_id` | 当时的设备 ID、`device_key`、平台、来源、失败码和观测数 |
| `model` | `collection_id`、`device_key`、可选 `table` | `rows`、`total`、`observations`。每条观测有 ID、独立时间与来源 |
| `refresh` | 非空 `select`，可加 `exclude`、`dimension` 数组 | 请求新的只读采集，按 `result.collection_id` 核对新批次。保存此前的批次和结果 |

批次、成员和模型都是离线查询。每页默认 50 项，最多 100。成员和模型支持 `offset`，下页使用 `next_offset`。依据 `issues` 判断空表与采集缺口，不能从 `partial` 推断设备离线或健康。使用 `next_actions` 中的结构化参数继续查询，紧凑入口同时提供权限过滤后的 `gatework.dev/next_actions`。

| 模块 | 表名，第一项为默认 | 主要限制 |
|---|---|---|
| swtele | interfaces、aggregates、mac、arp、system、resources、optics、neighbors、routes、routing_peers | 仅本域采集。刷新绕开外部生产者 |
| fabric | nve_vnis、nve_peers、bgp、port_channels、mac | 只投影支持的交换平台与命令 |
| wireless | clients、controller、aps、radios、dot1x_sessions、mac_sessions、bss、ip_conflicts、blocked_macs、configuration、coverage | 当前支持 H3C 控制器全表，终端关联与认证分开取证 |
| baseline | nac、interfaces、bindings、services、coverage、compliance | 只读原备份与同批次已保存的评估。未评估时保留缺口 |

四域的完整证据视图要求各自的环境权限。限站点的 Fabric 身份可以使用 `fabric.collections`，列表仅统计历史批次中已授权的成员。固定批次匿名查询、补采预览及各字段授权见 [Fabric 操作指南](fabric-coverage.md)。查询使用 `read`，基线模型另要求 `sensitive_read`，刷新使用 `collect`。带站点或设备限制的身份不开放完整环境视图。模型无命令正文、配置原文和凭据。IP、MAC 等标识符仍需按运维数据处理。

无线设备范围受限时，从 `wireless.controller.list` 选择可见的批次与设备，通过按设备授权的 [无线对象查询](wireless-coverage.md) 继续定位。完整表查询 `wireless.model`、`wireless.current` 与 `wireless.reproject` 仍要求完整环境读取权限。

## 按原始回执重新解析

`fabric.reproject` 和 `wireless.reproject` 均要求环境读取权限，只接受当前环境内固定的批次、设备键、表和分页参数。完整目录直接调用 `fabric_reproject` 或 `wireless_reproject`。紧凑目录可使用下面的调用。

```json
{"name":"netops_operation_read","arguments":{"operation":"fabric.reproject","arguments":{"collection_id":"BATCH","device_key":"KEY","table":"segments","limit":20}}}
```

| 领域 | 默认表 | 其他表 | 解析契约 |
|---|---|---|---|
| Fabric | `segments` | `bindings`、`peers` | `fabric.observation/1` |
| 无线 | `bindings` | `aps` | `wireless.observation/1` |

只在当前查询中解析命令回执，不写库、不连接设备。记录 `result.parser_version`、`result.observations`、`evidence` 和 `issues`。缺逐命令证明可见 `receipt_unverified`，维度与证明不能对应可见 `projection_unverified`。身份、命令或正文摘要冲突会拒绝读取。后续页沿用原批次和同一解析操作。需要新证据时，另行授权并使用带选择器的 `.refresh`。

## 服务资源和故障

HTTP 与 stdio 的 `tools/call` 共享服务连接池，最多 16 个连接，每个管理地址 2 个。每次调用单独分配 5 分钟时限，已有更短期限仍有效。托管 HTTP 监听受该请求的时限和额度约束。客户端可提前取消监听。工具发现不会消耗采集预算。单独授权的托管批量任务在各分组复用同一个服务连接池，分组之间不共用输出额度。任务由服务持有，提交请求返回或断开后继续执行，直至显式取消、服务关闭或达到两小时时限。

单命令终端上限默认 64 MiB。请求累计采集上限为每管理地址 128 MiB、所有地址合计 256 MiB。操作注册表累计允许 32 MiB 的 JSON 结果，含嵌套操作。此限制不涵盖 MCP 信封、协议内重复展示、文件传输或 JSON 编码的瞬时内存。遇到 `limit_exceeded`，先核对已提交的批次 ID，再缩小目标范围或分页。中断和超限均不能证明已发生的写入已撤销。

## 调用示例

以下是统一端点的 `tools/call` 参数。将示例中的 ID 和设备键替换成上一步返回值。

```json
{"name":"netops_operation_read","arguments":{"operation":"wireless.collections","arguments":{"limit":5}}}
```
```json
{"name":"netops_operation_read","arguments":{"operation":"wireless.members","arguments":{"collection_id":"BATCH"}}}
```
```json
{"name":"netops_operation_read","arguments":{"operation":"wireless.model","arguments":{"collection_id":"BATCH","device_key":"KEY","table":"clients","limit":20}}}
```

仅在明确需要访问设备并获授权时执行下一项。操作可能写入本地证据和缓存。不要自动重试，先核对已提交 ID。若需要按年龄复用证据，使用原生 `collect` 的参数并检查其来源说明。

```json
{"name":"netops_operation_run","arguments":{"operation":"wireless.refresh","arguments":{"select":["id=ac1"]}}}
```

将新旧批次分别传给 `netops.diagnose` 的 `collection` 数组，例如 `["wireless=W1","swtele=S1","baseline=B1"]`。需要转发路径时加入目标及对应的 Fabric 批次。诊断不会自动刷新设备。

## 维护

在联调工作区运行 `go run ./testdata/accesscatalog -markdown` 可生成每项操作的用途、权限、范围和必填参数清单。默认 JSON 输出用于比对访问指纹。不要用候选版本的整个目录覆盖已发布的回退清单。更新操作后核对模型表枚举，并运行真实 stdio 测试和本地回环双传输验证。

## 授权、检索和故障处置

个人 stdio、托管入口、资源及后续建议均按当前有效授权裁剪。建议中的工具标识、参数、环境和命令行重新核对，调用时再次授权。建议和目录信息均不能代替授权。托管请求先验身份和参数，再占用设备额度。拒绝请求也要审计。

需要完全离线时，检索中明确说明“离线查询”或“固定批次”，按返回的 `effect` 核对只读操作并传批次。自然语言检索只帮忙选择，不会自动访问设备。存在相近的跨域匹配时可能返回 `clarification`。明确操作 ID 可直接查看输入输出契约。四个 `.refresh` 操作始终要求 `select`，不识别 CLI 的 `--all`。

合法的 `unknown` 保留为证据不足。未登记的提供者状态返回 `invalid_result`。同步工具处理函数异常退出或 panic 时，协议返回 `operation_failed`，日志不记录异常原文。服务等待本次处理及清理结束后释放配额，不重试写操作。遇提交后中断、审计失败或无法确认结果，先查对应批次或执行记录。此隔离不接管扩展自行启动的 goroutine，扩展仍要遵守上下文取消及关闭约定。

## 授权、限额和任务

普通查询按 `current → members → model` 取证。`current` 的 `attempt_id` 和 `source` 记录最近尝试，`collection_id` 与 `observed_source` 指向可用观测。`fallback`、空 ID 或 `partial` 需要在答复中说明。历史查询按环境授权，不能从某个设备的补采权限推断出整个环境的读取权限。配置模型和对象评估还需相应的敏感读取权限。

```yaml
environment: lab
actors:
  observer:
    - role: admin
      modules: [wireless]
      permissions: [collect]
      scope: [id=ac1, id=ac2]
      collect_dimensions: [clients, access_points]
  scheduler:
    - role: admin
      modules: [baseline]
      permissions: [read, collect, collect_bulk]
```

`collect_dimensions` 仅可用于单独授权 `collect` 的规则。每台设备的授权必须同时满足其范围和请求的能力，省略维度会请求默认完整范围，有限授权下会被拒绝。Fabric 的依赖要包含 `configuration`。SWTele 的 `rates`、`counters`、`flap`、`optics` 需要同时授权 `interfaces`。多条规则可以扩大授权，勿给受限身份叠加无限制的 admin 规则。令牌的模块、权限、设备选择与服务的 `--allow` 继续限制最终权限。个人 stdio（完整与紧凑目录）和托管 HTTP 的交互采集、实时查询都需要可解析的本地设备清单与非空正向选择器。托管 HTTP 的限次监听也需要相同目标限制及独立授权。单设备清单请显式指定 ID 或管理 IP。多设备清单拒绝用通配、枚举或 all 整体选中。同步上限 64 台，SWTele 最多 50 台。预览请用 collect.preview，完整采集请使用托管任务。在线读取仍需对应权限，不能借用批处理权限写设备。

托管服务在采集器校验实际目标时复查令牌和当前策略。撤销令牌、缩小授权范围或策略读取失败会阻止后续校验通过。监听同时要求 `watch` 和 `collect`，不会撤回已提交的批次。

需要批量能力时为托管 HTTP 显式启用 `--allow collect,collect_bulk`，同时在策略和令牌中为目标模块显式授予完整范围。令牌签发参数包含 `--permission read --permission collect --permission collect_bulk`。没有 `collect_bulk` 的现有通配管理员、个人 stdio、设备范围受限的令牌均不提供该任务入口。

|调用顺序|参数与核验|
|---|---|
|`baseline.collection.plan`|`{"all":true,"dimension":["configuration"]}`。也可改成 `select` 数组，允许附加 `exclude`。不打开会话，核对目标数、维度、摘要与有效期|
|`baseline.collection.submit`|传回 `job_id` 和 `digest`。十分钟内提交，绑定身份、令牌、环境、选项和设备快照。重复提交只返回已有回执|
|`baseline.collection.status`|传 `job_id`。按 `collection_ids` 分组读取成员。用 `committed_targets` 看发布进度，`completed_targets` 看完整结果|
|`baseline.collection.cancel`|传 `job_id`。请求停止后再查看终态，已经提交的证据保留|

同一入口支持 Wireless、Fabric、SWTele，具体参数由各模块的预览契约决定。完整工具目录把点换成下划线。单管理节点每模块同时运行一个批量任务，最多 1024 台，分组 50 台，支持并行参数的提供者上限为 8。总时限两小时，执行前复核快照，逐组复核策略和令牌，连接前核验设备身份。动态目标尚未解析、设备地址重复、摘要不符或权限不足时禁止执行。批次按组独立发布，不能当成一个原子诊断批次。需要联合诊断时请对涉及设备补采一个完整批次。

网关按设备键核对当前私有清单。Wireless 公共预览省略的名称和站点从清单补齐，Baseline 保留按命名规则派生的角色和标签，再绑定预览摘要。这些属性不随任务票据返回。每组连接前重新检查令牌、授权和设备快照。设备键在预览时冻结。每组通过并发准入、权限复核、预算初始化和启动审计后，网关先将已派发范围写入私有回执，再调用采集器。批次与 `job` 引用在同一 SQLite 事务内提交。服务停止、超时、执行器异常退出时保留已提交批次回执和未完成任务引用。显式取消且没有待核对分组时，保存终态后释放引用。服务重启后未提交的预览作废，未结束的任务显示 `interrupted`。先核对已发布批次与本地任务引用，再为缺失的目标重新预览。系统不会自动重发命令。未完成任务的引用保护和退役流程由本地 `netops history` 管理，终态回执只记录历史标识。正式使用的批次需单独保护。

任务结果版本为 2。未开始数 `unstarted_targets`、派发后待核实数 `unconfirmed_targets`、全部请求维度完整数 `completed_targets` 和已提交但失败或不完整数 `failed_targets` 之和应等于目标总量。新回执的 `committed_targets` 等于后两项之和。旧回执保留原批次 ID 与提交数，设备结果统一列为待核实。

例如 51 台目标在第一组被并发限制拒绝时，任务显示 `interrupted`，51 台未开始，0 台待核实。重复提交同一任务只读取回执。确认有可用额度后应重新预览，再提交新的任务。派发记录落盘后如发生异常且没有可验证的批次，已派发分组保持待核实。

若 51 台目标在第一组写入环境库后、更新任务进度前发生中断，重启后查状态或重复提交时按原任务、环境、模块、分组和成员回执只读对账。若第一组 50 台中有 1 台采集不完整，则显示 49 台完整、1 台失败、1 台未开始。清单变化不影响历史分组。持有记录不唯一、成员不一致或证据库缺失时，整组保持待核实。网关不改写原回执、不释放中断任务的引用，也不自动发起下一组。

`netops.history.status` 需要跨模块读取权限。`netops.compare` 需要跨模块 `sensitive_read`，参数为 `module`、`before` 和 `after`。诊断仅基于同域同批次证据，运行证据跨域时差上限 5 分钟。缺证时经授权定向补采，整改与写入由人工操作，再用新批次复验。
