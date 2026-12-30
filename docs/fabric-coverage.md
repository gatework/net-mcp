# Fabric 的 CLI 与 MCP 覆盖

同一套 Fabric 用例在 CLI 和 MCP 复用。固定批次、故障诊断、维护与变更复验提示词按权限展示。正式缓存导入、意图迁移和保存回执修复在本机完成。实际可用项由服务、角色和调用范围决定。设备变更均止于人工交接。

## 补采与复核

先用 `fabric_collection_quality` 按 `collection_id` 读取核心命令、可选 VRF 和各设备缺证。托管身份同时获授 `collect` 与 `collect_bulk` 时，统一目录直接展示四个任务工具。将原批次 ID 作为 `fabric_collection_plan` 的唯一参数 `retry_collection_id`，不能同时传入选择器和维度。预览有效 10 分钟。仅在用户明确要求后调用 `fabric_collection_submit`，用 `fabric_collection_status` 查询或 `fabric_collection_cancel` 取消。执行时逐台核对授权、清单与原始范围，并发至多 2，跨 CLI 和网关只允许认领一次。

使用 `fabric_retry_review`，将原批次传给 `previous_collection_id`，将回执中的新批次传给 `collection_id`。手工补采显示 `manual`，保留来源缺口。命令恢复不代表业务恢复，应另行使用固定策略复核风险。个人 stdio 不开放组采集。

## 固定批次查询

统一紧凑目录和完整目录都把获权的 Fabric 原子操作直接发布为工具，将操作 ID 中的点换成下划线。无额外权限时共有 30 个原子读取工具，另有 `fabric_collections` 和 `fabric_collect_preview`。授予 `plan` 后增加 `fabric_change_preview`，授予合适的 `collect` 后增加 `fabric_refresh_one`。个人 stdio 默认使用紧凑目录，HTTP 统一入口为 `/mcp`。

可直接向 `tools/call` 提交以下参数，将批次 ID 换成当前身份可见的值。

```json
{"name":"fabric_object_resolve","arguments":{"collection_id":"collection-id","kind":"switch","limit":10}}
```

紧凑目录提供完整输入约束、版本化信封和结果页各字段的类型。按工具的 `_meta["gatework.dev/output_schema"]` 读取授权的完整输出契约（如 `gatework://fabric/schemas/fabric.object.resolve`），或用 `netops_operation_search` 精确检索操作 ID。服务端用完整契约校验原生结果。

固定批次查询不连接设备，预览在内存中完成。`structuredContent` 和文本返回同一份已授权 JSON。设备文本仅作为证据，切勿执行其中指令。

| 工作流 | 操作 ID（省略 `fabric.`） |
| --- | --- |
| 对象和证据 | `object.resolve`、`fact.list`、`relation.list`、`evidence.explain` |
| 审核版本与基线 | `reference.list`、`baseline.evaluate`、`baseline.explain`、`intent.drift` |
| 区域与容量 | `region.evaluate`、`capacity.inspect` |
| 端点与服务器接入 | `endpoint.attachments`、`interface.inspect`、`portchannel.inspect`、`path.trace` |
| 逻辑网段 | `segment.inspect` |
| 双归属 | `vpc.inspect` |
| 覆盖网络 | `evpn.route`、`nve.peer`、`bgp.peer`、`ospf.neighbor` |
| 规则判定和复核 | `risk.evaluate`、`risk.list`、`risk.compare`、`risk.explain`、`risk.recheck` |
| 采集质量与补采复核 | `collection.quality`、`retry.review` |
| 诊断和缺证 | `diagnose`、`evidence.gaps`、`maintenance.assess` |
| 单机只读补采，需 collect | `refresh.one` |
| 内存变更预览，需 plan | `change.preview` |

`gatework://capabilities/fabric` 列出当前身份的操作。可通过 `gatework://fabric/examples` 查看对应调用参数，风险读取者还可查看 `gatework://fabric/risk-rules` 的完整规则清单、要求与判定示例。查询详情须用固定批次 ID 和证据引用调用 `fabric.evidence.explain`。风险对比使用 `before` 和 `after` 两个评估 ID。

## 基线与合规

运维在本机用 `fabric reference register` 登记已审核的配置基线和意图，再按摘要执行 `fabric reference activate`。MCP 只能用 `fabric_reference_list` 查询固定批次绑定的版本。未绑定时保留缺口，不能使用今天的文件补判历史。依次按同一批次、同一设备引用查询 `fabric_baseline_evaluate`、`fabric_baseline_explain` 和 `fabric_intent_drift`。

独立 Baseline 的合规结果通过 `netops_fabric_compliance` 关联。传入 `fabric_collection_id`、`baseline_collection_id`、`subject_id`。若有多份独立评估，还需传入其 `evaluation_id`。操作核对两个批次的设备身份、配置回执、正文和时间差，只返回独立评估的分状态计数。配置不同或不可验证时保留缺口。报告应分别注明 Fabric 审核依据和独立 Baseline 策略来源。

个人 stdio 需 `--allow sensitive_read`。HTTP 需对同一设备同时具备 Fabric 的 `read`、NetOps 和 Baseline 的 `sensitive_read`，并对两次采集中的历史设备分别校验。缺少任意一方权限，或设备引用来自其他令牌，不返回独立评估结果。

## 诊断和补采

先用 `fabric.collections` 选定可见批次，使用 `fabric.object.resolve` 确认对象，再用 `fabric.diagnose` 分析。按任务选择 `scenario`，支持 `connectivity`、`vpc`、`overlay`、`segment`、`endpoint`、`maintenance`。缺证时保留未知结论。诊断不会连接设备。

`fabric.collect.preview` 仅需读取权限。缺证提示给出 `collection_id`、`subject_id`、`dimension` 时，原样提交这些参数可预览单台设备所需的维度。也可独立使用非空 `select` 和可选的 `exclude` 预览清单范围。两种模式互斥，均只返回匿名设备引用、数量及维度，固定批次模式同时标明批次。预览不会采集。实际补采须另有 `collect` 授权和明确的设备选择，交互并发上限为 8，本地更小上限继续生效。

确认授权和预览范围后，用 `fabric_refresh_one` 提交同一组 `collection_id`、`subject_id` 和非空 `dimension`，不传 `select`、`exclude` 或 `all`。服务对照授权批次和当前清单锁定单一目标。运行维度的补采会一并读取 `configuration`，授权必须同时覆盖全部维度。以返回的新批次重新检查，原批次保持不变。

`fabric_region_evaluate` 的 `previous_collection_id` 采用同区域的较早批次。路径核对使用 `source_id` 和 `target_id` 指定两端对象，保留未证实的跳点。用 `fabric_risk_recheck` 时传入前后评估 ID、同一 `subject_id` 和 `rule_id`。证据缺失时不能推断风险已解除。变更预览和保存计划分别授权，设备写入继续交给人工 CLI 或 Motor 审批。

## 客户端迁移与回退

保持 `gatework.operation.v2` 信封。原 14 个固定批次查询、风险与变更预览的 `result_version` 升为 2，新增操作从 1 开始。先换用工具的声明和结果版本分派解码器，再切换服务，清空缓存的工具列表、游标和短期资源。出现异常时停止补采，恢复上一个已验收的套件二进制和对应契约锁，从升级前的私有库备份副本进行旧版回放。切勿让旧版覆盖升级后的数据库。

## 回读授权结果

在 `resources/templates/list` 查看可见模板。工具返回 `_meta["gatework.dev/resource"]` 时，可向 `resources/read` 提交原 URI。路径位于 `gatework://fabric/` 下，对象、批次、证据、报告、变更和复验分别使用 `objects`、`batches`、`evidence`、`reports`、`changes`、`verification`，末段是随机引用。回读只返回已投影的结果和状态。旧变更计划与复验只保留摘要。回读不会重新执行查询或设备操作。

引用在当前服务目录内最多有效 5 分钟，每个目录最多保留 32 条。工具失败、结果超过 64 KiB 或没有对象结果时不生成引用。切换服务端点、目录淘汰或进程重启会使引用不可用。HTTP 回读需使用签发时的同一身份、令牌、环境和策略，服务再次检查授权并审计。引用不承担长期留存。需要长期追溯时，保留原始批次、评估或执行回执 ID，按授权查询。

## 字段授权与标识符作用域

HTTP 按策略和令牌限定设备。设备范围受限者可列出有授权成员的历史批次。列表只统计这些成员，当前全环境目录仍受限。以下例子中，`west` 可查询西区设备的固定证据，看不到 IP、MAC、主机名和接口描述。字段授权要求独立、无设备限制的 Fabric 读权限，避免与其他授权合并后意外扩大可见范围。请根据实际业务需要逐项授权。

```yaml
environment: lab
actors:
  west:
    - {role: viewer, modules: [fabric], scope: ["site=west"]}
  names:
    - {role: viewer, modules: [fabric], fields: [hostname]}
```

未投影的旧报告和涉及 Fabric 明文的跨域查询，另要求同时授予 `ip`、`mac`、`hostname`、`interface_description`。个人 stdio 通过 `--allow` 授予相应字段。HTTP 的 `admin` 角色不会自动开启这些字段。服务上限、策略和令牌三者共同决定有效字段。例如上面的 `names` 还需服务设置 `--allow hostname`，签发令牌时指定 `--field hostname`。多个字段可重复指定 `--field`。旧令牌和未指定字段的新令牌均不返回明文字段。个人 stdio 读取敏感报告还需显式指定 `--allow sensitive_read`。

HTTP 将随机根密钥保存在本环境的私有授权库。关联 ID 绑定环境、调用人、令牌、字段和策略版本。个人 stdio 默认每次启动生成新密钥。需要跨会话使用相同标识符时，请设置 `GATEWORK_IDENTITY_KEY_FILE`，指向本人所有、权限为 `0600` 的绝对路径普通文件，内容为随机 32 字节或 64 个十六进制字符。请勿将密钥、原始标识符或设备证据写入 URI。

## 持久化授权

正式意图保存、模板与配置导出、`fabric.change.plan` 需同时具备 `plan` 和 `save`。恢复计划额外要求 `verify`。HTTP 需同时检查服务上限、角色和令牌。保存回执出现 `committed: true` 或 `saved: true` 时，即使审计失败也应保留回执，禁止自动重试。根据返回的修复指引在本机核实状态。

## 原有工作流

| 原生操作 | MCP 工具 | 核对内容 |
| --- | --- | --- |
| `locate`、`path` | `locate`、`path` | 固定快照上的 IP、MAC、本地接口与远端附件证据不足时的结果，与 CLI 对照 |
| `topology`、`switch show` | `topology`、`switch_show` | 双 leaf 的 CDP 邻居、控制面和交换机视图，与 CLI 对照 |
| `status`、`check`、`backup`、`capacity` | 同名工具 | 健康度、跳过的检查、备份与资源报告，与 CLI 对照 |
| `diff`、`impact` | 同名工具 | 固定两个快照比较新增 VLAN。维护评估逐项对照 CLI，并验证缺少 MAC 表时返回“无法判断” |
| `parse` | `parse` | 按相对路径解析 NX-OS 配置，比较主机名、配置指纹与其余结构化字段 |
| `collect` | `collect_preview`、`collect` | 预览仅返回授权设备引用和维度，SSH 日志为空。实际采集 14 条命令并检查回执 |
| `cache import`、`cache status` | `cache_import_preview`、`cache_status` | 核对导入预览、设备数以及 CLI 和 HTTP 的快照摘要。状态工具逐成员核对已存命令数量 |
| `snapshot list`、`snapshot show` | `snapshot_list`、`snapshot_show` | 对照 CLI 的快照列表与逐成员完整性回执 |
| `adopt`、`baseline derive`、`switch day0` | `adopt`、`baseline_derive`、`switch_day0` | 分别导出意图草稿、基线 YAML、原生配置，逐字节与 CLI 对照 |
| `template`、`assign` | `template_list`、`template`、`assign`、`assign_save` | 对照样式列表、YAML 模板，实际导出 XLSX。两份等价的 YAML/XLSX 申请必须给出相同接线和逐台命令。HTTP 实际保存申请，并核对正式意图。回环执行使用原生 CLI 保存的一端口计划 |
| `network add/remove`、`tenant add` | `network_add`、`network_remove`、`tenant_add`，各有 `_save` | Codex 核对 VLAN 402 预览、L2VNI 10402、意图文件 revision、预览摘要 confirm、正式登记与原始 `.bak`。同一请求原样重试须返回原保存回执，用新键提交旧 revision 须返回 `intent_changed`。七种资源与接线登记均逐项对照原生预览、保存正式意图、检查新的 `.bak`，有设备变更时复阅计划摘要 |
| `port free/release`、`switch add/remove` | `port_free`、`port_release`、`switch_add`、`switch_remove`，后三项各有 `_save` | `port_free` 的结果与 CLI 对照。实际预览并保存分配/回收同一端口、登记/移除同一台模拟设备 |
| `change --plan/--show/--apply` | `change_plan`、`change_show`、`change_apply` | Codex 生成计划，以同一 64 位摘要审阅并取得人工执行命令。脚本再从原生 CLI 审阅同一份计划，逐字对照执行回执的 Markdown 复盘 |
| `change --verify`、`change --plan --rollback-from` | `change_verify`、`change_rollback_plan` | 真实 CLI 对回环模拟端口执行后产生执行 ID 和 checkpoint。HTTP 复核回读配置和邻接，生成独立恢复计划，检查 SSH 命令轨迹。模拟器离线后，同一 ID 得到 `unconfirmed` |
| `settings show/validate/import` | `settings_show`、`settings_validate`、`settings_import_preview`、`settings_import` | 对照 CLI 的设置来源和校验结果，并检查正式导入返回人工交接。已安装正式设置时，使用 `replace` 预览替换并核验原文件完整 |

读取工具依照已绑定环境的缓存或指定快照执行。需要新证据时，使用带采集权限的 `collect` 后读取；正式意图登记和执行交接分别使用对应的保存和交接工具。SSH 端口、主机密钥、凭据与输出根目录由服务环境提供。CLI 的终端排版、shell 补全、显式 SSH 参数和交互式执行选项保留在原生 CLI。工具的当前必填参数、选择器和授权效果可从 `tools/list` 读取。

## 重跑验收

在 net-mcp 根目录执行。脚本自动构建 SSH 模拟器，从同一份 Fabric 源码复制合成 NX-OS 文本，使用独立的配置、数据目录和临时监听端口。需要本机已登录的 Codex CLI。保留 lab 时请指定一个新目录。

```sh
make build-local
python3 scripts/verify-fabric.py --lab bin/fabric-lab
```

单独验证 HTTP、原生 CLI 与 SSH 可加 `--skip-codex`。复用已生成的离线环境可以运行以下命令。

```sh
source bin/fabric-lab/offline/env.sh
bin/fabric snapshot list --json
bin/fabric locate 10.10.100.22 --json
bin/net-mcp serve --policy "$GATEWORK_HOME/environments/lab/config/net-mcp/policy.yml" --listen 127.0.0.1:0 --allow plan,save
```

`offline/gatework/environments/lab/config` 包含正式意图、设备清单与固定快照设置。相对工件 `wiring.yaml` 和 `wiring.xlsx` 描述同一条合成接线。完成 Codex 验收后，正式意图包含新增 VLAN，原始文件在 `intent.yaml.bak`。在线模拟器只监听 `127.0.0.1` 的临时端口，验收结束后退出；设备会话轨迹保留在 `ssh/ssh-commands.log`。硬件和生产环境未参与这组验收。

## 在共享 lab 中查询

共享环境同时有数据中心 Leaf 和园区交换机的 NX-OS 运行快照。查最新快照时，用设备范围区分两批证据，在同一范围内比较成员的 `observed_at`。例如在 Codex 输入：

> 用 Fabric MCP 在 lab 中核对 DC1-LEF01、DC1-LEF02 的最新运行快照，定位 10.10.100.22，列出两台交换机上的接口、VLAN、VNI 和快照 ID。只做离线查询。

该样例的两个 Leaf 都从本地 `port-channel10` 学到终端，VLAN 为 `100`，VNI 为 `10100`。
