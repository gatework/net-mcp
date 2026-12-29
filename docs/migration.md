# 服务和客户端迁移

## 升级到 v0.23.0

请先阅读[本版权限差异](suite-delta.md)并按身份重新发现工具。精简目录保留 `netops_port_check`，跨域巡检需 SWTele 整域敏感读取。个人 stdio 不提供后台监控或会话控制。限时工单由人工 CLI 预览、确认、启动，MCP 只有 `netops.schedule.sample.status` 查询。BAM 多视图回执通过 `bam.host.status` 查看，要求相应环境的敏感读取。

旧环境的历史索引可继续只读查询。升级前停止所有写入端、备份并在副本核对预览、引用和容量，禁止新旧写入端混用。参见[历史索引升级](https://github.com/gatework/netops/blob/v2.12.0/docs/layout-v4.md#配置历史索引升级)。普通查询不会启动定时采集或回收。

## 从 v0.18.0 迁移查询脚本

- 三个查询入口的 `--help --json` 直接提供 `result.command`、`result.usage` 和 `result.flags`。例如 `zabbix host get --help --json | jq -r '.result.usage'`。移除旧脚本对 `usage` 的第二次 JSON 解析。移除旧的 `--json-contract` 选项，使用 `--json` 或 `--format=json`。
- 对已匹配的命令，参数解析失败仍返回具体 `operation`。按 `issues[].reason`、`field` 定位已知参数，未知参数不会回显。命令名无法匹配时使用 `cli.query`。人读查询和默认 JSON 都按 `gatework.operation.v2` 退出，部分结果为 1，中断为 130。需要检查部分结果的脚本应先保存 stdout，再按状态处理。
- 联合比较的告警数可能为 `null`，不要用零填充。按[证据与返回值](observations.md#证据与返回值)处理判定不足、顺序错误和离线回读。切回旧程序前暂停依赖这些语义的自动判断，保留历史批次和绑定文件。

## 从目录布局 v3 切换到 v4

1. 暂停旧写入、自动任务和历史维护，核清尚未完成的任务与回执。保持 v3 安装和旧资料只读，不要修改版本号原地升级。
2. 用新的私有 `GATEWORK_HOME` 初始化 v4 环境。分别为运维 CLI、服务账户配置独立目录、清单和权限。根目录管理采集默认值，环境文件限制总并发及模块例外。模块文件中的公共并发字段应删除。
3. 重新采集或从可验证的原始证据重建。运行时查询先固定采集 ID。无法核验的旧资料仅供人工核对，不得发布成当前证据。
4. 在隔离环境核验查询和补采边界，重取工具目录及凭据。回退时先停用新任务、另存 v4 回执，再整体切回旧程序与只读安装。未经人工对账不得重发未决任务。

## 从 v0.15.0 升级到 v0.16.0

1. **刷新工具目录。** 个人 stdio 默认使用 `compact`。需要现有完整工具名时，客户端启动参数设为 `["--catalog", "full"]`。紧凑目录使用 `netops_operation_search` 返回的 `tool` 与参数结构。完整目录、搜索、提示词和资源均隐藏未授权项。
2. **核对字段。** 旧令牌缺省无明文字段。HTTP 需要同时在服务 `--allow`、Fabric 角色 `fields` 与新令牌 `--field` 中列出所需字段。可选 `ip`、`mac`、`hostname`、`interface_description`。服务上限用逗号分隔，签发令牌时可重复 `--field`。个人 stdio 使用 `--allow`。旧报告可能需要四项字段与独立 `sensitive_read` 权限。请优先使用固定证据查询。
3. **分开预览与执行。** `fabric.change.preview` 需要 `plan`。保存需要 `plan` 和 `save`，独立复验需要 `verify`。读取者可用 `fabric.collect.preview` 查看匿名引用、数量和维度。旧客户端不再从 `targets` 读取设备对象。交互补采需另授 `collect` 和非空选择条件，最多 64 个目标，默认服务并发上限为 8，配置更小时服从配置。
4. **短期回读。** `resources/templates/list` 列出当前授权的结果类型，使用工具响应 `_meta["gatework.dev/resource"]` 原样读取。引用在当前目录内最多有效 5 分钟，最多保留 32 条，超过 64 KiB 的工具结果不生成引用。HTTP 更换令牌、身份、策略或服务端点后请重新查询。长期追溯请保留批次、评估和执行回执 ID。详见 [Fabric 操作指南](fabric-coverage.md)。

## 从 v0.12.0 升级到 v0.13.0，切换到目录布局 v3

本版使用 NetOps v2.4.0 和 NetOps CLI v0.13.0。六个业务模块的发布版本见 [go.mod](../go.mod)。

1. 停止旧写入进程，使用原工具复核未决回执。保留旧配置和数据供旧工具只读查看。如果 `~/.gatework` 已有旧配置，先选择一个全新的绝对路径作为 `GATEWORK_HOME`。旧版分散目录环境变量需从启动脚本移除。
2. 用 `netops settings migrate --from-config "$HOME/.gatework" --dry-run --json` 预览配置转换。核对后在新的空根目录运行 `netops settings init`。按[目录说明](../README.md#目录布局与升级)分别配置各环境。服务与个人客户端使用不同账号和不同根目录。
3. 在所选环境的 `config/environment.yml` 中引用设备清单，在 `config/net-mcp.yml` 中引用策略与来源。私密文件单独交付。执行 `net-mcp config validate --json`，验证环境和绑定。直接指定策略的部署可在首次启动前建立只含版本与策略引用的清单用于校验。
4. 在新服务重新签发具名令牌并更新管理客户端的套接字路径。按需重建缓存并显式采集新证据。禁止把旧授权库、审批、审计、缓存和执行记录拷入新环境。核实只读查询、权限裁剪与人工确认边界后再切换客户端。

## 从 v0.11.0 升级到 v0.12.0

本版切换到 NetOps v2.3.0 和 netops-cli v0.12.0。六个业务模块的配套版本见 [go.mod](../go.mod)。Firemon v0.31.0 沿用模型 20 和查询结果 v5。Netdisco、Zabbix 的独立入口仍可用。外部客户端应按操作 ID 和结果版本解析，遇到 `partial` 保留已核验结果与证据缺口，不能用缺失值计算整机健康分。

SWTele 先用读取权限查询固定批次。新鲜度不足时，需显式授权补采并指定环境和目标设备。每次最多 50 台，多台设备的清单不能全选。新批次使用独立标识。整网采集、长期巡检和旧数据核对留给运维人员。切换前请按 [SWTele 迁移指南](https://github.com/gatework/swtele/blob/v0.23.0/docs/migration-v2.md) 分开旧库和新环境。

### NetOps v2 业务模块切换

SWTele、Baseline、Fabric、Wireless 和通用 NetOps 的设备下发仅由运维人员在 CLI 完成。删除旧客户端中串联 prepare、approve 和 execute 的自动流程。四个业务模块保留缓存导入预览，正式导入移到本机。MCP 允许授权采集写入受管证据库，导出和拟案仍须具备对应权限。服务其他提供者的写权限不能扩大到这五个命名空间。

早期版本的完整 stdio 目录曾标识未授权项。当前版本只返回可用范围。按工具声明检查 operation、result_version 和权限，勿将旧目录快照作为授权依据。切换时重建目录和索引，旧环境封存，重新采集和审批。管理主机保留 SSH 及变更权限。

## 查询命令与 MCP 结果

`netdisco`、`zabbix` 及 `net-mcp query`、`diagnose`、`evidence`、`config` 现在以 `gatework.operation.v2` 返回 JSON。帮助、版本、配置错误和参数错误同样返回单份文档。托管查询保留服务端的 `request_id`，旧版服务的六字段响应不再接收，请先同步升级服务端与查询程序。管理命令和审计导出沿用各自的契约。

```sh
# 新脚本按 operation 和 result_version 选择解析器
netdisco device get --device 192.0.2.10 --json
zabbix host get --host-id 10624 --profile noc --format=json
net-mcp query netdisco device get --device 192.0.2.10 --json
```

将 `schema == "netdisco.device.get.v1"` 的判断改为同时校验 `schema == "gatework.operation.v2"`、`operation == "netdisco.device.get"` 和 `result_version == 1`。记录 `request_id`，按 `status` 处理结果。v2 的 `partial` 退出码为 1，仍可读取已核验结果与缺口。旧格式和旧退出码已停用。

### 托管采集与 Fabric 升级

- 托管 `*.collection.*` 结果版本升为 2。原来用于计算提交进度的 `completed_targets` 改读 `committed_targets`。重启、重提和取消时的计数规则见[批量采集](atomic-evidence.md)。升级前停止提交并等待运行中任务结束。保留安全库旁的私有任务文件和环境库备份。回退时先停新服务，核对所有未决任务和引用，保留新回执与批次。旧版无法核实新票据的分组进度，禁止在旧服务重提。
- Fabric 保存计划要求 `plan` 和 `save`，回滚拟案还要 `verify`。公共 `fabric.collect.preview` 仅返回授权设备的匿名引用。托管标识绑定安全库中的密钥、环境、用户、令牌、字段权限和策略。个人默认使用进程密钥。轮换密钥、令牌或策略后重新查询标识。短期结果资源在服务重启后失效。详见 [Fabric 标识与资源](fabric-coverage.md)。领域写入仍由操作者在 CLI 执行。
- 四域 `current` 查询从第一页读取 `result.revision`，后续页携带同一个 `revision` 及原筛选条件。收到 `revision_changed` 时丢弃旧页，从第一页重新读取。

## NetOps v2

1. 先联验四库、六个业务模块和两个入口，服务端与客户端同步更新。停用旧版写入者并核清未决回执。仅从 v3 之前的布局迁移时按上文建立新环境，旧文件留在原处，只用旧工具只读核对。已使用 v3 的环境按文首步骤升级。
2. 在业务工具的 structuredContent 中校验 `schema=gatework.operation.v2`、`operation` 和 `result_version`，记录 `request_id`。从 `result` 与 `evidence` 读取数据，从 `issues` 获取诊断。`status` 可为 ok、partial、failed、invalid、denied、findings、needs_review、requires_operator、interrupted。生命周期另看 `state`。例如 pending 只表示已经创建待审记录。
3. 用 `tools/list` 重建客户端目录。移除 `netops.backup.save` 和 `netops.migrate`。新增 `netops.change.plan.save` 只负责生成计划，需要环境范围、规划授权和快照。核对 reviewed_access.json 中的权限和指纹。重新检查 stdio 和 HTTP 的服务上限、令牌与授权范围。
4. AI 仅在明确授权下查询、显式只读采集、规划或复核。收到 requires_operator 时结束自动调用，向人展示交接信息。保留已有受控部署所需的独立审批、人工确认和审计。结果丢失时先查原执行记录。不能把下一步建议当作新的授权。

### 复核入口与异常恢复

- 执行前读取操作声明，按返回的输入约束提交摘要或执行 ID。复核遵守原计划和当前授权。禁止给不接受筛选的操作自行添加筛选。混合模块引用必须交给实际拥有该记录的模块。
- `requires_operator` 交给人处理。`needs_review` 或中断后先查询原回执。执行记录认领后发生异常时，服务尝试在独立的有界上下文中收尾。事务暂时失败时保留修复项，同一存储的新写入等待修复。进程重启后通过服务租约核查遗留认领，不自动重发设备操作。
- 变更操作的输入或输出变化后，用 `go run ./testdata/accesscatalog` 导出当前指纹并人工逐项复核权限和范围，再运行 `TestPublishedAccessBindings`。请同时核对变更规划、明细和导出中按设备绑定的保存规程及策略版本。不要把目录指纹当成人工批准。

## 从 v0.10.0 升级到 v0.11.0

1. net-mcp v0.11.0 配套 firemon v0.30.0 和 netops-cli v0.11.0。先用原版本核实在途变更及回执。切换到模型 20 后从原配置重新导入或采集，重新生成待审计划。
2. MCP 的访问核查与新申请规划默认采用严格模式。若明确需要带前提推断，传入 `"strict": false` 并展示结果中的 `evaluation_mode` 和推断前提。核查 v5 访问与变更响应、v3 审计与健康评分响应。评分为空时展示 `score_reason`。
3. 在独立数据目录验证 `--catalog firemon-ai`。该入口使用固定环境，提供离线读取和规划。共享 HTTP 服务仍分别核对读取、规划、工件、采集、回读和受管执行权限。配置示例和验证步骤见 [Firemon 接入与验收](firemon-ai.md)。

## 从 v0.9.0 升级到 v0.10.0

1. 保留既有 `--netdisco-config`、策略、令牌和审批库。先在独立数据目录配置 [个人只读查询](observations.md)，运行 `net-mcp config validate --json`。对照清单和 Zabbix 模板逐端口核实，避免按主机名自动关联。
2. 托管部署按需增加 Zabbix、绑定文件及对应模块授权。测试范围交集、权限收紧和离线回读。先使用默认只读上限，需要保存历史批次时再明确授权 `collect`。原七个模块和旧的单独 Netdisco 入口继续可用。
3. 自动化脚本优先检查状态、记录时间和证据缺口。`netdisco_node_locate` 新增位置分类，原先只查活跃标志的调用方需检查 `status`。脚本切换管理 JSON 时为令牌提供 `--out`。已提交而未确认的操作保留原回执，先查状态。
4. 回退时停止新会话，保留新增的私有证据库，恢复旧配置和二进制。旧版本不识别新模块授权，避免直接复用扩展后的策略。

v0.10.0 固定使用 [go-netdisco v0.5.0](https://github.com/gatework/go-netdisco/blob/v0.5.0/docs/migration.md) 和 [go-zabbix v0.11.0](https://github.com/gatework/go-zabbix/blob/v0.11.0/MIGRATION.md)。这两个版本提供了网关使用的缺失判定和分项截断标志。请移除指向旧 SDK 的本地替换。联合开发时可在网关目录用 `go work init . /path/to/go-netdisco /path/to/go-zabbix` 创建未跟踪工作区，然后执行 `go test -race ./...` 和 `make GOWORK="$PWD/go.work" build`。发布前先验证两个 SDK 的独立门禁，更新网关的版本固定项，再关闭工作区重复验收。旧版 Zabbix SDK 仅报告聚合截断状态，新版额外提供触发器、问题、事件的独立标志。

## 升级到 go-netdisco v0.4.0

- `netdisco_device_search` 不接受空白筛选值、单值 `"false"` 或首尾带空白的模糊查询 `" 0 "`。查询最多扫描五页，每页一百台。已扫描的结果如有重复管理地址，包括同一地址的 IPv4 映射形式，网关会拒绝整次查询。
- `netdisco_device_neighbors` 的 `vlan` 改为 1–4095。省略字段即可不限制 VLAN。节点导入仍允许 VLAN 0。
- 更新测试夹具时为每条终端记录提供完整 MAC、交换机地址、端口及数字 VLAN 文本，端口 VLAN 关系还须包含 `native` 和 `egress_tag`。活跃标记缺失时仍表示未知。详见 [SDK 迁移说明](https://github.com/gatework/go-netdisco/blob/v0.4.0/docs/migration.md)。

## 从 net-mcp v0.6.0 升级到 v0.6.1

网关使用 [go-netdisco v0.3.1](https://github.com/gatework/go-netdisco/blob/v0.3.1/docs/migration.md)。工具 ID 和审批记录格式不变。检查已保存的参数与结果处理逻辑。

- `netdisco_device_search` 拒绝单值 `"0"`，例如 `{"q":"0"}` 或 `{"vendors":["0"]}`。上游可能丢弃这些条件并返回所有设备。不要在收到参数错误后删除条件重试。多值精确筛选 `{"vendors":["0","lab"]}` 仍可用。`mac` 须为非零 48 位地址，`layers` 使用 `"1"` 到 `"7"`。
- `netdisco_device_nodes` 和 `netdisco_vlan_nodes` 默认查询活跃终端。若需历史记录，显式传 `{"vlan":100,"active_only":false}` 等参数。端口历史使用 `netdisco_port_node_history`。
- 复核收到 `correlation=unavailable` 时保留原回执，稍后用相同的 `change_id` 只重试复核。缺少 `remaining_jobs` 时剩余数量未知。
- 令牌签发期间撤权会阻止本机交付。签发成功但无法领取时先核对审计与账号状态，必要时发起独立撤销审批。

## 从 net-mcp v0.5.0 升级到 v0.6.0

保留现有六个查询 ID、单设备重新发现 ID、审批命令和历史回执。Go 最低版本仍为 1.27。服务未配置 Netdisco 时行为保持不变。更新前备份私有配置，停服务后在原环境启动新版本，沿用原有 SQLite 安全库。无需更改表结构。

- 既有 `online_read`、`sensitive_read` 授权对应的可见查询增加。升级前核对管理员的全环境读取范围，尤其是全局统计、地址清单和无线报表。个人 stdio 目录仅增加能按清单过滤的普通读取。
- 如需管理操作，先按[接入说明](netdisco.md#受控管理操作)配置专用账号和允许的目标，再明确授予对应权限。八项管理权限均要求服务上限、角色策略和令牌逐项列出。旧令牌即使没有权限限制也无法直接使用这些新权限。
- 新变更绑定配置摘要、发起身份和完整参数。重启后配置或设备身份改变会阻止按旧审批执行。先核对原回执和远端状态。已进入执行阶段的请求禁止直接重放。
- 切回旧版本前先处理未完成的变更并导出必要审计记录。停用新增权限，撤销专用网关令牌，从策略和连接配置移除新增字段，再启动旧版本。旧版无法执行新操作的审批记录。保留数据库以便核对历史。

## 设备查询迁移

工具 ID 仍为 `netdisco_device_search`。检查已保存的请求、提示模板和自动化参数。上游会忽略与显式条件混用的 `q`。网关将 IP 作为精确设备约束，不能表达 IP 与其他条件的并集。以下两种组合现在会在请求上游前被拒绝。

| 原参数 | 保留意图的调用方式 |
| --- | --- |
| `{"q":"edge","vendor":"lab"}` | 模糊搜索传 `{"q":"edge"}`。按名称和厂商取交集传 `{"name":"edge","vendor":"lab","matchall":true}`。 |
| `{"ip":"192.0.2.10","vendor":"lab","matchall":false}` | 交集改为 `"matchall":true`。并集分别传 `{"ip":"192.0.2.10"}` 和 `{"vendor":"lab"}`，先检查各自截断标志，再按 IP 去重。 |

`matchall` 在网关默认取真。没有 IP 时仍可用 `false` 组合显式条件。受设备限制的搜索也可能返回 `truncated_by=scan_budget`，表示可见结果尚未扫完。请缩小条件。`vrf` 缺失表示未知，空字符串表示默认路由表。旧版 SDK 将两者都解码为空串，已有调用方应检查字段是否存在。

## 迁移成本与版本边界

1. 直接使用 Go SDK 且暂时需要保持源码兼容的调用方可升级到 [v0.2.1](https://github.com/gatework/go-netdisco/releases/tag/v0.2.1)。该补丁阻止了超过 4096 字节的 401 或租户探测 404 响应触发额外删除。
2. net-mcp v0.6.0 依赖 [SDK v0.3.0](https://github.com/gatework/go-netdisco/blob/v0.3.0/docs/migration.md)。自行构建的用户请移除指向旧 SDK 的本地替换。ARP 导入地址使用 `netip.Addr`，节点 VRF 使用 `*string`。网关直接使用 SDK 的用户响应校验和资源归属错误。
3. 切换网关前暂停提交管理请求，核对私有审批库。新增管理操作使用版本 1 的审核内容。开发期间创建的无版本管理审批即使已批准也不能执行，需核查状态后重新准备和审批。原有重新发现流程不变。无需 SQL 迁移。已发出、结果不确定或回执缺失的请求必须先查远端，不能直接重新提交。
4. 本地领取目录要支持同目录硬链接并且仅限所有者访问。若传输、落盘或进程中断，先核查变更与账号，在受保护目录内排查 `.net-mcp-token-` 前缀的遗留文件。按凭据管理流程处理，必要时单独审批撤销后重新签发。没有自动重领。

## 联合测试

正式依赖仍跟随 `go.mod` 的已发布版本。在开发机验证相邻 SDK 时，可以在仓库根目录运行以下命令。临时模块文件仅覆盖一个依赖，验收后自动清理。

```sh
(
  set -eu
  tmp=$(mktemp -d)
  trap 'rm -f "$tmp/joint.mod" "$tmp/joint.sum"; rmdir "$tmp"' EXIT
  cp go.mod "$tmp/joint.mod"
  cp go.sum "$tmp/joint.sum"
  export GOWORK=off
  go mod edit -modfile="$tmp/joint.mod" -replace="github.com/gatework/go-netdisco=$(cd ../go-netdisco && pwd)"
  go test -modfile="$tmp/joint.mod" -race -shuffle=on ./...
  make GOWORK=off GOFLAGS="-mod=readonly -modfile=$tmp/joint.mod" verify-netdisco
)
```


## v2 联调期间的权限契约复核

本轮没有新增权限、操作或扩大授权范围。按操作 ID 比较联调前后完整目录，并逐项核对绑定环境后的 HTTP 权限和作用域。下表记录指纹前八位，完整新值见 [reviewed_access.json](../internal/server/reviewed_access.json)。其中 `netops.change.show` 和 `netops.change.verify` 分两次收紧输入、扩充输出。

* 复核时传入原始引用，移除 `select` 和 `exclude`。NetOps 的 `verify` 只允许 32 位小写十六进制执行 ID，`show` 还可查看 64 位计划摘要。Firemon 的原生复核仍可读取历史云端摘要。环境名最多 64 个 ASCII 字符。HTTP 仍绑定服务环境。
* 输出的命令回执和维度回执增加身份字段，命令回执另含采集 ID。计划可带保存策略。配置报告提供路径来源和校验范围。全环境校验只向本地 CLI 开放。
* 托管执行在提供者异常退出后保留已有回执，以 `needs_review` 和原变更 ID 提示复核。落库失败时，同一进程会在后续读取和写入前重试记录，服务重启由既有恢复步骤兜底。修复只改动仍处于运行态的原认领记录，绝不重发。数据库不可用时先恢复数据库再查询原变更。

| 操作 | 原指纹 | 新指纹 | 复核范围 |
|---|---|---|---|
| bam.change.show | 0f716fd7 | 11af5775 | 只允许 64 位 BAM 对象计划摘要 |
| bam.change.verify | 849ed3a1 | 0ba5c0a1 | 只允许 32 位执行 ID |
| firemon.change.show | 8272c8a5 | 7839b510 | 移除筛选 |
| firemon.change.verify | 225aca4b | bbf96bb0 | 移除筛选 |
| baseline.cache.status | 916dde19 | 7e5cd59f | 回执 |
| baseline.check | c19c9922 | b1e3b38f | 回执 |
| baseline.check.collect | 41d42436 | 61f4bf0d | 回执 |
| baseline.check.live | fcc068e5 | e749d9c9 | 回执 |
| baseline.check.trial | 6f1fc838 | f6893327 | 回执 |
| baseline.coverage | d8d87f5c | 714400ab | 回执 |
| baseline.coverage.live | 3816fe5c | 62d95096 | 回执 |
| baseline.explain | 5b232360 | 272a6d37 | 回执 |
| baseline.explain.live | 1fefe385 | e26a9995 | 回执 |
| baseline.report | 69fa0243 | 52df5498 | 回执 |
| baseline.report.collect | 4fa1a687 | 4d77e1e5 | 回执 |
| baseline.report.live | ce4c7fe7 | 2e9b5446 | 回执 |
| baseline.survey | 85373310 | e0a3e5d5 | 回执 |
| baseline.survey.draft | d4e0d2a6 | 9902639f | 回执 |
| baseline.survey.live | dd755aa0 | f90252b9 | 回执 |
| netops.backup.plan | eb732769 | 75df2290 | 回执 |
| netops.cache.status | 0811756b | bb6b564c | 回执 |
| netops.change.plan | c6b65a94 | f30f2a2f | 回执、保存策略 |
| netops.change.plan.collect | 907a563d | b7355693 | 回执、保存策略 |
| netops.change.plan.live | 7f087bba | 20acfab0 | 回执、保存策略 |
| netops.change.plan.save | 329d8151 | b10486e9 | 保存策略 |
| netops.change.show | 4c3a1016 → 2b7fc40a | 13ae99cc | 复核输入、回执、保存策略 |
| netops.change.verify | 68534c6c → 8074b626 | c33e5ab6 | 复核输入、回执 |
| netops.collect | 20132c93 | 924a66dd | 回执 |
| netops.inventory.list | 7831fdd7 | 2535b913 | 回执 |
| netops.inventory.list.live | 7be1fc77 | b2b88bcc | 回执 |
| netops.settings.defaults | 10983e8e | 3b38a0a6 | 路径来源 |
| netops.settings.show | 687e8fb8 | 6271643e | 路径来源 |
| netops.settings.validate | aa026587 | 7ac07138 | 校验范围 |
| netops.topology.discover | 7649df71 | 0e79f557 | 回执 |
| netops.topology.discover.collect | a050ec45 | c4bd64f3 | 回执 |
| netops.topology.discover.live | 3495a805 | fbc2f5f8 | 回执 |
| wireless.cache.status | 084d90fa | 181144db | 回执 |
| wireless.collect | d9a70d33 | 3a027ec2 | 回执 |
| wireless.status | d650d6ea | 21735f0f | 回执 |
