# Netdisco 接入与验收

网关使用 [go-netdisco v0.5.1](https://github.com/gatework/go-netdisco/releases/tag/v0.5.1)，见[版本与迁移说明](migration.md)。网关只连接配置指定的 Netdisco 安装和租户。网关最低 Go 版本为 1.27。未在清单或 `--netdisco-config` 指定提供方配置时，默认目录和个人会话不会连接 Netdisco。

## 先接通只读查询

生产使用 Streamable HTTP。客户端只持有网关签发的具名 Bearer Token。Netdisco API 令牌留在服务端。下面以 `lab` 环境和 `west` 站点为例。请替换示例 UID、安装根地址及凭据，使用服务账号管理的可信目录。

先在独立服务根目录完成[布局初始化](../README.md#目录布局与升级)。以下相对路径均从 `/srv/gatework/environments/lab/` 开始。在 `config/environment.yml` 为环境指定清单。

```yaml
inventory: devices.yml
```

在同目录的 `devices.yml` 中，`id` 是稳定设备标识，`mgmt` 必须是 Netdisco 登记的管理地址。

```yaml
devices:
  - {id: sw1, mgmt: 192.0.2.10, site: west, platform: cisco_nxos}
```

将只读连接参数保存到 `secrets/providers/netdisco.yml`，权限设为 `0600`。`url` 使用 HTTPS 安装根地址，可带代理前缀。省略 `/api/v1` 和 `/t/租户名`，租户单独填写。仅回环 IP 支持测试用 HTTP。配置按单份 YAML 文档解析，未知字段会导致启动失败。更换配置后重启服务。

```yaml
environment: lab
url: https://netdisco.example.org
read_token: "REPLACE_WITH_READ_ONLY_API_TOKEN"
# tenant: branch
```

在 `config/net-mcp/policy.yml` 中设置维护账号、操作者和设备范围。`users` 把操作系统 UID 映射到发起发现请求的人，审批时用到这个映射。

```yaml
environment: lab
maintainers: ["1000"]
users: {"1001": alice}
actors:
  noc:
    - role: viewer
      modules: [netdisco]
      scope: ["site=west"]
  alice:
    - role: admin
      modules: [netdisco]
      scope: ["site=west"]
      permissions: [online_read, sensitive_read, discover]
```

启动服务时保持默认只读上限。管理 socket 所在目录需由管理员管理。服务默认监听回环地址，远程使用时按 [生产 HTTP 服务](../README.md#生产-http-服务) 配置 HTTPS 网关和 `--origin`。

```sh
export GATEWORK_HOME=/srv/gatework GATEWORK_ENVIRONMENT=lab
area="$GATEWORK_HOME/environments/lab"
net-mcp serve --policy "$area/config/net-mcp/policy.yml" \
  --netdisco-config "$area/secrets/providers/netdisco.yml"
```

由维护人员在管理主机签发令牌，将返回的 `secret` 交给客户端密钥管理器。

```sh
export NET_MCP_CONTROL_SOCKET=/srv/gatework/environments/lab/run/net-mcp/control.sock
net-mcp token issue --actor noc --module netdisco --permission online_read --ttl 8h
```

客户端连接 `/mcp/netdisco` 可直接调用 `netdisco_node_locate`，参数为 `{"ip":"198.51.100.1"}`。使用统一入口 `/mcp` 时，先向 `netops_operation_search` 提交 `{"query":"用 Netdisco 定位终端接在哪台交换机"}`，按命中项的 `tool` 和 `input_schema` 调用。查询工具通过 `netops_operation_run` 执行，例如下面的请求。

```json
{
  "operation": "netdisco.node.locate",
  "arguments": {"ip": "198.51.100.1"}
}
```

## 查询契约

[完整操作矩阵](netdisco-coverage.md)标出每项上游请求、SDK 方法、网关操作、权限和验证用例。完整配置可注册 74 个查询工具，其中 35 个是具名报表操作。SSID 汇总和明细共用上游路径，空字符串仍表示明细。定位和端口问题汇总复用现有路由。登录、登出由服务端负责。非默认报表由 SDK 的 `Reports.List` 和 `Reports.Run[T]` 独立调用。

下表列出六个既有工具。新增 `device.*` 与 `port.*` 查询使用同样的管理地址和原始端口名。`device.neighbors` 只输出可见节点地址及两端可见的连接，列表分别应用条数限制，共享结果字节预算。可选的拓扑 VLAN 取值为 1–4095，不限制 VLAN 时省略该字段。`port.search` 支持文字、MAC、数字 VLAN 查询。`vlan.search` 可按编号或名称搜索。`node.search` 支持 IP、前缀、MAC、名称和历史记录。路由来源不明的 IP 关联、没有可见归属的 NetBIOS 与无线观测仅在全环境授权下返回。`node.search`、终端枚举、端口日志元数据和 SSID 明细等操作需要 `sensitive_read`。

`netdisco.statistics`、全局报表、队列状态与后台列表、用户列表要求相应的全环境授权。设备受限的 `queue.jobs` 必须显式指定 `device`。任务原始载荷、操作日志正文、令牌提示和凭据不进入结果。

| 模块端点工具 | 参数 | 结果 |
| --- | --- | --- |
| `netdisco_node_locate` | 精确 `ip` 或 `mac`，二选一 | 按 `match` 区分不同终端，保留多个位置、VLAN、活跃状态、上联标记和最近观测时间。不会返回关联的其他地址 |
| `netdisco_device_search` | `q` 与显式设备条件互斥，支持 `vendor`、`model` 及数组 `vendors`、`models`、`os`、`os_ver`、`layers` | 默认取交集，IP 与其他条件组合时禁止 `matchall=false`，保留最近发现和采集时间 |
| `netdisco_device_get` | `device` 为管理 IP | 查询名称、DNS、厂商、型号、系统版本及发现和采集时间 |
| `netdisco_port_get` | `device`、原始 `port` 名 | 查询管理与运行状态、速率、双工、STP、PVID、VLAN 成员及标记 |
| `netdisco_port_issues` | `kind`，可选 `device` | `error_disabled`、`stp_blocking`、`duplex_mismatch`、`vlan_mismatch` 四类固定报表 |
| `netdisco_port_nodes` | `device`、`port` | 列出指定端口的活跃 MAC、VLAN、观测时间和年龄，需 `sensitive_read` |

前五项使用 `online_read`。第六项还需服务启动参数 `--allow sensitive_read`，以及管理员策略与令牌同时允许。受限身份只看到能用当前清单证明归属的设备。链路两端都要可见，IP 定位还要求可见学习到映射的路由器。无设备范围限制的身份可以查询清单外的 Netdisco 设备。空结果表示没有满足可见条件的记录。

`evidence.queried_at` 记录网关查询时刻，`live_device=false`。判断数据新鲜度请看 `time_last`、`last_discover`、`last_macsuck`、`last_arpnip`。上联口上的 MAC 不能单独证明终端直连。

`node.locate` 跳过明确失活的位置。`node.search` 在可见的地址、NetBIOS 和无线记录中仅投影厂商的 `company` 为 `manufacturer`。`show_vendor` 控制上游的厂商查找。指定 VLAN、设备或活跃状态的列表即使截断，也会核对本次响应后续行的归属。上游返回冲突数据时整次查询失败。

列表参数 `limit` 默认 25，最多 100。端口详情中的限制适用于 VLAN 成员。网关只对可见结果计数，按整行截断，检查 `truncated` 和 `truncated_by` 区分条数、字节和扫描预算。单次工具调用预算为 20 秒，每次上游响应最多 8 MiB，查询结果文档最多 64 KiB。设备搜索最多读取五页，每页 100 条。第五页仍满时，即使授权范围内只找到少量结果，也会标明 `scan_budget`。已有条数或字节截断原因优先。IP 定位最多追查八个不同 MAC。上游响应过大时返回 `upstream_response_too_large`。

## 个人 stdio

在个人账号下初始化独立根目录。为 `personal` 环境配置 `config/environment.yml` 和 `config/devices.yml`，将以下内容保存为权限 `0600` 的 `~/.gatework/environments/personal/secrets/providers/netdisco.yml`。

```yaml
environment: personal
url: https://netdisco.example.org
read_token: "REPLACE_WITH_PERSONAL_READ_ONLY_TOKEN"
inventory: ../../config/devices.yml
scope: ["site=west"]
```

```sh
export GATEWORK_HOME="$HOME/.gatework" GATEWORK_ENVIRONMENT=personal
net-mcp --catalog netdisco --netdisco-config "$GATEWORK_HOME/environments/personal/secrets/providers/netdisco.yml"
```

该会话仅注册 46 个按设备范围过滤的普通查询，要求显式本地清单和范围。启动时拒绝 `discovery` 或 `management` 配置、额外 `--allow`、部署凭据或与受管服务共用的安全库。标准输出仅供 MCP 通信。持有本地文件的用户可接触其 API 令牌，多用户权限隔离请使用受管 HTTP。

## 启用单设备重新发现

发现能力只在受管 HTTP 中提供。启动参数增加 `--allow discover`，同时需要环境清单和明确列出 `discover` 的管理员授权。需要完整 MAC 目录时可合并为 `--allow sensitive_read,discover`。未声明安全验证的部署只提供 `netdisco_change_prepare`，返回 `requires_operator` 并转交人工，不提交任何作业。

**先验证后台范围。** 单个 `discover` 作业可能让后台自动发现邻居。逐一检查实际生效的工作进程、租户、ACL 和扩展插件。用包含未知邻居的隔离测试设备观察实际队列和目标，覆盖二层、路由和 DOCSIS 邻居。每个允许的目标都必须满足单设备约束。`single_device_verified` 是部署方对验证结果的声明，网关无法替管理员核实线上后台配置。

验证通过后，在受管 `netdisco.yml` 中增加独立的队列账号。`username` 填实际写入队列的用户名。示例适用于默认租户。

```yaml
discovery:
  username: mcp-discovery
  token: "REPLACE_WITH_SEPARATE_QUEUE_API_TOKEN"
  single_device_verified: true
```

**带租户前缀时保留默认写保护。** 固定版 2.117002 的 `/t/{tenant}` 转发可能丢失原始请求体并返回成功。仅在已修复且实测转发完整请求体、目标和作业内容正确的部署中，在 `discovery` 下增加 `tenant_body_verified: true`。网关不会切换到默认租户补交。

维护人员可签发仅允许发现的凭据，例如 `net-mcp token issue --actor alice --module netdisco --permission discover --scope site=west --ttl 1h`。使用同一令牌完成以下流程。

1. 调用 `netdisco_change_prepare`，传 `{"device_id":"sw1","request_id":"ticket-314"}`。每次新意图使用新的请求号。重复准备同一意图时复用请求号，保存返回的 `change_id`。
2. 发起人通过映射的系统账号在管理主机运行 `net-mcp change approve --socket /srv/gatework/environments/lab/run/net-mcp/control.sock --id CHANGE_ID`。核对环境、安装、租户、设备、地址、队列账号和摘要。确认默认有效期为 10 分钟。
3. 调用 `netdisco_change_execute`，只传 `{"change_id":"返回的32位ID"}`。执行前重新核对授权、清单、设备身份、配置和在途作业，并在本地持久化提交意图。每个变更最多提交一次。网关不接收作业动作、目标 IP、批量列表或额外参数。
4. 用相同 `change_id` 调用 `netdisco_change_verify`。统一入口直接提供准备和执行工具，复核通过 `netops_operation_run` 调用 `netdisco.change.verify`。管理主机可用 `net-mcp audit list --change CHANGE_ID` 查审计记录。

`accepted` 仅表示提交得到受理。`unconfirmed` 表示结果不确定，包括丢失回执或网关重启时发现未完成的提交。请用原变更号复核，勿用新请求号重发。`failed` 表示前置条件失败或提交被明确拒绝。Netdisco 没有返回可绑定本次请求的作业 ID。复核会给出同设备、同账号的较新候选作业、`last_discover` 及时间是否变化。`none`、`candidate`、`ambiguous` 分别表示没有匹配、单条候选、多条候选或查询窗口已满。单条候选也无法独立证明作业归属或设备发现完成。

## 受控管理操作

以下配置只用于托管 HTTP。每种用途使用独立账号和令牌，按需配置。`admin_read` 提供队列和用户只读接口，Netdisco 需要 `api_admin`。`queue` 提交和删除任务，`import` 要求上游配置的 `defanged_api_admin` 角色，`field` 需要有目标权限的 `port_control`，`user` 需要 `api_admin`。令牌管理要求填写只读账号名 `read_username`。不要把此文件放入模型可读的资源或版本库。

```yaml
read_username: mcp-reader
management:
  admin_read: {username: mcp-audit, token: REPLACE_AUDIT}
  queue: {username: mcp-queue, token: REPLACE_QUEUE}
  import: {username: mcp-import, token: REPLACE_IMPORT}
  field: {username: mcp-field, token: REPLACE_FIELD}
  user: {username: mcp-user, token: REPLACE_USER}
  single_device_verified: false
  tenant_body_verified: false
  fields: {owner: device, jack: port}
  service_accounts:
    sensor: {permanent: false, token_acl: sensor_hosts}
```

上面的配置需与前面的 `environment`、`url` 和 `read_token` 放在同一份文件中。先验证采集和导入不会触发额外设备作业，再开启 `management.single_device_verified`。租户安装省略 `user` 和 `service_accounts`，仅在完整验证请求体转发后开启 `management.tenant_body_verified`。配置变更后重启，原配置下的新增审批不能跨配置执行。

| 权限 | 操作或变更前缀 | 限制 |
| --- | --- | --- |
| `netdisco_queue_read` | `queue.status`、`queue.backends`、`queue.jobs` | 仅任务列表支持设备范围 |
| `netdisco_user_read` | `user.list` | 全环境，省略令牌提示 |
| `netdisco_collect` | `macsuck`、`arpnip` | 单台清单设备 |
| `netdisco_import` | `import_nodes`、`import_arps` | 每次 1 至 100 条，同一设备 |
| `netdisco_field_write` | `field_write` | 每次一个已配置字段，设备字段不能带端口，端口字段必须指定端口 |
| `netdisco_queue_delete` | `queue_delete` | 清单设备加 `action` 或 `backend`，可同时提供 |
| `netdisco_token_issue` | `token_issue` | 仅本机签发，要求全环境授权 |
| `netdisco_token_revoke` | `token_revoke` | 独立审批，要求全环境授权 |

每项权限需同时写入服务 `--allow`、`role: admin` 的 `permissions` 和网关令牌 `--permission`。例如向站点管理员授予 `netdisco_import`，在三处显式列出该权限，令牌可再加 `--module netdisco --scope site=west`。管理权限不会从通配管理员或无权限限制的旧令牌继承。

### 发起和核对变更

直接调用 `netdisco_<前缀>_change_prepare`，然后沿用上面的本机 `change approve` 流程。除签发外，调用同名前缀的 `change_execute`，只传 `change_id`。复核使用 `change_verify`。统一入口中准备和执行只能走具名工具，查询和复核可走 `netops_operation_run`。以下为准备参数示例。

```json
{"device_id":"sw1","request_id":"mac-01","nodes":[{"port":"Gi1/0/1","mac":"02:00:00:00:00:99","vlan":0}]}
```

ARP 导入使用 `arps` 数组，每条记录包含 `mac`、`ip` 及可选 `dns`。自定义字段使用 `field`、`value` 和适用的 `port`，字段名使用上游原名，网关生成 `cf_` 动作。禁止空值及字符串 `"0"`。确认实际配置支持内联写入。回读匹配时为 `verified`，不匹配或读取失败为 `unconfirmed`。

条件删除仅按动作时走设备路由，包含后台条件时走携带设备过滤器的队列路由。两者都可能移除同一设备上包含其他动作的整条跳过记录。`deleted_jobs` 只统计任务，零也无法证明跳过记录没有变化。网关不支持清空队列。导入 HTTP 确认仅说明已受理，复核依据原始载荷、新作业编号和账号寻找候选记录，不返回载荷。

队列删除、字段写入、采集或导入复核时，若补充读取遇到临时网络错误或上游服务暂不可用，`observation.correlation` 为 `unavailable`。原始回执与已确认的删除数量仍可查。只有实际读取到队列时才返回 `remaining_jobs`。请保留原 `change_id` 稍后复核，避免重复提交。

### 服务账号令牌

仅管理默认认证库中预先存在、明确列在 `service_accounts` 的仅令牌账号。排除网关自身、管理和端口控制账号、LDAP、RADIUS 及 TACACS 用户。准备和执行均检查当前角色，缺少证据时不提交。上游可能续用现有密钥，令牌签发不保证轮换。`token_acl` 留空时保留已有来源限制。审批内容绑定实际生效的 ACL，执行前再次读取当前策略。签发后核对用户名、有效期类型、ACL 和密钥后缀。撤销后要求令牌提示明确为空。复核中的 `correlation=current_state` 只说明当前账号状态，无法证明某次签发的密钥已交付。取不到账号证据时返回 `unavailable` 并省略 `matches`，保留原执行状态。

1. 调用 `netdisco_token_issue_change_prepare`，传 `{"username":"sensor","request_id":"sensor-01"}`。在管理主机按完整摘要完成批准。
2. 在管理主机上，用同一操作者映射的系统账号执行以下命令。目录必须私有，文件必须不存在。命令不会把密钥写到标准输出。

```sh
install -d -m 0700 "$HOME/.netdisco"
net-mcp change issue-token --id CHANGE_ID --out "$HOME/.netdisco/sensor.key"
```

3. 由本机密钥管理流程接收权限为 `0600` 的文件。MCP 只提供 `netdisco_token_issue_change_verify`。传输或文件写入中断后，先核对账号状态，无法再次领取原回执。需要撤销时用 `netdisco_token_revoke_change_prepare` 发起独立审批。

令牌由本机 CLI 写入同目录的私有临时文件，完成同步后通过硬链接创建全新的目标文件。签发后、交付前再次检查发起令牌、操作者与本机 UID 的绑定及当前策略。审计中的 `issued` 表示已签发。交付前授权检查失败或套接字写失败会尝试追加 `delivery_failed`。CLI 另行核对输出目录、临时文件与已发布文件的身份和权限，服务端无法确认 CLI 最终落盘。断连或并发创建目标文件都不会恢复原审批的使用资格。

上游账号检查和写入是分开的 HTTP 交互。管理期间避免其他系统并行删除或修改目标账号。审计只记录授权元数据，私有审批库保留审批所需的导入内容和字段值，请保护数据库和备份。

## 验收

运行 `make GOWORK=off check` 检查网关、授权、并发提交、重启恢复和个人 stdio。`TestNetdiscoCoverage` 对照独立清单验证 74 个查询和 26 个变更工具的路由与权限。个人 stdio 仅保留 46 个查询。安装 Docker Compose 后运行 `make GOWORK=off verify-netdisco`。脚本使用 SDK 固定的 Netdisco 2.117002 和 PostgreSQL 双租户环境，逐一执行全部 74 个查询工具、人工交接、发现、MAC 与 ARP 采集提交、两种导入的候选任务核对、字段回读、两种删除及令牌签发撤销，退出时删除临时项目及其卷。35 种报表结果均要求命中预置行并核对业务字段，空表不能通过。

后台对照使用实际队列和发现插件，SNMP 由合成设备提供。放开范围时三类邻居各产生一个作业，事务回滚后用 `discover_only` 限定同一目标，验证没有追加邻居作业。测试只加载发现检查和邻居插件，覆盖范围不含完整线上调度、真实设备或部署方的自定义插件。
