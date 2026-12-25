# Netdisco 接入与验收

网关通过 `github.com/gatework/go-netdisco` v0.2.0 连接固定的 Netdisco 安装和租户。网关最低 Go 版本为 1.27。未指定 `--netdisco-config` 时，默认目录和个人会话不会连接 Netdisco。

## 先接通只读查询

生产使用 Streamable HTTP。客户端只持有网关签发的具名 Bearer Token。Netdisco API 令牌留在服务端。下面以 `lab` 环境和 `west` 站点为例。请替换示例 UID、安装根地址及凭据，使用服务账号管理的可信目录。

在 `$GATEWORK_CONFIG_HOME/netops.yml` 为环境指定清单。已有环境直接复用现有配置。

```yaml
environments:
  lab:
    inventory: devices.yml
```

在同目录的 `devices.yml` 中，`id` 是稳定设备标识，`mgmt` 必须是 Netdisco 登记的管理地址。

```yaml
devices:
  - {id: sw1, mgmt: 192.0.2.10, site: west, platform: cisco_nxos}
```

将只读连接参数保存到 `/etc/net-mcp/netdisco.yml`，权限设为 `0600`。文件路径必须是绝对路径。`url` 使用 HTTPS 安装根地址，可带代理前缀。省略 `/api/v1` 和 `/t/租户名`，租户单独填写。仅回环 IP 支持测试用 HTTP。配置按单份 YAML 文档解析，未知字段会导致启动失败。更换配置后重启服务。

```yaml
environment: lab
url: https://netdisco.example.org
read_token: "REPLACE_WITH_READ_ONLY_API_TOKEN"
# tenant: branch
```

在 `/etc/net-mcp/access.yml` 中设置维护账号、操作者和设备范围。`users` 把操作系统 UID 映射到发起发现请求的人，审批时用到这个映射。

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
export GATEWORK_CONFIG_HOME=/etc/gatework
export GATEWORK_ENVIRONMENT=lab
net-mcp serve --policy /etc/net-mcp/access.yml \
  --socket /run/net-mcp/control.sock \
  --netdisco-config /etc/net-mcp/netdisco.yml
```

由维护人员在管理主机签发令牌，将返回的 `secret` 交给客户端密钥管理器。

```sh
export NET_MCP_CONTROL_SOCKET=/run/net-mcp/control.sock
net-mcp token issue --actor noc --module netdisco --permission online_read --ttl 8h
```

客户端连接 `/mcp/netdisco` 可直接调用 `netdisco_node_locate`，参数为 `{"ip":"198.51.100.1"}`。使用统一入口 `/mcp` 时，先向 `netops_operation_search` 提交 `{"query":"用 Netdisco 定位终端接在哪台交换机"}`，按命中项的 `tool` 和 `input_schema` 调用。六项查询通过 `netops_operation_run` 执行，例如下面的请求。

```json
{
  "operation": "netdisco.node.locate",
  "arguments": {"ip": "198.51.100.1"}
}
```

## 查询契约

| 模块端点工具 | 参数 | 结果 |
| --- | --- | --- |
| `netdisco_node_locate` | 精确 `ip` 或 `mac`，二选一 | 按 `match` 区分不同终端，保留多个位置、VLAN、活跃状态、上联标记和最近观测时间。不会返回关联的其他地址 |
| `netdisco_device_search` | `name`、`ip`、`vendor`、`model` 至少一个 | 按条件交集查设备，保留最近发现和采集时间 |
| `netdisco_device_get` | `device` 为管理 IP | 查询名称、DNS、厂商、型号、系统版本及发现和采集时间 |
| `netdisco_port_get` | `device`、原始 `port` 名 | 查询管理与运行状态、速率、双工、STP、PVID、VLAN 成员及标记 |
| `netdisco_port_issues` | `kind`，可选 `device` | `error_disabled`、`stp_blocking`、`duplex_mismatch`、`vlan_mismatch` 四类固定报表 |
| `netdisco_port_nodes` | `device`、`port` | 列出指定端口的活跃 MAC、VLAN、观测时间和年龄，需 `sensitive_read` |

前五项使用 `online_read`。第六项还需服务启动参数 `--allow sensitive_read`，以及管理员策略与令牌同时允许。受限身份只看到能用当前清单证明归属的设备。链路两端都要可见，IP 定位还要求可见学习到映射的路由器。无设备范围限制的身份可以查询清单外的 Netdisco 设备。空结果表示没有满足可见条件的记录。

`evidence.queried_at` 记录网关查询时刻，`live_device=false`。判断数据新鲜度请看 `time_last`、`last_discover`、`last_macsuck`、`last_arpnip`。上联口上的 MAC 不能单独证明终端直连。

列表参数 `limit` 默认 25，最多 100。端口详情中的限制适用于 VLAN 成员。网关只对可见结果计数，按整行截断，检查 `truncated` 和 `truncated_by` 区分条数、字节和扫描预算。单次工具调用预算为 20 秒，每次上游响应最多 8 MiB，查询结果文档最多 64 KiB。设备搜索最多读取五页，每页 100 条。IP 定位最多追查八个不同 MAC。上游响应过大时返回 `upstream_response_too_large`。

## 个人 stdio

使用独立系统账号、数据目录和个人只读凭据。将以下内容保存为权限 `0600` 的 `/home/noc/netdisco.yml`。

```yaml
environment: personal
url: https://netdisco.example.org
read_token: "REPLACE_WITH_PERSONAL_READ_ONLY_TOKEN"
inventory: /home/noc/devices.yml
scope: ["site=west"]
```

```sh
net-mcp --catalog netdisco --netdisco-config /home/noc/netdisco.yml
```

该会话只注册前五项工具，要求显式本地清单和范围。启动时拒绝 `discovery` 配置、额外 `--allow`、部署凭据或与受管服务共用的安全库。标准输出仅供 MCP 通信。持有本地文件的用户可接触其 API 令牌，多用户权限隔离请使用受管 HTTP。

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
2. 发起人通过映射的系统账号在管理主机运行 `net-mcp change approve --socket /run/net-mcp/control.sock --id CHANGE_ID`。核对环境、安装、租户、设备、地址、队列账号和摘要。确认默认有效期为 10 分钟。
3. 调用 `netdisco_change_execute`，只传 `{"change_id":"返回的32位ID"}`。执行前重新核对授权、清单、设备身份、配置和在途作业，并在本地持久化提交意图。每个变更最多提交一次。网关不接收作业动作、目标 IP、批量列表或额外参数。
4. 用相同 `change_id` 调用 `netdisco_change_verify`。统一入口直接提供准备和执行工具，复核通过 `netops_operation_run` 调用 `netdisco.change.verify`。管理主机可用 `net-mcp audit list --change CHANGE_ID` 查审计记录。

`accepted` 仅表示提交得到受理。`unconfirmed` 表示结果不确定，包括丢失回执或网关重启时发现未完成的提交。请用原变更号复核，勿用新请求号重发。`failed` 表示前置条件失败或提交被明确拒绝。Netdisco 没有返回可绑定本次请求的作业 ID。复核会给出同设备、同账号的较新候选作业、`last_discover` 及时间是否变化。`none`、`candidate`、`ambiguous` 分别表示没有匹配、单条候选、多条候选或查询窗口已满。单条候选也无法独立证明作业归属或设备发现完成。

## 验收

运行 `make GOWORK=off check` 检查网关、授权、并发提交、重启恢复和个人 stdio。安装 Docker Compose 后运行 `make GOWORK=off verify-netdisco`。脚本使用 SDK 固定的 Netdisco 2.117002 和 PostgreSQL 双租户环境，执行全部六项查询、人工交接、发现提交和复核，退出时删除临时项目及其卷。

后台对照使用实际队列和发现插件，SNMP 由合成设备提供。放开范围时三类邻居各产生一个作业，事务回滚后用 `discover_only` 限定同一目标，验证没有追加邻居作业。测试只加载发现检查和邻居插件，覆盖范围不含完整线上调度、真实设备或部署方的自定义插件。
