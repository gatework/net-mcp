# 网关与 Netdisco 接入迁移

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
