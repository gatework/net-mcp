# net-mcp

`net-mcp` 通过 Streamable HTTP 或 stdio 提供 Gatework 网络运维工具。每个工具对应套件中一个已登记的操作。用 `tools/list` 获取本次连接的工具、输入输出结构和权限。

## 启动服务

```sh
net-mcp serve
```

同一个进程在 `http://127.0.0.1:8080` 提供各模块的独立端点，`/mcp/firemon` 用于防火墙，`/mcp/fabric` 用于交换网络，`/mcp/wireless` 用于无线控制器，`/mcp/swtele` 用于交换机遥测、台账和接入定位，`/mcp/baseline` 用于设备配置基线巡检与整改复验，`/mcp/netops` 用于跨模块查询。服务沿用 `GATEWORK_ENVIRONMENT`、共享 `netops.yml` 中的 `environment`、`default` 的选择顺序，启动时绑定一个环境。首次使用无需创建环境或清单即可发现工具、解析配置工件。环境清单提供在线操作的目标范围。

启动信息在 stderr 显示端点、环境、工件目录和凭据来源。服务优先使用部署环境中的 `NET_MCP_BEARER_TOKEN`。未设置时，它在当前环境的 `tools/net-mcp/bearer-token` 生成私有凭据并在下次启动时复用。企业部署由网关提供 HTTPS；网关转发到回环监听地址时使用上游的 Host。监听地址可用 `--listen` 覆盖。

### 连接 Codex

在启动 Codex 的终端中设置 Bearer 凭据。以下示例适用于默认环境和默认数据目录，已有环境请使用服务启动时显示的凭据文件路径。

```sh
export NET_MCP_BEARER_TOKEN="$(cat ~/.local/share/gatework/environments/default/tools/net-mcp/bearer-token)"
codex mcp add firemon --url http://127.0.0.1:8080/mcp/firemon --bearer-token-env-var NET_MCP_BEARER_TOKEN
codex mcp add fabric --url http://127.0.0.1:8080/mcp/fabric --bearer-token-env-var NET_MCP_BEARER_TOKEN
codex mcp add wireless --url http://127.0.0.1:8080/mcp/wireless --bearer-token-env-var NET_MCP_BEARER_TOKEN
codex mcp add swtele --url http://127.0.0.1:8080/mcp/swtele --bearer-token-env-var NET_MCP_BEARER_TOKEN
codex mcp add baseline --url http://127.0.0.1:8080/mcp/baseline --bearer-token-env-var NET_MCP_BEARER_TOKEN
codex mcp add netops --url http://127.0.0.1:8080/mcp/netops --bearer-token-env-var NET_MCP_BEARER_TOKEN
codex
```

配置备份、CSV 工单和云观测文件放在所选环境的 `artifacts/` 目录下。默认位置为 `~/.local/share/gatework/environments/<环境>/artifacts/`，同套件一起受 `GATEWORK_DATA_HOME` 控制。向工具传入相对于该目录的引用，例如 `backups/edge.conf` 或 `tickets.csv`。导出返回新工件的相对路径，复核整单时保留同目录的设备方案。

| 运维问题 | 工具 |
|---|---|
| “用这份备份解释访问为什么被拒绝” | `firemon_parse`、`firemon_search`，按需补查 `firemon_nat` 或 `firemon_zones_suggest` |
| “把这批 CSV 申请导出为审批包” | `firemon_search_plan`，传入 `file` 并启用 `export` |
| “复核这张工单，还缺哪些证据” | `firemon_order_verify`，传入导出的 `.order` 或 `.cloudplan` 相对路径 |
| “取下发命令；下发完成后检查回执” | `firemon_change_apply` 提供人工命令，`firemon_change_verify` 按原执行回执回读 |
| “核查端点路径，说明哪段缺证据” | `fabric_locate`、`fabric_path`、`fabric_topology` |
| “下线这台交换机会影响什么” | `fabric_switch_show`、`fabric_impact` |
| “为服务器预览接线并登记确认的端口” | `fabric_port_free`、`fabric_assign`；按保存请求用 `fabric_assign_save` 传入预览返回的 `revision` |
| “根据原回执规划恢复” | `fabric_change_rollback_plan`，需要同时启用 `verify,plan`；`fabric_change_show` 审阅，`fabric_change_apply` 交接 |
| “在 lab 最新无线快照定位 192.0.2.10，核对接入和授权 VLAN” | `wireless_snapshot_list`、`wireless_snapshot_show` 按成员观测时间选取快照，再以同一 ID 调用 `wireless_find`、`wireless_client` 和 `wireless_auth` |
| “仅设计封禁这个终端，并说明如何恢复” | `wireless_change_plan`、`wireless_change_show` 给出处置步骤、依赖和逆向命令。人工执行后用 `wireless_change_verify` 按执行 ID 回读 |
| “用最新交换台账定位终端，追踪到核心” | `swtele_ledger_list` 选取已发布批次，`swtele_locate` 定位接入口，`swtele_path_access` 逐段核对 |
| “两个批次之间哪些接口变了” | `swtele_ledger_diff` 比较旧、新批次，同时返回无法比较的项目 |
| “离线定位这个 IP，并查看所在环境的巡检证据” | 用 `netops_locate` 查环境库中的登记和设备观测，用 `netops_check` 查检查结果。复核某次采集时传入其 `collection` |
| “按最新配置检查设备的 Telnet 和 SNMP，并指出缺证” | `baseline_snapshot_list`、`baseline_snapshot_show` 比较同范围成员时间，再用 `baseline_check` 查规则和证据行 |
| “上次发现的时区问题解决了吗” | 用 `baseline_report_export` 保留原生 JSON，向 `baseline_recheck` 传原报告和新快照，逐项查看复验状态 |
| “这个 IP 有分配记录吗，证据是哪次采的” | `bam_ip` 查本地登记；需要取证时用获准的 `bam_ip_refresh`，再用相同参数离线复查 |

服务默认允许离线查询和人工交接。需采集、设计或回读时按需启动，例如 `net-mcp serve --allow plan`。工具结果保留快照、判定前提、问题和下一步操作。客户端可通过 `prompts/list` 和 `prompts/get` 使用证据准备、访问排障、变更、整单复核、审计和迁移六组 Firemon 中文模板。Fabric 端点提供快照巡检、终端与路径、维护影响、资源申请与接线、变更审阅与恢复五组中文模板。组合效果 `verify+plan` 需要两项授权，如 `net-mcp serve --allow verify,plan`。

保存 Fabric 资源或接线时，传入对应预览返回的 `result.revision`，服务会核对正式意图的 SHA-256。收到 `intent_changed` 时先核对当前意图和上次保存结果，由操作者决定如何处理，以免重复分配资源。

Wireless 提供证据、终端与认证、AP 与漫游、巡检与采样、处置与复核五组中文提示词。HTTP 的 `wireless_watch` 使用 `collect` 授权，默认立即采一轮；需要多轮时指定正整数 `rounds`，自定义 `interval` 至少为 30 秒。取消请求会停止采样。

SWTele 提供证据准备、终端接入、路由与拓扑、健康与趋势、清单维护五组中文提示词。HTTP 的 `swtele_watch` 使用 `collect` 授权，默认立即采一轮；多轮使用正整数 `rounds` 和原生 `every` 计划。采集目标来自当前有效清单。需要更新 Netdisco 来源时，`swtele_inventory_sync` 返回人工同步命令。

Baseline 的五组中文提示词覆盖证据选择、日常巡检、偏离定位、策略试算和整改复验。正式巡检使用环境策略，候选策略 YAML 通过 `baseline_check_trial` 离线试算。生成整改计划需要 `plan`，`baseline_change_apply` 返回附确认摘要的人工 CLI 命令。


### 验证发布版本

运行 `make verify-routes` 按 `go.mod` 构建五个模块的 CLI 和 MCP 服务。每项业务在独立环境中分别通过真实 stdio 与 HTTP 执行，返回文档按各自公布的 JSON Schema 校验。需要保留逐操作的参数、状态和证据时运行 `python3 scripts/verify-routes.py --output DIR`。目录中每个模块的 `*.routes.json` 列出双传输对照，`*.jsonl` 保存完整回包。stdio 监听返回任务 ID，可查询和取消；HTTP 监听在原请求中返回指定轮数的结果。

### 本地候选构建与验收

`/mcp/netops` 从套件读取 `netops.*` 操作声明。`netops_describe` 可查端点的工具目录与参数。工具使用服务绑定的环境。已有记录不足时，定位和巡检返回 `issues`；保留该缺口即可完成离线查询。使用已注册的 lab 端点和同次构建的 CLI 执行 `python3 scripts/verify-netops.py`，可核对真实 Codex 调用与两种入口的查询结果。

`make build` 和 `make check` 使用 `go.mod` 锁定的版本。`make check-local` 验证相邻工作区的模块。

在同一父目录下开发 Gatework 套件时，运行下列命令即可从当前源码构建服务和用于比对的 CLI。构建只在临时模块文件中引用相邻仓库，输出位于本仓库的 `bin/`。

```sh
make build-local
make check-local
python3 scripts/verify-firemon.py --firemon ./bin/firemon
python3 scripts/verify-fabric.py
python3 scripts/verify-wireless.py
python3 scripts/verify-swtele.py --lab bin/swtele-delivery
python3 scripts/verify-baseline.py --reference-baseline ../baseline/bin/baseline
```

各脚本分别建立隔离环境，使用真实 Codex 调用服务。Firemon 以相邻仓库的 `bin/firemon` 为覆盖基准，记录实际版本和 SHA-256，并在本地具有 `v0.16.1` 标签时另行构建历史 CLI 核对兼容性。Fabric 和 Wireless 对照同次构建的 CLI，使用回环 SSH 模拟交换机和无线控制器。各项操作和验证范围见 [Firemon 验收](docs/firemon-coverage.md)、[Fabric 验收](docs/fabric-coverage.md)、[Wireless 验收](docs/wireless-coverage.md)、[SWTele 验收](docs/swtele-coverage.md) 和 [Baseline 验收](docs/baseline-coverage.md)。

## stdio 客户端

从 [Releases](https://github.com/gatework/net-mcp/releases) 下载对应平台的压缩包，或运行以下命令安装。随后在支持 stdio 的 MCP 客户端中填写可执行文件的绝对路径。

```sh
go install github.com/gatework/net-mcp/cmd/net-mcp@v0.2.0
net-mcp --version
```

```json
{
  "mcpServers": {
    "gatework": {
      "command": "/opt/gatework/bin/net-mcp",
      "env": {"GATEWORK_ENVIRONMENT": "lab"}
    }
  }
}
```

缺省允许本地查询、查看所有工具和获取人工执行命令。需要在线采集或生成计划时，由启动进程的运维人员在客户端配置中添加 `"args": ["--allow", "collect,plan"]`。可以独立授予 `collect`、`plan`、`verify`。监听任务使用 `collect` 授权。客户端可在工具的 `_meta["gatework.dev/allowed"]` 查看当前授权，调用未获授权的工具会收到 `permission_denied`。

通过 `netops_describe` 查看某个操作的契约。定位与巡检可传 `limit` 和 `offset`，响应的 `pagination.next_offset` 指向下一页。监听任务可通过 `netops_watch_status` 查询、`netops_watch_cancel` 取消。

业务结果包含 `schema`、`status`、`result`、`evidence`、`issues` 和 `next_actions`。支持的本地查询、采集、计划和复核动作带有相应的 effect 元数据。需要人工执行的动作返回 `requires_operator` 和专业 CLI 的命令路径。工具的输入参数和领域判断与同版本的 Gatework 套件共同维护。

`net-mcp --version` 查看构建版本。普通启动在标准输入输出上传输 MCP 消息，客户端关闭连接即可结束进程。

`wireless_watch` 和 `swtele_watch` 返回本地任务 ID。用 `netops_watch_status` 查看状态、完成轮数和最近一轮的结果。`netops_watch_cancel` 停止指定任务。任务属于当前 stdio 连接，客户端断开时服务器取消并等待任务结束。已结束任务保留最近 128 条状态。
