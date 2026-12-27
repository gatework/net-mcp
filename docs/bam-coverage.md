# BAM 地址、DNS 和 DHCP 查询

`net-mcp serve` 在 `/mcp/bam` 提供 BAM 工具。HTTP 服务在启动时绑定 Gatework 环境，工具参数不接受 `environment`。聚合 stdio 客户端按各工具声明的参数选择环境。

默认环境读取 `~/.gatework/environments/default/config/bam.yml`。环境 `lab` 读取 `~/.gatework/environments/lab/config/bam.yml`。可用 `GATEWORK_HOME` 搬迁整个根目录。`BAM_CONFIG` 仅可指定当前环境 `config/` 下的配置文件，请移除 YAML 顶层的 `environment`。使用 HTTPS 连接 BAM，内部 CA 可通过 `bam.ca_file` 指定。凭据由服务进程读取。

## 查询与人工交接

操作声明和参数来自构建时选定的 bam-cli。以当前连接的 `tools/list` 为准，其中 `gatework.dev/effect` 表示操作类型，`gatework.dev/allowed` 表示本次授权。

MCP 的查询工具读取本地登记或公开快照。缺少快照时，按 `next_actions` 提示选择相同范围的 `_refresh` 工具。刷新在 HTTP 端点需要 `online_read`，在聚合 stdio 需要 `collect`。以当前连接的 `tools/list` 为准，`gatework.dev/effect` 表示操作类型，`gatework.dev/allowed` 表示本次授权。

原生 `bam` 查询默认联机，离线复查时需加 `--offline`。MCP 工具不接受 `live` 或 `offline` 参数。刷新失败时请报告失败，原有的完整快照仅供离线复查。升级到 bam-cli v0.5.0 后，对操作 ID 已变更的查询和显式指定视图组的查询，请按原环境与范围重新采集。

| 运维问题 | 工具和判读方法 |
| --- | --- |
| 如何给主机分配地址并关联 DNS？ | 向 `bam_host` 传入 `domain` 和 `target`，后者为 IPv4 地址或网段 CIDR。恢复时向 `bam_host_resume` 传入 `execution-id`。两者均返回人工交接，确认和执行由操作者在 CLI 完成。 |
| 这个 IP 或 MAC 最近一次登记在哪？ | 向 `bam_ip` 传入 `target`。核对对应记录的观测时间、BAM 服务和配置 ID。有观测且地址列表为空，表示该次查询确认无分配。返回 `not_collected` 表示尚缺登记证据。用 `bam_ip-assign` 获取固化地址的人工命令。 |
| 哪个 DNS 视图包含这条记录？ | 将域名作为 `target` 传给 `bam_dns_lookup`。用 `bam_dns_record_list` 传入 `zone` 或仅含一个域名的 `targets` 数组，可指定 `detail`。用 `bam_dns_record_get` 按 `zone` 和 `id` 查询单条记录。部分响应只支持对已返回的内容作判断。 |
| 哪些域名设置了转发？ | 将域名作为 `domain` 传给 `bam_dns-forward_get`，按视图核对。用 `bam_dns-forward` 或 `bam_dns-flush` 传入 `domains` 数组或 `file`，获取配置转发或清除缓存的人工命令。 |
| 哪些地址属于 DHCP 池，是否已有保留？ | 将网段 CIDR 作为 `network` 传给 `bam_dhcp-pool`，再用 `bam_dhcp_reservation_list` 查看该网段保留记录。 |
| 部署到了哪台 BDDS，任务是否完成？ | 用 `bam_bdds` 查服务器，用 `bam_deploy_status` 按 `task` 查观测状态。提交部署时向 `bam_deploy` 传入 `service`，取值为 `dns` 或 `dhcp`。提交和持续等待工具均返回人工交接。 |

例如，以 `net-mcp serve --policy "$GATEWORK_HOME/environments/lab/config/net-mcp/policy.yml"` 启动，使用拥有 BAM 模块权限的具名 Token 在同一客户端依次调用以下工具。

1. `bam_ip`，参数为 `{"target":"192.0.2.20"}`。先读取所选环境的登记。
2. 需要刷新且已获 online_read 授权时，调用 `bam_ip_refresh` 并传相同参数，记录观测时间和查询 ID。
3. 再次调用 `bam_ip`，核对读回的查询 ID 和地址记录。DNS、DHCP 和部署状态查询按对应快照 ID、服务、配置及查询范围复核。

人工交接返回 `requires_operator`。将 `result.cli` 和 `result.usage` 一起交给操作者，由操作者在相应环境补齐业务参数并执行原生 `bam` 命令。

## 受管对象变更

集成构建额外提供 `bam_change_plan`、`bam_change_prepare`、`bam_change_execute` 和 `bam_change_verify`。先生成或取得原生计划，再按[管理主机确认流程](../README.md#下发与审计)核对后执行。支持的对象操作为 `dns-txt-ttl`、`dhcp-range-name`、`ipam-network-name`。旧值发生变化、BAM 缺少强 ETag 或条件更新失败时应重新检查对象。复核以原始回执和对象实读值为准。BDDS 的部署范围超出单个对象，继续使用人工交接。

## 本地验收

使用固定版本的 Go 模块，运行以下命令核对 BAM 操作、权限和两种传输方式的结果。

```sh
make check
python3 scripts/verify-routes.py --domains bam
```

路由验收使用回环 HTTPS 服务、隔离的环境库和同次构建的 `bam`，无需登录 Codex。真实 BAM 和 BDDS 的服务兼容性、生产数据及部署终态需在相应现场验证。
