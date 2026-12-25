# BAM 地址、DNS 和 DHCP 查询

`net-mcp serve` 在 `/mcp/bam` 提供 bam-cli 的专属工具。HTTP 服务启动时选定 Gatework 环境，后续请求共用该环境的登记库。服务端的 `BAM_CONFIG` 或默认的 `bam.yml` 指定 BAM 地址、配置 ID 和 DNS 视图组。凭据由服务进程读取。聚合 stdio 客户端也能使用这些工具，按每个工具声明的参数选择环境。

## 查询与人工交接

BAM 的原生目录包含离线查询、实时查询和采集、计划、回读与人工交接。以当前连接的 `tools/list` 为准，其中 `gatework.dev/effect` 表示操作类型，`gatework.dev/allowed` 表示本次授权。

| 运维问题 | 工具和判读方法 |
| --- | --- |
| 如何给主机分配地址并关联 DNS？ | `bam_host_add` 和 `bam_host_resume` 返回 `requires_operator`，将环境、参数和执行 ID 交给操作者。默认先预览。只有操作者在 BAM CLI 明确选择 `--apply` 后才会修改主机。 |
| 这个 IP 或 MAC 最近一次登记在哪？ | 向 `bam_ip` 传入 `target`。核对对应记录的观测时间、BAM 服务和配置 ID。有观测且地址列表为空，表示该次查询确认无分配。返回 `not_collected` 表示尚缺登记证据。 |
| 哪个 DNS 视图包含这条记录？ | 用 `bam_dns_lookup` 查看域名，用 `bam_dns_record_list` 指定已声明的 `view`、`zone` 缩小范围。报告视图和查询条件。部分响应只支持对已返回内容作判断。 |
| 哪些地址属于 DHCP 池，是否已有保留？ | 用 `bam_dhcp-pool_show` 核对网段，再用 `bam_dhcp_reservation_list` 查看该网段保留记录。地址固化、开池和调整池配置使用相应的人工交接工具。 |
| 部署到了哪台 BDDS，任务是否完成？ | 用 `bam_bdds` 查服务器，用 `bam_deploy_status` 按任务号查观测状态。需要更新观测时使用各自的 `_refresh`。部署提交、等待和缓存清理返回人工入口。 |

例如，以 `net-mcp serve --policy /etc/net-mcp/access.yml` 启动，使用拥有 BAM 模块权限的具名 Token 在同一客户端依次调用以下工具。

1. `bam_ip`，参数为 `{"target":"192.0.2.20"}`。先读取所选环境的登记。
2. 需要刷新且已获 online_read 授权时，调用 `bam_ip_refresh` 并传相同参数，记录观测时间和查询 ID。
3. 再次调用 `bam_ip`，核对读回的查询 ID 和地址记录。DNS、DHCP 和部署状态查询按对应快照 ID、服务、配置及查询范围复核。

人工交接返回 `requires_operator`。将 `result.cli` 和 `result.usage` 一起交给操作者，由操作者在相应环境补齐业务参数并执行原生 `bam` 命令。

## 受管对象变更

授予相应权限后可使用 `bam_change_plan`、`bam_change_prepare`、`bam_change_execute` 和 `bam_change_verify`。先生成或取得原生计划，再按[管理主机确认流程](../README.md#下发与审计)核对后执行。支持的对象操作为 `dns-txt-ttl`、`dhcp-range-name`、`ipam-network-name`。旧值发生变化、BAM 缺少强 ETag 或条件更新失败时应重新检查对象。复核以原始回执和对象实读值为准。BDDS 的部署范围超出单个对象，继续使用人工交接。

## 本地验收

在相邻套件源码齐全且 Codex 已登录的开发环境运行：

```sh
make build-local
make check-local
python3 scripts/verify-bam.py
```

验收使用回环 BAM 服务、隔离的环境库和同次构建的 `bin/bam`，对照 MCP 返回的查询及证据。真实 BAM 和 BDDS 的服务兼容性、生产数据及部署终态需在相应现场验证。
