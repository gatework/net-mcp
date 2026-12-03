# SWTele 的 CLI 与 MCP 覆盖

`/mcp/swtele` 提供当前环境的交换机遥测。以 `swtele v0.16.0` 的 71 个原生业务动作为基准。验收读取 CLI 的真实帮助树，包括本身也可执行的 `path`、`risk`、`topology`，再比对 HTTP 工具目录。71 个基础动作包含 47 个读取、19 个人工交接、4 个采集或证据入库动作和 1 个监听。22 个查询分别提供实时读取及采集后查询版本，另有 4 个预览和 3 个导出，合计 122 个工具。用 `tools/list` 查看具体参数。

| 运维任务 | 工具及行为 |
|---|---|
| 取证与建账 | `swtele_snapshot_list`、`swtele_snapshot_show` 核对运行态或配置快照。用 `swtele_cache_import_preview` 预览工件目录，正式导入取得快照 ID。用 `swtele_ledger_build` 将运行快照和可选的配置快照、转发表工件发布为批次。导入、建账、历史回填需要 `collect`。 |
| 离线定位 | 先用 `swtele_ledger_list` 的 `latest` 标记选定批次。对同一 `batch` 调用 `swtele_locate`、`swtele_path_access`、`swtele_path`，可按命令支持的站点、VRF、VLAN 或 VNI 缩小范围。`target` 查单个终端，`targets` 可批量定位。用 ARP、FDB、EVPN 表和终端历史说明每一段的来源。 |
| 路由与邻接 | `swtele_route` 支持 IP 和 CIDR，按设备和 VRF 核查转发出口。`swtele_topology` 查询物理邻接，`swtele_topology_peers` 核对协议会话，`swtele_topology_map` 比对发现的链路和手工记录。 |
| 检查与变化 | `swtele_ledger_diff` 接收 `from`、`to` 两个批次并保留不可比较项。用 `swtele_devices`、`swtele_port`、资产、终端、风险、光模块、错包、抖动及趋势工具核对设备、端口和观测窗口。明细裁剪、设备漏采和完整空表分别记录。 |
| 补采与监听 | `swtele_collect_preview` 查看当前有效清单和命令范围。实际采集、各查询的 `_live` 和 `_collect` 版本、监听都需要 `collect`。已配置 Netdisco 时也只使用现有清单。HTTP `swtele_watch` 的首轮立即运行，多轮传正整数 `rounds`；`every` 接受原生五字段 cron 或 `@every 1m` 等表达式。响应含逐轮回执和失败数，断开请求会停止后续轮次。stdio 使用会话任务票据。 |
| 清单与维护 | 设备、网络范围、子网、拓扑节点和链路可直接查询。新增、更新、移除、恢复、Netdisco 同步、正式裁剪、安装设置均返回 `requires_operator`。执行命令见 `result.cli` 参数数组，HTTP 的命令带绑定环境。设置文件用工件目录下的相对位置，在该目录执行交接命令。裁剪和设置安装各有独立预览。 |
| 导出 | `swtele_report_export` 生成 JSON、文本或 Markdown，`swtele_topology_export` 生成 Mermaid 或 DOT，`swtele_discover_export` 生成候选清单 YAML。导出需要 `plan`，`artifacts` 返回新文件的相对引用。 |

## 复测

从 net-mcp 根目录执行。本次接入使用相邻工作区中的操作声明。正式构建需要所依赖模块发布带环境绑定入口的版本。复测使用已登录的 Codex CLI 和同一父目录下的套件源码。`--lab` 需指定新目录；加 `--skip-codex` 可仅运行确定性检查。

```sh
make build-local
make check-local
python3 scripts/verify-swtele.py --lab bin/swtele-delivery
```

验收保留用于本次测试的二进制、两个批次及其快照 ID（`offline/batches.json`）、Codex 调用回执（`offline/codex-calls.jsonl`）、逐动作验收表（`actions/action-results.json`）和回环交换机的 SSH 命令轨迹（`ssh/ssh-commands.log`）。清单维护用例核对带设备及站点的命令，并回读清单。多轮监听和断线测试跨越真实的一分钟采样间隔。

## 在共享 lab 中使用 Codex

SWTele 与 Firemon、Fabric、Wireless、Baseline 共用 `127.0.0.1:8080` 的服务和认证。按 README 注册 `/mcp/swtele` 后，新开 Codex 会话即可查询。共享 lab 中已发布两批台账，可按 `latest` 标记选择，也可以按批次 ID 重放。

| 台账批次 | 固定运行快照 |
| --- | --- |
| `2026-12-03_22-57-04` | `fe63d85c5ab511d608c7676bc1403b9c257cf052a96f3eb72b00804560d39018` |
| `2026-12-03_22-57-05` | `fbe37d396acaefe9fb9405e5728968dd62d8e1b1a76b19b57e0444c66998178b` |

可直接询问：“用 SWTele MCP 查最新已发布台账，定位 192.0.2.71，并追踪到 192.0.2.72。列出批次、MAC、VLAN 及每一跳的端口。”合成环境中，前者接在 LAB-EDGE 的 Ethernet1/7，VLAN 171。两台交换机通过 Ethernet1/48 相连。比较前后批次时，LAB-EDGE 的 Ethernet1/8 从 up 变为 down。
