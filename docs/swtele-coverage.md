# SWTele 的 CLI 与 MCP 覆盖

`/mcp/swtele` 面向当前环境提供离线分析和限定范围的补采。候选验收覆盖 67 项原生命令对应动作。包含预览、导出、记录查询和补采在内，完整回环身份在每种传输均验证 79 个工具。服务、角色和资源范围会进一步限制调用方可见的工具。

| 运维任务 | 工具及行为 |
|---|---|
| 日常巡检 | `swtele_patrol` 离线核对端口和资源风险。用 `before`、`after` 指定台账批次，缺证时变化待核。 |
| 取证与建账 | 用 `swtele_snapshot_list`、`swtele_snapshot_show` 核对快照，`swtele_cache_import_preview` 可预览工件目录。正式导入由运维人员在本地执行 `swtele cache import`，再用 `swtele ledger build --snapshot ID` 发布批次。 |
| 离线定位 | 用 `swtele_ledger_list` 的 `latest` 标记选定批次。固定同一个 `batch` 调用 `swtele_locate`、`swtele_path_access`、`swtele_path`，按支持的站点、VRF、VLAN 或 VNI 缩小范围。`target` 查单个终端，`targets` 可批量定位。用 ARP、FDB、EVPN 表和终端历史说明每一段的来源。 |
| 路由与邻接 | `swtele_route` 支持 IP 和 CIDR，按设备和 VRF 核查转发出口。`swtele_topology` 查询物理邻接，`swtele_topology_peers` 核对协议会话，`swtele_topology_map` 比对发现的链路和手工记录。 |
| 检查与变化 | `swtele_ledger_diff` 接收 `from`、`to` 两个批次并保留不可比较项。用 `swtele_devices`、`swtele_port`、资产、终端、风险、光模块、错包、抖动及趋势工具核对设备、端口和观测窗口。明细裁剪、设备漏采和完整空表分别记录。 |
| 补采与复核 | `swtele_collect_preview` 预览设备和命令范围。获得授权后，向 `swtele_refresh` 传入显式 `select`，例如 `["id=LAB-EDGE"]`。记录返回的 `collection_id`，通过 `swtele_members` 取得 `device_key`，再用 `swtele_model` 分页复核运行态表。`swtele_collections` 用于查找历史采集记录。 |
| 清单与维护 | 新增、更新、移除、恢复、Netdisco 同步、正式裁剪、安装设置均返回 `requires_operator`。交接命令见 `result.cli` 参数数组。HTTP 的命令带绑定环境。裁剪和设置安装各有独立预览。 |
| 导出 | `swtele_report_export` 生成 JSON、文本或 Markdown，`swtele_topology_export` 生成 Mermaid 或 DOT，`swtele_discover_export` 生成候选清单 YAML。托管环境要求 `plan` 和 `save`，`artifacts` 返回新文件的相对引用。 |

**权限边界**　除 `swtele_refresh` 外，MCP 只公开 `read`、`plan` 和 `operator_cli` 三类操作。补采需要 `collect` 权限，目标为 1 至 50 台，清单包含多台设备时不能覆盖整份清单。补采仅针对本模块设备，不复用旧批次。采集记录的 `collection_id` 与台账的 `batch` 用途不同。

即使获得采集权限，MCP 也不会公开 `swtele_collect`、`swtele_watch`、`swtele_cache_import`、`swtele_ledger_build`、`swtele_ledger_backfill` 或各查询的 `_live`、`_collect` 变体。全量采集、定时监听和历史回填由运维人员通过本地 CLI 执行。

## 复测

从 net-mcp 根目录执行。复测依赖同一父目录下的套件源码。`--lab` 需指定新目录。以下命令仅使用合成数据和本机回环 SSH 夹具。如需额外验证 Codex 调用，可在登录 Codex CLI 后移除 `--skip-codex`。

```sh
make build-local
make check-local
python3 scripts/verify-swtele.py --lab bin/swtele-delivery --skip-codex
```

验收脚本先用本地 CLI 导入合成快照并建账，再逐项核对 MCP 读取和人工交接。回环测试用本地 CLI 采集一轮，调用 `swtele_refresh` 复采单台设备，检查采集 ID 发生变化且固定记录查询不再发送设备命令。工具清单需要与允许的操作逐项匹配。

保留的结果包括二进制、两个批次及其快照 ID（`offline/batches.json`）、67 项原生命令对应的验收表（`actions/action-results.json`）和回环 SSH 命令轨迹（`ssh/ssh-commands.log`）。另一个回环场景只返回内存读数。`partial/devices.json` 应显示 `partial`、内存使用率 40、CPU 和健康分为空，命令退出码为 1。启用 Codex 验证时还会生成 `offline/codex-calls.jsonl`。

## 在共享 lab 中使用 Codex

SWTele 与 Firemon、Fabric、Wireless、Baseline 共用 `127.0.0.1:8080` 的服务和认证。按 README 注册 `/mcp/swtele` 后，新开 Codex 会话即可查询。共享 lab 中已发布两批台账，可按 `latest` 标记选择，也可以按批次 ID 重放。

| 台账批次 | 固定运行快照 |
| --- | --- |
| `2026-12-03_22-57-04` | `fe63d85c5ab511d608c7676bc1403b9c257cf052a96f3eb72b00804560d39018` |
| `2026-12-03_22-57-05` | `fbe37d396acaefe9fb9405e5728968dd62d8e1b1a76b19b57e0444c66998178b` |

可直接询问：“用 SWTele MCP 查最新已发布台账，定位 192.0.2.71，并追踪到 192.0.2.72。列出批次、MAC、VLAN 及每一跳的端口。”合成环境中，前者接在 LAB-EDGE 的 Ethernet1/7，VLAN 171。两台交换机通过 Ethernet1/48 相连。比较前后批次时，LAB-EDGE 的 Ethernet1/8 从 up 变为 down。
