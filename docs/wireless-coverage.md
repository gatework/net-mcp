# Wireless CLI 与 MCP 覆盖

`/mcp/wireless` 绑定服务环境的 H3C Comware 无线控制器（清单平台 `h3c_wireless`）。以 v0.14.1 的原生帮助树为基准，包含根查询、23 个可执行叶子命令、`change` 的四种模式和 `health --collect`。HTTP 将离线读取、显式联机和预览分别声明，共 42 个工具。下表省略 `wireless_` 前缀。

| 原生入口 | MCP 工具 | 输入与结果 |
| --- | --- | --- |
| 根查询、`find`、`client` | `lookup`、`find`、`client` | 用 IP、MAC 或账号查询。保留候选终端、控制器、AP、SSID、接入 VLAN、会话和证据缺口。 |
| `ap`、`roam`、`auth` | 同名工具 | AP 可指定名称和弱信号筛选。漫游支持单个终端和时间窗。认证支持方式、账号、SSID、VLAN，可分别核查初始和授权 VLAN。 |
| `rf`、`conflicts`、`summary`、`health`、`block list` | 同名工具，黑名单为 `block_list` | 查射频排行、地址冲突、全网分布、巡检规则与静态黑名单。以上三行的 11 种查询各有一个需要 `collect` 授权的 `_live` 工具，用于本次联机观测。 |
| `status`、`snapshot list/show`、`cache status` | `status`、`snapshot_list`、`snapshot_show`、`cache_status` | 列表和详情按环境、平台和清单身份过滤。按同范围成员的 `observed_at` 选择快照，在后续读取中传同一 `snapshot`。成员缺测可从逐命令回执检查。 |
| `collect`、`cache refresh`、`health --collect` | `collect_preview`、`collect`、`cache_refresh`、`health_collect` | 可预览采集范围，按维度或新鲜度采集、刷新缓存、采集并巡检。采集支持 `export` 输出运行回显工件。 |
| `cache import/prune`、`settings show/validate/import` | `cache_import_preview`、`cache_import`、`cache_prune`、`settings_show`、`settings_validate`、`settings_import_preview`、`settings_import` | 用环境内相对工件路径预览或校验。正式回显导入需要 `collect`。清理缓存和正式安装设置返回人工命令。 |
| `watch` | `watch` | HTTP 同步返回已完成和失败的轮数，默认一轮，可显式指定正整数。最短间隔 30 秒。stdio 通过连接所属任务票据查询和取消。 |
| `change --plan/--show` | `change_plan`、`change_show` | 离线设计 `kick`、`block` 或 `unblock`。通过 `target`、`targets` 或相对路径 `file` 提供目标，`all` 显式处理歧义。黑名单操作的 `save` 表示将持久化列入待审计划。按摘要核对每一步及依赖。 |
| `change --apply/--verify` | `change_apply`、`change_verify` | 以 64 位计划摘要获取含相同确认值的人工 CLI 命令。执行后用 32 位执行 ID 及 `verify` 授权回读。黑名单步骤携带逆向命令，已中断的会话需要终端重新关联。 |

## 验收

在相邻目录有 Gatework 套件开发源码、且本机 Codex CLI 已登录时，执行以下命令。

```sh
make build-local
make check-local
python3 scripts/verify-wireless.py --lab bin/wireless-lab
```

脚本创建独立环境和回环 SSH 控制器。使用 `--skip-codex` 可单独执行协议、CLI 和设备模拟检查。保留资料时，`--lab` 应指向新目录。

在已注册 Wireless 端点的 Codex 中，可输入：

> 用 Wireless MCP 在 lab 最新无线运行快照定位 192.0.2.10。列出账号、控制器、AP、信道、SSID、接入 VLAN、授权 VLAN 和缺测控制器。只做离线查询。

共享 `lab` 的两份合成快照包含同一组控制器。较新一份的 ID 为 `fe519cb90e0036da0ec95f4dfc7107cf24f23a9843be19ca43dcd40fbb3f2b27`，两个成员的观测时间均为 2026-11-13 07:47 UTC。预期命中 `alice`，控制器 `AC-1`，AP `AP-1F-01`，Radio 1，信道 44，SSID `Corp`。接入 VLAN 是 100，802.1X 授权 VLAN 是 120。`AC-2` 的终端命令回执为 `timeout`。

在同一服务测试处置设计时，可明确限定已核实的控制器：

> 仅针对 lab 的 AC-1，用同一无线快照为 192.0.2.10 设计静态封禁。列出目标 MAC、步骤依赖、审阅摘要和解除封禁方法。只做离线规划。
