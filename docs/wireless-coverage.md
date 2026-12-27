# Wireless CLI 与 MCP 覆盖

`/mcp/wireless` 绑定当前环境的 H3C Comware 无线控制器（平台 `h3c_wireless`）。验收覆盖 29 个 CLI 动作、48 个工具和 5 个工作流提示。实际可用项由服务、角色和调用范围决定。设备变更均止于人工交接。

普通查询默认只提供定位、诊断需要的设备键、MAC、IP、AP 编号、射频、VLAN、观测和缺口等字段。名称与账户仅在 HTTP 服务及调用者都有 Wireless 全环境 `sensitive_read` 权限、且本次明确传入 `include_sensitive: true` 时开放。该要求也适用于名称筛选与从工件读取变更目标。stdio 使用默认字段。固定批次模型与重投影不接受此开关。普通查询不提供设备原始命令、自由文本、账号扩展属性或本机路径。

| 原生入口 | MCP 工具 | 输入与结果 |
| --- | --- | --- |
| 根查询、`find`、`client` | `lookup`、`find`、`client` | 用 IP 或 MAC 查询。可在单独授权后按账号查询。保留候选终端、控制器、接入 VLAN、会话和证据缺口。 |
| `ap`、`roam`、`auth` | 同名工具 | AP 可指定名称和弱信号筛选。漫游支持单个终端和时间窗。认证支持方式、账号、SSID、VLAN，可分别核查初始和授权 VLAN。 |
| `rf`、`conflicts`、`summary`、`health`、`block list` | 同名工具，黑名单为 `block_list` | 查射频排行、地址冲突、全网分布、巡检规则与静态黑名单。以上三行的 11 种查询各有一个 `_live` 工具，HTTP 要求 `online_read`，stdio 要求 `collect`，用于本次联机观测。 |
| `status`、`snapshot list/show`、`cache status` | `status`、`snapshot_list`、`snapshot_show`、`cache_status` | 列表和详情按环境、平台和清单身份过滤。按同范围成员的 `observed_at` 选择快照，在后续读取中传同一 `snapshot`。成员缺测可从逐命令回执检查。 |
| `collect`、`cache refresh`、`health --collect` | `collect_preview`、`collect`、`cache_refresh`、`health_collect` | 可预览采集范围，按维度或新鲜度采集、刷新缓存、采集并巡检。采集支持 `export` 输出运行回显工件。 |
| `cache import/prune`、`settings show/validate/import` | `cache_import_preview`、`cache_prune`、`settings_show`、`settings_validate`、`settings_import_preview`、`settings_import` | 用环境内相对工件路径预览或校验。正式回显导入由操作员通过本地 CLI 完成。清理缓存和正式安装设置返回人工命令。 |
| `watch` | `watch` | HTTP 同步返回已完成和失败的轮数，默认一轮，可显式指定正整数。CLI 机器输出必须传正数 `--rounds`，结束时输出一份 JSON。最短间隔 30 秒。stdio 通过连接所属任务票据查询和取消。 |
| `change --plan/--show` | `change_plan`、`change_show` | 离线设计 `kick`、`block` 或 `unblock`。通过 `target`、`targets` 或相对路径 `file` 提供目标，`all` 仅接受明确的多目标，不能解决身份冲突。黑名单操作的 `save` 表示将持久化列入待审计划。按摘要核对每一步及依赖。 |
| `change --apply/--verify` | `change_apply`、`change_verify` | 以 64 位计划摘要获取含相同确认值的人工 CLI 命令。执行后用 32 位执行 ID 及 `verify` 授权回读。命令细节在本机审阅。运行态、保存应答和启动配置独立核验。仅收到保存应答时仍为 `needs_review`，人工 CLI 退出 4。 |
| `timeline`、`trend` | 同名工具 | 按选定控制器的观测时间回放。采样缺口、身份冲突和离线会中断漫游推断。 |
| 固定批次证据 | `collections`、`members`、`model`、`reproject`、`refresh` | 前四项只读。按批次和设备键回放或内存重建。显式补采另需权限和选择器。 |

规划时核对完整计划 ID、步骤依赖和保存规程摘要。保存已应答但缺启动证据时，只有已审计划中紧随已核实封禁的同控制器、同 MAC、在线身份复核通过的关联踢线可以继续。整单仍待人工复核。保留执行 ID，禁止自动重发。

## 验收

从与 Wireless 候选依赖一致的 net-mcp 工作区执行。该命令使用临时目录、合成快照和回环 SSH 控制器，不调用外部模型。

```sh
python3 -B scripts/verify-routes.py --domains wireless --parallel-transports
```

验收会对照原生 CLI 的状态、版本和允许显示的事实，核对默认字段、单次授权和无写入的人工交接。若只测试已构建的 HTTP 入口，可用 `python3 -B scripts/verify-wireless.py --skip-codex --lab bin/wireless-lab`，保留实验资料的目录须为新目录。

### 离线助手示例

> 在 lab 的部分快照定位 192.0.2.10。列出终端 MAC、控制器、AP 编号、信道、接入 VLAN、授权 VLAN 和缺测控制器。只做离线查询。

使用本次导入返回的快照 ID。合成样本应命中 `02:00:5e:10:00:01`，控制器 `ac1`，AP 编号 3，Radio 1，信道 44。接入 VLAN 为 100，802.1X 授权 VLAN 为 120。`ac2` 的终端命令回执为 `timeout`。单独授权查询才能显示 `alice`、`AP-1F-01` 和 `Corp`。

> 在完整快照仅选择 id=ac1，为 192.0.2.10 设计静态封禁。列出目标 MAC、步骤依赖、审阅摘要和解除封禁方法。只做离线规划。
