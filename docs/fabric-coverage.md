# Fabric 的 CLI 与 MCP 覆盖

同一构建中的 `bin/fabric` 和 `bin/net-mcp` 共用 Fabric 业务实现。验收脚本递归读取原生 CLI 的帮助，按 `change` 的五个模式拆分，共 37 个动作或模式。完整授权的 `/mcp/fabric` 公布 49 个工具。下表的工具名均省略 `fabric_` 前缀。脚本同时取回五个 MCP 提示词和实际内容。

| 原生操作 | MCP 工具 | 核对内容 |
| --- | --- | --- |
| `locate`、`path` | `locate`、`path` | 固定快照上的 IP、MAC、本地接口与远端附件证据不足时的结果，与 CLI 对照 |
| `topology`、`switch show` | `topology`、`switch_show` | 双 leaf 的 CDP 邻居、控制面和交换机视图，与 CLI 对照 |
| `status`、`check`、`backup`、`capacity` | 同名工具 | 健康度、跳过的检查、备份与资源报告，与 CLI 对照 |
| `diff`、`impact` | 同名工具 | 固定两个快照比较新增 VLAN。维护评估逐项对照 CLI，并验证缺少 MAC 表时返回“无法判断” |
| `parse` | `parse` | 按相对路径解析 NX-OS 配置，比较主机名、配置指纹与其余结构化字段 |
| `collect` | `collect_preview`、`collect` | 预览返回清单成员，SSH 日志为空。实际采集 14 条命令并检查回执 |
| `cache import`、`cache status` | `cache_import_preview`、`cache_import`、`cache_status` | 核对导入预览、设备数以及 CLI 和 HTTP 的快照摘要。状态工具逐成员核对已存命令数量 |
| `snapshot list`、`snapshot show` | `snapshot_list`、`snapshot_show` | 对照 CLI 的快照列表与逐成员完整性回执 |
| `adopt`、`baseline derive`、`switch day0` | `adopt`、`baseline_derive`、`switch_day0` | 分别导出意图草稿、基线 YAML、原生配置，逐字节与 CLI 对照 |
| `template`、`assign` | `template_list`、`template`、`assign`、`assign_save` | 对照样式列表、YAML 模板，实际导出 XLSX。两份等价的 YAML/XLSX 申请必须给出相同接线和逐台命令。HTTP 实际保存申请，并核对正式意图。回环执行使用原生 CLI 保存的一端口计划 |
| `network add/remove`、`tenant add` | `network_add`、`network_remove`、`tenant_add`，各有 `_save` | Codex 核对 VLAN 402 预览、L2VNI 10402、意图文件 revision、正式登记与原始 `.bak`。重放旧 revision 须返回 `intent_changed`。七种资源与接线登记均逐项对照原生预览、保存正式意图、检查新的 `.bak`，有设备变更时复阅计划摘要 |
| `port free/assign/release`、`switch add/remove` | `port_free`、`port_assign`、`port_release`、`switch_add`、`switch_remove`，后四项各有 `_save` | `port_free` 的结果与 CLI 对照。实际预览并保存分配/回收同一端口、登记/移除同一台模拟设备 |
| `change --plan/--show/--apply` | `change_plan`、`change_show`、`change_apply` | Codex 生成计划，以同一 64 位摘要审阅并取得人工执行命令。脚本再从原生 CLI 审阅同一份计划，逐字对照执行回执的 Markdown 复盘 |
| `change --verify`、`change --plan --rollback-from` | `change_verify`、`change_rollback_plan` | 真实 CLI 对回环模拟端口执行后产生执行 ID 和 checkpoint。HTTP 复核回读配置和邻接，生成独立恢复计划，检查 SSH 命令轨迹。模拟器离线后，同一 ID 得到 `unconfirmed` |
| `settings show/validate/import` | `settings_show`、`settings_validate`、`settings_import_preview`、`settings_import` | 对照 CLI 的设置来源和校验结果，并检查正式导入返回人工交接。已安装正式设置时，使用 `replace` 预览替换并核验原文件完整 |

读取工具依照已绑定环境的缓存或指定快照执行。需要新证据时，使用带采集权限的 `collect` 后读取；正式意图登记和执行交接分别使用对应的保存和交接工具。SSH 端口、主机密钥、凭据与输出根目录由服务环境提供。CLI 的终端排版、shell 补全、显式 SSH 参数和交互式执行选项保留在原生 CLI。工具的当前必填参数、选择器和授权效果可从 `tools/list` 读取。

## 重跑验收

在 net-mcp 根目录执行。脚本自动构建 SSH 模拟器，从同一份 Fabric 源码复制合成 NX-OS 文本，使用独立的配置、数据目录和临时监听端口。需要本机已登录的 Codex CLI。保留 lab 时请指定一个新目录。

```sh
make build-local
python3 scripts/verify-fabric.py --lab bin/fabric-lab
```

单独验证 HTTP、原生 CLI 与 SSH 可加 `--skip-codex`。复用已生成的离线环境可以运行以下命令。

```sh
source bin/fabric-lab/offline/env.sh
bin/fabric snapshot list --json
bin/fabric locate 10.10.100.22 --json
bin/net-mcp serve --policy /etc/net-mcp/access.yml --listen 127.0.0.1:0 --allow plan
```

`offline/conf` 包含正式意图、设备清单与固定快照设置。相对工件 `wiring.yaml` 和 `wiring.xlsx` 描述同一条合成接线。完成 Codex 验收后，正式意图包含新增 VLAN，原始文件在 `intent.yaml.bak`。在线模拟器只监听 `127.0.0.1` 的临时端口，验收结束后退出；设备会话轨迹保留在 `ssh/ssh-commands.log`。硬件和生产环境未参与这组验收。

## 在共享 lab 中查询

共享环境同时有数据中心 Leaf 和园区交换机的 NX-OS 运行快照。查最新快照时，用设备范围区分两批证据，在同一范围内比较成员的 `observed_at`。例如在 Codex 输入：

> 用 Fabric MCP 在 lab 中核对 DC1-LEF01、DC1-LEF02 的最新运行快照，定位 10.10.100.22，列出两台交换机上的接口、VLAN、VNI 和快照 ID。只做离线查询。

该样例的两个 Leaf 都从本地 `port-channel10` 学到终端，VLAN 为 `100`，VNI 为 `10100`。
