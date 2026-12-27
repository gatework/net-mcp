# Firemon 业务动作与 MCP 工具

net-mcp v0.11.0 配套 firemon v0.30.0 和 netops-cli v0.11.0。当前版本的授权、严格判定和验证方法见 [Firemon 接入与验收](firemon-ai.md)。下表及后续验收数据来自历史版本。

下表以相邻仓库的 `bin/firemon` 为覆盖基准。现场 v0.20.2 的 28 个业务动作涵盖物理防火墙、阿里云观测、策略表、混合路径和云审批包。另以 v0.16.1 检查历史命令语法。所有工具使用 `firemon_` 前缀，表中省略前缀。具体值类型、必填项和本次部署的授权可通过该端点的 `tools/list` 查看。

| CLI 业务动作 | MCP 工具 | 输入、输出与执行方式 |
|---|---|---|
| `cache import`、`cache status` | `cache_import_preview`、`cache_import`、`cache_status` | `file` 引用环境工件目录中的备份目录；云目标也可引用观测 JSON。预览可直接运行，入库需要 `collect`。 |
| `collect`、`parse` | `collect`、`parse` | 在线采集按清单选择设备或云策略表；离线解析接受快照或配置工件。支持解析明细和 `dump`。 |
| `settings show`、`validate`、`import` | `settings_show`、`settings_validate`、`settings_import_preview`、`settings_import` | 可校验指定设置工件、预览导入。安装及 `--replace` 替换由运维人员在 CLI 完成。 |
| `snapshot list`、`show` | `snapshot_list`、`snapshot_show` | 使用当前环境；`target` 为快照 ID。云快照可以按 `cloud-target` 定位。 |
| `search` | `search`、`search_plan`、`search_live` | 给定 `src/dst/service`，或以 `file` 传入 CSV。只读核查、设计导出、在线核查分别使用对应工具。单一访问和 CSV 设计均可用 `export: true` 生成审批包；`at` 表示按历史时刻核查。 |
| `nat`、`usage`、`zones suggest`、`predefined-service` | `nat`、`usage`、`zones_suggest`、`predefined-service` | 分别追查地址转换、对象引用、区域绑定及服务映射。遵循各命令自己的地址、区域、虚拟路由和证据范围。 |
| `block` | `block` | 生成显式封堵设计并检查已有规则，使用 `plan` 授权，可导出审批材料。 |
| `change plan`、`show` | `change_plan`、`change_show`、`change_show_file` | 按申请生成方案或用 `plan-file` 重放已审文件。可用引用审阅已登记方案，也可用 `file` 审阅导出的审批文件。 |
| `change apply`、`verify` | `change_apply`、`change_verify` | `reference` 绑定计划摘要或原执行回执。下发返回人工确认命令；在线复核需要 `verify` 授权。 |
| `order verify` | `order_verify` | `file` 引用 .order 或 .cloudplan，按固定快照及已有回执离线复核。保留工单与同目录设备方案间的引用。 |
| `migrate` | `migrate_template`、`migrate` | 由源配置生成目标厂商的映射模板。完成映射后，用 `mapping` 工件翻译并复核差异；可将命令与报告导出为工件。 |
| `audit`、`health` | `audit`、`health` | 规则审计、按设备评分和优先级，以及 CLI 支持的 `fail-on` 门槛。 |
| `converge`、`converge plan` | `converge`、`converge_plan` | 结合配置与命中证据审查建议，按 `finding` 生成方案。报告保留缺少命中证据的集群成员及观察窗口。`converge_plan.export` 设为 `true` 导出脚本和方案，或用 `scripts`、`plans` 选其中一类。 |
| `hits collect`、`import`、`show` | `hits_collect`、`hits_collect_cached`、`hits_import`、`hits_show` | 采集或导入物理成员或云目标支持的命中证据，按成员查阅。导入使用 CSV 或 JSON 工件。 |
| 当前源码的云审阅及回退设计 | `change_cloud_review`、`change_cloud_rollback` | 用 `plan-file` 和 `reviewed-script` 按原申请重放脚本；用 `rollback-of` 按执行记录编制反向方案。 |

## 参数约定

- MCP 工具 ID 独立于 CLI 语法。v0.16.1 使用 `change plan/show/apply/verify`，当前 CLI 使用 `change --plan/--show/--apply/--verify`。无需建立两套工具。Shell 补全、`--help` 和 CLI 版本信息分别属于交互帮助和程序元信息。
- 选择条件保留 CLI 业务含义，例如 `select`、`exclude`、`vendor`、`timezone`、`from-zone`、`to-zone`、`virtual-router`、`strict`、`require-explicit`、`flow-page`、`user`、`url-category`。设计类操作按领域支持 `name`、`description`、`schedule`、`until`、`no-log`、`nat`、`nat-ip`、`nat-port`、`egress` 等字段。
- `device-config`、`cloud-snapshot`、`file`、`predefined-service`、`topology`、`hits`、`hits-dir`、`mapping` 和 `plan-file` 均为声明支持它们的工具所接受的环境内工件引用。CLI 的 `--plan-out`、`--out`、`--snapshot-out` 使用受控导出；迁移的 `--init-mapping` 对应专用模板工具。响应中的 `artifacts` 给出共享文件的相对路径。采集结果中的原生 `path` 字段表示服务端归档位置。适用的离线工具可在传入 `device-config` 时用 `management-ip` 绑定审批文件中的设备标识。
- 服务固定运维环境及数据根。SSH 账号和端口、已知主机文件、凭据、授权、租约、超时、私有 journal 和设置发现由服务端配置或 CLI 缺省值决定。收敛也可使用受控的命中数据目录。远端客户端以设备选择器和云目标选择范围。CLI 的显示格式默认投影为结构化结果，`search` 与 `health` 另可用 `report-format` 选择文本或 Markdown。
- 默认离线操作使用固定证据或最新归档。需要新观测时先授权采集，再使用相应快照；即时 DNS 解析使用 `search_live`。`findings`、`needs_review`、`requires_operator` 作为业务状态返回。

## 可复跑的对照

在相邻目录存有 Gatework 各模块源码以及 `../firemon/bin/firemon` 的工作区中执行以下命令。

```sh
make build-local
python3 scripts/verify-firemon.py
```

脚本记录相邻 `bin/firemon` 及同次构建 CLI 的实际版本、构建信息和 SHA-256，从各自的帮助树提取业务动作，与 HTTP 工具逐项比较。历史对照默认从相邻仓库的本地 `v0.16.1` 标签在临时克隆中构建。也可以用 `--legacy-firemon PATH` 指定该版本的可执行文件。找不到标签时，脚本会标明历史对照已跳过。各 CLI 分别使用独立的合成清单及数据目录，核查拒绝规则 22、CSV 设计导出、计划摘要和整单复核。HTTP 另外对照当前 CLI 的业务字段、云匹配和审批工件。最后运行已登录的 `codex exec --ephemeral --json`，检查四个场景的实际工具、参数、结果状态及工单和计划摘要。控制台打印验证结果及二进制指纹。`--skip-codex` 可单独重跑 CLI 和 HTTP 对照。

在可解析项目依赖的 Go 构建环境中还可运行带 SSH 回读的验收：

```sh
go build -o bin/stoneos-fixture ./testdata/stoneos
python3 scripts/verify-firemon.py --stoneos bin/stoneos-fixture
```

模拟设备仅监听回环地址，使用测试密钥和只读的合成 StoneOS 配置。MCP 经真实驱动采集成功后，夹具用专业 CLI 建立一条设备拒绝配置的执行回执，再用 MCP 的 `change_verify` 回读同一地址。验收要求收到不完整结果、基线指纹相同，并确认复核期间只读取配置。

## 在 Codex 中复测共享 lab

> 用 Firemon MCP 查看 lab 的最新配置快照，核查 10.0.0.111 访问 198.51.100.20 的 tcp/80 首先命中哪条策略。仅在拒绝时设计一条只放通这项访问的策略，列出插入位置和回退方案。只做离线设计，不下发。

共享样例的配置快照为 `9766841d7e158aca347af0fa78396f89ec8f2af175f09c7786795b775dac1590`。可用同一条提问分别验证已有放行和拒绝后设计两个分支。

| 源地址 | 目的地址与服务 | 快照中的首条命中 | 预期处理 |
|---|---|---|---|
| `10.0.0.111` | `198.51.100.20 tcp/80` | `LAB` 第 3 条，规则 23，`permit` | 引用已有规则，结束核查 |
| `10.0.0.5` | `198.51.100.20 tcp/80` | `LAB` 第 2 条，规则 22，`deny` | 离线设计时核对两个主机地址、TCP 目的端口 80、拒绝规则之前的插入位置，以及如何撤销新增配置 |

## CLI 版本复核

2026-12-03 的隔离验收实际运行了以下三个可执行文件。版本取自各自的 `--version`，提交取自 Go 构建信息。

| 角色 | 实际版本 | 源码提交 | 二进制 SHA-256 |
|---|---|---|---|
| 相邻仓库 `bin/firemon` | v0.20.2 | `f6964ea364cf299b8679ff4166381b6d6f2443d9` | `eb8dd103983a8331274e67ddbc1eab308e251516517e79d2259f8686065021ae` |
| 与服务同次构建的 `bin/firemon` | v0.20.1，模块替换为相邻工作区源码 | 构建信息未记录提交 | `ed9ec3ef707b12b89c39637bc75cfbcf3706db8fe9cf737c65ce45ae72da3ef1` |
| 本地标签构建的历史 CLI | v0.16.1 | `2274dfe6b488773e9d1fc6f0f4546c81892c3fd7` | `f1b3b6b54d5892c480a39234c45e0c32b6aa24b5b785771ae630ce3d76a26dec` |

本次服务 SHA-256 为 `7ac648af4552aa1c24c2a06da43c0b495506b4f34362b912ea2c9b28d4d9b852`。三份 CLI 均枚举出 28 个原生业务动作，导出 CSV 工单后可用各自的审阅命令核对成员计划摘要。服务的 37 个工具覆盖所有动作。现场 CLI、同次构建 CLI 分别通过 18 组离线字段对照。回环 SSH 完成配置采集及失败变更回读。真实 Codex 会话命中规则 22、导出工单及设备方案、得到 `needs_review` 的整单复核结果，并以同一计划摘要取得 `requires_operator` 人工交接。

## 首期本地验收记录

2026-12-03，Codex CLI 0.173.0 通过 Streamable HTTP 调用了 Firemon。一次完整验收的服务二进制 SHA-256 为 `69d78c31fd9a0e601293ee41d6d0b262fe4631725d2fb900c854bf6da1e3dcc4`。以下结果来自工具完成事件及实际写出的文件。

| Codex 收到的操作 | 实际业务结果 |
|---|---|
| 核查指定访问 | `firemon_search` 返回 `findings`，命中拒绝规则 22，源、目的、服务和快照与请求一致。 |
| 设计并导出 CSV 工单 | `firemon_search_plan` 返回 `findings`，导出的 .order 与同目录设备方案能按引用读取。 |
| 复核刚导出的整单 | `firemon_order_verify` 使用上一步的工件，返回 `needs_review`。 |
| 获取下发交接 | `firemon_change_apply` 的引用等于工单成员的计划摘要，返回 `requires_operator`。 |

两个真实 CLI 的帮助树各有 28 个业务动作，HTTP 目录提供 37 个工具。验收另外执行了 18 组离线 CLI 与 HTTP 对照，核对物理与云混合路径的判定和交接证据、云审批包三份关联工件及脚本重放。SSH 回环设备验证了真实协议链上的配置采集和失败变更回读。Firemon 原有的 `TestCloudLiveChangeRefreshesOfflineCLI` 在可控云 API 上覆盖采集、下发、在线验证、流量证据和回退；该层走专业 CLI。测试数据为合成环境，设备及云平台的生产部署留待现场验收。
