# net-mcp

单终端上不了网或掉线时，在个人 stdio 或受管目录检索 `netops.diagnose.endpoint`，调用 `netops_diagnose_endpoint`。可用提示词 `netops_endpoint_evidence`。只读环境库。按终端 IP 或 MAC 查询当前，或按以下参数分别查看事发与当前。时间为含时区的左闭右开区间。只回放已知批次时，改用 `{"target":"192.0.2.71","collection":["swtele=incident-a"]}`。

```json
{"target":"192.0.2.71","gateway":"192.0.2.254","from":"2026-01-15T12:00:00Z","until":"2026-01-15T12:05:00Z"}
```

个人 stdio 经授权后启动 `net-mcp --allow ip,mac,hostname,interface_description`。受管身份还需 NetOps、SWTele、Wireless、Fabric、Baseline 全范围读取及以上明文字段授权。缺权限时隐藏操作。依次核对 `incident`、`current` 或 `replay` 中的批次、`usable`、配置与运行结论、`gaps` 和 `next_step`。网关候选不能证明实际默认路由或业务可达。业务保持 `not_verified`，外部端口联查需独立授权。单个物理口的认证复核使用另行授权的 `netops.access.check`。

值班交接使用 `netops_review`。参数 `{"case":"endpoint"}`、`{"case":"dns"}`、`{"case":"monitor"}` 分别用于终端、域名和监控。通过获权的 `<模块>_review` 查看两批明细，使用同一授权上下文的 `subject_key` 和 `pins` 数组固定对象，如 `{"case":"endpoint","pins":["fabric=前批,后批,对象键"]}`。缺证时保留 `service.status=not_verified`，核对 `verification_steps`。工具不会触发补采、执行变更或核销。基线需要敏感读取权限，BAM 写入回执由人工使用 CLI 查阅。

交接时按 `result.handoffs` 中从零开始的 `item_index`、`action_index` 对应本页明细和顶层 `next_actions`，优先用 `mode=fixed`。保留原动作的 `basis` 核对 BAM 和 Firemon 当时的判定条件。`case` 和 `module` 只能选一个。`pins` 仅用于工单，对象键使用原响应的 64 位小写十六进制串，可按 `模块=前批,后批,对象键,basis` 传递依据。遇到 `review_basis_changed` 时请另作重评。不可用空数组表示固定批次。

紧凑目录将路径和终端诊断的嵌套证据结构放在授权资源中。可读取工具声明的 `_meta["gatework.dev/output_schema"]`，或用完整操作 ID 检索 `wire_output_schema`。

`netops_operation_search` 可按指定来源限制候选。例如“今天只查无线巡检，不查防火墙”。只给排除项、并列多个模块或范围冲突时先澄清。请逐域查询，避免直接运行无筛选的总览。授权范围内没有匹配项时停止。运行 `python3 -B scripts/verify-scoped-intent.py --netops /path/to/netops --net-mcp /path/to/net-mcp` 可在一次性项目核验 CLI 空参数、六域排除组合、有限授权及 stdio / HTTP 行为。

日常交班可从提示 `netops_shift_review` 或工具 `netops_patrol` 开始。只返回获权范围，优先核对证据中断，再查看确认异常和变化。通过 `<模块>_patrol` 下钻，基线需敏感读取权限。变化筛选示例为 `{"change":["new","worse"]}`。紧凑目录和 `baseline-ai` 目录的巡检与复核工具可按 `_meta["gatework.dev/output_schema"]` 读取完整输出定义，例如 `gatework://patrol/schemas/baseline.review`。

收到无线报障后可使用提示 `netops_wireless_ticket`。优先提供终端 IP 或 MAC，用 `netops_diagnose` 的 `symptom` 选择 `connect`、`slow`、`disconnect`、`roam`、`address` 或 `unreachable`。目标服务不可达时还需填写 `to`。逐条核实 `facts`、`exclusions`、`hypotheses` 中的证据引用，结合 `impact`、`gaps` 和 `next_steps` 交接。请勿将账号填入检索关键词或提示文本。

在紧凑目录里，“今天接班，用户反馈无线频繁掉线”优先处理终端报障，“交班时只列 AP 清单”优先查询 AP。缺少批次时先看 `netops_operation_search` 的 `resolve_collection` 标记。只有返回 `true` 的读取支持首次自动选择。向 `netops_operation_read` 传入以下参数即可查询合成示例中的终端。

```json
{"operation":"wireless.client.associations","resolve_collection":true,"arguments":{"target":"192.0.2.10"}}
```

入口先按当前权限查 `wireless.collection.resolve`，仅在同一范围有唯一推荐时继续。目标格式有误会在选批前返回参数错误。选批后若当前清单或历史授权中的设备发生变化，返回 `collection_changed`，请重试原始请求。返回结果若仍是选择操作，请报告缺证。续页或复查时直接使用上次的环境和 `result.scope.collection_id`，移除 `resolve_collection`。原子工具仍要求显式批次。用户无需提供内部编号，缺少终端信息时询问其 IP 或完整 MAC。

`netops_patrol` 和 `wireless_patrol` 的 v2 结果保留原始告警。将 `event.ref` 或 `event.related[].ref` 作为 `event` 参数复查。关联数字按原始告警计数。只查到 `rule_passed` 仍需验证业务恢复，列表为空也不能结案。见[无线工单检索验收](testdata/wireless-duty/README.md)。

[套件版本、能力发现、兼容性与回滚](docs/suite-contracts.md)

`net-mcp` 通过 Streamable HTTP 或 stdio 提供 Gatework 网络运维工具。业务工具对应套件已登记的操作。`tools/list` 展示当前目录，统一入口还支持按中文意图检索已授权操作。

运行 `make build` 得到 `net-mcp`、`netdisco` 和 `zabbix`。参见 [只读查询、联合诊断与离线证据](docs/observations.md) 配置个人直连或托管服务。常用命令支持 `--json` 和 `--format=json`。

构建需要 Go 1.27 或更高版本。正式制品使用 Go 1.27.x，仅提供 macOS arm64 和 Linux amd64。可选的 [Netdisco 适配器](docs/netdisco.md) 使用 Go SDK（[版本边界和迁移示例](docs/migration.md)） 提供 71 项上游读取、全部默认报表，以及单设备采集、导入、字段更新、条件删除和服务账号令牌审批。在环境的 `config/net-mcp.yml` 中配置 `netdisco: ../secrets/providers/netdisco.yml` 即可启用 `/mcp/netdisco` 和统一入口中的授权操作。个人 stdio 使用隔离的只读目录。

可用 `resources/list` 发现当前权限可调用的能力目录。参见[按批次查询、离线重建、显式刷新与受控任务](docs/atomic-evidence.md)。

[跨仓工程审查](docs/runtime-review.md) 记录三个模块的职责、风险、回归点和复验流程。

组合目录的 `netops_port_check` 按 `device_key` 和 `port` 对照一个物理端口的 Baseline 与 SWTele 证据。个人目录需 `sensitive_read`，受管服务需 NetOps、Baseline 与 SWTele 完整范围的 `sensitive_read`。提供 `configuration_id` 和 `runtime_id` 可固定两批证据，或仅指定 `current=true` 在本地选择并返回两批 ID。两种方式互斥，都不会采集。最新尝试失败、回退或跨批次更新时按 `issues` 和 `next_step` 停止推断。独立 `baseline-ai` 目录不提供跨域工具。

### 在精简目录里检查单台设备

用 `netops_operation_search` 检索下列操作，读取返回的 `tool` 和 `input_schema`。三项新操作共享 `netops_operation_read`，不增加默认直连工具数量。以下为示意参数，将设备键换成从授权批次得到的 64 位小写十六进制键。

```json
{"operation":"netops.clock.check","arguments":{"device_key":"<device_key>","current":true}}
```

| 操作 | 证据 | 完整目录工具 |
| --- | --- | --- |
| `netops.clock.check` | Baseline 配置与 SWTele NTP | `netops_clock_check` |
| `netops.access.check` | 加 `port`，只看有线会话摘要 | `netops_access_check` |
| `netops.uplink.check` | 同设备同端口，显式 `previous_id` 和 `runtime_id` 两批 SWTele | `netops_uplink_check` |

前两项与端口联查权限相同，可显式固定两个批次。上联只需 NetOps 与 SWTele 完整范围的 `sensitive_read`。个人目录均须允许 `sensitive_read`。收到缺证后说明 `issues`、可用的观测引用和 `next_step`，不自动采集，不据此销项。接入检查不显示终端标识，时钟检查不显示源地址，上联检查不显示邻居名和对端端口。

## Baseline 的 AI 入口

`GATEWORK_ENVIRONMENT=lab net-mcp --catalog baseline-ai` 只加载基线。默认离线。个人 stdio 默认可读规则、批次、成员和当前证据。检查与诊断须显式指定 `--allow sensitive_read`。显式授权后方可补采单台。HTTP 缺省也用原子目录，旧客户端使用 `net-mcp serve --baseline-catalog full`。默认 stdio、紧凑 stdio 和 HTTP 统一入口 `/mcp` 可以通过 `netops_operation_search` 按权限检索基线能力、整改设计、工件导出和人工交接。同名复验工具的参数随目录变化，切换后重新获取 `tools/list`。见[原子工作流](docs/atomic-evidence.md)。

## Fabric 的固定批次与补采

紧凑目录直接列出已授权的 Fabric 原子工具。先用 `fabric_collection_quality` 检查固定批次。托管身份同时获授 `collect` 和 `collect_bulk` 时，可以仅传 `retry_collection_id` 调用 `fabric_collection_plan` 预览。明确选定预览后才提交，随后用 `fabric_retry_review` 核对命令恢复，单独复核业务风险。详见[批次与权限说明](docs/fabric-coverage.md)。

## Firemon 的 AI 入口

Firemon、Fabric 与 netops-cli 的集成版本以[套件锁](suite.lock.json)及联验回执为准。升级步骤见[迁移说明](docs/migration.md)。

本地独立开发环境使用 `GATEWORK_ENVIRONMENT=lab net-mcp --catalog firemon-ai`。常驻身份只提供固定环境的离线查询和规划。MCP 默认严格核查。HTTP 的角色划分、工件目录范围、按需采集和配套版本见 [Firemon 接入与验收](docs/firemon-ai.md)。

## 目录布局与升级

可执行文件共用 `~/.gatework/gatework.yml`。可设置绝对路径 `GATEWORK_HOME` 搬迁整个根目录。首次使用请在空根目录运行 `netops settings init`。用 `netops settings paths --module net-mcp --json` 查看路径。布局版本为 4，独立于 Go 模块和操作结果的版本。不要让个人 stdio 与生产服务共用账号或 Gatework 根目录。

以下路径均相对于 `$GATEWORK_HOME/environments/<环境>/`，新项目默认环境为 `prd`，已有项目沿用 `gatework.yml` 中设置的默认环境。显式选择环境时必须先配置 `config/environment.yml`。建议目录权限为 `0700`，私有文件为 `0600`。

| 用途 | 位置 |
|---|---|
| 本环境与设备清单 | `config/environment.yml`、`config/inventory.yml`（可用 `inventory` 指定其他清单） |
| MCP 清单、访问策略、端口映射 | `config/net-mcp.yml`、`config/net-mcp/policy.yml`、`config/net-mcp/bindings.yml` |
| 含令牌的 Netdisco、Zabbix 连接配置 | `secrets/providers/{netdisco,zabbix}.yml` |
| 部署凭据 | `secrets/deploy.env`，由服务显式指定，也允许指向外部受保护的只读文件 |
| 稳定观测历史与授权审计 | `data/observations/net-mcp/`、`data/security/net-mcp/` |
| 本机管理套接字 | `run/net-mcp/control.sock` |
| 诊断日志 | 默认只写 stderr。在根配置启用 `logging.file.enabled` 后额外写入 `logs/net-mcp/diagnostic-*.jsonl` 并轮转 |
| 显式导入导出工件 | `artifacts/` |

默认读取环境内的 `config/net-mcp.yml`。可在清单内填写 `version: 1` 和 `policy: net-mcp/policy.yml`。清单及策略、绑定路径限本环境的 `config/`，含令牌的提供方文件限 `secrets/`。相对引用从所属配置文件开始解析。个人 stdio 与托管服务分根运行。根内任一环境出现声明 `policy` 的 `net-mcp.yml`、标准策略文件 `config/net-mcp/policy.yml`、`secrets/deploy.env` 或 `data/security/net-mcp/security.sqlite` 时，个人模式拒绝启动。此检查在首次创建服务库之前就生效。提供方示例见[联合诊断配置](docs/observations.md)。

六个业务模块使用正式的 NetOps v2 依赖。升级时保留旧环境只读，在新目录重新采集或重建证据。见[升级说明](docs/migration.md)。

1. 停止发起新变更。保留各工具原版本和私有库，以原回执核实在途操作。如果默认目录已有旧配置，先设置新的 `GATEWORK_HOME` 并[预览迁移](docs/migration.md)。不要复制旧授权库、待批变更或令牌。重建所有缓存，旧数据只用旧工具只读查看。
2. 使用同一版本套件和固定环境创建新批次。刷新须显式提供 `select`，先用小范围清单核对采集结果。保留每个领域的批次 ID，按[证据回放流程](docs/atomic-evidence.md)确认来源和缺口。
3. 重新列出可用工具、参数和权限。个人 stdio 的完整目录和紧凑目录均隐藏未授权工具。检查 BAM 参数变更和托管策略，复核服务账号的读取范围。

## 生产 HTTP 服务

服务绑定一个 Gatework 环境。客户端连接 `/mcp` 即可查询默认的七个模块。各模块的独立目录位于 `/mcp/firemon`、`/mcp/fabric`、`/mcp/wireless`、`/mcp/swtele`、`/mcp/baseline`、`/mcp/bam` 和 `/mcp/netops`。每次请求都验证具名 Bearer Token。用户可发现的工具、提示词和操作说明随 Token 权限变化。

每个环境运行一个服务。下例授权给 Fabric、Wireless 的管理员可以拟案、采集和复核。设备写入由管理主机的本地操作员完成。其他提供者须按其实际发布的能力独立授权。

在所选环境创建 `config/net-mcp/policy.yml`，文件及其父目录由部署人员管理。以下为 `lab` 环境的例子。将系统 UID 替换为管理主机上相应人员的实际 UID。维护人员负责 Token 和审计，`users` 将独立登录管理主机的人映射到其变更发起身份。

```yaml
environment: lab
maintainers: ["1000"]
users: {"1001": alice}
actors:
  alice:
    - role: admin
      modules: [fabric, wireless]
  noc:
    - role: viewer
      modules: [netops, wireless]
      scope: ["site=dc1"]
  dns-reader:
    - role: viewer
      modules: [bam]
```

```sh
export GATEWORK_HOME=/srv/gatework GATEWORK_ENVIRONMENT=lab
net-mcp serve --policy "$GATEWORK_HOME/environments/lab/config/net-mcp/policy.yml" \
  --listen 127.0.0.1:8080 --origin https://mcp.example.org \
  --allow plan,collect,verify
```

HTTPS 网关转发到回环监听地址，保留与 `--origin` 匹配的外部 Host。原生客户端可以省略 Origin。服务在每个 HTTP 请求中检查策略文件的所有者、权限和内容摘要。内容相同的请求复用编译结果。策略更新时应原子替换；文件损坏或权限不安全时请求会失败。生产客户端预先配置本机签发的 Token。需要 OAuth 发现和浏览器登录的客户端应按 MCP 的 HTTP 授权规范另行集成。HTTP Bearer 属于本环境，服务使用单独的只读设备凭据。启用设备写入的服务另行配置受保护的部署凭据文件 `GATEWORK_DEPLOY_ENV_FILE`。部署凭据文件使用绝对路径及 0600 权限。给 MCP 客户端或模型代理分配独立的操作系统账号，仅向它提供 HTTP Token。管理 socket 位于可信、管理员可遍历的目录，服务用内核提供的对端 UID 核实来访者。数据库目录仅供服务账号访问。[MCP HTTP 授权规范](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization)与[官方安全指南](https://modelcontextprotocol.io/docs/2025-11-25/tutorials/security/security_best_practices)说明了凭据隔离和最小授权原则。

### 签发和使用 Token

服务只在本环境的 `run/net-mcp/control.sock` 监听。管理客户端可用 `--socket` 或 `NET_MCP_CONTROL_SOCKET` 明确连接另一账号管理的可信服务端，直接连接时无需读取其配置。保留服务根 `0700` 和私有文件 `0600`，禁止给根目录增加组遍历权限。文件系统路径过长时请缩短 `GATEWORK_HOME`。

Linux 分账号部署时，可由系统服务管理器将已监听的单个套接字文件只读绑定到维护端的独立挂载空间，例如 `/run/gatework-admin/control.sock`。挂载点的父目录应由系统管理，禁止普通账号写入。维护端只配置该路径，不能挂载服务根、策略文件或授权库。服务重新启动并替换套接字后，维护端须重新挂载。保留直连 Unix 套接字，服务按内核对端 UID 和策略核对权限。其他系统需先验证其本地访问控制能满足这些约束。

离线验证可用 `python3 scripts/verify-control-accounts.py --net-mcp /path/to/linux/net-mcp`。本机需要支持 `volume-subpath` 文件挂载的 Docker 及预装的 Linux 镜像（可用 `--image` 选择）。脚本在临时卷中建立测试环境，由三个不同 UID 验证服务隔离、管理员访问和未授权拒绝，结束后清理容器及卷。

在管理主机用已登记的维护账号执行以下命令。保存首次签发结果中的 `secret` 到客户端的密钥管理器；日常查询和吊销使用公开的 Token ID。

```sh
export NET_MCP_CONTROL_SOCKET=/run/gatework-admin/control.sock
net-mcp token issue --actor noc --module wireless --scope 'site=dc1' --ttl 720h
net-mcp token list
net-mcp token revoke --id TOKEN_ID
```

客户端将具名 Token 注入自己的 `NET_MCP_BEARER_TOKEN` 环境变量。迁移时逐客户端换发；原服务的共享 Token 文件不能用于生产鉴权。

```sh
codex mcp add network --url https://mcp.example.org/mcp --bearer-token-env-var NET_MCP_BEARER_TOKEN
```

### 统一入口的工具选择

例如，询问某个 IP 的地址登记时，直接调用 `bam_ip`；需要综合本地各模块的历史观测定位终端时，调用 `netops_locate`。统一目录最多展示 15 个常用业务工具，具体数量取决于授权。获准执行设备变更的身份还可看到对应模块的准备与执行工具。

查询较少使用的功能时，先调用 `netops_operation_search`。例如传入 `{"query":"比较两个交换台账批次"}`，默认返回三个候选。已知操作时，也可以查询 `{"query":"swtele.ledger.diff"}`，核对投影后的 `input_schema`，然后按候选的 `tool` 调用。在同一地址，长尾离线查询使用 `netops_operation_read`；实时查询、采集、计划、回读和人工交接使用 `netops_operation_run`。两者的参数均为 `{"operation":"原生操作 ID","arguments":{...}}`。变更准备与执行须使用具名工具，并遵循下方的本机确认流程。

缺证时，业务响应保留原生 `issues` 与证据引用。存在适用的后续操作时，紧凑目录还会在结果的 `_meta["gatework.dev/next_actions"]` 给出当前入口可用的调用参数。客户端应在用户明确要求实时取证后才执行采集。支持请求进度的客户端可以传入 `_meta.progressToken`，在采集或观测进行中接收 `notifications/progress`。已提交的证据可按采集 ID 复查。[MCP 进度通知规范](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/progress)

默认开放 `read` 与 `online_read`。例如 `bam_ip_refresh` 查询地址登记，`wireless_health_live` 运行固定的健康检查。只读指设备侧无配置写入，查询可以更新本地观测证据。批量采集、敏感读取、人工交接、意图保存、下发和回退分别受 `collect`、`sensitive_read`、`operator_cli`、`save`、`deploy`、`rollback` 等权限控制。viewer 只允许前两种读取权限；admin 可以执行所授模块内的操作。策略的可选 `permissions` 进一步收窄角色。用户、Token 和服务上限须同时允许操作。设备范围受限时，目录只展示能确定目标的操作；跨来源巡检在统计前检查证据归属。共享工件的文件参数需要覆盖其来源范围的敏感读取授权。

同一个 `scope` 字符串中的不同字段须同时匹配。例如 `scope: ["site=dc1,id=sw1"]` 只允许 dc1 的 sw1。列表中的多个字符串是可选范围，`scope: ["site=dc1", "site=dc2"]` 允许两个站点。Token 的范围再与用户当前授权取交集。历史巡检按采集时的设备归属筛选，设备回读还要核对当前清单。

`netops_operation_search` 默认返回 3 个建议。结果含 `clarification` 时先确认缺失的目标或范围。按完整操作 ID 或工具名精确检索时，`output_schema` 继续描述业务结果，新增的 `wire_output_schema` 同时覆盖调用前验证、拒绝和中断，包含解析引用所需的 `$defs`。按本次授权核对 `input_schema` 和返回契约。若 `operation` 为分发器本身，应按该入口在 `tools/list` 中公布的输出契约校验。Fabric 紧凑工具的完整契约也可通过工具元数据引用的资源读取。

统一入口的 `netops.describe`、操作检索和能力资源使用同一授权目录。可通过 `netops_operation_read` 传入 `{"operation":"netops.describe","arguments":{"operation":"wireless.model"}}` 核对可见的跨模块契约。分模块入口只描述本模块。HTTP 公开的 `parallel` 范围最多为 1 至 8，`rounds` 上限为 10。更严格的业务限制仍然有效。服务校验输入契约后才分配设备执行额度。缺少必填字段等错误返回 `invalid_arguments`，拒绝记录保留在审计中。

### 下发与审计

Netdisco 重新发现单独使用 `discover` 权限，需要在服务上限和管理员授权中显式启用。未验证后台能限定单设备范围时只提供人工交接。新管理权限需要服务上限、管理员策略和令牌三方显式授予。参阅[操作矩阵](docs/netdisco-coverage.md)和[升级说明](docs/migration.md)。参数、审批、租户保护和队列回执语义见 [Netdisco 接入与验收](docs/netdisco.md#启用单设备重新发现)。

SWTele、Baseline、Fabric、Wireless 以及通用 NetOps 支持授权范围内的查询、采集、拟案和复核。完整和精简 stdio、分模块 HTTP 与统一 HTTP 使用同一设备写入边界。即使服务另为其他模块开放 `deploy` 或 `rollback`，上述五个命名空间仍不提供远程设备执行。

| 操作 | 处理方式 |
|---|---|
| 四业务模块的 `cache.import.preview` | 只预览。正式发布由本机 CLI 运行 `cache import`，需要重新核对来源与所属环境 |
| 计划与复核 | 根据实际工具目录和角色选取。受限采集允许产生新证据。核验动作不会重放下发 |
| `change.apply` 等人工交接 | 只返回 `requires_operator` 和 CLI 参数。由人核对证据、范围、工单及完整计划摘要后在管理主机执行。Baseline 须将 `TICKET_ID` 换成实际工单号 |
| Firemon、BAM 等独立提供者 | 按各自受审策略管理。仅确实发布了 `*_change_prepare` 与 `*_change_execute` 的提供者可使用现有管理主机确认流程 |

BAM 可以按对象登记待确认的修改。以下命令读取并登记旧值，返回的 `result.reference` 用于 `bam_change_prepare`。

```sh
bam --environment lab change --plan --object dns-txt-ttl --object-id 82 \
  --view 10 --scope example.test --value 120 --no-deploy --json
```

审阅和执行按环境、模块、发起人、Token、目标和摘要绑定。确认来自映射到发起人的本机系统账号，属于同一人通过独立渠道确认。服务在设备写入前持久化原生回执。重启后对可能已发出的变更标记为待核对。

```sh
net-mcp audit list --actor alice
net-mcp audit export --change CHANGE_ID
```

请求日志以 JSON 写入 stderr。每个环境在私有的 `data/security/net-mcp/security.sqlite` 中存储凭据摘要、待确认的审阅内容、执行状态及操作审计。诊断日志仅记录请求 ID、操作、处理结果和耗时等获准元数据。身份与公开 Token ID 留在操作审计中。数据库含待审脚本，应与设备备份采用同等级访问控制；备份使用 SQLite 在线备份机制。确认有效期默认 10 分钟，审计保留期默认 180 天，分别用 `--confirmation-ttl` 和 `--audit-retention` 调整。生产客户端使用 HTTP。为个人 stdio 客户端配置独立的系统账号、数据目录和设备凭据。stdio 启动时发现部署凭据或同一数据根目录下有生产安全库会退出。

配置备份、CSV 工单和云观测文件放在所选环境的 `artifacts/` 目录下。默认位置为 `~/.gatework/environments/<环境>/artifacts/`，同套件一起受 `GATEWORK_HOME` 控制。向工具传入相对于该目录的引用，例如 `backups/edge.conf` 或 `tickets.csv`。导出返回新工件的相对路径，复核整单时保留同目录的设备方案。

| 运维问题 | 工具 |
|---|---|
| “用这份备份解释访问为什么被拒绝” | `firemon_parse`、`firemon_search`，按需补查 `firemon_nat` 或 `firemon_zones_suggest` |
| “把这批 CSV 申请导出为审批包” | `firemon_search_plan`，传入 `file` 并启用 `export` |
| “复核这张工单，还缺哪些证据” | `firemon_order_verify`，传入导出的 `.order` 或 `.cloudplan` 相对路径 |
| “取下发命令；下发完成后检查回执” | `firemon_change_apply` 提供人工命令，`firemon_change_verify` 按原执行回执回读 |
| “核查端点路径，说明哪段缺证据” | `fabric_locate`、`fabric_path`、`fabric_topology` |
| “数据中心布线中下线这台 Leaf 会影响什么” | `fabric_switch_show`、`fabric_impact` |
| “为服务器预览接线并登记确认的端口” | `fabric_port_free`、`fabric_assign`；按保存请求用 `fabric_assign_save` 传入原 `revision`、`snapshot` 和 `confirm` |
| “根据原回执规划恢复” | `fabric_change_rollback_plan`，需要同时启用 `verify,plan,save`；`fabric_change_show` 审阅，`fabric_change_apply` 交接 |
| “在 lab 最新无线快照定位 192.0.2.10，核对接入和授权 VLAN” | `wireless_snapshot_list`、`wireless_snapshot_show` 按成员观测时间选取快照，再以同一 ID 调用 `wireless_find`、`wireless_client` 和 `wireless_auth` |
| “仅设计封禁这个终端，并说明如何恢复” | `wireless_change_plan`、`wireless_change_show` 给出处置步骤、依赖和逆向命令。人工执行后用 `wireless_change_verify` 按执行 ID 回读 |
| “检修 SW01 的 GE1/0/1 会影响谁” | 搜索 `swtele.impact`，使用 `{"target":"SW01","port":"GE1/0/1","maintenance":true}`，按需加 `vlan` |
| “交换机还有几条活动上联，谁依赖它” | 用 `swtele.redundancy` 核实成员和容量，按同一批次用 `swtele.dependencies` 核对依赖 |
| “用最新交换台账定位终端，追踪到核心” | `swtele_ledger_list` 选取已发布批次，`swtele_locate` 定位接入口，`swtele_path_access` 逐段核对 |
| “两个批次之间哪些接口变了” | `swtele_ledger_diff` 比较旧、新批次，同时返回无法比较的项目 |
| “查这台终端的接入和认证是否一致” | 用 `netops_diagnose` 传 `target`，指定 `to` 可延伸到转发路径。按 `steps`、`gaps` 和 `evidence` 报告结论，复查时用 `collection` 数组传入 `模块=批次ID`。 |
| “离线定位这个 IP，并查看所在环境的巡检证据” | 用 `netops_locate` 查环境库中的登记和设备观测，用 `netops_check` 查检查结果。复核某次采集时传入其 `collection` |
| “按最新配置检查设备的 Telnet 和 SNMP，并指出缺证” | 用 `baseline_members` 确定设备键，向 `baseline_assess`、`baseline_gaps` 传固定快照或批次和设备键 |
| “上次发现的时区问题解决了吗” | 用 `baseline_findings` 选出原报告的问题，向 `baseline_recheck` 传原报告、设备键、问题 ID 和新快照 |
| “这个 IP 有分配记录吗，证据是哪次采的” | `bam_ip` 查本地登记；需要取证时用获准的 `bam_ip_refresh`，再用相同参数离线复查 |

服务按当前身份展示得到授权的查询和操作。需采集、设计或回读时在部署上限和用户策略中授权。工具结果保留快照、判定前提、问题和下一步操作。客户端可通过 `prompts/list` 和 `prompts/get` 使用证据准备、访问排障、变更、整单复核、审计和迁移六组 Firemon 中文模板。Fabric 端点支持[固定批次的八类查询和诊断](docs/fabric-coverage.md)。补采预览需要读取权限，内存变更预览需要 `plan`。HTTP 明文字段要同时加入部署 `--allow`、策略 `fields` 和令牌 `--field`。固定证据、维护和独立复验提示词按可用操作展示。可通过 `resources/templates/list` 查看结果回读入口。组合效果 `verify+plan` 需要两项授权，如 `--allow verify,plan`。

保存 Fabric 资源或接线时，沿用正式意图预览的业务参数和快照，将 `result.revision` 传给 `revision`，将 `result.preview_digest` 传给 `confirm`。确认回执包含 `confirmed` 和原摘要。`owner_unconfirmed` 须先补齐或拆分执行归属，`preview_changed` 须重新预览并确认。收到 `intent_changed` 时先核对当前意图和上次保存结果，由操作者决定如何处理，以免重复分配资源。

Wireless 支持[按设备授权的 18 项固定证据查询](docs/wireless-coverage.md)。保留原有五组提示词，另有按固定批次排查终端、AP 和风险的三组提示词。个人 stdio 的 Fabric 字段许可不改变无线敏感字段的授权范围。HTTP 的 `wireless_watch` 使用 `watch` 与 `collect` 授权，默认立即采一轮；需要多轮时指定正整数 `rounds`，自定义 `interval` 至少为 30 秒。取消请求会停止采样。

交换网络检修默认离线评估。参数 `port` 为空时会推演整机退出，目标有歧义时先确认设备和端口。沿用返回的 `batch` 和 `device-key` 查询详情，区分新增失联、冗余下降和证据缺口。评估结果不能批准停机。只读会话可以预览限定范围的补采，完整设备详情 `swtele.device.detail` 需要 `sensitive_read`。受管全网态势和维护影响要求 SWTele 全环境读取权，单一站点的授权不能扩大为全网。

紧凑目录先用 `netops_operation_search` 搜索 `swtele.impact`，按结果指定的工具调用。用 `netops_operation_read` 时将业务参数放在 `arguments` 下，例如

```json
{"operation":"swtele.impact","arguments":{"target":"SW01","port":"GE1/0/1","maintenance":true,"vlan":100}}
```

检修后使用 `swtele_review` 复核交换台账，指定历史批次时同时传入 `before` 和 `after`。沿用同一授权上下文和原对象键核对证据。配置与运行情况分别报告。缺少同目标的端到端验证时，业务状态保留 `not_verified`。

SWTele 提供证据准备、终端接入、路由与拓扑、健康与趋势、清单维护五组中文提示词。默认固定批次读取，只有显式授予 `collect` 并提供非空 `select` 才能调用 `swtele_refresh`。最多补采 50 台，多设备清单禁止全选。返回的 `collection_id` 用于查询成员和模型。常规整网采集、长期巡检及历史建账由运维人员使用 CLI 执行。管理员也可以只为 HTTP 单独启用带预览和摘要校验的 `collect_bulk` 任务。需要更新 Netdisco 来源时，`swtele_inventory_sync` 返回人工同步命令。

完整兼容目录按权限提供 Baseline 的五组中文提示词，覆盖证据选择、日常巡检、偏离定位、策略试算和整改复验。正式巡检使用环境策略，候选策略 YAML 通过 `baseline_check_trial` 离线试算。生成整改计划需要 `plan`，`baseline_change_apply` 返回附确认摘要的人工 CLI 命令。

BAM 查询工具读取所选环境的登记和公开快照。HTTP 刷新使用 `online_read`，聚合 stdio 刷新使用 `collect`。所有环境读取 `config/bam.yml`。可用 `BAM_CONFIG` 指定同一环境 `config/` 下的文件，请移除 YAML 顶层的 `environment` 字段。受管对象变更按上表进入确认流程，其他写操作提供人工 CLI 入口。查询示例和证据字段见 [BAM 接入与验收](docs/bam-coverage.md)。

### 验证发布版本

运行 `make GOWORK=off check` 和 `make GOWORK=off verify-routing` 检查锁定版本的代码、授权目录和 stdio 协议。旧版套件的受管 HTTP 操作按已审阅的操作 ID、效果、CLI 路由、输入和输出 Schema 匹配指纹。升级依赖时应核对契约差异；新指纹通过审阅后才能沿用原权限。提供原生授权声明的套件直接使用各操作的声明。

运行 `make GOWORK=off verify-routes` 按 `go.mod` 构建七个模块的 CLI 和 MCP 服务。验收用例在独立环境中分别通过真实 stdio 与 HTTP 执行，返回文档按各自公布的 JSON Schema 校验。需要保留逐操作的参数、状态和证据时运行 `python3 scripts/verify-routes.py --output DIR`。目录中每个模块的 `*.routes.json` 列出双传输对照，`*.jsonl` 保存完整回包。个人 stdio 不暴露监听任务。经独立授权的 HTTP 监听在原请求中返回指定轮数的结果。

PR 的 `verify-routes` 同时验证 Baseline 的 `full` 兼容目录和 `baseline-ai` 原子目录。单跑原子验收用 `make verify-baseline-ai`。它从固定版本的 Baseline 模块读取合成备份，核对原生 CLI、stdio 和本机 HTTP 的巡检、缺证、脱敏、复验与授权边界。指定 `--output DIR` 时，原子验收摘要保存在 `DIR/baseline-ai.json`。

每天 UTC 05:23 的 `Baseline AI load` 工作流可手动触发，本机用 `make verify-baseline-ai-load` 复跑。它在原子验收后用 8 个独立 HTTP 会话并发完成 40 次单设备离线查询，逐次校验结论并记录 p95。结果错误会阻止通过。共享运行器的耗时只用于观察趋势，千台批量巡检容量需单独测量。

运行 `make GOWORK=off verify-netdisco`，在 Docker Compose 双租户环境中逐一验证 74 个查询工具、审批变更、令牌本机交付和合成邻居的后台队列对照。

运行 `make GOWORK=off verify-managed`，可用正式依赖在本机回环设备上核对六个模块的人工确认、受管写入、重试和回读。验收下载的可执行文件时，使用 `make GOWORK=off verify-managed MCP_BINARY=/absolute/path/to/net-mcp`。

### 本地候选构建与验收

`/mcp/netops` 使用服务绑定的环境。`netops_describe` 默认展示 25 条摘要，可按 `module`、`task` 和 `offset` 翻页；`operation` 查询单项完整契约，`full: true` 返回完整目录，`result_version` 为 1。定位和巡检缺少记录时，`issues` 给出原因。在已注册的 lab 上运行 `python3 scripts/verify-netops.py`，可将真实 Codex 调用与同次构建的 CLI 查询结果逐项对照。

在同一父目录下联调 firemon、netops-cli 和 net-mcp 时运行 `make verify-firemon-candidate`。它使用临时模块文件，运行授权、stdio、HTTP 和模拟设备测试，不修改正式依赖声明。

构建和检查默认关闭工作区。联调未发布源码时用 `make build-local` 或 `make check-local`，也可显式指定 `make GOWORK=/absolute/path/go.work build`。

在同一父目录下开发 Gatework 套件时，运行下列命令即可从当前源码构建服务和用于比对的 CLI。构建只在临时模块文件中引用相邻仓库，输出位于本仓库的 `bin/`。本地套件需包含 `netparse`。没有相邻的 `bam`、`go-netdisco` 或 `go-zabbix` 源码时使用当前模块声明的版本。

```sh
make build-local
make check-local
make verify-managed
python3 scripts/verify-firemon.py --firemon ./bin/firemon
python3 scripts/verify-fabric.py
python3 scripts/verify-wireless.py
python3 scripts/verify-swtele.py --lab bin/swtele-delivery
python3 scripts/verify-baseline.py --reference-baseline ../baseline/bin/baseline
python3 scripts/verify-bam.py
```

各脚本分别建立隔离环境，使用真实 Codex 调用服务。Firemon 以相邻仓库的 `bin/firemon` 为覆盖基准，记录实际版本和 SHA-256，并在本地具有 `v0.16.1` 标签时另行构建历史 CLI 核对兼容性。Fabric 和 Wireless 对照同次构建的 CLI，使用回环 SSH 模拟交换机和无线控制器。各项操作和验证范围见 [Firemon 验收](docs/firemon-coverage.md)、[Fabric 验收](docs/fabric-coverage.md)、[Wireless 验收](docs/wireless-coverage.md)、[SWTele 验收](docs/swtele-coverage.md) 和 [Baseline 验收](docs/baseline-coverage.md)。

## 路由与性能验收

`make verify-routing` 用冻结的 56 个中文问题分别核对开发集、留出集的前 1、3、10 项命中及澄清提示。另在 stdio 与回环 HTTP 客户端校验业务结果、无效参数、权限限制、人工交接和输出契约。排名与澄清信号单独报告，实际任务完成率另计。`make verify-routes` 对照七个模块的原生 CLI；`make verify-managed` 在本机设备仿真中验证人工确认、下发、去重、回读与审计。需要比较真实模型时，使用 `make verify-routing-codex ROUTING_BASELINE=/path/to/previous/net-mcp ROUTING_REPORT=/path/to/report.json`。它会用已登录的 Codex 账号分别运行两组相同工单，仅向模型提供隔离实验环境的合成资料。

启动、响应延迟和定向采集的测量条件、分位数及复跑命令见[性能与路由验收](docs/performance.md)和[受管 HTTP 并发测量](docs/managed-http-performance.md)。

## 发布包

在完成[套件联验](docs/suite-contracts.md)并设置 `VERSION` 后，运行 `make release-archives VERSION="$VERSION"` 从同名标签构建两个平台的压缩包和 `SHA256SUMS`。目标标签必须包含正式套件锁，候选锁会阻止打包。产物写入 `bin/releases/$VERSION/`。该命令关闭工作区和 cgo，只读取标签内的源码与依赖声明，不会上传文件或覆盖已有版本目录。

## stdio 客户端

从 [Releases](https://github.com/gatework/net-mcp/releases) 下载对应平台的压缩包，用同页的 `SHA256SUMS` 校验文件。自 v0.10.0 起，每个包包含 `net-mcp`、`netdisco` 和 `zabbix`，`SOURCE_COMMIT` 记录构建提交。也可将 `VERSION` 设为已核验的网关发布标签，按需安装对应命令。在支持 stdio 的 MCP 客户端中填写 `net-mcp` 的绝对路径。

```sh
: "${VERSION:?请指定已核验的网关发布标签}"
go install "github.com/gatework/net-mcp/cmd/net-mcp@$VERSION"
go install "github.com/gatework/net-mcp/cmd/netdisco@$VERSION"
go install "github.com/gatework/net-mcp/cmd/zabbix@$VERSION"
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

个人 Netdisco 客户端设置 `GATEWORK_ENVIRONMENT=personal` 后使用 `"args": ["--catalog", "netdisco", "--netdisco-config", "/home/noc/.gatework/environments/personal/secrets/providers/netdisco.yml"]`，详见 [个人 stdio 配置](docs/netdisco.md#个人-stdio)。

在个人 stdio 客户端的启动环境中设置 `GATEWORK_LOG_LEVEL=info`，可将每次工具调用的 JSON 诊断写入 stderr。默认值为空，显式设置 `off` 也关闭这些诊断。`debug` 增加开始记录，`warn` 保留部分结果、未确认结果和错误，`error` 仅记录错误。日志使用本地生成的请求 ID、目录中的模块与操作名、执行阶段、结果状态和毫秒耗时。未知工具统一记为 `unknown`。参数、查询结果及底层错误文本不写入日志。stdout 只传输 MCP 消息。HTTP 服务的日志与持久审计独立于这个选项。

完整目录与紧凑目录都会过滤不可调用的后续操作，包括嵌套在 `evidence` 中的建议。缺少 `collect` 授权时，客户端仍能看到离线证据缺口。授予该权限后，符合目标契约的补采建议才会出现。收到无法识别的操作状态时，服务返回 `invalid_result`。

个人 stdio 默认使用紧凑目录和检索接口。Baseline 默认使用原子操作。只需要基线可指定 `--catalog baseline-ai`。依赖完整工具名的旧客户端请显式配置 `"args": ["--catalog", "full"]`。两种目录都只公布当前获权工具。需要在线采集或生成计划时，由启动进程的运维人员在客户端配置中添加 `"args": ["--allow", "collect,plan"]`。可以独立授予 `collect`、`plan`、`save`、`verify`、`sensitive_read`。个人 `collect` 仅授权限定目标的同步补采。未授予的工具不会出现在个人目录中。查看 [Fabric 字段授权与标识符作用域](docs/fabric-coverage.md) 后重新评估现有客户端。

通过 `netops_describe` 查看某个操作的契约。定位与巡检可传 `limit` 和 `offset`，响应的 `pagination.next_offset` 指向下一页。持续巡检由运维人员在 CLI 上发起和管理。

业务结果使用 `gatework.operation.v2`。由 `operation` 和 `result_version` 标识载荷，`request_id` 关联审计。`status` 表示调用结果，`state` 可表示业务阶段。按需读取 `result`、`evidence`、`issues` 和 `next_actions`。支持的本地查询、采集、计划和复核动作带有相应的 effect 元数据。需要人工执行的动作返回 `requires_operator` 和专业 CLI 的命令路径。工具的输入参数和领域判断与同版本的 Gatework 套件共同维护。

`net-mcp --version` 查看构建版本。普通启动在标准输入输出上传输 MCP 消息，客户端关闭连接即可结束进程。

个人 stdio 不提供 `wireless_watch`、`netops_watch_status` 和 `netops_watch_cancel`。托管服务的短期采样独立检查 `watch` 与 `collect` 两项权限。

### 诊断权限

`netops.diagnose` 是离线读操作。托管目录只向具备 netops、wireless、swtele、fabric、baseline 全环境读权限的身份显示。选择器用于缩小本次查询范围，不能提高权限。系统拒绝对该工具传 `collect`。需要新证据时，按返回的 `next_actions` 分别申请并调用已授权的采集操作，再按返回的批次 ID 复查。旧批次、原始设备文本和认证账号不会通过诊断结果自动导出。

在紧凑目录中，诊断结果保留所有顶层字段和类型。需要查看每条判断的嵌套结构时，从本次 `tools/list` 读取 `_meta["gatework.dev/output_schema"]` 并在同一会话请求 `gatework://netops/schemas/netops.diagnose`。资源随诊断授权一起投影。

先在当前会话查 `tools/list`。跨模块诊断沿用对 `ip`、`mac`、`hostname` 和 `interface_description` 四项身份字段的授权要求。缺任一字段时，个人 stdio 与托管服务都不会展示 `netops_diagnose`。在目录允许时，可以从 `wireless_client_associations` 查看授权范围内的无线候选。切换完整目录不会增加授权。

账号只用于本次身份解析。托管服务要求 netops 与 wireless 端点均开放敏感读取、身份具备全环境 wireless 敏感读取，并能访问同环境的无线关联查询。个人 stdio 需启用敏感读取且目录含无线关联查询。授权不足时请用 IP 或 MAC。账号应仅通过 `account` 工具参数传入。

地址登记还需同环境 BAM 读取和可见的 `bam.ip`。指定 `policy-snapshot` 与 `service` 需要同环境 Firemon 读取和可见的 `firemon.search`。不可用的可选参数会从目录隐藏，手动传入也会拒绝。只提供诊断读取权限不会获得采集或设备变更能力。
