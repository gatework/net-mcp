# Gatework 套件联验与迁移

## 一、先确认正在使用的程序

每个仓库独立发版。根目录 `suite.lock.json` 的 `baseline` 固定 16 个仓库的正式回归基线，`contracts`、`managed_sha256` 和 `baseline_ai_sha256` 记录本次审阅的接口。`state=candidate` 表示仍需联验候选源码，不能当作已发布兼容性证明。若 main 已有合并但尚未打标签，`candidate_bases` 单独记录集成提交，保留正式版本与标签提交的对应关系。发布检查拒绝残留的候选提交覆盖。网关自身用外部发布回执固定，避免让文件引用包含自己的提交。

`netops suite status --json` 展示实际 CLI 目录。`net-mcp suite status --json` 展示无额外授权的默认 stdio 目录。`modules` 来自运行中程序的 Go 构建信息。本地替换显示 `local`，不会返回文件路径。`effect=operator_cli` 只表示可以交接给人工操作。

MCP 客户端通过 `resources/read` 读取 `gatework://capabilities/suite` 或 `gatework://capabilities/fabric`。资源来自该会话已经授权的操作，包含调用入口、必填参数、可见表和单项指纹。紧凑目录按资源的 `tool` 路由。对指定设备、时效与并发的最终判断仍在执行时完成。默认目录与 `--catalog compact` 操作及指纹一致。`--catalog full` 提供旧版 Baseline 兼容入口，`--catalog baseline-ai` 只提供基线原子工具。切换后重新读取资源和工具，不沿用旧参数或游标。紧凑目录的 `netops_operation_read` 只接收 read，其他可委派操作使用 `netops_operation_run`，设备部署不能经该分发器调用。配置型 Netdisco、Zabbix 和 assurance 目录需分别查询已连接的服务。

### 采集参数与离线诊断

用 `netops.settings.explain` 查看单个模块的请求并发、模块默认值、环境上限、生效上限、超时和来源。用 `netops.jobs.status` 只读取该模块正在运行的任务数、排队量、会话数、已发命令及执行中命令数。两个操作都要求 `module`，例如 `{"module":"wireless"}`。托管服务需全域读取授权。汇总结果不提供批次控制、设备名称、任务 ID、文件路径或凭据。

交互读设备需额外授权及明确的正向目标。NetOps、Firemon、Fabric、Baseline、Wireless 和 SWTele 在选择时冻结身份，采集前重新验证。目标数上限 64，同步并发上限 8，更低的宿主或模块限制继续生效。Firemon 云账户无法由设备清单授权，交互补采不接受 `cloud-target`。固定证据查询不会触发补采。

## 二、分别校验模块、制品和调用

在 net-mcp 仓执行以下命令。首行只验证固定版本及已审阅声明，Linux CI 也会执行该检查。其余命令需要完整的 11 个命令，按实际来源选择一条。Linux 外来二进制只读构建信息，另在 Linux 执行行为测试。

```sh
make verify-suite
python3 -B scripts/verify_suite.py --siblings .. --bin-dir /path/to/workspace/bin
python3 -B scripts/verify_suite.py --mode staged --pins /path/to/pins.json --bin-dir /path/to/staged/bin
python3 -B scripts/verify_suite.py --mode staged --pins /path/to/pins.json --bin-dir /path/to/linux --cross
```

- 依赖检查强制 `GOWORK=off`，对照实际模块选择、go.sum 双摘要、工具链与目标平台。候选构建使用独立模块代理和临时锁。正式依赖禁止 `replace`、未登记模块、v1 回退和不一致版本。
- 操作指纹包含 ID、effect、权限、作用域、输入输出 Schema 和 CLI 路由。验收时比较新增、撤销及变更的 ID，再用临时空环境和真实 stdio 资源复核。不能把工作区新生成的清单直接视为审核结论。
- [逐项访问契约差异](suite-delta.md) 列出相对于网关回归基线的改动。Fabric 只读预览使用不透明引用，重新连接或策略变化后需要重新解析。保存计划需独立授权，不开放远程设备整改。
- 查询 JSON 默认 `gatework.operation.v2`。旧解析器须同步升级，移除 `--json-contract`。迁移依据、回执状态和错误处理见 [迁移说明](migration.md)。固定批次不隐式刷新，`current` 的续页同时传 `offset` 与 `revision`。若返回 `revision_changed` 则重新读第一页。
- 本地 `netops diagnose --collect` 先完成所有必需模块的预检。已有异常结论与证据保留。若 `result.collection_previews` 非空，本次没有开始采集。缩小范围，或按原筛选到 `/mcp/{module}` 调用 `{module}_collection_plan`，核实计划后再显式提交。控制面必须同时授权 `collect` 与 `collect_bulk`。任务恢复不会自动重发设备命令。

## SWTele 检修契约

`swtele.impact` 仍是环境级只读操作。指定 `maintenance=true` 与聚合组 `port` 会推演整组退出。同时传 `each-member=true` 可逐根推演，只有一个物理端口名时直接指定该端口。查询前检查工具声明，旧版没有逐成员参数时先确认物理成员。只读目标不唯一时用返回的设备键和批次继续，不能擅自选第一台。

候选代码与固定的旧版模块并行验收时，`published_access` 仅记录正式依赖版本原有的操作指纹。只有构建信息匹配该版本且没有本地替换时才核对旧指纹。权限和范围始终按同一份声明核对。更新正式依赖并重新验收后删除该项，发布检查会拒绝残留的候选记录。

## 三、晋级和回滚

1. 先发布共享规范，随后依赖从底向上合并和发布。每次升级在下游刷新实际 go.mod 和 go.sum，重新运行独立测试及套件校验。候选源码不能单仓直接依赖旧版共享库。
2. 在环境副本试读当前值、固定批次、失败尝试和正式引用。完成全部写入端切换前保持回收关闭。新旧预览摘要不可混用，轮替与保留规则见 netops 的 `docs/observation-lifecycle.md`。
3. 形成正式组合后人工审阅版本、声明和目录差异，清除 `candidate_bases` 并将清单状态晋级为 `release`。打包脚本从目标标签读取清单，拒绝打包候选状态。制品校验使用 `--mode release --receipt FILE --bin-dir DIR`，要求从干净的网关标签运行。外部受信回执的 `gateway` 含 `version` 和 `commit`，`artifacts[平台][命令名]` 含 `version`、`commit` 和可执行文件的 `sha256`。回执由独立制品审核提供，不用待校验程序自行生成。两个平台分别验收。
4. 回滚时先停止提交和自动回收，保全私有证据、引用、未完成任务和数据库的一致副本。恢复成套旧程序和旧配置，移除旧版无法识别的 `history` 配置。若已有清理提交，恢复清理前副本并单独核对切换后的新增批次。对未确认任务先对账，禁止自动重发。
