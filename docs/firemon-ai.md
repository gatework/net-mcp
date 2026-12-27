# Firemon 接入与验收

## 常驻身份

在独立开发机使用 `GATEWORK_ENVIRONMENT=lab net-mcp --catalog firemon-ai`。该入口要求已有的固定环境，拒绝叠加 `--allow`，沿用个人 stdio 的独立数据目录约束。它通过原生声明筛选 `read` 与 `plan`，不加载其他业务模块。共享服务使用 HTTP 并为每个用途单独颁发短期身份。

供 HTTP 使用的最小策略示例。把 1000 换成管理进程的实际 UID，`lab` 换成实际环境名。服务上限仅开启 `--allow plan`，保留默认 read。凭据和令牌不得写入配置示例或对话。

```yaml
environment: lab
maintainers: ["1000"]
actors:
  firewall-assistant:
    - role: admin
      modules: [firemon]
      permissions: [read, plan]
```

`admin` 在这里用于显式指定细粒度权限。不得省略 `permissions`。服务上限、策略与令牌共同约束一次调用。常驻身份不请求 `operator_cli`、`deploy` 或 `rollback`。在另一套已启用受管执行的服务中保留原审批和执行流程。

| 用途 | 单独授权 | 限制 |
| --- | --- | --- |
| 离线查询与规划 | read、plan | 读取当前环境或指定快照，允许生成本地计划记录。禁止提交设备变更、任意文件输入和导出 |
| 工件审阅 | sensitive_read | `change.show`、`order.verify` 等按原生声明授权。共享工件目录的文件参数要求对 netops、fabric、firemon、baseline、wireless、swtele、bam 全部有环境级 sensitive_read。无法提供该隔离条件时交给人工在独立环境复核 |
| 导出 | plan 和 save | 仅给获准保存工件的身份，引用已有文件仍要求工件读取权限 |
| 按需采集 | collect | 受管服务与临时身份均须允许。固定目标和环境，记录本次成员、时间和失败情况，结束后撤销 |
| 在线回读 | verify | 绑定已执行的回执引用，复核控制面、持久化和数据面证据，未确认时移交人工 |

`firemon_search` 可直接调用。紧凑目录用 `netops_operation_search` 发现已授权操作，用 `netops_operation_read` 读取，用 `netops_operation_run` 规划。例如在配置了默认离线快照的环境中，向 run 传入

```json
{"operation":"firemon.search.plan","arguments":{"src":"10.0.0.5","dst":"198.51.100.20","service":"tcp/80"}}
```

MCP 对 `search`、`search.live`、`search.plan` 和新申请的 `change.plan` 省略 `strict` 时补入 true。原有计划文件沿用原审阅条件。仅在使用者明确要求时传 `"strict":false`。从 v5 响应读取 `evaluation_mode`，同时报告快照、判定时刻、当前策略 verdict、工单 disposition、逐跳证据、前提及覆盖缺口。准备实施的变更仍须严格证明。出现 `needs_review`、未决规则、证据过期或未知状态时停止自动推进。人工 CLI 的查询缺省保持带前提推断。

常驻身份不提供 `change.apply`。交接时提供待审摘要和证据位置，运维人员独立审阅，在人工 CLI 填写确认摘要以及适用的分段范围摘要。不得从 AI 结果自动复制确认值。保留受管执行的原有调用方继续通过自己的授权、审批和回执流程。

## 正式版本与升级

net-mcp v0.12.0 使用 firemon v0.31.0 和 netops-cli v0.12.0。Firemon 的模型版本为 20。切换前先停止发起新变更，用原版本和原回执核实在途执行。保留原始配置、回执和独立数据目录。切换后从原始配置重新采集或导入，重新生成待审计划。

自动化调用方应检查访问判定和变更结果的 v5 契约。审计和健康评分使用 v3。健康评分中的 `score` 可以是 `null`，遇到这种情况应展示 `score_reason`，跳过该设备的评分排序。复核 MCP 的 `tools/list`，确认部署身份只能看到已获授权的操作和参数。升级不要求为常驻身份增加采集、导出、人工交接或执行权限。

## 验证

在 net-mcp 仓库验证正式依赖时关闭 Go 工作区。根据 `GOWORK=off go run ./testdata/accesscatalog` 逐项核对路由、输入输出与授权范围。运行以下命令检查模块、路由和受管变更。

```sh
make GOWORK=off check
make GOWORK=off verify-routes
make GOWORK=off verify-managed
make GOWORK=off verify-routing
```

本地联调时，将 firemon、netops-cli 和 net-mcp 检出到同一父目录，在 net-mcp 中运行 `make verify-firemon-candidate`。该目标只在临时模块文件中引用相邻源码，检查所选版本，运行套件测试、权限指纹、真实 stdio 与回环 HTTP、模拟设备采集、工单与云回放、受管执行和离线路由验证。它不访问现场设备或调用外部模型。
