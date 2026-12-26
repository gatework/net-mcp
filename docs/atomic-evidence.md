# 从 MCP 调用批次和模型

## 发现

在会话建立后使用 `resources/list`、`resources/read`。例如读取 `gatework://capabilities/wireless`。响应的 `gatework.capabilities.v1` 文档为每项操作列出原生 ID、实际工具名、作用、可用参数名、必填项和可选的模型表。资源只描述本次投影可用的操作。实际调用仍经权限、参数、资源限制和审计检查。资源没有设备数据和动态状态。

紧凑入口的每项 `tool` 表示实际调用入口。如果是 `netops_operation_read` 或 `netops_operation_run`，使用 `operation`、`arguments` 两个字段。其他工具直接接收业务参数。按完整 ID 调用 `netops_operation_search` 可以查阅输入和输出 schema。完整目录的工具名把点替换为下划线。个人完整 stdio 的工具清单仍可显示 `gatework.dev/allowed=false`，资源只包含当前允许的操作。

## 操作顺序

下表的前缀可取 `swtele`、`fabric`、`wireless` 或 `baseline`。HTTP 由服务固定环境，stdio 可以传入 `environment`。

| 操作 | 传入 | 取回 |
|---|---|---|
| `collections` | 可选 `limit`、`before` | `result.collections` 中的批次、起止时间、成员数及失败数。按 `next_before` 续页 |
| `members` | `collection_id` | 当时的设备 ID、`device_key`、平台、来源、失败码和观测数 |
| `model` | `collection_id`、`device_key`、可选 `table` | `rows`、`total`、`observations`。每条观测有 ID、独立时间与来源 |
| `refresh` | 非空 `select`，可加 `exclude` | 请求新的只读采集，按 `result.collection_id` 核对新批次。保存此前的批次和结果 |

批次、成员和模型都是离线查询。每页默认 50 项，最多 100。成员和模型支持 `offset`，下页使用 `next_offset`。依据 `issues` 判断空表与采集缺口，不能从 `partial` 推断设备离线或健康。使用 `next_actions` 中的结构化参数继续查询，紧凑入口同时提供权限过滤后的 `gatework.dev/next_actions`。

| 模块 | 表名，第一项为默认 | 主要限制 |
|---|---|---|
| swtele | interfaces、aggregates、mac、arp | 仅本域采集。刷新绕开外部生产者 |
| fabric | nve_vnis、nve_peers、bgp、port_channels、mac | 只投影支持的交换平台与命令 |
| wireless | clients、aps、radios、dot1x_sessions、mac_sessions、coverage | 当前支持 H3C 控制器全表，终端关联与认证分开取证 |
| baseline | nac、interfaces、bindings、services、coverage、compliance | 只读原备份与同批次已保存的评估。未评估时保留缺口 |

托管服务要求四域各自的完整环境权限。查询使用 `read`，基线模型另要求 `sensitive_read`，刷新使用 `collect`。带站点或设备限制的身份不开放完整环境视图。模型无命令正文、配置原文和凭据。IP、MAC 等标识符仍需按运维数据处理。

## 按原始回执重新解析

`fabric.reproject` 和 `wireless.reproject` 均要求环境读取权限，只接受当前环境内固定的批次、设备键、表和分页参数。完整目录直接调用 `fabric_reproject` 或 `wireless_reproject`。紧凑目录可使用下面的调用。

```json
{"name":"netops_operation_read","arguments":{"operation":"fabric.reproject","arguments":{"collection_id":"BATCH","device_key":"KEY","table":"segments","limit":20}}}
```

| 领域 | 默认表 | 其他表 | 解析契约 |
|---|---|---|---|
| Fabric | `segments` | `bindings`、`peers` | `fabric.observation/1` |
| 无线 | `bindings` | `aps` | `wireless.observation/1` |

只在当前查询中解析命令回执，不写库、不连接设备。记录 `result.parser_version`、`result.observations`、`evidence` 和 `issues`。缺逐命令证明可见 `receipt_unverified`，维度与证明不能对应可见 `projection_unverified`。身份、命令或正文摘要冲突会拒绝读取。后续页沿用原批次和同一解析操作。需要新证据时，另行授权并使用带选择器的 `.refresh`。

## 服务资源和故障

HTTP 与 stdio 的 `tools/call` 共享服务连接池，最多 16 个连接，每个管理地址 2 个。每次调用单独分配 5 分钟时限，已有更短期限仍有效。后台监听与启动它的调用共用同一时限和额度。客户端仍可提前取消监听。工具发现不会消耗采集预算。

单命令终端上限默认 64 MiB。请求累计采集上限为每管理地址 128 MiB、所有地址合计 256 MiB。操作注册表累计允许 32 MiB 的 JSON 结果，含嵌套操作。此限制不涵盖 MCP 信封、协议内重复展示、文件传输或 JSON 编码的瞬时内存。遇到 `limit_exceeded`，先核对已提交的批次 ID，再缩小目标范围或分页。中断和超限均不能证明已发生的写入已撤销。

## 调用示例

以下是统一端点的 `tools/call` 参数。将示例中的 ID 和设备键替换成上一步返回值。

```json
{"name":"netops_operation_read","arguments":{"operation":"wireless.collections","arguments":{"limit":5}}}
```
```json
{"name":"netops_operation_read","arguments":{"operation":"wireless.members","arguments":{"collection_id":"BATCH"}}}
```
```json
{"name":"netops_operation_read","arguments":{"operation":"wireless.model","arguments":{"collection_id":"BATCH","device_key":"KEY","table":"clients","limit":20}}}
```

仅在明确需要访问设备并获授权时执行下一项。操作可能写入本地证据和缓存。不要自动重试，先核对已提交 ID。若需要按年龄复用证据，使用原生 `collect` 的参数并检查其来源说明。

```json
{"name":"netops_operation_run","arguments":{"operation":"wireless.refresh","arguments":{"select":["id=ac1"]}}}
```

将新旧批次分别传给 `netops.diagnose` 的 `collection` 数组，例如 `["wireless=W1","swtele=S1","baseline=B1"]`。需要转发路径时加入目标及对应的 Fabric 批次。诊断不会自动刷新设备。

## 维护

在联调工作区运行 `go run ./testdata/accesscatalog -markdown` 可生成每项操作的用途、权限、范围和必填参数清单。默认 JSON 输出用于比对访问指纹。不要用候选版本的整个目录覆盖已发布的回退清单。更新操作后核对模型表枚举，并运行真实 stdio 测试和本地回环双传输验证。

## 授权、检索和故障处置

个人完整 stdio 目录可展示禁用工具，检查 `_meta["gatework.dev/allowed"]`。紧凑目录、托管入口、资源及后续建议只提供当前可执行项。建议中的工具标识、参数、环境和命令行重新核对，调用时再次授权。建议和目录信息均不能代替授权。托管请求先验身份和参数，再占用设备额度。拒绝请求也要审计。

需要完全离线时，检索中明确说明“离线查询”或“固定批次”，按返回的 `effect` 核对只读操作并传批次。自然语言检索只帮忙选择，不会自动访问设备。存在相近的跨域匹配时可能返回 `clarification`。明确操作 ID 可直接查看输入输出契约。四个 `.refresh` 操作始终要求 `select`，不识别 CLI 的 `--all`。

合法的 `unknown` 保留为证据不足。未登记的提供者状态返回 `invalid_result`。同步工具处理函数异常退出或 panic 时，协议返回 `operation_failed`，日志不记录异常原文。服务等待本次处理及清理结束后释放配额，不重试写操作。遇提交后中断、审计失败或无法确认结果，先查对应批次或执行记录。此隔离不接管扩展自行启动的 goroutine，扩展仍要遵守上下文取消及关闭约定。
