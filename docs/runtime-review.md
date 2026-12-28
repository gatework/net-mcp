# 网络观测工程审查

## 一、整体判断

三个仓库处理同一条业务链。用户给出设备、端口或终端，入口解析参数并验证权限，运行时选择显式绑定，SDK 查询各自的上游，最后按来源和采样时间给出结论。只有明确要求刷新时才落盘。最容易误导值班人员的情况是把未知写成成功，例如认证失败被当成对象缺失、零流量与缺样混淆、上联被当成唯一接入点、已发出的变更在执行器异常后一直显示运行中。

工程边界沿用两个独立 SDK 与一个应用仓库。SDK 只依赖 Go 标准库，应用侧复用 Gatework 的 `operator`、`bootstrap`、`device`、`store/environment`、`term`，以及 Cobra、MCP Go SDK、OAuth2 HTTP Transport 和 YAML。协议模型留在各 SDK，展示结构和部署权限由网关负责。这样 SDK 单独使用时不会引入 CLI、SQLite、MCP 或 Motor。

## 二、逐仓核查

| 优先级 | 路径或符号 | 原有问题和处理 | 关键回归 |
|---|---|---|---|
| P0 | go-netdisco 的 `request.go`、`errors.go` | 内嵌 HTTP 状态和业务 GET 响应可能混淆。记录交换阶段和完整响应来源，用 `IsNotFound` 判定缺失 | 登录 404、部分响应体、嵌套错误、解码失败 |
| P0 | go-netdisco 的 `identity.go`、`ports.go` | 缺字段、null、冲突身份不能构成可靠关系。严格核验端口、VLAN 和无线记录 | 缺失、零值、关系归属、异常 BSSID |
| P1 | go-netdisco 的 `client.go`、`observation_batch.go` | 限定连接池所有权。一次最多 64 个端口，同设备共享设备和节点观测，重复项独立复制 | 外部连接池、取消、重复端口、跨设备失败隔离 |
| P0 | go-zabbix 的 `metrics_query.go`、`metrics_history.go` | 合并查询可能丢失冲突或采到窗口外数据。检查归属、时间和纳秒，保留最新有效采样和原始截断信息 | 重复项、异主机、边界时刻、窗口外数据 |
| P0 | go-zabbix 的 `request_stage.go`、`errors.go` | 请求发送后失联不能判定写入失败。用 `errors.Is(err, zabbix.ErrWriteUnconfirmed)` 要求回读，保留原错误链 | 发送前拒绝、体读取失败、无效回执、API 明确拒绝 |
| P1 | go-zabbix 的 `observation.go`、`traffic.go` | 汇总缺口不足以解释覆盖度。分别报告触发器、问题和事件截断，采样区分未来、过期和缺失 | 预先存在的开放问题、零值、未来时间、局部失败 |
| P0 | net-mcp 的 `internal/server/managed_change.go` | 领取执行权后的异常可能留下运行中记录。只有领取成功者执行，退出时用独立短期限检查最终状态和回执 | panic、协程退出、取消、执行后未确认 |
| P0 | net-mcp 的 `internal/observe` | 联合查询必须核验主机、管理地址、端口、ifIndex、方向和权限交集。只投影授权字段，对跨范围触发器标记缺口 | 单侧失联、状态冲突、变更清单、错误索引、窗口越界 |
| P1 | net-mcp 的 `internal/targets`、`internal/server/view_cache.go` | 设备清单按内容复用解析结果，目录按授权能力缓存。等待者可独立取消，失败构建可重试 | 同长度改写、删除、并发、取消、空目录 |
| P1 | net-mcp 的 `internal/querycli`、`cmd/net-mcp` | CLI 与 MCP 共用操作声明和 JSON Schema。托管令牌只发送给显式 profile，授权或网络失败不会切换模式 | 真实 Streamable HTTP、stdio 子进程、JSON 用法错误、管理命令人工边界 |
| P2 | 各仓库的迁移说明、性能基准和 CI | 固定模块依赖和联合工作区分开验收。把重复请求数、输出字节和投影开销作为优化依据 | `BenchmarkObserveBatch`、网关目录基准、跨版本 SDK 测试 |

日志使用注入式 `*slog.Logger`。SDK 可用 `WithLogger` 启用调试日志，共同字段为 `component`、`method`、`stage`、`http_status`、`error_kind`、`duration_ms`。两个协议各有自己的阶段枚举。网关记录实际操作、请求 ID、结果状态和时长，管理审计独立存储。SDK 的调试日志不能替代写入回执。网关保留操作级日志，独立使用 SDK 时可在构造客户端时注入日志器。

在 go-netdisco 执行 `GOWORK=off go test -run '^$' -bench '^BenchmarkObserveBatch$' -benchmem .`，同一台设备 16 个端口的模拟场景中，逐端口查询发出 112 次 HTTP 请求，分组查询发出 82 次。设备与节点清单各读取一次，合计少发 30 次。这里测量的是请求数，线上耗时还受安装规模和网络延迟影响。

## 三、交付与复验

三个模块统一采用 Go 1.27 与共享规范 v1.4.0。发布平台限定为 macOS arm64 和 Linux amd64。网关默认按发布版本构建，验证当前三个工作区的改动时请按[迁移说明](migration.md)创建本地 go.work 并显式传给 make。

- 在两个 SDK 各自执行 `GOWORK=off go test -race -shuffle=on -count=1 ./...`、`go vet ./...`、`golangci-lint run ./...`。使用各自的 `make integration` 在临时容器中检查上游契约。Zabbix 另以 `make check-generated` 核对生成物。
- 在网关分开运行 `GOWORK=off go test -race -shuffle=on -count=1 ./...` 和包含两个本地 SDK 的 `go test -race -shuffle=on -count=1 ./...`。用 `make standard fmt tidy vet lint arch` 检查工程规范。`make verify-routing` 检查离线中文路由，`make verify-netdisco` 检查隔离的在线读取和既有发现边界。`make verify-routes` 核对既有模块的 CLI、stdio 与 HTTP 行为，`make verify-managed` 检查审批和回读。
- 按[操作说明](observations.md)跑一次显式保存和断网回读。收紧设备范围后，同一批次 ID 必须拒绝访问。通过故意错配 ifIndex 验证不会生成联合结论，通过缺样和真实零值验证可区分的 JSON。
- 网关可单独运行 `go test -race -run '^Test(ObserveHTTP|ObserveHTTPEvidence|ObservationStdio|QueryProfileManagedServer)$' ./cmd/net-mcp`，验证托管账号对三个模块的权限交集、凭据隔离、部分证据的保存与分区读取，以及个人 stdio 的只读目录。
- 实际上线前须在目标安装上复核自定义模板、时区、轮询周期、令牌范围和告警可见性。默认一小时新鲜度需要结合现场采集频率评估。上线后容量管理应根据批次数、投影大小和保留要求制定，当前不会自动删除取证数据。
