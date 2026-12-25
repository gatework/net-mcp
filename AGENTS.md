# net-mcp

遵循 [go-standards/STANDARD.md](https://github.com/gatework/go-standards/blob/v1.2.0/STANDARD.md)。运行 `make check` 验证本项目。

工具 ID、参数和权限来自套件的操作声明。维护协议适配时，用真实 stdio 客户端覆盖成功、无效参数和人工交接，检查 stdout 只包含 MCP 消息。

本仓库对 MOD-1 的最低版本采用 Go 1.27，因直接依赖的 go-netdisco 公开了泛型方法 Reports.Run[T]。保留 Linux 和 macOS 验证。
