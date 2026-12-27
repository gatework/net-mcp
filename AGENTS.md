# net-mcp

遵循 [go-standards/STANDARD.md](https://github.com/gatework/go-standards/blob/v1.3.0/STANDARD.md)。运行 `make check` 验证本项目。

工具 ID、参数和权限来自套件的操作声明。维护协议适配时，用真实 stdio 客户端覆盖成功、无效参数和人工交接，检查 stdout 只包含 MCP 消息。

遵循 MOD-1 使用 Go 1.27。保留 Linux 和 macOS arm64 验证。
