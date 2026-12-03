# net-mcp

`net-mcp` 为本地 AI agent 提供 Gatework 网络运维工具。构建时链接统一的 Go 操作目录，每个已登记动作拥有独立 MCP 工具名。比如操作 `swtele.route` 对应工具 `swtele_route`。客户端可通过 `tools/list` 获得参数和输出约定。

## 本地使用

从 [Releases](https://github.com/gatework/net-mcp/releases) 下载对应平台的压缩包，或运行以下命令安装。随后在支持 stdio 的 MCP 客户端中填写可执行文件的绝对路径。

```sh
go install github.com/gatework/net-mcp/cmd/net-mcp@v0.1.0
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

缺省允许本地查询、查看所有工具和获取人工执行命令。需要在线采集或生成计划时，由启动进程的运维人员在客户端配置中添加 `"args": ["--allow", "collect,plan"]`。可以独立授予 `collect`、`plan`、`verify`。监听任务使用 `collect` 授权。客户端可在工具的 `_meta["gatework.dev/allowed"]` 查看当前授权，调用未获授权的工具会收到 `permission_denied`。

通过 `netops_describe` 查看某个操作的契约。定位与巡检可传 `limit` 和 `offset`，响应的 `pagination.next_offset` 指向下一页。监听任务可通过 `netops_watch_status` 查询、`netops_watch_cancel` 取消。

业务结果包含 `schema`、`status`、`result`、`evidence`、`issues` 和 `next_actions`。支持的本地查询、采集、计划和复核动作带有相应的 effect 元数据。需要人工执行的动作返回 `requires_operator` 和专业 CLI 的命令路径。工具的输入参数和领域判断与同版本的 Gatework 套件共同维护。

`net-mcp --version` 查看构建版本。普通启动在标准输入输出上传输 MCP 消息，客户端关闭连接即可结束进程。

`wireless_watch` 和 `swtele_watch` 返回本地任务 ID。用 `netops_watch_status` 查看状态、完成轮数和最近一轮的结果。`netops_watch_cancel` 停止指定任务。任务属于当前 stdio 连接，客户端断开时服务器取消并等待任务结束。已结束任务保留最近 128 条状态。
