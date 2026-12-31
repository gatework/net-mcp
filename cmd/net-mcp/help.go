package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
)

// Only metadata is built here. No process settings or sockets are required.
func describeHelp(root *cobra.Command) {
	root.Use = "net-mcp [--catalog 目录]"
	root.Long = "用 stdio 提供个人 MCP 工具，或用 serve 启动受策略约束的 HTTP 服务。查询与变更授权独立，设备写入须由操作员确认。\n交接班先调用 netops_patrol 查看授权范围、证据中断与变化，再用模块名加 _patrol 下钻。\n复核用 netops_review，分列配置、运行、业务证据。个人目录默认精简。Baseline 默认 4 项，sensitive_read 开放巡检、诊断和复验，实际工具见 tools/list，另授 collect 可补采单台。定时任务由运维 CLI 管理。"
	root.Example = "  net-mcp suite status --json\n  net-mcp --catalog baseline-ai\n  net-mcp --catalog netdisco --config FILE\n  net-mcp serve --config FILE --policy FILE"
	(ncli.Workflows{Query: []string{"query"}, Inspect: []string{"diagnose"}, Evidence: []string{"evidence", "audit"}, Change: []string{"change"}, Settings: []string{"config", "serve", "token"}, Tools: []string{"suite"}}).Apply(root)
	for _, c := range root.Commands() {
		switch c.Name() {
		case "serve":
			paths := []string{"/mcp"}
			for _, module := range httpModules {
				paths = append(paths, module.path)
			}
			c.Long = fmt.Sprintf("使用当前 Gatework 环境，在 %s 提供 Streamable HTTP 服务。配置 Netdisco 后增加 %s，配置 Zabbix 和绑定后增加 /mcp/zabbix，两者齐备时还可使用 /mcp/assurance。", strings.Join(paths, "、"), netdiscoEndpoint)
			c.Example = "  net-mcp serve --baseline-catalog baseline-ai --config FILE --policy FILE"
		case "token", "change", "audit":
			for _, action := range c.Commands() {
				action.Long = action.Short + "。默认连接当前环境 run/net-mcp/control.sock。管理客户端可用 --socket 指定受信服务端的绝对路径。"
				if action.CommandPath() == "net-mcp change approve" {
					action.Long += " 必须在本机终端核对计划并输入摘要。"
				}
				if c.Name() == "token" && (action.Name() == "issue" || action.Name() == "rotate") {
					action.Long += " JSON 输出还需 --out 指向私有目录内的新文件。"
				}
				for line := range strings.SplitSeq(controlUsage, "\n") {
					if strings.HasPrefix(line, action.CommandPath()) || c.Name() == "audit" && action.Name() == "export" && strings.HasPrefix(line, "net-mcp audit list|export") {
						action.Example = "  " + strings.Replace(line, "list|export", action.Name(), 1)
						break
					}
				}
			}
		}
	}
}

func helpTree() *cobra.Command {
	root := ncli.DiscoveryTree(discoveryTree())
	describeHelp(root)
	return root
}

func printTopic(out io.Writer, path ...string) error {
	tree := helpTree()
	topic, rest, err := tree.Find(path)
	if err != nil || len(rest) != 0 {
		return ncli.ErrUsage
	}
	return ncli.PrintHelp(out, topic)
}
