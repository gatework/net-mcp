package main

import (
	"flag"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/net-mcp/internal/querycli"
	"github.com/gatework/netops-cli/suite"
	ncli "github.com/gatework/netops/v2/cli"
)

func discoveryTree() *cobra.Command {
	// The application dispatches to independent parsers. Flatten query
	// flags before mounting them so they cannot leak into service commands.
	queries := ncli.DiscoveryTree(querycli.Commands("net-mcp"))
	root := &cobra.Command{Use: "net-mcp", Short: "启动 MCP 标准输入输出服务，查询网络观测和本地证据", Annotations: dispatch()}
	for _, group := range queries.Commands() {
		root.AddCommand(group)
	}
	stdio, _, _, _, _, _ := stdioFlags()
	stdio.VisitAll(func(f *flag.Flag) {
		if root.Flag(f.Name) == nil {
			root.Flags().AddGoFlag(f)
		}
	})
	service := &cobra.Command{Use: "serve", Annotations: dispatch(), Short: "启动受策略约束的 HTTP 服务"}
	flags, _ := serveFlags(new(serveOptions))
	service.Flags().AddGoFlagSet(flags)
	status := suite.StatusCommand("stdio-default", nil)
	ncli.FormatFlags(status.PersistentFlags())
	root.AddCommand(service, status)
	for _, group := range []struct{ name, description, actions string }{
		{"token", "管理本机服务令牌", "issue rotate revoke list"},
		{"audit", "查看服务审计", "list export show"},
		{"change", "人工管理变更", "approve issue-token"},
	} {
		parent := &cobra.Command{Use: group.name, Short: group.description}
		for action := range strings.FieldsSeq(group.actions) {
			sub := &cobra.Command{Use: action, Annotations: dispatch(), Short: group.description + " " + action}
			flags, _, err := controlFlags(&controlRequest{Action: group.name + "." + action}, true)
			if err != nil {
				panic(err)
			}
			sub.Flags().AddGoFlagSet(flags)
			switch group.name + "." + action {
			case "token.issue":
				_ = sub.MarkFlagRequired("actor")
			case "token.rotate", "token.revoke", "audit.show", "change.approve", "change.issue-token":
				_ = sub.MarkFlagRequired("id")
			}
			if group.name == "change" && action == "issue-token" {
				_ = sub.MarkFlagRequired("out")
			}
			parent.AddCommand(sub)
		}
		root.AddCommand(parent)
	}
	return root
}

func dispatch() map[string]string { return map[string]string{"gatework.dev/dispatch": "true"} }
