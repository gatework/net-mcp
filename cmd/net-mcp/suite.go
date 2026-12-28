package main

import (
	"context"
	"io"

	"github.com/spf13/cobra"

	"github.com/gatework/net-mcp/internal/server"
	"github.com/gatework/netops-cli/suite"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/term"
)

func suiteStatus(ctx context.Context, args []string, out, diag io.Writer) (code int) {
	ctx = term.WithRequest(ctx)
	delivery := ncli.NewDelivery(out, diag)
	defer delivery.Finish(&code)
	root := &cobra.Command{Use: "net-mcp", SilenceErrors: true, SilenceUsage: true}
	group := suite.StatusCommand("stdio-default", func() ([]operator.Operation, error) {
		ops, closeSession, err := stdioSession("default", "")
		if err != nil {
			return nil, err
		}
		defer closeSession()
		return server.DefaultOperations(ops)
	})
	ncli.SetResultSchema(group, "netops.suite.v1")
	root.AddCommand(group)
	ncli.Configure(root)
	// The installed suite is read from build metadata, never from a profile.
	root.PersistentFlags().Lookup("env-file").Hidden = true
	root.SetArgs(args)
	root.SetOut(delivery.Output)
	root.SetErr(diag)
	cmd, err := ncli.Execute(ctx, root)
	if cmd == nil {
		cmd = root
	}
	ncli.ConfigureFailure(delivery.Output, cmd, args, err)
	if err != nil && !ncli.MachineOutput(cmd, args) {
		_ = term.Printf(diag, "net-mcp：%s\n", delivery.Output.Diagnostic(ncli.ExitCode(err), "请检查套件参数与安装"))
	}
	return ncli.ExitCode(err)
}
