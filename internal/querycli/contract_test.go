package querycli

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/term"
)

func TestQueryDescriptions(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"netdisco", "zabbix", "net-mcp"} {
		cmds := []*cobra.Command{Commands(name)}
		for len(cmds) > 0 {
			cmd := cmds[0]
			cmds = cmds[1:]
			if cmd.Hidden {
				continue
			}
			if strings.TrimSpace(cmd.Short) == "" {
				t.Errorf("%s: missing command description", cmd.CommandPath())
			}
			cmd.LocalNonPersistentFlags().VisitAll(func(f *pflag.Flag) {
				label, _, _ := strings.Cut(f.Usage, "（")
				if strings.TrimSpace(label) == "" || flagName(label) == f.Name {
					t.Errorf("%s --%s: missing flag description", cmd.CommandPath(), f.Name)
				}
			})
			cmds = append(cmds, cmd.Commands()...)
		}
	}
}

func TestQueryHelpShape(t *testing.T) {
	t.Parallel()
	for _, command := range []string{"zabbix host get", "netdisco port nodes", "net-mcp diagnose port", "net-mcp evidence show"} {
		t.Run(command, func(t *testing.T) {
			t.Parallel()
			argv := strings.Fields(command)
			doc := runJSON(t, argv[0], term.ExitOK, append(argv[1:], "--help", "--format=json")...)
			result := doc["result"].(object)
			usage, _ := result["usage"].(string)
			if result["command"] != command || !strings.HasPrefix(usage, command) || result["flags"] == nil {
				t.Error("expected a typed help result without a nested document")
			}
			var out bytes.Buffer
			code := Run(t.Context(), argv[0], append(argv[1:], "--help", "--json=false"), &out, io.Discard)
			if code != 0 || strings.HasPrefix(strings.TrimSpace(out.String()), "{") {
				t.Error("--json=false must select human output")
			}
		})
	}
}

func TestQueryRejectionsRetainRoute(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ args, op, reason, field string }{
		{"net-mcp query zabbix host get --fixture-secret --json", "zabbix.host.get", "unknown_field", ""},
		{"zabbix host get --host-id --format=json --json", "zabbix.host.get", "invalid_value", "host_id"},
		{"netdisco port nodes --json --port", "netdisco.port.nodes", "required", "port"},
		{"net-mcp evidence show --module netdisco --bad --json", "netdisco.model", "unknown_field", ""},
		{"net-mcp diagnose port --json --format=text", "assurance.port.observe", "constraint", ""},
	} {
		t.Run(tc.op, func(t *testing.T) {
			t.Parallel()
			argv := strings.Fields(tc.args)
			doc := runJSON(t, argv[0], term.ExitUsage, argv[1:]...)
			issue := doc["issues"].([]any)[0].(object)
			field, _ := issue["field"].(string)
			if doc["operation"] != tc.op || issue["code"] != "invalid_arguments" || issue["reason"] != tc.reason || field != tc.field {
				t.Errorf("operation %v, issue %v", doc["operation"], issue)
			}
		})
	}
}

func TestHumanQueryExit(t *testing.T) {
	t.Parallel()
	for _, status := range term.Statuses() {
		t.Run(status, func(t *testing.T) {
			t.Parallel()
			doc := term.OperationDocument("fixture.query", "request", success("fixture.query", nil))
			doc["status"] = status
			if got := emit(io.Discard, io.Discard, false, doc); got != term.ExitStatus(status) {
				t.Errorf("exit %d for %s", got, status)
			}
		})
	}
}

func TestProviderDiscoveryScope(t *testing.T) {
	t.Parallel()
	type entry struct {
		Path, Effect, Configuration string
	}
	catalog := make(map[string]entry)
	for _, app := range []string{"netdisco", "zabbix", "net-mcp"} {
		var out bytes.Buffer
		if code := cli.Discover(t.Context(), Commands(app), []string{"commands", "--json"}, &out, io.Discard); code != 0 {
			t.Fatalf("%s commands exited %d", app, code)
		}
		var doc struct {
			Result struct{ Commands []entry }
		}
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		for _, row := range doc.Result.Commands {
			catalog[row.Path] = row
		}
	}
	for _, tc := range []struct{ name, operation, effect string }{
		{"netdisco refresh", "netdisco refresh", "collect"},
		{"zabbix refresh", "zabbix refresh", "collect"},
		{"net-mcp evidence list", "assurance collections", "query"},
		{"net-mcp evidence show", "assurance model", "query"},
		{"net-mcp evidence compare", "assurance compare", "query"},
		{"net-mcp diagnose port", "assurance port observe", "query"},
		{"net-mcp diagnose endpoint", "assurance endpoint locate", "query"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			for _, path := range []string{tc.name, "net-mcp query " + tc.operation} {
				row := catalog[path]
				if row.Effect != tc.effect || row.Configuration != "provider" {
					t.Errorf("%s scope = %s/%s, want %s/provider", path, row.Effect, row.Configuration, tc.effect)
				}
			}
		})
	}
}
