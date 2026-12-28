package querycli

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/term"
)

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
			if got := emit(io.Discard, io.Discard, false, false, doc); got != term.ExitStatus(status) {
				t.Errorf("exit %d for %s", got, status)
			}
		})
	}
}
