package netdiscochange_test

import (
	"encoding/json"
	"testing"

	"github.com/gatework/net-mcp/internal/netdiscochange"
)

func TestNetdiscoActionPermissions(t *testing.T) {
	for action, grant := range map[netdiscochange.Action]string{
		"discover":     "discover",
		"macsuck":      "netdisco_collect",
		"arpnip":       "netdisco_collect",
		"import_nodes": "netdisco_import",
		"import_arps":  "netdisco_import",
		"queue_delete": "netdisco_queue_delete",
		"field_write":  "netdisco_field_write",
		"token_issue":  "netdisco_token_issue",
		"token_revoke": "netdisco_token_revoke",
	} {
		if got := action.Permission(); got != grant {
			t.Errorf("%s requires %s, got %s", action, grant, got)
		}
		raw, err := json.Marshal(action)
		var result netdiscochange.Action
		if err != nil || json.Unmarshal(raw, &result) != nil || result != action {
			t.Errorf("cannot round-trip action %q", action)
		}
	}
	for _, invalid := range []netdiscochange.Action{"", "import", "token", "deploy"} {
		if invalid.Permission() != "" || invalid.Valid() {
			t.Errorf("unexpected grant for %q", invalid)
		}
		if _, err := json.Marshal(invalid); err == nil {
			t.Errorf("encoded unknown action %q", invalid)
		}
		action := netdiscochange.ActionTokenIssue
		if err := action.UnmarshalText([]byte(invalid)); err == nil || action != netdiscochange.ActionTokenIssue {
			t.Errorf("decoded unknown action %q", invalid)
		}
	}
}

func TestNetdiscoOutcomeEvidence(t *testing.T) {
	for _, tc := range []struct {
		action  netdiscochange.Action
		status  netdiscochange.Status
		receipt string
		deleted *int64
		valid   bool
	}{
		{"discover", "accepted", "receipt", nil, true},
		{"import_nodes", "accepted", "receipt", nil, true},
		{"import_arps", "verified", "receipt", nil, false},
		{"macsuck", "accepted", "", nil, false},
		{"arpnip", "accepted", "receipt", new(int64(1)), false},
		{"queue_delete", "accepted", "receipt", new(int64(0)), true},
		{"queue_delete", "accepted", "receipt", new(int64(-1)), false},
		{"queue_delete", "accepted", "receipt", nil, false},
		{"queue_delete", "unconfirmed", "receipt", new(int64(3)), false},
		{"field_write", "verified", "receipt", nil, true},
		{"field_write", "accepted", "receipt", nil, false},
		{"token_issue", "verified", "", nil, false},
		{"token_revoke", "verified", "receipt", nil, true},
		{"token_issue", "failed", "", nil, true},
		{"token_revoke", "unconfirmed", "", nil, true},
		{"token_issue", "completed", "receipt", nil, false},
		{"unknown", "unconfirmed", "", nil, false},
	} {
		out := netdiscochange.Outcome{Status: tc.status, Receipt: tc.receipt, DeletedJobs: tc.deleted}
		if out.ValidFor(tc.action) != tc.valid {
			t.Errorf("%s outcome %+v want valid=%v", tc.action, out, tc.valid)
		}
	}
}
