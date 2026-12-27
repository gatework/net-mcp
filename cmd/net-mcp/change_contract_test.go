package main

import (
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestChangeReferenceContract(t *testing.T) {
	for _, mode := range []string{"full", "compact"} {
		t.Run(mode, func(t *testing.T) {
			_, session, _ := dialCatalog(t, "verify,"+allFabricFields, mode)
			checkChangeReferences(t, session, mode == "compact", false)
		})
	}
	t.Run("managed", func(t *testing.T) {
		base, socket := startManagedFixture(t, true)
		for _, restricted := range []bool{false, true} {
			var flags []string
			if restricted {
				flags = []string{"--scope", "site=lab"}
				for f := range strings.SplitSeq(allFabricFields, ",") {
					flags = append(flags, "--field", f)
				}
			}
			token := fixtureToken(t, socket, "bob", flags...)
			session := testSession(t, base+netopsEndpoint, token.Secret)
			names := sessionNames(t, session)
			if !slices.Contains(names, "netops_change_verify") || slices.Contains(names, "netops_change_show") == restricted {
				t.Fatal("unexpected change visibility")
			}
			checkChangeReferences(t, session, false, restricted)
		}
	})
}

func checkChangeReferences(t *testing.T, s *mcp.ClientSession, compact, restricted bool) {
	t.Helper()
	id, plan := strings.Repeat("1", 32), strings.Repeat("2", 64)
	for _, tc := range []struct{ action, ref, filter, reason string }{
		{"verify", plan, "", "invalid_value"},
		{"verify", id, "select", "unknown_field"},
		{"verify", id, "exclude", "unknown_field"},
		{"show", plan, "exclude", "unknown_field"},
		{"show", id, "select", "unknown_field"},
	} {
		if restricted && tc.action == "show" {
			continue
		}
		name := "netops_change_" + tc.action
		args := map[string]any{"reference": tc.ref}
		if tc.filter != "" {
			args[tc.filter] = []string{"site=lab"}
		}
		if compact {
			name = "netops_operation_run"
			if tc.action == "show" {
				name = "netops_operation_read"
			}
			args = map[string]any{"operation": "netops.change." + tc.action, "arguments": args}
		}
		r, err := s.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil || !r.IsError {
			t.Fatalf("%s: %v %+v", name, err, r)
		}
		doc := r.StructuredContent.(map[string]any)
		issue := doc["issues"].([]any)[0].(map[string]any)
		if doc["status"] != "invalid" || issue["code"] != "invalid_arguments" || issue["reason"] != tc.reason || issue["select_example"] != nil {
			t.Fatalf("expected schema rejection (%s), got %v", tc.reason, doc)
		}
	}
}
