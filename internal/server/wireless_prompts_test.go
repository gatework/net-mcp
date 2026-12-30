package server

import (
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	wireless "github.com/gatework/wireless/operator"
)

func wirelessDeviceReads() []catalogEntry {
	var entries []catalogEntry
	for _, op := range wireless.OperationsForEnvironment("lab", "artifacts") {
		if permission, scope := op.ManagedAccess(); permission == "read" && scope == "device_filter" {
			entries = append(entries, catalogEntry{op: op, permission: permission})
		}
	}
	return entries
}

func TestWirelessDeviceReadPrompts(t *testing.T) {
	t.Parallel()
	client := resourceClient(t, compactServer("test", wirelessDeviceReads(), nil))
	for name, want := range map[string][]string{
		"wireless_collection_selection": {"wireless.collection.resolve", "rule", "recommended=true"},
		"wireless_station_evidence":     {"wireless.client.associations", "wireless.auth.sessions", "完整 MAC"},
		"wireless_ap_evidence":          {"wireless.ap.list", "mgmt_ip", "inventory_only=true", "unique=true", "evidence_issues[].affected_fields", "weak=true"},
		"wireless_ap_redundancy":        {"wireless.ap.peers", "device_key", "ap_key"},
		"wireless_risk_triage":          {"wireless.risk.summary", "confirmation=needs_verification"},
		"wireless_risk_review":          {"wireless.assessment.list", "wireless.risk.compare", "缺少基线", "不可比较"},
	} {
		reply, err := client.GetPrompt(t.Context(), &mcp.GetPromptParams{Name: name})
		if err != nil || len(reply.Messages) != 1 {
			t.Fatalf("%s: missing workflow: %v", name, err)
		}
		text := reply.Messages[0].Content.(*mcp.TextContent).Text
		for _, field := range want {
			if !strings.Contains(text, field) {
				t.Errorf("%s: missing %s", name, field)
			}
		}
	}
}

// A projected catalog may contain only one kind of offline evidence.
// Neither the prompt nor initialize should refer to other operations.
func TestWirelessIndependentPrompts(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ operation, prompt, field string }{
		{"wireless.collection.resolve", "wireless_collection_selection", "recommended"},
		{"wireless.ap.peers", "wireless_ap_redundancy", "ap_key"},
		{"wireless.risk.summary", "wireless_risk_triage", "collection_id"},
	} {
		entry := catalogEntry{op: sampleOperation(tc.operation, "read")}
		client := resourceClient(t, compactServer("test", []catalogEntry{entry}, nil))
		var names []string
		for prompt, err := range client.Prompts(t.Context(), nil) {
			if err != nil {
				t.Fatal(err)
			}
			names = append(names, prompt.Name)
		}
		if len(names) != 1 || names[0] != tc.prompt {
			t.Errorf("%s: got prompts %v", tc.operation, names)
			continue
		}
		reply, err := client.GetPrompt(t.Context(), &mcp.GetPromptParams{Name: tc.prompt})
		if err != nil || len(reply.Messages) != 1 {
			t.Fatalf("%s: missing workflow: %v", tc.prompt, err)
		}
		text := reply.Messages[0].Content.(*mcp.TextContent).Text
		if !strings.Contains(text, tc.field) || !strings.Contains(text, "离线") {
			t.Errorf("%s: missing scope and offline guidance: %s", tc.prompt, text)
		}
		for _, guide := range []string{text, client.InitializeResult().Instructions} {
			if !strings.Contains(guide, tc.operation) || strings.Contains(strings.ReplaceAll(guide, tc.operation, ""), "wireless.") ||
				strings.Contains(guide, "wireless_") {
				t.Errorf("%s: unexpected projected route: %s", tc.prompt, guide)
			}
		}
	}
}
