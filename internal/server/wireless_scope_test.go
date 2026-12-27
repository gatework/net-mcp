package server

import (
	"testing"

	"github.com/gatework/netops/v2/operator"
)

func TestWirelessSensitiveArguments(t *testing.T) {
	t.Parallel()
	op := operator.Operation{ID: "wireless.auth.live", InputSchema: map[string]any{"properties": map[string]any{
		"method": true, "user": true, "ssid": true, "include_sensitive": true,
	}}}
	for _, enabled := range []bool{false, true, false} {
		g := argumentGrants{artifacts: true, export: true, wirelessSensitive: enabled}
		visible, ok := g.project(op)
		if !ok {
			t.Fatal("lost public query")
		}
		props, _ := visible.InputSchema["properties"].(map[string]any)
		for _, key := range []string{"user", "ssid", "include_sensitive", "method"} {
			want := enabled || key == "method"
			if (props[key] != nil) != want || g.allows(op, key) != want {
				t.Fatalf("grant=%t %s mismatched discovery and invocation", enabled, key)
			}
		}
	}
}
