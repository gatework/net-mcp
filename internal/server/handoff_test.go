package server

import (
	"reflect"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/operator"
)

func TestHandoffArguments(t *testing.T) {
	t.Parallel()
	op := operator.Operation{
		ID: "device.update", Usage: "device update --environment TARGET -- TARGET", Route: []string{"device", "update", "--environment", "TARGET", "--", "TARGET"},
		InputSchema: map[string]any{"properties": map[string]any{
			"target": map[string]any{"x-gatework-cli-placeholder": "TARGET"},
			"label":  map[string]any{"x-gatework-cli-flag": "label"},
			"active": map[string]any{"x-gatework-cli-flag": "active"},
			"vni":    map[string]any{"x-gatework-cli-flag": "vni"},
		}},
	}
	args := map[string]any{"target": "O'Brien", "label": []any{"a=1", "b=two words"}, "active": false, "vni": float64(12000001)}
	got := operator.HandoffWithArguments(op, args)["result"].(map[string]any)
	want := []string{"device", "update", "--environment", "TARGET", "--active=false", "--label=a=1", "--label=b=two words", "--vni=12000001", "--", "O'Brien"}
	// The two suite versions use equivalent POSIX spellings for a literal apostrophe.
	usage, _ := got["usage"].(string)
	usage = strings.ReplaceAll(usage, `'\''`, `'"'"'`)
	if !reflect.DeepEqual(got["cli"], want) || usage != `device update --environment TARGET --active=false --label=a=1 '--label=b=two words' --vni=12000001 -- 'O'"'"'Brien'` {
		t.Fatalf("unexpected handoff: %v", got)
	}
	if op.Route[5] != "TARGET" {
		t.Fatal("modified the registered route")
	}
}
