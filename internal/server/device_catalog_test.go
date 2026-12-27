package server

import (
	"testing"

	"github.com/gatework/netops/v2/operator"
)

func TestDeviceWriteBoundary(t *testing.T) {
	t.Parallel()
	for _, module := range []string{"netops", "fabric", "wireless", "swtele", "baseline"} {
		ops := []operator.Operation{
			{ID: module + ".change.apply", Effect: "operator_cli"},
			{ID: module + ".cache.import.preview", Effect: "read"},
			{ID: module + ".change.verify", Effect: "verify"},
			{ID: module + ".collect", Effect: "collect"},
			{ID: module + ".change.plan", Effect: "plan"},
			{ID: module + ".cache.import", Effect: "collect"},
			{ID: module + ".change.apply", Effect: "deploy"},
			{ID: module + ".change.execute", Effect: "deploy"},
			{ID: module + ".settings.import", Effect: "plan"},
		}
		filtered := deviceCatalog(ops)
		want := 5
		if module == "swtele" {
			want--
		}
		if len(filtered) != want || filtered[0].Effect != "operator_cli" || ops[5].Effect != "collect" {
			t.Fatalf("incorrect %s catalog: %+v", module, filtered)
		}
		for _, op := range filtered {
			if op.Effect == "deploy" || op.ID == module+".cache.import" {
				t.Fatalf("unexpected mutating route %s", op.ID)
			}
		}
	}
}
