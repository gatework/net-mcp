package server

import (
	"sync"
	"testing"

	"github.com/gatework/netops/v2/operator"
)

func TestSuggestionIsolation(t *testing.T) {
	t.Parallel()
	op := resultFixture("wireless.detail", operator.ResultSchemaFor[attachment](), nil)
	op.InputSchema["properties"] = map[string]any{"ssid": map[string]any{"type": "string"}}
	r, err := newCatalogRegistry([]operator.Operation{op})
	if err != nil {
		t.Fatal(err)
	}
	delete(op.InputSchema, "properties")
	if _, ok := r.suggestion("unknown"); ok {
		t.Fatal("unknown suggestion")
	}
	var workers sync.WaitGroup
	for i := range 32 {
		workers.Go(func() {
			d, ok := r.suggestion(op.ID)
			if !ok || d.Invoke != nil || d.OutputSchema != nil {
				t.Error("expected only private input metadata")
				return
			}
			permitted := i%2 == 0
			g := argumentGrants{wirelessSensitive: permitted}
			view, ok := g.project(d)
			fields, _ := view.InputSchema["properties"].(map[string]any)
			if !ok || (fields["ssid"] != nil) != permitted {
				t.Error("projection changed another caller's input schema")
			}
		})
	}
	workers.Wait()
	public, ok := r.Lookup(op.ID)
	if !ok || public.Invoke == nil || public.OutputSchema == nil {
		t.Fatal("public registry lost its original descriptor")
	}
}

func BenchmarkSuggestionLookup(b *testing.B) {
	op := resultFixture("baseline.findings", operator.ResultSchemaFor[[]attachment](), nil)
	r, err := newCatalogRegistry([]operator.Operation{op})
	if err != nil {
		b.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		lookup func(string) (operator.Operation, bool)
	}{
		{"public_copy", r.Lookup}, {"suggestion", r.suggestion},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if d, ok := tc.lookup(op.ID); !ok || d.ID != op.ID {
					b.Fatal("lookup")
				}
			}
		})
	}
}
