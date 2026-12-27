package server

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"github.com/gatework/netops/v2/operator"
)

type attachment struct {
	Device string `json:"device"`
	Port   string `json:"port"`
}

func resultFixture(id string, schema, doc map[string]any) operator.Operation {
	return operator.Operation{
		ID: id, Description: "location", Effect: "read", Route: []string{"fixture", "locate"},
		InputSchema:  map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{}},
		OutputSchema: schema,
		Invoke:       func(context.Context, map[string]any) (map[string]any, error) { return doc, nil },
	}
}

func BenchmarkManagedResult(b *testing.B) {
	op := resultFixture("fixture.locate", operator.ResultSchemaFor[[]attachment](), nil)
	reg, err := newCatalogRegistry([]operator.Operation{op})
	if err != nil {
		b.Fatal(err)
	}
	for _, tc := range []struct{ name, evidence string }{
		{"NoSuggestion", `[{"collection":"lab","missing":[]}]`},
		{"HiddenSuggestion", `[{"collection":"lab","missing":[{"next_action":{"operation":"other.read"}}]}]`},
	} {
		b.Run(tc.name, func(b *testing.B) {
			doc := map[string]any{"schema": "fixture.locate.v1", "status": "ok", "result": []attachment{{"edge-01", "Ethernet1/7"}},
				"evidence": json.RawMessage(tc.evidence), "issues": []any{}, "next_actions": []any{}}
			if err := reg.ValidateResult(op.ID, doc); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for b.Loop() {
				reply, _ := managedResult(b.Context(), op, nil, doc, nil, reg, func(map[string]any) bool { return false })
				if reply.IsError {
					b.Fatal("unexpected result validation error")
				}
			}
		})
	}
}

func BenchmarkManagedResultPhases(b *testing.B) {
	op := resultFixture("fixture.locate", operator.ResultSchemaFor[[]attachment](), nil)
	reg, err := newCatalogRegistry([]operator.Operation{op})
	if err != nil {
		b.Fatal(err)
	}
	doc := map[string]any{"schema": "fixture.locate.v1", "status": "ok", "result": []attachment{{"edge-01", "Ethernet1/7"}},
		"evidence": json.RawMessage(`[{"collection":"lab","missing":[]}]`), "issues": []any{}, "next_actions": []any{}}
	body, err := json.Marshal(doc)
	if err != nil {
		b.Fatal(err)
	}
	var clean map[string]any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&clean); err != nil {
		b.Fatal(err)
	}
	b.Run("ValidateNormalized", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if err := reg.ValidateResult(op.ID, clean); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("EncodeNormalized", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := json.Marshal(clean); err != nil {
				b.Fatal(err)
			}
		}
	})
}
