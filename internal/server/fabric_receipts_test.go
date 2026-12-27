package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestReceiptTemplatesAndBoundedReadback(t *testing.T) {
	t.Parallel()
	srv := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	ops := []string{"fabric.object.resolve", "fabric.collections", "fabric.evidence.explain", "fabric.diagnose", "fabric.change.show", "fabric.change.verify"}
	var capabilities []capability
	calls := 0
	for _, id := range ops {
		capabilities = append(capabilities, capability{Operation: id})
		srv.AddTool(&mcp.Tool{Name: nativeName(id), InputSchema: map[string]any{"type": "object"}}, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			calls++
			return response([]byte(fmt.Sprintf(`{"operation":%q,"status":"ok","result":{"plan_id":"ref","actions":["unwanted"]}}`, id)), false), nil
		})
	}
	registerFabricReceipts(srv, capabilities, nil)
	cs := resourceClient(t, srv)
	templates, err := cs.ListResourceTemplates(t.Context(), nil)
	if err != nil || len(templates.ResourceTemplates) != len(ops) {
		t.Fatal("templates missing", err)
	}
	for _, id := range ops {
		res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: nativeName(id)})
		if err != nil || res.IsError {
			t.Fatal(err)
		}
		ref, _ := res.Meta[receiptMeta].(string)
		if !strings.HasPrefix(ref, "gatework://fabric/"+receiptKind(id)+"/") {
			t.Fatalf("receipt for %s missing: %v", id, res.Meta)
		}
		contents, err := cs.ReadResource(t.Context(), &mcp.ReadResourceParams{URI: ref})
		if err != nil || len(contents.Contents) != 1 || !json.Valid([]byte(contents.Contents[0].Text)) || strings.Contains(contents.Contents[0].Text, "unwanted") {
			t.Fatal("unexpected content", contents, err)
		}
	}
	if calls != len(ops) {
		t.Fatal("resource re-executed provider")
	}
}

func TestReceiptEvictionAndExpiry(t *testing.T) {
	t.Parallel()
	r := fabricReceipts{allowed: map[string]bool{"fabric.change.verify": true}}
	body := []byte(`{"operation":"fabric.change.verify","status":"ok","result":{"verified":true,"command":"private"}}`)
	var first, last string
	for i := 0; i <= receiptCapacity; i++ {
		res := response(body, false)
		r.save(t.Context(), res)
		last, _ = res.Meta[receiptMeta].(string)
		if i == 0 {
			first = last
		}
	}
	if _, ok := r.lookup(t.Context(), first); ok {
		t.Fatal("oldest resource not evicted")
	}
	e, ok := r.lookup(t.Context(), last)
	if !ok || strings.Contains(e.text, "private") || !strings.Contains(e.text, "verified") {
		t.Fatal("unsafe resource")
	}
	r.entries[len(r.entries)-1].until = time.Time{}
	if _, ok := r.lookup(t.Context(), last); ok {
		t.Fatal("expired resource readable")
	}
}
