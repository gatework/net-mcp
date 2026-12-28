package server

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Receipts are short-lived copies of already projected tool results. Reading
// one cannot repeat a plan, interrogate a device or invoke a provider.
const (
	receiptCapacity = 32
	receiptBytes    = 64 << 10
	receiptTTL      = 5 * time.Minute
	receiptMeta     = "gatework.dev/resource"
)

func receiptKind(operation string) string {
	switch operation {
	case "fabric.object.resolve":
		return "objects"
	case "fabric.collections":
		return "batches"
	case "fabric.collection.quality", "fabric.retry.review", "fabric.evidence.explain", "fabric.evidence.gaps", "fabric.baseline.explain", "fabric.risk.explain":
		return "evidence"
	case "fabric.change.preview", "fabric.change.show":
		return "changes"
	case "fabric.change.verify":
		return "verification"
	}
	if usesFabricIdentity(operation) {
		return "reports"
	}
	return ""
}

type receiptOwner struct {
	actor, credential, environment, policy string
}

type fabricReceipt struct {
	uri, operation, text string
	owner                receiptOwner
	until                time.Time
}

type fabricReceipts struct {
	audit   catalogAudit
	allowed map[string]bool
	mu      sync.Mutex
	entries []fabricReceipt
}

func registerFabricReceipts(srv *mcp.Server, items []capability, audit catalogAudit) {
	r := &fabricReceipts{audit: audit, allowed: make(map[string]bool)}
	registered := map[string]bool{}
	for _, c := range items {
		kind := receiptKind(c.Operation)
		if kind == "" {
			continue
		}
		r.allowed[c.Operation] = true
		if registered[kind] {
			continue
		}
		registered[kind] = true
		srv.AddResourceTemplate(&mcp.ResourceTemplate{
			URITemplate: "gatework://fabric/" + kind + "/{ref}", Name: "Fabric " + kind, MIMEType: "application/json",
			Description: "使用已授权工具返回的 _meta 中 gatework.dev/resource 地址读取短期结果。不会重新执行操作。",
		}, r.read)
	}
	if len(registered) > 0 {
		srv.AddReceivingMiddleware(r.capture)
	}
}

func (r *fabricReceipts) owner(ctx context.Context) (receiptOwner, bool) {
	if r.audit == nil {
		return receiptOwner{}, true // One personal stdio process.
	}
	id, ok := caller(ctx)
	if !ok || id.Token.ID == "" || !time.Now().Before(id.Token.ExpiresAt) {
		return receiptOwner{}, false
	}
	return receiptOwner{id.Token.Actor, id.Token.ID, id.Token.Environment, id.Policy.Digest()}, true
}

func (r *fabricReceipts) capture(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		result, err := next(ctx, method, req)
		if reply, ok := result.(*mcp.CallToolResult); ok && err == nil && reply != nil && !reply.IsError && method == "tools/call" {
			r.save(ctx, reply)
		}
		return result, err
	}
}

func (r *fabricReceipts) save(ctx context.Context, reply *mcp.CallToolResult) {
	body, ok := reply.StructuredContent.(json.RawMessage)
	if !ok || len(body) > receiptBytes {
		return
	}
	var doc struct {
		Operation string                     `json:"operation"`
		Request   string                     `json:"request_id"`
		Status    string                     `json:"status"`
		Result    map[string]json.RawMessage `json:"result"`
	}
	if json.Unmarshal(body, &doc) != nil || !r.allowed[doc.Operation] || doc.Result == nil {
		return
	}
	owner, ok := r.owner(ctx)
	if !ok {
		return
	}
	delete(doc.Result, "actions")
	if doc.Operation == "fabric.change.show" || doc.Operation == "fabric.change.verify" {
		// Legacy plans and receipts may contain command text and local paths.
		// Only keep the review outcome and stable identifiers.
		for key := range doc.Result {
			switch key {
			case "plan_id", "execution_id", "change_id", "verified", "digest":
			default:
				delete(doc.Result, key)
			}
		}
	}
	text, err := json.Marshal(doc)
	if err != nil {
		return
	}
	ref := "gatework://fabric/" + receiptKind(doc.Operation) + "/" + rand.Text()
	entry := fabricReceipt{ref, doc.Operation, string(text), owner, time.Now().Add(receiptTTL)}
	r.mu.Lock()
	if len(r.entries) >= receiptCapacity {
		r.entries = slices.Delete(r.entries, 0, 1)
	}
	r.entries = append(r.entries, entry)
	r.mu.Unlock()
	if reply.Meta == nil {
		reply.Meta = mcp.Meta{}
	}
	reply.Meta[receiptMeta] = ref
}

func (r *fabricReceipts) lookup(ctx context.Context, uri string) (fabricReceipt, bool) {
	owner, ok := r.owner(ctx)
	if !ok {
		return fabricReceipt{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	for _, e := range r.entries {
		if e.uri == uri && e.owner == owner && now.Before(e.until) {
			return e, true
		}
	}
	return fabricReceipt{}, false
}

func (r *fabricReceipts) read(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	uri := req.Params.URI
	e, ok := r.lookup(ctx, uri)
	if !ok || r.audit != nil && r.audit(ctx, e.operation, "allowed", "resource_read") != nil {
		return nil, mcp.ResourceNotFoundError(uri)
	}
	return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{URI: uri, MIMEType: "application/json", Text: e.text}}}, nil
}

func (m *Managed) auditResource(ctx context.Context, name, decision, code string) error {
	id, ok := caller(ctx)
	if !ok {
		return errors.New("resource unavailable")
	}
	op, found := m.registry.Lookup(name)
	current := m.collectionPolicy(ctx, id)
	if !found || current == nil || current.Digest() != id.Policy.Digest() || !m.visible(id, op) {
		return errors.New("resource unavailable")
	}
	return m.record(ctx, id, name, decision, code, 0)
}
