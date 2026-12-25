package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/net-mcp/internal/security"
)

type discoveryAPI struct {
	posts atomic.Int32
	calls atomic.Int32
	code  int
}

func (d *discoveryAPI) serve(t *testing.T) string {
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.calls.Add(1)
		if r.URL.Path == "/api/v1/object/device/192.0.2.10" && r.Method == http.MethodGet && r.Header.Get("Authorization") == "Bearer integration-reader-token" {
			_, _ = io.WriteString(w, `{"ip":"192.0.2.10","last_discover":"2026-01-02 01:00:00"}`)
			return
		}
		if r.URL.Path != "/api/v1/queue/jobs" || r.Header.Get("Authorization") != "Bearer integration-admin-token" {
			t.Errorf("unexpected endpoint %s", r.URL.Path)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch r.Method {
		case http.MethodGet:
			q := r.URL.Query()
			if q.Get("device") != "192.0.2.10" || q.Get("action") != "discover" || q.Get("limit") != "100" {
				t.Error("incorrect queue filter")
			}
			if d.posts.Load() > 0 && q.Get("username") == "integration-admin" {
				_, _ = io.WriteString(w, `[{"job":13,"device":"192.0.2.10","action":"discover","username":"integration-admin","status":"done","log":"do not expose"},{"job":12,"device":"192.0.2.10","action":"discover","username":"integration-admin","status":"queued"},{"job":9,"device":"192.0.2.10","action":"discover","username":"integration-admin","status":"done"}]`)
				return
			}
			_, _ = io.WriteString(w, `[{"job":9,"device":"192.0.2.10","action":"discover","status":"done"}]`)
		case http.MethodPost:
			d.posts.Add(1)
			body, err := io.ReadAll(r.Body)
			if err != nil || strings.TrimSpace(string(body)) != `[{"action":"discover","device":"192.0.2.10"}]` {
				t.Errorf("unexpected submission %s: %v", body, err)
			}
			w.WriteHeader(d.code)
			_, _ = io.WriteString(w, `{"success":true}`)
		default:
			t.Error("unexpected method")
		}
	}))
	t.Cleanup(up.Close)
	return up.URL
}

func TestNetdiscoDiscovery(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		want   string
	}{{"accepted", 200, "accepted"}, {"uncertain", 503, "unconfirmed"}, {"refused", 403, "failed"}} {
		t.Run(tc.name, func(t *testing.T) {
			api := &discoveryAPI{code: tc.status}
			f := ndServer(t, api.serve(t), ndDiscovery)
			s := f.session(t, "admin", netdiscoEndpoint, "site=west")
			id := ndPrepare(t, s, "ticket1")
			if next := ndPrepare(t, s, "ticket1"); next["change_id"] != id["change_id"] {
				t.Fatal("unstable prepare")
			}
			ndCall(t, s, "netdisco_change_execute", id, "error")
			f.approve(t, id, time.Minute)
			other := f.session(t, "admin", netdiscoEndpoint)
			ndCall(t, other, "netdisco_change_execute", id, "error")
			ndCall(t, other, "netdisco_change_verify", id, "error")
			if api.calls.Load() != 0 {
				t.Fatal("request before authorized execution")
			}
			ndCall(t, s, "netdisco_change_execute", id, tc.want)
			ndCall(t, s, "netdisco_change_execute", id, tc.want)
			result := ndCall(t, s, "netdisco_change_verify", id, tc.want)
			if api.posts.Load() != 1 {
				t.Fatalf("submitted %d times", api.posts.Load())
			}
			if tc.want == "failed" {
				return
			}
			data, _ := json.Marshal(result)
			f.verifyAudit(t, id["change_id"].(string), result["result"].(ndArgs)["receipt"].(string))
			obs := result["result"].(ndArgs)["observation"].(ndArgs)
			if obs["correlation"] != "ambiguous" || len(obs["candidates"].([]any)) != 2 || strings.Contains(string(data), "do not expose") {
				t.Fatal(string(data))
			}
		})
	}
}

func (f *ndFixture) verifyAudit(t *testing.T, changeID, receipt string) {
	t.Helper()
	events, err := f.store.Events(t.Context(), security.Filter{ChangeID: changeID})
	if err != nil || receipt == "" || strings.Contains(receipt, ".") {
		t.Fatalf("audit receipt %q: %v", receipt, err)
	}
	seen := make(map[string]bool)
	for _, event := range events {
		if event.Receipt != "" && event.Receipt != receipt {
			t.Fatalf("unexpected receipt for %s", event.Operation)
		}
		seen[event.Operation] = true
	}
	for _, operation := range []string{"change.approve", "change.receipt", "change.result", "netdisco.change.execute", "netdisco.change.verify"} {
		if !seen[operation] {
			t.Errorf("missing audit for %s", operation)
		}
	}
}

func TestNetdiscoApprovalBoundaries(t *testing.T) {
	api := &discoveryAPI{code: 200}
	f := ndServer(t, api.serve(t), ndDiscovery)
	s := f.session(t, "admin", "/mcp", "site=west")
	expired := ndPrepare(t, s, "expired")
	f.approve(t, expired, time.Nanosecond)
	ndCall(t, s, "netdisco_change_execute", expired, "error")
	id := ndPrepare(t, s, "pinned")
	f.approve(t, id, time.Minute)
	ndCall(t, s, "netops_operation_run", ndArgs{"operation": "netdisco.change.execute", "arguments": id}, "error")
	ndFile(t, f.inventory, strings.ReplaceAll(ndInventory, "192.0.2.10", "192.0.2.20"))
	ndCall(t, s, "netdisco_change_execute", id, "error")
	ndFile(t, f.inventory, ndInventory)
	ndFile(t, f.path, "environment: wrong\n")
	ndCall(t, s, "netdisco_change_execute", id, "error")
	if api.calls.Load() != 0 {
		t.Fatal("expired, indirect or changed approval reached Netdisco")
	}
}

func TestNetdiscoManualHandoff(t *testing.T) {
	for _, cfg := range []string{"", "tenant: lab\n" + ndDiscovery} {
		t.Run(fmt.Sprintf("tenant=%v", cfg != ""), func(t *testing.T) {
			api := &discoveryAPI{code: 200}
			f := ndServer(t, api.serve(t), cfg)
			s := f.session(t, "admin", netdiscoEndpoint)
			if slices.Contains(sessionNames(t, s), "netdisco_change_execute") {
				t.Fatal("unsafe deployment exposes execution")
			}
			ndCall(t, s, "netdisco_change_prepare", ndArgs{"device_id": "sw1", "request_id": "one"}, "requires_operator")
			if api.calls.Load() != 0 {
				t.Fatal("handoff reached API")
			}
		})
	}
}

func TestNetdiscoConcurrentExecution(t *testing.T) {
	api := &discoveryAPI{code: 200}
	f := ndServer(t, api.serve(t), ndDiscovery)
	s := f.session(t, "admin", netdiscoEndpoint)
	id := ndPrepare(t, s, "single")
	f.approve(t, id, time.Minute)
	var wg sync.WaitGroup
	ctx, cancel := context.WithTimeout(t.Context(), transportTestTimeout)
	defer cancel()
	for range 4 {
		wg.Go(func() {
			r, err := s.CallTool(ctx, &mcp.CallToolParams{Name: "netdisco_change_execute", Arguments: id})
			if err != nil || r.IsError {
				t.Errorf("execute: %v, %v", r, err)
			}
		})
	}
	wg.Wait()
	if api.posts.Load() != 1 {
		t.Fatalf("submitted %d times", api.posts.Load())
	}
}

func TestNetdiscoCrashRecovery(t *testing.T) {
	api := &discoveryAPI{code: 200}
	f := ndServer(t, api.serve(t), ndDiscovery)
	s := f.session(t, "admin", netdiscoEndpoint)
	id := ndPrepare(t, s, "crash")
	f.approve(t, id, time.Minute)
	ctx := t.Context()
	change, err := f.store.Change(ctx, id["change_id"].(string))
	if err != nil {
		t.Fatal(err)
	}
	token, err := f.store.Token(ctx, change.TokenID)
	if err != nil {
		t.Fatal(err)
	}
	if _, won, err := f.store.Claim(ctx, token, change.ID, change.Plan); err != nil || !won {
		t.Fatal(won, err)
	}
	// Restart recovery reconciles a process which died before recording the reply.
	lease, err := f.store.ServeLease(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	ndCall(t, s, "netdisco_change_execute", id, "unconfirmed")
	ndCall(t, s, "netdisco_change_verify", id, "unconfirmed")
	if api.posts.Load() != 0 {
		t.Fatal("replayed an interrupted discovery")
	}
}

func TestNetdiscoGateway(t *testing.T) {
	api := &discoveryAPI{code: http.StatusOK}
	base, socket := startGatewayFixture(t, true, api.serve(t))
	full := fixtureToken(t, socket, "bob")
	combined := testSession(t, base+"/mcp", full.Secret)
	reply, err := combined.CallTool(t.Context(), &mcp.CallToolParams{Name: "netops_operation_search", Arguments: ndArgs{"query": "用 Netdisco 定位终端 IP 接在哪台交换机"}})
	if err != nil || reply.IsError {
		t.Fatalf("combined search: %v %v", reply, err)
	}
	hits := reply.StructuredContent.(ndArgs)["matches"].([]any)
	if len(hits) == 0 || hits[0].(ndArgs)["operation"] != "netdisco.node.locate" {
		t.Fatal("Netdisco was not the first match in the full catalog")
	}
	token := fixtureToken(t, socket, "operator", "--module", "netdisco", "--permission", "discover", "--scope", "site=west")
	s := testSession(t, base+netdiscoEndpoint, token.Secret)
	if len(sessionNames(t, s)) != 3 {
		t.Fatal("discovery-only grant exposed read operations")
	}
	id := ndPrepare(t, s, "socket")
	key := id["change_id"].(string)
	review, err := controlRPC(t.Context(), socket, controlRequest{Action: "change.review", ID: key})
	if err != nil || review.Change == nil || review.Change.Plan.Action != "discover" || !strings.Contains(review.Change.Plan.Review, "192.0.2.10") {
		t.Fatalf("review: %v %v", review.Change, err)
	}
	if _, err = controlRPC(t.Context(), socket, controlRequest{Action: "change.approve", ID: key, Digest: review.Change.Plan.Digest}); err != nil {
		t.Fatal(err)
	}
	ndCall(t, s, "netdisco_change_execute", id, "accepted")
	ndCall(t, s, "netdisco_change_verify", id, "accepted")
	if api.posts.Load() != 1 {
		t.Fatal("expected a single approved job")
	}
}
