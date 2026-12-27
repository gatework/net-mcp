package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator"
)

func testCollectionService(t *testing.T, ops []operator.Operation) (*Managed, Identity) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(path, []byte("environment: lab\nactors: {alice: [{role: admin, modules: [wireless], permissions: [collect, collect_bulk]}]}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	store, err := security.Open(t.Context(), filepath.Join(dir, "security.sqlite"), "lab")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	policy, err := store.LoadPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := store.Issue(t.Context(), "admin", "alice", security.Limits{Permissions: []string{"collect", "collect_bulk"}}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewManaged("wireless", "test", filepath.Join(dir, "inventory.yml"), path, ops, map[string]bool{"collect": true, "collect_bulk": true}, store, slog.New(slog.DiscardHandler), NewLimits())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.CloseCollections)
	return m, Identity{Token: token, Policy: policy, RequestID: "bulk-test"}
}

func TestControlledCollection(t *testing.T) {
	t.Parallel()
	type obj = map[string]any
	devices := make([]device.Device, groupSize+1)
	var inventory strings.Builder
	inventory.WriteString("devices:\n")
	byIP := map[string]device.Device{}
	for i := range devices {
		d := device.Device{ID: fmt.Sprintf("ac%d", i), Mgmt: netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}), Platform: "h3c_wireless"}
		devices[i] = d
		// The public Wireless preview intentionally omits private site and name.
		d.Site, d.Name = "west", "lab"
		fmt.Fprintf(&inventory, "  - {id: %s, mgmt: %s, platform: %s, site: west, name: lab}\n", d.ID, d.Mgmt, d.Platform)
		byIP[d.Mgmt.String()] = d
	}
	preview := sampleOperation("wireless.collect.preview", "read")
	collect := sampleOperation("wireless.collect", "collect")
	collect.InputSchema["properties"] = obj{"select": obj{"type": "array", "items": obj{"type": "string"}}}
	var calls atomic.Int32
	var block, crash atomic.Bool
	started := make(chan struct{})
	preview.Invoke = func(_ context.Context, _ obj) (obj, error) {
		return obj{"schema": "wireless.collect.preview.v1", "status": "ok", "result": obj{"targets": devices}, "evidence": []any{}, "issues": []any{}, "next_actions": []any{}}, nil
	}
	collect.Invoke = func(ctx context.Context, args obj) (obj, error) {
		var targets []device.Device
		for _, ip := range args["select"].([]string) {
			targets = append(targets, byIP[strings.TrimPrefix(ip, "ip=")])
		}
		if err := collection.ValidateTargets(ctx, targets); err != nil {
			return nil, err
		}
		n := calls.Add(1)
		if block.Load() {
			close(started)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		evidence.Published(ctx, "wireless", "collection_id", fmt.Sprintf("group-%d", n))
		if crash.Load() {
			runtime.Goexit()
		}
		return obj{"schema": "wireless.collect.v1", "status": "ok", "result": nil, "evidence": []any{}, "issues": []any{}, "next_actions": []any{}}, nil
	}
	m, id := testCollectionService(t, []operator.Operation{preview, collect})
	if err := os.WriteFile(m.inventory, []byte(inventory.String()), 0600); err != nil {
		t.Fatal(err)
	}
	noGrant := id
	noGrant.Token.Limits.Permissions = nil
	op, ok := m.registry.Lookup("wireless.collection.plan")
	if !ok || !m.visible(id, op) || m.visible(noGrant, op) {
		t.Fatal("bulk grant boundary")
	}
	ctx := WithIdentity(t.Context(), id)
	call := func(action string, input obj) collectionTicket {
		t.Helper()
		res, err := m.registry.Call(ctx, "wireless.collection."+action, input, operator.Grants{"collect": true})
		if err != nil {
			t.Fatal(action, err)
		}
		return res["result"].(collectionTicket)
	}
	plan := call("plan", obj{"all": true})
	if _, err := os.Stat(m.bulk.dir); !errors.Is(err, os.ErrNotExist) || calls.Load() != 0 || plan.Targets != len(devices) {
		t.Fatal(plan, err)
	}
	if _, err := m.bulk.control(ctx, id, "submit", obj{"job_id": plan.ID, "digest": "invalid"}); !errors.Is(err, operator.ErrDenied) {
		t.Fatal(err)
	}
	submit := obj{"job_id": plan.ID, "digest": string(plan.Digest)}
	call("submit", submit)
	call("submit", submit)
	m.bulk.wg.Wait()
	ticket := call("status", obj{"job_id": plan.ID})
	if ticket.State != "completed" || ticket.Completed != len(devices) || calls.Load() != 2 || len(ticket.Collections) != 2 {
		t.Fatalf("ticket %+v, calls %d", ticket, calls.Load())
	}
	other := id
	other.Token.Actor = "bob"
	if _, err := m.bulk.control(ctx, other, "status", submit); !errors.Is(err, operator.ErrDenied) {
		t.Fatal("actor isolation", err)
	}
	plan = call("plan", obj{"all": true})
	devices[0].ID = "reassigned"
	call("submit", obj{"job_id": plan.ID, "digest": string(plan.Digest)})
	m.bulk.wg.Wait()
	if got := call("status", obj{"job_id": plan.ID}); got.State != "failed" || calls.Load() != 2 {
		t.Fatal("changed inventory", got)
	}
	devices[0].ID = "ac0"
	plan = call("plan", obj{"all": true})
	record := m.bulk.pending[plan.ID].record
	record.Ticket.State = "running"
	if err := m.bulk.save(ctx, record); err != nil {
		t.Fatal(err)
	}
	delete(m.bulk.pending, plan.ID)
	for _, action := range []string{"status", "submit"} {
		args := obj{"job_id": plan.ID}
		if action == "submit" {
			args["digest"] = string(plan.Digest)
		}
		got := call(action, args)
		if got.State != "interrupted" || calls.Load() != 2 {
			t.Fatal("orphaned worker was restarted", got)
		}
	}
	plan = call("plan", obj{"all": true})
	pending := m.bulk.pending[plan.ID]
	pending.record.Ticket.Expires = time.Now().Add(-time.Second)
	m.bulk.pending[plan.ID] = pending
	if _, err := m.bulk.control(ctx, id, "submit", obj{"job_id": plan.ID, "digest": string(plan.Digest)}); !errors.Is(err, operator.ErrDenied) {
		t.Fatal("expired preview", err)
	}
	block.Store(true)
	plan = call("plan", obj{"all": true})
	call("submit", obj{"job_id": plan.ID, "digest": string(plan.Digest)})
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("worker never started")
	}
	call("cancel", obj{"job_id": plan.ID})
	m.bulk.wg.Wait()
	if got := call("status", obj{"job_id": plan.ID}); got.State != "cancelled" || calls.Load() != 3 {
		t.Fatal(got)
	}
	block.Store(false)
	crash.Store(true)
	plan = call("plan", obj{"all": true})
	submit = obj{"job_id": plan.ID, "digest": string(plan.Digest)}
	call("submit", submit)
	m.bulk.wg.Wait()
	got := call("submit", submit)
	if got.State != "interrupted" || got.Completed != groupSize || calls.Load() != 4 || len(got.Collections) != 1 || got.Collections[0] != "group-4" {
		t.Fatal("lost a commit or retried after provider exit", got)
	}
}

func TestRefreshScope(t *testing.T) {
	t.Parallel()
	m, id := testCollectionService(t, nil)
	if err := os.WriteFile(m.inventory, []byte("devices:\n- {id: a, mgmt: 192.0.2.1, platform: h3c_wireless}\n- {id: b, mgmt: 192.0.2.2, platform: h3c_wireless}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	id.Token.Limits.Scope = []string{"id=a"}
	for _, key := range []string{"id=b", "ip=0.0.0.0/0"} {
		if _, code := m.boundTargets(t.Context(), id, "collect", map[string]any{"select": []any{key}}); code != "permission_denied" {
			t.Fatal(key, code)
		}
	}
	args := map[string]any{"select": []any{"id=a"}}
	ctx, code := m.boundTargets(t.Context(), id, "collect", args)
	if code != "" {
		t.Fatal(code)
	}
	d := device.Device{ID: "a", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "h3c_wireless"}
	if err := collection.ValidateTargets(ctx, []device.Device{d}); err != nil {
		t.Fatal(err)
	}
	d.Labels = map[string]string{"view": "different"}
	if err := collection.ValidateTargets(ctx, []device.Device{d}); !errors.Is(err, operator.ErrDenied) {
		t.Fatal(err)
	}
}

func TestInteractiveRevocation(t *testing.T) {
	t.Parallel()
	for _, revoke := range []string{"policy", "token"} {
		t.Run(revoke, func(t *testing.T) {
			t.Parallel()
			m, id := testCollectionService(t, nil)
			if err := os.WriteFile(m.inventory, []byte("devices:\n"+westDevice), 0600); err != nil {
				t.Fatal(err)
			}
			ctx, code := m.boundTargets(t.Context(), id, "collect", map[string]any{"select": []any{"id=d1"}})
			ds := []device.Device{{ID: "d1", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "h3c_wireless", Site: "west"}}
			if code != "" || collection.ValidateTargets(ctx, ds) != nil {
				t.Fatal("valid target rejected", code)
			}
			if revoke == "policy" {
				path := filepath.Join(filepath.Dir(m.inventory), "policy.yaml")
				if err := os.WriteFile(path, []byte("environment: lab\nactors: {alice: [{role: viewer, modules: [wireless], permissions: [read]}]}\n"), 0600); err != nil {
					t.Fatal(err)
				}
				if _, err := m.store.LoadPolicy(path); err != nil {
					t.Fatal(err)
				}
			} else if err := m.store.Revoke(ctx, "admin", id.Token.ID); err != nil {
				t.Fatal(err)
			}
			if err := collection.ValidateTargets(ctx, ds); !errors.Is(err, operator.ErrDenied) {
				t.Fatal("accepted revoked access at provider boundary", err)
			}
		})
	}
}

func TestBatchBoundaryRejectsDriftAndRevocation(t *testing.T) {
	t.Parallel()
	m, id := testCollectionService(t, []operator.Operation{
		sampleOperation("wireless.collect.preview", "read"),
		sampleOperation("wireless.collect", "collect"),
	})
	d := device.Device{ID: "ac", Site: "west", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "h3c_wireless"}
	ctx := m.bulk.guardBatch(t.Context(), id, []device.Device{d})
	if err := collection.ValidateTargets(ctx, []device.Device{d}); err != nil {
		t.Fatal(err)
	}
	moved := d
	moved.Site = "east"
	if err := collection.ValidateTargets(ctx, []device.Device{moved}); !errors.Is(err, operator.ErrDenied) {
		t.Fatal("reassigned target", err)
	}
	if err := m.store.Revoke(ctx, "admin", id.Token.ID); err != nil {
		t.Fatal(err)
	}
	if err := collection.ValidateTargets(ctx, []device.Device{d}); !errors.Is(err, operator.ErrDenied) {
		t.Fatal("revoked token", err)
	}
}
