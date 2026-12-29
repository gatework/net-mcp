package server

import (
	"bytes"
	"context"
	"encoding/json"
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
	"github.com/gatework/netops/v2/budget"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
)

type workerPoolKey struct{}
type submitterKey struct{}

func testWorkerBudget(ctx context.Context) (context.Context, error) {
	b, err := budget.New(budget.Limits{})
	if err != nil {
		return nil, err
	}
	return budget.WithContext(context.WithValue(ctx, workerPoolKey{}, true), b), nil
}

func checkWorkerLimits(ctx context.Context, t *testing.T) {
	t.Helper()
	if ctx.Value(submitterKey{}) != nil {
		t.Error("worker retained the submitter context")
	}
	if ctx.Value(workerPoolKey{}) != true {
		t.Error("worker lost shared connection pool")
	}
	if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) <= 5*time.Minute || time.Until(deadline) > 2*time.Hour {
		t.Error("worker lost independent service deadline")
	}
	b := budget.FromContext(ctx)
	if b == nil || b.ResultRemaining() != 32<<20 || b.ChargeResult(1) != nil {
		t.Error("missing or reused worker output budget")
	}
	if operator.LimitParallel(ctx, 64, 64) != maxParallel {
		t.Error("worker missing parallel ceiling")
	}
}

func testCollectionService(t *testing.T, ops []operator.Operation) (*Managed, Identity) {
	t.Helper()
	return collectionServiceFor(t, "wireless", ops)
}

func collectionServiceFor(t *testing.T, module string, ops []operator.Operation) (*Managed, Identity) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(path, []byte("environment: lab\nactors: {alice: [{role: admin, modules: ["+module+"], permissions: [collect, collect_bulk]}]}\n"), 0600); err != nil {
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
	m, err := NewManaged(module, "test", filepath.Join(dir, "inventory.yml"), path, ops, map[string]bool{"collect": true, "collect_bulk": true}, store, slog.New(slog.DiscardHandler), NewLimitsWithWorkers(testWorkerBudget))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.CloseCollections)
	return m, Identity{Token: token, Policy: policy, RequestID: "bulk-test"}
}

func saveJobBatch(ctx context.Context, path, id string, targets []device.Device, partial bool) error {
	db, err := environment.OpenWriter(ctx, path, "lab")
	if err != nil {
		return err
	}
	at := time.Now().UTC()
	batch := environment.Collection{ID: id, Module: "wireless", Started: at, Finished: at}
	for i, d := range targets {
		o := capture.Output{Command: "show cpu", Raw: "ok", RecordedAt: at}
		status := evidence.StatusComplete
		if i == 0 && partial {
			status = evidence.StatusPartial
		}
		r := cache.Receipt{Device: d, Source: cache.SourceCollected, Stored: true, Dimensions: []cache.DimensionReceipt{{
			Dimension: "cpu", Status: status, ObservedAt: at, Source: cache.SourceCollected,
			Commands: []cache.CommandReceipt{{Command: o.Command, Source: cache.SourceCollected, Digest: o.Digest(), ObservedAt: at}},
		}}}
		batch.Devices = append(batch.Devices, environment.Member{Device: d, Capture: capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{o}}, Receipt: r})
	}
	return errors.Join(db.Save(ctx, batch), db.Close())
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
	var path string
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
		checkWorkerLimits(ctx, t)
		if err := collection.ValidateTargets(ctx, targets); err != nil {
			return nil, err
		}
		n := calls.Add(1)
		if block.Load() {
			close(started)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		batch := fmt.Sprintf("group-%d", n)
		if err := saveJobBatch(ctx, path, batch, targets, false); err != nil {
			t.Errorf("save batch: %v", err)
			return nil, err
		}
		evidence.Published(ctx, "wireless", "collection_id", batch)
		if crash.Load() {
			runtime.Goexit()
		}
		return obj{"schema": "wireless.collect.v1", "status": "ok", "result": nil, "evidence": []any{}, "issues": []any{}, "next_actions": []any{}}, nil
	}
	m, id := testCollectionService(t, []operator.Operation{preview, collect})
	path = filepath.Join(filepath.Dir(m.inventory), "lab.sqlite")
	if err := m.BindCollectionStore(filepath.Dir(path)); err != nil {
		t.Fatal(err)
	}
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
	if _, err := NewManaged("wireless", "test", m.inventory, m.policyPath, []operator.Operation{preview, collect},
		m.ceiling, m.store, m.logger, NewLimits()); err == nil {
		t.Fatal("bulk work enabled without service session limits")
	}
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
	// Closing the HTTP stream after submission must not stop service-owned work.
	request, disconnect := context.WithTimeout(context.WithValue(ctx, submitterKey{}, true), time.Minute)
	_, submitErr := m.registry.Call(request, "wireless.collection.submit", submit, operator.Grants{"collect": true})
	disconnect()
	if submitErr != nil {
		t.Fatal(submitErr)
	}
	call("submit", submit)
	m.bulk.wg.Wait()
	ticket := call("status", obj{"job_id": plan.ID})
	if ticket.State != "completed" || ticket.Completed != len(devices) || calls.Load() != 2 || len(ticket.Collections) != 2 {
		t.Fatalf("ticket %+v, calls %d", ticket, calls.Load())
	}
	// A busy target rejects the entire group before provider dispatch. Even
	// after capacity returns, replay of that submit only reads its receipt.
	contended := call("plan", obj{"all": true})
	resume, err := m.limits.acquire(ctx, deviceKeys(devices[:1]), true, 1)
	if err != nil {
		t.Fatal(err)
	}
	retry := obj{"job_id": contended.ID, "digest": string(contended.Digest)}
	call("submit", retry)
	m.bulk.wg.Wait()
	resume()
	for _, action := range []string{"status", "submit"} {
		args := retry
		if action == "status" {
			args = obj{"job_id": contended.ID}
		}
		rejected := call(action, args)
		if rejected.State != "interrupted" || rejected.Unconfirmed != 0 || rejected.Unstarted != len(devices) || rejected.Committed != 0 || calls.Load() != 2 {
			t.Fatalf("premature dispatch on %s: %+v, calls %d", action, rejected, calls.Load())
		}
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
	record.Dispatched = 1
	record.Ticket.Unconfirmed = groupSize
	record.Ticket.Unstarted = 1
	if err := m.bulk.save(ctx, record); err != nil {
		t.Fatal(err)
	}
	// Simulate a hard crash after SQLite commits, before the receipt advances.
	job, _ := environment.WithJobHolds(ctx, plan.ID)
	if err := saveJobBatch(job, path, "orphan", m.bulk.pending[plan.ID].devices[:groupSize], true); err != nil {
		t.Fatal(err)
	}
	delete(m.bulk.pending, plan.ID)
	if err := os.WriteFile(m.inventory, []byte("devices: []\n"), 0600); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(m.bulk.dir, plan.ID+".json")
	before, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"status", "submit"} {
		args := obj{"job_id": plan.ID}
		if action == "submit" {
			args["digest"] = string(plan.Digest)
		}
		got := call(action, args)
		if got.State != "interrupted" || calls.Load() != 2 {
			t.Fatal("orphaned worker was restarted", got)
		}
		if got.Completed != groupSize-1 || got.Committed != groupSize || got.Failed != 1 || got.Unstarted != 1 || got.Unconfirmed != 0 || len(got.Collections) != 1 || got.Collections[0] != "orphan" {
			t.Errorf("lost or overstated committed progress: %+v", got)
		}
		raw, err := json.Marshal(got)
		if err != nil || bytes.Contains(raw, []byte(record.Groups[0][0])) || bytes.Contains(raw, []byte("192.0.2.")) {
			t.Fatal("private group escaped")
		}
	}
	after, err := os.ReadFile(file)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("status modified receipt", err)
	}
	// A second held batch in the same dispatch window makes the commit
	// ambiguous. Do not choose a batch based on lexical ID order.
	if err := saveJobBatch(job, path, "ambiguous", devices[:1], false); err != nil {
		t.Fatal(err)
	}
	gotAmbiguous := call("status", obj{"job_id": plan.ID})
	if gotAmbiguous.Unconfirmed != groupSize || gotAmbiguous.Completed != 0 || len(gotAmbiguous.Collections) != 0 || calls.Load() != 2 {
		t.Fatal("ambiguous hold", gotAmbiguous)
	}
	if err := os.WriteFile(m.inventory, []byte(inventory.String()), 0600); err != nil {
		t.Fatal(err)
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
	if got := call("status", obj{"job_id": plan.ID}); got.State != "cancelled" || got.Unconfirmed != groupSize || got.Unstarted != 1 || calls.Load() != 3 {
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

func TestInterruptedCollectionMismatch(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	q := &collectionQueue{database: filepath.Join(t.TempDir(), "lab.sqlite")}
	d := device.Device{ID: "leaf", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "h3c_wireless"}
	record := collectionRecord{
		Ticket:   collectionTicket{Targets: 1, Unconfirmed: 1, ID: "job", State: "interrupted", GroupSize: groupSize, Dimensions: []string{"cpu"}},
		Snapshot: evidence.DigestString("test"), Groups: [][]string{{targetKey(d)}}, Module: "wireless", Environment: "lab", Dispatched: 1,
	}
	record.Ticket.Digest = record.planDigest()
	verify := func() {
		t.Helper()
		got, err := q.recoverTicket(ctx, record)
		if err != nil || got.Completed != 0 || got.Unconfirmed != 1 || len(got.Collections) != 0 {
			t.Fatal(got, err)
		}
	}
	verify()
	if _, err := os.Stat(q.database); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("status initialized an environment")
	}
	foreign, _ := environment.WithJobHolds(ctx, "foreign")
	if err := saveJobBatch(foreign, q.database, "unrelated", []device.Device{d}, false); err != nil {
		t.Fatal(err)
	}
	verify()
	d.ID = "reassigned"
	owned, _ := environment.WithJobHolds(ctx, "job")
	if err := saveJobBatch(owned, q.database, "wrong", []device.Device{d}, false); err != nil {
		t.Fatal(err)
	}
	verify()
	record.Groups[0][0] = targetKey(d)
	if _, err := q.recoverTicket(ctx, record); !errors.Is(err, operator.ErrResult) {
		t.Fatal("untrusted frozen group", err)
	}
	old := collectionRecord{Ticket: collectionTicket{State: "completed", Targets: 1, Completed: 1, Collections: []string{"legacy"}}}
	got, err := q.recoverTicket(ctx, old)
	if err != nil || got.Completed != 0 || got.Committed != 1 || got.Unconfirmed != 1 || got.Collections[0] != "legacy" {
		t.Fatal("legacy progress", got, err)
	}
}

func TestDispatchRequiresDurableReservation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	blocked := filepath.Join(dir, "not-a-directory")
	if err := os.WriteFile(blocked, nil, 0600); err != nil {
		t.Fatal(err)
	}
	q := &collectionQueue{dir: blocked}
	r := collectionRecord{Ticket: collectionTicket{ID: "receipt", Unstarted: groupSize + 1}}
	if err := q.dispatch(t.Context(), &r, groupSize); err == nil {
		t.Fatal("accepted failed dispatch persistence")
	}
	q.dir = dir
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := q.dispatch(ctx, &r, groupSize); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if r.Dispatched != 0 || r.Ticket.Unstarted != groupSize+1 || r.Ticket.Unconfirmed != 0 {
		t.Fatalf("advanced counters without dispatch: %+v", r)
	}
}

func TestGroupCompletionRequiresEveryCommand(t *testing.T) {
	t.Parallel()
	dim := cache.DimensionReceipt{
		Dimension: "cpu", Source: cache.SourceCollected, Status: evidence.StatusComplete,
		Commands: []cache.CommandReceipt{{Source: cache.SourceCollected}, {Source: cache.SourceFallback}},
	}
	receipt := cache.Receipt{Dimensions: []cache.DimensionReceipt{dim}}
	if completedMember(receipt, []string{"cpu"}) {
		t.Fatal("mixture of fallback and fresh commands counted as completion")
	}
	receipt.Dimensions[0].Commands[1].Source = cache.SourceCollected
	if !completedMember(receipt, []string{"cpu"}) {
		t.Fatal("fresh group not completed")
	}
}
