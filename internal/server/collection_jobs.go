package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"time"

	fabric "github.com/gatework/fabric/operator"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/disk"
	"github.com/gatework/netops/v2/store/environment"
)

const (
	groupSize       = 50
	maxBulkTargets  = 1024
	previewLifetime = 10 * time.Minute
)

type collectionTicket struct {
	ID          string          `json:"job_id"`
	State       string          `json:"state"`
	Digest      evidence.Digest `json:"digest"`
	Expires     time.Time       `json:"expires_at"`
	Dimensions  []string        `json:"dimensions"`
	Targets     int             `json:"targets"`
	GroupSize   int             `json:"group_size"`
	Completed   int             `json:"completed_targets"`
	Committed   int             `json:"committed_targets"`
	Failed      int             `json:"failed_targets"`
	Unconfirmed int             `json:"unconfirmed_targets"`
	Unstarted   int             `json:"unstarted_targets"`
	Collections []string        `json:"collection_ids"`
}

type collectionRecord struct {
	Ticket      collectionTicket `json:"ticket"`
	Retry       retryBinding     `json:"retry,omitzero"`
	Actor       string           `json:"actor"`
	Token       string           `json:"token_id"`
	Environment string           `json:"environment"`
	Module      string           `json:"module"`
	Groups      [][]string       `json:"groups,omitempty"`
	Snapshot    evidence.Digest  `json:"snapshot,omitempty"`
	Dispatched  int              `json:"dispatched,omitempty"`
}

type pendingCollection struct {
	record  collectionRecord
	input   map[string]any
	args    map[string]any
	devices []device.Device
}

// One worker per module, and shared admission with interactive requests.
// Previews are ephemeral. Only an explicit submit creates a durable receipt.
type collectionQueue struct {
	m          *Managed
	native     *operator.Registry
	dir        string
	database   string
	mu         sync.Mutex
	wg         sync.WaitGroup
	pending    map[string]pendingCollection
	active     string
	cancel     context.CancelFunc
	cancelling bool
	closed     bool
}

func (m *Managed) collectionOperations(ops []operator.Operation) ([]operator.Operation, error) {
	if !observationModule(m.module) || !m.ceiling["collect_bulk"] || !m.ceiling["collect"] || m.store == nil {
		return nil, nil
	}
	var pair []operator.Operation
	for _, op := range ops {
		if op.ID == m.module+".collect" && op.Effect == "collect" || op.ID == m.module+".collect.preview" && op.Effect == "read" {
			pair = append(pair, op)
		}
	}
	if len(pair) != 2 {
		return nil, nil
	}
	if m.limits == nil || m.limits.bindWorker == nil {
		return nil, errors.New("managed collection requires shared session limits")
	}
	native, err := operator.NewRegistry(pair)
	if err != nil {
		return nil, err
	}
	q := &collectionQueue{m: m, native: native, dir: filepath.Join(m.store.CollectionJobs(), m.module), pending: map[string]pendingCollection{}}
	m.bulk = q
	return q.operations(), nil
}
func (q *collectionQueue) operations() []operator.Operation {
	m := q.m
	preview, _ := q.native.Lookup(m.module + ".collect.preview")
	props, _ := preview.InputSchema["properties"].(map[string]any)
	type obj = map[string]any
	var result []operator.Operation
	for _, a := range []struct{ action, effect, desc string }{
		{"plan", "read", "只读预览全量或多设备采集，10 分钟内可提交"},
		{"submit", "collect", "按预览 ID 和摘要分组采集，仅写本地证据"},
		{"status", "read", "查看本人的采集进度及已提交批次"},
		{"cancel", "cancel", "停止本人的采集，保留已提交证据"},
	} {
		fields := obj{"job_id": obj{"type": "string", "pattern": "^[0-9a-f]{32}$"}}
		schema := obj{"type": "object", "properties": fields, "required": []string{"job_id"}, "additionalProperties": false}
		switch a.action {
		case "plan":
			delete(fields, "job_id")
			delete(schema, "required")
			fields["all"] = obj{"type": "boolean", "const": true}
			for _, name := range []string{"dimension", "select", "exclude"} {
				if x := props[name]; x != nil {
					fields[name] = x
				}
			}
			schema["oneOf"] = []any{obj{"required": []string{"all"}}, obj{"required": []string{"select"}}}
		case "submit":
			fields["digest"] = obj{"type": "string", "minLength": 1, "maxLength": 128}
			schema["required"] = []string{"job_id", "digest"}
		}
		id := m.module + ".collection." + a.action
		output := operator.ResultSchemaFor[collectionTicket]()
		if m.module == "fabric" {
			output = operator.ResultSchemaFor[collectionResponse]()
			if a.action == "plan" {
				fabricPlanSchema(schema, fields)
				a.desc = "预览全量、多设备采集或原批次失败设备的一次补采。补采仅传 retry_collection_id，不能追加范围或维度。10 分钟内可提交。"
			}
		}
		op := operator.Operation{ID: id, Effect: a.effect, Description: a.desc, InputSchema: schema, OutputSchema: output}.WithResultVersions(2)
		op.Invoke = func(ctx context.Context, args obj) (obj, error) {
			return q.invokeCollection(ctx, id, a.action, args)
		}
		result = append(result, operator.DeclareAccess([]operator.Operation{op}, []operator.AccessGroup{{Effect: a.effect, Scope: "environment", Permission: "collect+collect_bulk", Names: "collection." + a.action}})[0])
	}
	return result
}

func (q *collectionQueue) invokeCollection(ctx context.Context, id, action string, args map[string]any) (map[string]any, error) {
	type obj = map[string]any
	who, ok := caller(ctx)
	if !ok || !q.allowed(ctx, who) {
		return nil, operator.ErrDenied
	}
	var t collectionResponse
	var err error
	if action == "plan" {
		t, err = q.plan(ctx, who, args)
	} else {
		t, err = q.control(ctx, who, action, args)
	}
	if err != nil {
		return nil, err
	}
	status := "ok"
	var issues = []obj{}
	switch t.State {
	case "failed", "interrupted", "partial", "cancelled":
		status = "partial"
		issues = append(issues, obj{"code": "collection_" + t.State})
	}
	if t.Unconfirmed > 0 && t.State != "running" && t.State != "cancelling" {
		status = "partial"
		issues = append(issues, obj{"code": "collection_unconfirmed"})
	}
	var ticket any = t.collectionTicket
	if q.m.module == "fabric" {
		ticket = t
	}
	return obj{"schema": id + ".v2", "status": status, "result": ticket, "evidence": t.Collections, "issues": issues, "next_actions": []obj{}}, nil
}

func (q *collectionQueue) allowed(ctx context.Context, id Identity) bool {
	policy := q.m.collectionPolicy(ctx, id)
	return policy != nil && policy.Permits(id.Token, q.m.module, "collect", nil) && policy.Permits(id.Token, q.m.module, "collect_bulk", nil)
}

func (q *collectionQueue) arguments(action string, in map[string]any) map[string]any {
	op, _ := q.native.Lookup(q.m.module + "." + action)
	props, _ := op.InputSchema["properties"].(map[string]any)
	args := maps.Clone(in)
	delete(args, "all")
	for k, v := range map[string]any{"parallel": maxParallel, "native-only": true, "max-age": "0s"} {
		if props[k] != nil {
			args[k] = v
		}
	}
	return args
}

func (q *collectionQueue) preview(ctx context.Context, in map[string]any) ([]device.Device, []string, error) {
	doc, err := q.native.Call(operator.WithParallelLimit(ctx, maxParallel), q.m.module+".collect.preview", q.arguments("collect.preview", in), nil)
	if err != nil {
		return nil, nil, err
	}
	preview, err := collection.DecodePreview(doc)
	targets, dims := preview.Targets, preview.Dimensions
	if err != nil || len(targets) > maxBulkTargets {
		return nil, nil, operator.ErrArguments
	}
	if err := q.bindPreview(ctx, targets); err != nil {
		return nil, nil, err
	}
	return targets, dims, nil
}

// A provider may redact names, labels and sites in a public preview. Resolve
// each exact identity in the private inventory before hashing the plan. This
// also pins the metadata used by the provider guard without exposing it.
func (q *collectionQueue) bindPreview(ctx context.Context, targets []device.Device) error {
	inv, err := q.m.inventoryCache.Read(ctx, q.m.inventory)
	if err != nil {
		return operator.ErrDenied
	}
	seen := map[string]bool{}
	for i, d := range targets {
		if d.Validate() != nil || seen[d.Mgmt.String()] {
			return operator.ErrArguments
		}
		seen[d.Mgmt.String()] = true
		full, ok := inv.ByAddr(d.Mgmt)
		if !ok || targetKey(full) != targetKey(d) {
			return operator.ErrDenied
		}
		// Wireless masks descriptive inventory fields. The other providers
		// already return the execution identity, including Baseline's derived
		// role and site labels. Never discard those derived attributes.
		if q.m.module == "wireless" {
			if len(full.Labels) == 0 {
				full.Labels = nil
			}
			targets[i] = full
		}
	}
	slices.SortFunc(targets, device.Compare)
	return nil
}

func (q *collectionQueue) plan(ctx context.Context, who Identity, in map[string]any) (collectionResponse, error) {
	preview, err := q.prepare(ctx, who, in)
	if err != nil {
		return collectionResponse{}, err
	}
	targets, dims := preview.devices, preview.dimensions
	var nonce [16]byte
	rand.Read(nonce[:])
	t := collectionTicket{ID: hex.EncodeToString(nonce[:]), State: "preview", Targets: len(targets), Unstarted: len(targets), GroupSize: groupSize, Dimensions: dims, Expires: time.Now().UTC().Add(previewLifetime), Collections: []string{}}
	rec := collectionRecord{Ticket: t, Retry: preview.retry, Actor: who.Token.Actor, Token: who.Token.ID, Environment: who.Token.Environment, Module: q.m.module}
	for group := range slices.Chunk(targets, groupSize) {
		keys := make([]string, len(group))
		for i, d := range group {
			keys[i] = targetKey(d)
		}
		rec.Groups = append(rec.Groups, keys)
	}
	body, err := json.Marshal([]any{in, targets})
	if err != nil {
		return collectionResponse{}, err
	}
	rec.Snapshot = evidence.DigestString(string(body))
	t.Digest = rec.planDigest()
	rec.Ticket = t
	q.mu.Lock()
	defer q.mu.Unlock()
	for id, p := range q.pending {
		if !time.Now().Before(p.record.Ticket.Expires) {
			delete(q.pending, id)
		}
	}
	if q.closed || len(q.pending) >= 32 {
		return collectionResponse{}, errRateLimited
	}
	q.pending[t.ID] = pendingCollection{record: rec, input: maps.Clone(in), args: maps.Clone(preview.args), devices: targets}
	return rec.response(), nil
}

func (q *collectionQueue) save(parent context.Context, rec collectionRecord) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), 5*time.Second)
	defer cancel()
	_, err = disk.WriteFile(ctx, filepath.Join(q.dir, rec.Ticket.ID+".json"), raw)
	return err
}

func (q *collectionQueue) owns(who Identity, r collectionRecord) bool {
	return r.Actor == who.Token.Actor && r.Token == who.Token.ID && r.Environment == who.Token.Environment && r.Module == q.m.module
}

func (q *collectionQueue) control(ctx context.Context, who Identity, action string, args map[string]any) (collectionResponse, error) {
	id, _ := args["job_id"].(string)
	digest, _ := args["digest"].(string)
	var zero collectionResponse
	if b, err := hex.DecodeString(id); err != nil || len(b) != 16 {
		return zero, operator.ErrArguments
	}
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return zero, operator.ErrDenied
	}
	raw, _, err := disk.ReadFile(ctx, filepath.Join(q.dir, id+".json"), 1<<20)
	if err == nil {
		var r collectionRecord
		if json.Unmarshal(raw, &r) != nil || r.Ticket.ID != id || !q.owns(who, r) || action == "submit" && string(r.Ticket.Digest) != digest {
			q.mu.Unlock()
			return zero, operator.ErrDenied
		}
		if r.Ticket.State == "running" {
			if q.active != id {
				r.Ticket.State = "interrupted"
			} else if q.cancelling || action == "cancel" {
				q.cancelling = true
				q.cancel()
				r.Ticket.State = "cancelling"
			}
		}
		q.mu.Unlock()
		ticket, err := q.recoverTicket(ctx, r)
		return collectionResponse{ticket, r.Retry}, err
	}
	defer q.mu.Unlock()
	if !errors.Is(err, fs.ErrNotExist) {
		return zero, err
	}
	p, ok := q.pending[id]
	if !ok || !q.owns(who, p.record) || !time.Now().Before(p.record.Ticket.Expires) {
		return zero, operator.ErrDenied
	}
	if action == "status" {
		return p.record.response(), nil
	}
	if action == "cancel" {
		delete(q.pending, id)
		p.record.Ticket.State = "cancelled"
		return p.record.response(), nil
	}
	if string(p.record.Ticket.Digest) != digest {
		return zero, operator.ErrDenied
	}
	if q.active != "" {
		return zero, errRateLimited
	}
	if err = disk.PrepareDir(q.dir); err != nil {
		return zero, err
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	p.record.Ticket.State = "running"
	if err = q.save(ctx, p.record); err != nil {
		return zero, err
	}
	delete(q.pending, id)
	q.start(who, p) //nolint:contextcheck // Service-owned worker must not retain HTTP request values.
	return p.record.response(), nil
}

// The service owns the worker and cancels it on shutdown. A request-scoped
// progress sink, byte budget or deadline must not outlive its HTTP stream.
func (q *collectionQueue) start(who Identity, p pendingCollection) {
	id := p.record.Ticket.ID
	run, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
	q.active, q.cancel = id, cancel
	q.wg.Add(1)
	go q.run(WithIdentity(run, who), who, p)
}

// finish is deferred by the worker so even an abrupt provider exit records
// a terminal status. Keep holds until a durable receipt confirms completion.
func (q *collectionQueue) finish(ctx context.Context, rec *collectionRecord, release func(context.Context) error) {
	t := &rec.Ticket
	aborted := recover() != nil || t.State == "running"
	q.mu.Lock()
	defer q.mu.Unlock()
	switch {
	case aborted, ctx.Err() != nil && q.closed, errors.Is(ctx.Err(), context.DeadlineExceeded):
		t.State = "interrupted"
	case ctx.Err() != nil:
		t.State = "cancelled"
	}
	q.cancel()
	q.active = ""
	q.cancelling = false
	if err := q.save(ctx, *rec); err != nil {
		q.m.logger.ErrorContext(ctx, "persist collection receipt", "job_id", t.ID)
		return
	}
	if t.State != "interrupted" && t.Unconfirmed == 0 {
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer stop()
		if err := release(cleanup); err != nil {
			q.m.logger.ErrorContext(cleanup, "release collection holds", "job_id", t.ID)
		}
	}
}

func (q *collectionQueue) run(ctx context.Context, who Identity, p pendingCollection) {
	defer q.wg.Done()
	rec := p.record
	t := &rec.Ticket
	ctx, release := environment.WithJobHolds(ctx, t.ID)
	defer q.finish(ctx, &rec, release)
	if !q.allowed(ctx, who) {
		t.State = "interrupted"
		return
	}
	fresh, err := q.prepare(ctx, who, p.input)
	if err != nil || !p.matches(fresh) {
		t.State = "failed"
		return
	}
	state := "completed"
	for group := range slices.Chunk(p.devices, groupSize) {
		batch, ok, collectErr := q.collect(ctx, who, fresh.args, group, &rec)
		if t.Unconfirmed == 0 { // The provider was never invoked.
			t.State = "interrupted"
			return
		}
		verify, stop := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		verified := q.confirmGroup(verify, &rec, batch)
		stop()
		if !verified || collectErr != nil {
			t.State = "interrupted"
			return
		}
		if !ok || t.Failed > 0 {
			state = "partial"
		}
		if err = q.save(ctx, rec); err != nil {
			t.State = "interrupted"
			return
		}
	}
	t.State = state
}

// Publish the dispatch boundary after admission and start audit, before the
// provider can dial. Only advance the worker's counters on a durable save:
// finish may retry the receipt write after a local failure.
func (q *collectionQueue) dispatch(ctx context.Context, rec *collectionRecord, n int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	next := *rec
	next.Dispatched++
	next.Ticket.Unstarted -= n
	next.Ticket.Unconfirmed += n
	if err := q.save(ctx, next); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	*rec = next
	return nil
}

func (q *collectionQueue) collect(ctx context.Context, who Identity, in map[string]any, group []device.Device, rec *collectionRecord) (string, bool, error) {
	release, err := q.m.limits.acquire(ctx, deviceKeys(group), true, 1)
	if err != nil {
		return "", false, err
	}
	defer release()
	if !q.allowed(ctx, who) {
		return "", false, operator.ErrDenied
	}
	args := q.arguments("collect", in)
	delete(args, "exclude")
	args["select"] = collectionSelectors(group)
	if rec.Retry.Source != "" {
		dims, _ := in["dimension"].([]string)
		if !q.permitsRetry(ctx, who, group, dims) {
			return "", false, operator.ErrDenied
		}
		ctx = q.guardRetry(ctx, who, dims)
		ctx = operator.WithParallelLimit(ctx, rec.Retry.Parallel)
		ctx = fabric.WithCollectionRetry(ctx, rec.Retry.Source, rec.Ticket.ID)
		if _, ok := args["parallel"]; ok {
			args["parallel"] = rec.Retry.Parallel
		}
	}
	// Never inherit the submitter's context or allocate a private pool.
	// The service's Local binder preserves the worker timeout and cancellation.
	ctx, err = q.m.limits.bindWorker(ctx)
	if err != nil {
		return "", false, err
	}
	ctx = operator.WithParallelLimit(ctx, maxParallel)
	ctx = q.guardBatch(ctx, who, group)
	ctx, committed := evidence.TrackCollection(ctx, q.m.module)
	name := q.m.module + ".collection.submit"
	start := time.Now()
	if err = q.m.record(ctx, who, name, "started", "", 0); err != nil {
		return "", false, err
	}
	ok, aborted := false, true
	var dispatchErr error
	if rec.Retry.Source != "" && rec.Dispatched == 0 {
		dispatchErr = fabric.ClaimCollectionRetry(ctx, q.database, rec.Environment, rec.Retry.Source, rec.Ticket.ID)
	}
	if dispatchErr == nil {
		dispatchErr = q.dispatch(ctx, rec, len(group))
	}
	if dispatchErr == nil {
		doc, callErr, returned := isolated(func() (map[string]any, error) {
			return q.native.Call(ctx, q.m.module+".collect", args, operator.Grants{"collect": true})
		})
		ok = callErr == nil && doc["status"] == "ok" && committed() != ""
		aborted = !returned || !ok && !q.allowed(ctx, who)
	}
	code := "partial"
	if aborted {
		code = "interrupted"
	} else if ok {
		code = "ok"
	}
	logCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := q.m.record(logCtx, who, name, "finished", code, time.Since(start)); err != nil {
		return committed(), false, err
	}
	if dispatchErr != nil {
		return "", false, dispatchErr
	}
	if aborted {
		return committed(), false, operator.ErrResult
	}
	return committed(), ok, nil
}

// Admission and provider initialization may span a policy reload.
func (q *collectionQueue) guardRetry(ctx context.Context, who Identity, dims []string) context.Context {
	return collection.WithTargetGuard(ctx, func(actual []device.Device) error {
		if !q.permitsRetry(ctx, who, actual, dims) {
			return operator.ErrDenied
		}
		return nil
	})
}

// Admission can block behind a live request. Recheck the service grant and
// previewed inventory at the provider boundary, before opening a connection.
func (q *collectionQueue) guardBatch(ctx context.Context, who Identity, group []device.Device) context.Context {
	guard := guardSelection(group, true)
	byKey := make(map[string]device.Device, len(group))
	for _, d := range group {
		byKey[targetKey(d)] = d
	}
	return collection.WithTargetGuard(ctx, func(actual []device.Device) error {
		if guard(actual) != nil || !q.allowed(ctx, who) {
			return operator.ErrDenied
		}
		for _, d := range actual {
			if len(d.Labels) == 0 {
				d.Labels = nil // Omitempty elides an empty map on the preview wire.
			}
			if !reflect.DeepEqual(d, byKey[targetKey(d)]) {
				return operator.ErrDenied
			}
		}
		return nil
	})
}

// CloseCollections stops and joins workers before releasing the service lease.
func (m *Managed) CloseCollections() {
	q := m.bulk
	if q == nil {
		return
	}
	q.mu.Lock()
	q.closed = true
	if q.cancel != nil {
		q.cancel()
	}
	q.mu.Unlock()
	q.wg.Wait()
}
