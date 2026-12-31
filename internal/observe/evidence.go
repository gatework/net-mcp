package observe

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/operator"
	env "github.com/gatework/netops/v2/store/environment"
)

var errStorage = errors.New("observe: cannot access collection")

type saved struct {
	Version  int      `json:"version"`
	Identity string   `json:"identity"`
	Snapshot Snapshot `json:"snapshot"`
}
type batchPage struct {
	Results   []env.BatchSummary `json:"results"`
	Truncated bool               `json:"truncated"`
}
type comparison struct {
	Before            string `json:"before"`
	After             string `json:"after"`
	Previous          string `json:"previous"`
	Current           string `json:"current"`
	AssessmentChanged bool   `json:"assessment_changed"`
	ProblemsBefore    *int   `json:"problems_before"`
	ProblemsAfter     *int   `json:"problems_after"`
}

// Source and binding changes invalidate replay. Token rotation alone is
// independent of identity. Device grants are evaluated again separately.
func (r *Runtime) identity(b binding) string {
	data, err := json.Marshal(b)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256(append(data, r.source...)))
}

func (r *Runtime) save(ctx context.Context, module string, t target, s *Snapshot) error {
	batch := env.NewCollection(module, s.QueriedAt)
	s.Collection = batch.ID
	projection, err := json.Marshal(saved{Version: 1, Identity: r.identity(t.binding), Snapshot: *s})
	if err != nil || len(projection) > 512<<10 {
		return operator.ErrResult
	}
	batch.Devices = []env.Member{{Device: t.device, Receipt: cache.Receipt{Device: t.device, Source: cache.SourceCollected, Stored: true}, Projection: projection}}
	batch.Finished = time.Now().UTC()
	if err := env.Publish(ctx, r.root, r.environment, batch); err != nil {
		return fmt.Errorf("%w: %w", errStorage, err)
	}
	return nil
}

func (r *Runtime) replay(ctx context.Context, path, module, id string, rows []target) (Snapshot, error) {
	ref := env.CollectionRef{Environment: r.environment, Module: module, ID: id}
	keys, err := env.HandoffKeys(ctx, path, ref)
	if errors.Is(err, env.ErrReplayUnavailable) || errors.Is(err, fs.ErrNotExist) {
		return Snapshot{}, operator.ErrDenied
	}
	if err != nil {
		return Snapshot{}, fmt.Errorf("%w: %w", errStorage, err)
	}
	if len(keys) != 1 {
		return Snapshot{}, operator.ErrResult
	}
	m, err := env.LoadHandoff(ctx, path, ref, keys[0])
	if err != nil {
		return Snapshot{}, operator.ErrResult
	}
	var record saved
	if json.Unmarshal(m.Projection, &record) != nil || record.Version != 1 || record.Identity == "" || record.Snapshot.Collection != id {
		return Snapshot{}, operator.ErrResult
	}
	s := record.Snapshot
	if m.Device.ID != s.Device || !r.allowed(ctx, module, m.Device) {
		return Snapshot{}, operator.ErrDenied
	}
	for _, t := range rows {
		if t.DeviceID == s.Device && t.Port == s.Port && t.device.Mgmt == m.Device.Mgmt && t.device.Platform == m.Device.Platform && record.Identity == r.identity(t.binding) {
			// A legacy positive or conflicting verdict may predate the join
			// window. Recheck its original timestamps without polling, applying
			// today's wall clock, or upgrading an inconclusive assessment.
			if module == "assurance" && s.Assessment != "insufficient_evidence" {
				s.assess(module, r.maxJoinSkew)
			}
			return s, nil
		}
	}
	return Snapshot{}, operator.ErrDenied
}

func (r *Runtime) history(ctx context.Context, module string, q request, rows []target) (response, error) {
	path, err := env.Path(r.root, r.environment)
	if err != nil {
		return response{}, operator.ErrResult
	}
	if q.Collection == "" {
		return r.batches(ctx, path, module, q.Before, rows)
	}
	a, err := r.replay(ctx, path, module, q.Collection, rows)
	if err != nil {
		return response{}, err
	}
	if q.Other == "" {
		return a.response(), nil
	}
	b, err := r.replay(ctx, path, module, q.Other, rows)
	if err != nil {
		return response{}, err
	}
	if a.Device != b.Device || a.Port != b.Port || a.Collection == b.Collection {
		return response{}, operator.ErrArguments
	}
	return compareSnapshots(a, b), nil
}

// Compare the two requested batches in the caller's order. An apparent
// recovery is not meaningful when the second observation predates the first.
func compareSnapshots(a, b Snapshot) response {
	diff := comparison{
		Before: a.Collection, After: b.Collection, Previous: a.Assessment, Current: b.Assessment,
		AssessmentChanged: a.Assessment != b.Assessment,
		ProblemsBefore:    a.problemCount(), ProblemsAfter: b.problemCount(),
	}
	codes := slices.Concat(a.Issues, b.Issues, recoveryGaps(a, b))
	if a.QueriedAt.IsZero() || b.QueriedAt.IsZero() || !a.QueriedAt.Before(b.QueriedAt) {
		codes = append(codes, "comparison_out_of_order")
	}
	// Issues are codes without source metadata here. Keep both source
	// snapshots available through the exact read-only model actions.
	slices.Sort(codes)
	if len(codes) > 0 {
		return answer(diff, slices.Compact(codes)...)
	}
	after := b.response()
	if a.response().status == "needs_review" || after.status == "needs_review" {
		after.status = "needs_review"
	}
	after.value = diff
	return after
}

// A zero count is evidence only when the bound triggers were covered.
// Missing rate samples, for example, do not invalidate problem coverage.
func (s *Snapshot) problemCount() *int {
	if s.Zabbix == nil || !s.Zabbix.Host.Collecting || s.Zabbix.Triggers == 0 {
		return nil
	}
	for _, issue := range s.Issues {
		switch issue {
		case "incomplete_alert_scope", "triggers_truncated", "problems_truncated", "trigger_outside_selection", "trigger_inactive", "no_trigger_coverage":
			return nil
		}
	}
	return new(len(s.Zabbix.Problems))
}

// continuations are generated from confirmed results, never from unvalidated
// input. They only read already saved evidence; they never initiate a refresh.
func (out response) continuations(module, name string) []object {
	next := []object{}
	model := func(id string) {
		if id != "" {
			next = append(next, object{"operation": module + ".model", "arguments": object{"collection_id": id}})
		}
	}
	switch v := out.value.(type) {
	case Snapshot:
		if name == "refresh" {
			model(v.Collection)
		}
	case comparison:
		model(v.Before)
		model(v.After)
	case batchPage:
		if n := len(v.Results); v.Truncated && n > 0 {
			next = append(next, object{"operation": module + ".collections", "arguments": object{"before": v.Results[n-1].ID}})
		}
	}
	return next
}

func (r *Runtime) batches(ctx context.Context, path, module, before string, rows []target) (response, error) {
	page := batchPage{Results: []env.BatchSummary{}}
	if before != "" {
		if _, err := r.replay(ctx, path, module, before, rows); err != nil {
			return response{}, err
		}
	} else if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return answer(page), nil
	}
	ref := env.CollectionRef{Environment: r.environment, Module: module, ID: before}
	for {
		list, err := env.ListBatches(ctx, path, ref, 50)
		if err != nil {
			return response{}, operator.ErrResult
		}
		for _, summary := range list {
			ref.ID = summary.ID
			if _, err := r.replay(ctx, path, module, summary.ID, rows); err != nil {
				if errors.Is(err, operator.ErrDenied) {
					continue
				}
				return response{}, err
			}
			if len(page.Results) == 20 {
				page.Truncated = true
				return answer(page), nil
			}
			page.Results = append(page.Results, summary)
		}
		if len(list) < 50 {
			return answer(page), nil
		}
	}
}

// A later request can return the same cached values. A transition to up
// requires both sources to advance on the same bound interface.
func recoveryGaps(a, b Snapshot) []string {
	if b.Assessment != "observed_up" || a.Assessment == "observed_up" {
		return nil
	}
	if a.Netdisco == nil || b.Netdisco == nil || a.Netdisco.IfIndex == nil || b.Netdisco.IfIndex == nil ||
		*a.Netdisco.IfIndex != *b.Netdisco.IfIndex {
		return []string{"interface_unverified"}
	}
	var gaps []string
	if before, after := a.Netdisco.DiscoveredAt(), b.Netdisco.DiscoveredAt(); before.IsZero() || !after.After(before) {
		gaps = append(gaps, "discovery_time_not_advanced")
	}
	left, right := a.linkSample(), b.linkSample()
	if left == nil || right == nil || left.ItemID == "" || left.ItemID != right.ItemID {
		gaps = append(gaps, "monitoring_identity_unverified")
	} else if left.ObservedAt == nil || left.ObservedAt.IsZero() || right.ObservedAt == nil || !right.ObservedAt.After(*left.ObservedAt) {
		gaps = append(gaps, "monitoring_time_not_advanced")
	}
	return gaps
}

func (s *Snapshot) linkSample() *sample {
	if s.Zabbix == nil {
		return nil
	}
	var found *sample
	for n := range s.Zabbix.Samples {
		if s.Zabbix.Samples[n].Role == "oper_status" {
			if found != nil {
				return nil
			}
			found = &s.Zabbix.Samples[n]
		}
	}
	return found
}
