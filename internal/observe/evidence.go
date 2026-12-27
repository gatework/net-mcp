package observe

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/operator"
	env "github.com/gatework/netops/v2/store/environment"
)

var errStorage = errors.New("observe: cannot publish collection")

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
	if err != nil || len(keys) != 1 {
		return Snapshot{}, operator.ErrDenied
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
	diff := comparison{Before: a.Collection, After: b.Collection, Previous: a.Assessment, Current: b.Assessment, AssessmentChanged: a.Assessment != b.Assessment}
	if a.Zabbix != nil {
		diff.ProblemsBefore = new(len(a.Zabbix.Problems))
	}
	if b.Zabbix != nil {
		diff.ProblemsAfter = new(len(b.Zabbix.Problems))
	}
	return answer(diff, append(a.Issues, b.Issues...)...), nil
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
