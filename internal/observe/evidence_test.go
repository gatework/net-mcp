package observe

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/operator"
)

func TestComparePreservesEvidenceQuality(t *testing.T) {
	l, r, _ := setup(t)
	ctx := t.Context()
	inv, err := r.inventory.Read(ctx, r.path)
	if err != nil {
		t.Fatal(err)
	}
	row := r.visible(ctx, "assurance", inv)[0]
	reg, err := operator.NewRegistry(r.Operations("assurance"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Add(-time.Minute)
	save := func(at time.Time, issues ...string) string {
		t.Helper()
		s := Snapshot{Device: row.DeviceID, Port: row.Port, QueriedAt: at, Assessment: "insufficient_evidence",
			Zabbix: &monitoring{Host: host{Collecting: true}, Triggers: 1, Problems: []alert{}, Events: []alert{}, Samples: []sample{}},
			Issues: append([]string{}, issues...)}
		if slices.Contains(issues, "no_trigger_coverage") {
			s.Zabbix.Triggers = 0
		}
		if err := r.save(ctx, "assurance", row, &s); err != nil {
			t.Fatal(err)
		}
		return s.Collection
	}
	a := save(now)
	b := save(now.Add(time.Second))
	c := save(now.Add(2*time.Second), "no_trigger_coverage")
	d := save(now.Add(3*time.Second), "incomplete_alert_scope", "problems_truncated")
	for _, tc := range []struct {
		name, first, second, status, issue string
		count                              bool
	}{
		{"two inconclusive observations", a, b, "needs_review", "", true},
		{"missing triggers", b, c, "partial", "no_trigger_coverage", false},
		{"truncated problems", b, d, "partial", "problems_truncated", false},
		{"reverse chronology", b, a, "partial", "comparison_out_of_order", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := invoke(t, reg, "assurance.compare", tc.status, object{"collection_id": tc.first, "other_id": tc.second})
			diff := doc["result"].(comparison)
			if diff.ProblemsBefore == nil || *diff.ProblemsBefore != 0 || (diff.ProblemsAfter != nil) != tc.count {
				t.Errorf("unavailable count must be null, observed zero must be zero: %+v", diff)
			}
			if tc.issue != "" && !slices.ContainsFunc(doc["issues"].([]object), func(v object) bool { return v["code"] == tc.issue }) {
				t.Errorf("missing %s", tc.issue)
			}
			next := doc["next_actions"].([]object)
			if len(next) != 2 || next[0]["operation"] != "assurance.model" || next[0]["arguments"].(object)["collection_id"] != tc.first || next[1]["arguments"].(object)["collection_id"] != tc.second {
				t.Errorf("missing scoped evidence actions: %v", next)
			}
		})
	}
	if l.calls.Load() != 0 {
		t.Fatal("comparison used upstream services")
	}
}

func TestObservationHistoryContinuations(t *testing.T) {
	l, r, _ := setup(t)
	reg, err := operator.NewRegistry(r.Operations("assurance"))
	if err != nil {
		t.Fatal(err)
	}
	args := object{"device": "sw1", "port": "Ethernet1/1"}
	saved := invoke(t, reg, "assurance.refresh", "partial", args)
	snapshot := saved["result"].(Snapshot)
	actions := saved["next_actions"].([]object)
	if len(actions) != 1 || actions[0]["operation"] != "assurance.model" || actions[0]["arguments"].(object)["collection_id"] != snapshot.Collection {
		t.Errorf("no offline replay for published snapshot: %v", actions)
	}
	inv, err := r.inventory.Read(t.Context(), r.path)
	if err != nil {
		t.Fatal(err)
	}
	row := r.visible(t.Context(), "assurance", inv)[0]
	for range 20 {
		if err := r.save(t.Context(), "assurance", row, &snapshot); err != nil {
			t.Fatal(err)
		}
	}
	before := l.calls.Load()
	first := invoke(t, reg, "assurance.collections", "ok", nil)
	page := first["result"].(batchPage)
	next := first["next_actions"].([]object)
	if !page.Truncated || len(page.Results) != 20 || len(next) != 1 || next[0]["operation"] != "assurance.collections" {
		t.Fatalf("no continuation after %d visible rows: %v", len(page.Results), next)
	}
	resume := next[0]["arguments"].(object)
	if resume["before"] != page.Results[19].ID {
		t.Fatal("cursor does not point to last visible batch")
	}
	second := invoke(t, reg, "assurance.collections", "ok", resume)
	last := second["result"].(batchPage)
	if len(last.Results) != 1 || last.Truncated || len(second["next_actions"].([]object)) != 0 || l.calls.Load() != before {
		t.Fatal("continuation must finish with one row and no online side effect")
	}
}

func TestHistoryErrorClassification(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	r := Runtime{environment: "test"}
	path := filepath.Join(dir, "history.sqlite")
	if _, err := r.replay(t.Context(), path, "assurance", "unknown", nil); !errors.Is(err, operator.ErrDenied) {
		t.Fatal("absent history must not reveal membership")
	}
	if err := os.WriteFile(path, []byte("not a database"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.replay(t.Context(), path, "assurance", "unknown", nil); !errors.Is(err, errStorage) {
		t.Fatal("cannot silently skip failed storage reads as invisible history")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := r.replay(ctx, path, "assurance", "unknown", nil); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation must survive history reads")
	}
}

func TestComparisonStatus(t *testing.T) {
	t.Parallel()
	first := Snapshot{Assessment: "observed_up", QueriedAt: time.Unix(1, 0)}
	second := Snapshot{Assessment: "observed_down", QueriedAt: time.Unix(2, 0)}
	if got := compareSnapshots(first, second); got.status != "findings" {
		t.Fatalf("a newly observed outage must remain actionable, got %s", got.status)
	}
	second.Assessment = "observed_up"
	if got := compareSnapshots(first, second); got.status != "ok" {
		t.Fatalf("valid evidence should still compare, got %s", got.status)
	}
	second.QueriedAt = first.QueriedAt
	if got := compareSnapshots(first, second); got.status != "partial" {
		t.Fatalf("simultaneous evidence cannot prove a transition, got %s", got.status)
	}
}
