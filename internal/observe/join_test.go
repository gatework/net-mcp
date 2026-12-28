package observe

import (
	"slices"
	"testing"
	"time"

	"github.com/gatework/net-mcp/internal/netdisco"
	"github.com/gatework/netops/v2/operator"
)

func TestLinkComparisonUsesOnlyComparableStatus(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 25, 11, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name, status, assessment, issue string
		delta                           time.Duration
	}{
		{"equal", "1", "observed_up", "", 0},
		{"newer-inclusive", "2", "conflicting_states", "", defaultJoinSkew},
		{"older-inclusive", "1", "observed_up", "", -defaultJoinSkew},
		{"newer", "1", "insufficient_evidence", "source_time_skew", defaultJoinSkew + time.Nanosecond},
		{"older", "2", "insufficient_evidence", "source_time_skew", -defaultJoinSkew - time.Nanosecond},
		{"old-discovery", "1", "insufficient_evidence", "source_time_skew", 58*time.Minute + 50*time.Second},
		{"unknown", "1", "insufficient_evidence", "source_time_unknown", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			stamp := at.Format(time.RFC3339Nano)
			clock := new(at.Add(tc.delta))
			if tc.name == "unknown" {
				clock = nil
			}
			s := Snapshot{
				Netdisco: &netdisco.PortState{LastDiscover: &stamp, IfIndex: new(int64(8)), Oper: new("up")},
				Zabbix: &monitoring{Host: host{Collecting: true}, Samples: []sample{
					{Role: "inbound_bps", Status: "current", Value: new("3"), ObservedAt: new(at.Add(-time.Hour))},
					{Role: "oper_status", Status: "current", Value: &tc.status, ObservedAt: clock},
				}},
			}
			s.assess("assurance", defaultJoinSkew)
			if s.Assessment != tc.assessment || tc.issue != "" && !slices.Contains(s.Issues, tc.issue) || tc.issue == "" && len(s.Issues) != 0 {
				t.Fatalf("assessment=%q issues=%v", s.Assessment, s.Issues)
			}
		})
	}
}

func TestJoinWindowAndHistoricalRead(t *testing.T) {
	l, r, c := setup(t)
	if r.maxJoinSkew != defaultJoinSkew {
		t.Fatal("unexpected default window", r.maxJoinSkew)
	}
	args := object{"device": "sw1", "port": "Ethernet1/1"}
	ops := func(r *Runtime) *operator.Registry {
		t.Helper()
		reg, err := operator.NewRegistry(r.Operations("assurance"))
		if err != nil {
			t.Fatal(err)
		}
		return reg
	}
	reg := ops(r)
	original := invoke(t, reg, "assurance.refresh", "partial", args)["result"].(Snapshot)
	if original.Assessment != "observed_up" {
		t.Fatal(original)
	}
	for _, value := range []string{"0s", "-1m", "1h1s", "not-a-duration"} {
		put(t, c.Bindings, testBindings+"max_join_skew: "+value+"\n")
		if runtime, err := Personal(t.Context(), c); err == nil {
			runtime.Close()
			t.Fatalf("accepted invalid max_join_skew %s", value)
		}
	}
	put(t, c.Bindings, testBindings+"max_join_skew: 10s\n")
	strict, err := Personal(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	defer strict.Close()
	narrow := ops(strict)
	check := func(got Snapshot) {
		t.Helper()
		if got.Assessment != "insufficient_evidence" || !slices.Contains(got.Issues, "source_time_skew") ||
			got.Netdisco == nil || got.Netdisco.DiscoveredAt().IsZero() || got.Zabbix == nil || len(got.Zabbix.Samples) == 0 || got.Zabbix.Samples[0].ObservedAt == nil {
			t.Fatalf("incomplete or overconfident response %+v", got)
		}
	}
	check(invoke(t, narrow, "assurance.port.observe", "partial", args)["result"].(Snapshot))
	l.mode.Store("down")
	latest := invoke(t, narrow, "assurance.refresh", "partial", args)["result"].(Snapshot)
	check(latest)
	l.mode.Store("offline")
	before := l.calls.Load()
	// Existing snapshots can only be downgraded, not upgraded. The
	// original judgment remains intact when read under its initial policy.
	check(invoke(t, narrow, "assurance.model", "partial", object{"collection_id": original.Collection})["result"].(Snapshot))
	check(invoke(t, reg, "assurance.model", "partial", object{"collection_id": latest.Collection})["result"].(Snapshot))
	diff := invoke(t, narrow, "assurance.compare", "partial", object{"collection_id": original.Collection, "other_id": latest.Collection})["result"].(comparison)
	if diff.AssessmentChanged || diff.Previous != "insufficient_evidence" {
		t.Fatal(diff)
	}
	replayed := invoke(t, reg, "assurance.model", "partial", object{"collection_id": original.Collection})["result"].(Snapshot)
	if replayed.Assessment != original.Assessment || l.calls.Load() != before {
		t.Fatalf("history modified or fetched again: %+v", replayed)
	}
}
