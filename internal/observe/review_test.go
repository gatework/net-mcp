package observe

import (
	"testing"
	"time"

	"github.com/gatework/net-mcp/internal/netdisco"
)

func TestReviewIndependentSourceClocks(t *testing.T) {
	t.Parallel()
	at := time.Unix(1800000000, 0).UTC()
	snapshot := func(state string, clock, discovery time.Time, index int64) Snapshot {
		stamp := discovery.Format(time.RFC3339Nano)
		return Snapshot{Device: "switch", Port: "port", Assessment: state, Netdisco: &netdisco.PortState{LastDiscover: &stamp, IfIndex: &index}, Zabbix: &monitoring{Samples: []sample{{Role: "oper_status", ItemID: "100", ObservedAt: &clock}}}}
	}
	a := snapshot("observed_down", at, at, 1)
	a.QueriedAt = at.Add(time.Minute)
	later := at.Add(time.Minute)
	for _, tc := range []struct {
		name             string
		clock, discovery time.Time
		index            int64
		partial          bool
	}{
		{"reused monitoring", at, later, 1, true},
		{"reused discovery", later, at, 1, true},
		{"another interface", later, later, 2, true},
		{"both advanced", later, later, 1, false},
	} {
		b := snapshot("observed_up", tc.clock, tc.discovery, tc.index)
		b.QueriedAt = later.Add(time.Minute)
		if got := compareSnapshots(a, b); (got.status == "partial") != tc.partial {
			t.Errorf("%s status %s", tc.name, got.status)
		}
	}
}
