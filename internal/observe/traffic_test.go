package observe

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	z "github.com/gatework/go-zabbix"
	"github.com/gatework/netops/v2/operator"
)

func TestTrafficItemIdentity(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		role, key string
		index     int64
		ok        bool
	}{
		{"oper_status", "net.if.status[ifOperStatus.10101]", 10101, true},
		{"inbound_bps", "net.if.in[ifInOctets.10101]", 10101, true},
		{"inbound_bps", "net.if.in[ifHCInOctets.10101]", 10101, true},
		{"outbound_bps", "net.if.out[ifOutOctets.10101]", 10101, true},
		{"outbound_bps", "net.if.out[ifHCOutOctets.10101]", 10101, true},
		{"outbound_bps", "net.if.in[ifInOctets.10101]", 10101, false},
		{"inbound_bps", "net.if.in[ifOutOctets.10101]", 10101, false},
		{"inbound_bps", "net.if.in[ifInOctets.010101]", 10101, false},
		{"inbound_bps", "net.if.in[ifInOctets.10101]", 101, false},
		{"inbound_bps", "net.if.in[ifInOctets.10101,octets]", 10101, false},
		{"oper_status", "net.if.status[ifOperStatus.0]", 0, false},
		{"oper_status", "net.if.status[ifOperStatus.10101]extra", 10101, false},
		{"other", "net.if.in[ifInOctets.10101]", 10101, false},
	} {
		if matchesItem(tc.role, tc.key, tc.index) != tc.ok {
			t.Errorf("role=%q key=%q index=%d", tc.role, tc.key, tc.index)
		}
	}
}

func trafficFixture(t *testing.T, mode string) (*Runtime, binding, *atomic.Int32) {
	t.Helper()
	var b binding
	b.Zabbix.HostID = "9007199254740993"
	b.Zabbix.IfIndex = 10101
	b.Zabbix.Items = map[string]string{"inbound_bps": "10", "outbound_bps": "11", "oper_status": "12"}
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var rpc struct {
			ID     int64
			Method string
			Params struct {
				ItemIDs  []string
				TimeFrom int64 `json:"time_from"`
				TimeTill int64 `json:"time_till"`
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&rpc); err != nil {
			t.Error(err)
			return
		}
		var result any
		switch rpc.Method {
		case "host.get":
			if mode == "batch" {
				http.Error(w, "private", http.StatusServiceUnavailable)
				return
			}
			result = []z.Host{{HostID: z.HostID(b.Zabbix.HostID), Status: "0", MaintenanceStatus: "0"}}
		case "item.get":
			rows := make([]z.Item, 0, len(rpc.Params.ItemIDs))
			for _, id := range rpc.Params.ItemIDs {
				key := "net.if.in[ifInOctets.10101]"
				if id == "11" {
					key = "net.if.out[ifHCOutOctets.10101]"
					if mode == "mismatch" {
						key = "net.if.out[ifHCOutOctets.10102]"
					}
				}
				rows = append(rows, z.Item{HostID: z.HostID(b.Zabbix.HostID), ItemID: z.ItemID(id), Name: "private", Key: key,
					Units: "Bps", ValueType: "3", Status: "0", State: "0", LastClock: "1000", LastValue: "0"})
			}
			result = rows
		case "history.get":
			id := rpc.Params.ItemIDs[0]
			if mode == "failed" && id == "11" {
				http.Error(w, "private", http.StatusServiceUnavailable)
				return
			}
			if rpc.Params.TimeFrom != 700 || rpc.Params.TimeTill != 1000 {
				t.Error("unexpected traffic window")
			}
			rows := []z.HistoryValue{{ItemID: z.ItemID(id), Clock: "1000", Value: "0"}}
			switch mode {
			case "empty":
				rows = []z.HistoryValue{}
			case "long":
				for i := 999; i >= 700; i-- {
					v := "1"
					if i == 700 {
						v = "100"
					}
					rows = append(rows, z.HistoryValue{ItemID: z.ItemID(id), Clock: strconv.Itoa(i), Value: v})
				}
			}
			result = rows
		case "trend.get":
			if mode != "trends" || rpc.Params.TimeFrom != 0 || rpc.Params.TimeTill != 89999 {
				t.Error("unexpected trend window")
			}
			result = []z.Trend{{ItemID: "10", Clock: "0", Num: "10", ValueAvg: "0", ValueMax: "5"}}
		default:
			t.Errorf("unexpected method %s", rpc.Method)
			return
		}
		if err := json.NewEncoder(w).Encode(object{"id": rpc.ID, "jsonrpc": "2.0", "result": result}); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(server.Close)
	client, err := z.New(server.URL, z.Version80)
	if err != nil {
		t.Fatal(err)
	}
	r := &Runtime{client: client}
	t.Cleanup(r.Close)
	return r, b, &calls
}

func TestTrafficPreservesZeroAndIsolatesErrors(t *testing.T) {
	t.Parallel()
	for mode, code := range map[string]string{"failed": "upstream_unavailable", "mismatch": "identity_conflict"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			r, b, calls := trafficFixture(t, mode)
			out, issues, err := r.traffic(t.Context(), b, []string{"11", "10"}, window{From: 700, Till: 1000})
			if err != nil || len(out.Series) != 2 || !slices.Equal(issues, []string{code}) || calls.Load() != 4 {
				t.Fatalf("traffic=%+v, issues=%v, error=%v", out, issues, err)
			}
			failed, good := out.Series[0], out.Series[1]
			if failed.ItemID != "11" || failed.Role != "outbound_bps" || failed.Status != "error" || failed.ErrorCode != code || failed.CurrentBPS != nil ||
				failed.PeakBPS != nil || failed.LastSampleAt != nil || failed.Points == nil || len(failed.Points) != 0 {
				t.Fatalf("untrusted data after failure: %+v", failed)
			}
			if good.ItemID != "10" || good.Role != "inbound_bps" || good.Status != "ok" || good.CurrentBPS == nil || *good.CurrentBPS != 0 ||
				good.PeakBPS == nil || *good.PeakBPS != 0 || good.LastSampleAt == nil || *good.LastSampleAt != 1000 || len(good.Points) != 1 || good.Points[0].BPS == nil || *good.Points[0].BPS != 0 {
				t.Fatalf("lost real zero: %+v", good)
			}
			body, err := json.Marshal(out)
			if err != nil || strings.Contains(string(body), "private") || strings.Contains(string(body), "net.if.") ||
				!strings.Contains(string(body), `"current_bps":null`) || !strings.Contains(string(body), `"current_bps":0`) ||
				!strings.Contains(string(body), `"host_id":"9007199254740993"`) {
				t.Fatalf("unexpected JSON %s %v", body, err)
			}
		})
	}
}

func TestTrafficProjectionBudget(t *testing.T) {
	t.Parallel()
	r, b, _ := trafficFixture(t, "long")
	out, issues, err := r.traffic(t.Context(), b, []string{"10", "11"}, window{From: 700, Till: 1000})
	if err != nil || !slices.Equal(issues, []string{"traffic_points_truncated"}) || len(out.Series) != 2 {
		t.Fatalf("issues=%v, error=%v", issues, err)
	}
	for _, s := range out.Series {
		if s.Status != "partial" || !s.PointsTruncated || s.Truncated || s.SampleCount != 301 || s.PointCount != 301 ||
			len(s.Points) != trafficPointBudget/2 || s.Points[0].Clock != 881 || s.Points[len(s.Points)-1].Clock != 1000 || s.PeakBPS == nil || *s.PeakBPS != 800 {
			t.Fatalf("point budget or original peak lost: %+v", s)
		}
	}
}

func TestTrafficMissingHistoryAndTrendCoverage(t *testing.T) {
	t.Parallel()
	r, b, _ := trafficFixture(t, "empty")
	out, issues, err := r.traffic(t.Context(), b, []string{"10"}, window{From: 700, Till: 1000})
	if err != nil || !slices.Equal(issues, []string{"traffic_missing"}) || len(out.Series) != 1 || out.Series[0].PeakBPS != nil ||
		out.Series[0].CurrentBPS == nil || !out.Series[0].Missing || out.Series[0].Status != "partial" {
		t.Fatalf("missing history=%+v, issues=%v, error=%v", out, issues, err)
	}
	r, b, calls := trafficFixture(t, "trends")
	out, issues, err = r.traffic(t.Context(), b, []string{"10"}, window{From: 0, Till: 89999})
	if err != nil || !slices.Equal(issues, []string{"traffic_missing", "traffic_stale"}) || calls.Load() != 3 || len(out.Series) != 1 ||
		out.Series[0].CurrentBPS != nil || out.Series[0].PeakBPS == nil || *out.Series[0].PeakBPS != 40 || len(out.Series[0].Points) != 25 || out.Series[0].Points[1].BPS != nil {
		t.Fatalf("missing trend hour=%+v, issues=%v, error=%v", out, issues, err)
	}
}

func TestTrafficRejectsOutsideBindingAndSharedFailure(t *testing.T) {
	t.Parallel()
	r, b, calls := trafficFixture(t, "batch")
	w := window{From: 700, Till: 1000}
	for _, ids := range [][]string{nil, {"12"}, {"10", "99"}, {"10", "10"}, {"10", "11", "12"}} {
		_, _, err := r.traffic(t.Context(), b, ids, w)
		if !errors.Is(err, operator.ErrArguments) && !errors.Is(err, operator.ErrDenied) {
			t.Fatalf("accepted %v", ids)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := r.traffic(ctx, b, []string{"10"}, w); !errors.Is(err, context.Canceled) || calls.Load() != 0 {
		t.Errorf("unexpected dispatch, calls=%d err=%v", calls.Load(), err)
	}
	out, issues, err := r.traffic(t.Context(), b, []string{"10", "11"}, w)
	if err == nil || len(out.Series) != 0 || len(issues) != 0 || calls.Load() != 1 {
		t.Fatalf("expected one failed shared lookup, out=%+v issues=%v err=%v", out, issues, err)
	}
}

func TestTrafficLatestAndPeriodIssues(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		clock int64
		code  string
	}{
		{1001, "traffic_future"}, {0, "traffic_unsampled"},
	} {
		s := TrafficSeries{}
		codes := s.project(z.TrafficSeries{Item: z.MonitoredItem{LastClock: tc.clock}, Truncated: true, Invalid: true,
			Points: []z.TrafficPoint{{Clock: 1000}}}, 1000, 1)
		if !slices.Contains(codes, tc.code) || !slices.Contains(codes, "traffic_truncated") || !slices.Contains(codes, "traffic_invalid") ||
			s.Status != "partial" || s.CurrentBPS != nil || s.PointsTruncated || len(s.Points) != 1 || s.Points[0].BPS != nil {
			t.Fatalf("series=%+v codes=%v", s, codes)
		}
	}
}

func TestTrafficAcrossBoundPorts(t *testing.T) {
	t.Parallel()
	r, b, calls := trafficFixture(t, "")
	b.Port = "one"
	second := b
	second.Port = "two"
	b.Zabbix.Items = map[string]string{"inbound_bps": "10"}
	second.Zabbix.Items = map[string]string{"outbound_bps": "11"}
	second.Zabbix.IfIndex = 10102
	rows := []target{{binding: b}, {binding: second}}
	w := window{From: 700, Till: 1000}
	if _, _, err := r.trafficBatch(t.Context(), rows, []string{"10", "99"}, w); !errors.Is(err, operator.ErrDenied) || calls.Load() != 0 {
		t.Fatal(err)
	}
	// The fixture still advertises index 10101 for item 11. Only the second
	// binding should be rejected even when its query is first in the batch.
	got, issues, err := r.trafficBatch(t.Context(), rows, []string{"11", "10"}, w)
	if err != nil || !slices.Contains(issues, "identity_conflict") || len(got.Series) != 2 ||
		got.Series[0].Port != "two" || got.Series[0].ErrorCode != "identity_conflict" || got.Series[1].Port != "one" || got.Series[1].Status != "ok" {
		t.Fatal(got, issues, err)
	}
}
