package observe

import (
	"context"
	"slices"
	"strconv"

	z "github.com/gatework/go-zabbix"
	"github.com/gatework/netops/v2/operator"
)

const trafficPointBudget = 240

// Traffic contains ordered rate series from configured ports of one host.
// The range is inclusive, in Unix seconds. All rates are bits per second.
type Traffic struct {
	HostID string          `json:"host_id"`
	From   int64           `json:"from"`
	Till   int64           `json:"till"`
	Series []TrafficSeries `json:"series"`
}

// TrafficSeries keeps each item's status separate from the rest of the batch.
// PointCount describes the plot before limiting the response. PeakBPS and
// SampleCount describe the entire observed interval, including omitted points.
type TrafficSeries struct {
	Port            string         `json:"port"`
	ItemID          string         `json:"item_id"`
	Role            string         `json:"role"`
	Status          string         `json:"status"`
	ErrorCode       string         `json:"error_code,omitempty"`
	CurrentBPS      *float64       `json:"current_bps"`
	PeakBPS         *float64       `json:"peak_bps"`
	LastSampleAt    *int64         `json:"last_sample_at"`
	SampleCount     int            `json:"sample_count"`
	Missing         bool           `json:"missing"`
	Invalid         bool           `json:"invalid"`
	Truncated       bool           `json:"truncated"`
	Stale           bool           `json:"stale"`
	Future          bool           `json:"future"`
	PointCount      int            `json:"point_count"`
	PointsTruncated bool           `json:"points_truncated"`
	Points          []TrafficPoint `json:"points"`
}

// TrafficPoint has a nil rate when the observation is absent or invalid.
type TrafficPoint struct {
	Clock int64    `json:"clock"`
	BPS   *float64 `json:"bps"`
}

// Check the whole template key. A direction prefix or a numeric suffix alone
// can refer to a different metric, interface or counter.
func matchesItem(role, key string, ifIndex int64) bool {
	if ifIndex < 1 || ifIndex > 2147483647 {
		return false
	}
	end := strconv.FormatInt(ifIndex, 10) + "]"
	switch role {
	case "oper_status":
		return key == "net.if.status[ifOperStatus."+end
	case "inbound_bps":
		return key == "net.if.in[ifInOctets."+end || key == "net.if.in[ifHCInOctets."+end
	case "outbound_bps":
		return key == "net.if.out[ifOutOctets."+end || key == "net.if.out[ifHCOutOctets."+end
	}
	return false
}

func (r *Runtime) traffic(ctx context.Context, b binding, ids []string, w window) (Traffic, []string, error) {
	return r.trafficBatch(ctx, []target{{binding: b}}, ids, w)
}

// Check every requested item against the same authorized snapshot before
// dispatching one shared SDK lookup. No partial dispatch for invalid input.
func (r *Runtime) trafficBatch(ctx context.Context, targets []target, ids []string, w window) (Traffic, []string, error) {
	if len(ids) == 0 || len(ids) > 64 || len(targets) == 0 {
		return Traffic{}, nil, operator.ErrArguments
	}
	host := targets[0].Zabbix.HostID
	rates := make(map[string]metric)
	for _, t := range targets {
		if t.Zabbix.HostID != host {
			return Traffic{}, nil, operator.ErrDenied
		}
		for _, role := range []string{"inbound_bps", "outbound_bps"} {
			if id := t.Zabbix.Items[role]; id != "" {
				rates[id] = metric{t.binding, role}
			}
		}
	}
	queries := make([]z.TrafficQuery, len(ids))
	out := Traffic{HostID: host, From: w.From, Till: w.Till, Series: make([]TrafficSeries, len(ids))}
	for i, id := range ids {
		rate, ok := rates[id]
		if !ok {
			return Traffic{}, nil, operator.ErrDenied
		}
		if id == "" || slices.Contains(ids[:i], id) {
			return Traffic{}, nil, operator.ErrArguments
		}
		queries[i] = z.TrafficQuery{HostID: z.HostID(host), ItemID: z.ItemID(id), From: w.From, Till: w.Till, UseTrends: w.Till-w.From > 86400}
		out.Series[i] = TrafficSeries{ItemID: id, Port: rate.Port, Role: rate.role, Status: "ok", Points: []TrafficPoint{}}
	}
	results, err := r.client.Metrics().TrafficBatch(ctx, queries)
	if err != nil {
		return Traffic{}, nil, err
	}
	var issues []string
	for i, result := range results {
		row := &out.Series[i]
		switch {
		case result.Err != nil:
			// Even a failed sample read can contain a current rate. Publish no
			// values from that slot until all binding checks have succeeded.
			row.ErrorCode = errorCode(result.Err)
		case string(result.Series.Host.ID) != host || string(result.Series.Item.HostID) != host ||
			string(result.Series.Item.ID) != row.ItemID || !matchesItem(row.Role, result.Series.Item.Key, rates[row.ItemID].Zabbix.IfIndex):
			row.ErrorCode = "identity_conflict"
		}
		if row.ErrorCode != "" {
			row.Status = "error"
			issues = append(issues, row.ErrorCode)
			continue
		}
		issues = append(issues, row.project(result.Series, w.Till, trafficPointBudget/len(ids))...)
	}
	slices.Sort(issues)
	return out, slices.Compact(issues), nil
}

func (s *TrafficSeries) project(series z.TrafficSeries, till int64, limit int) []string {
	s.CurrentBPS, s.PeakBPS, s.LastSampleAt = series.CurrentBPS, series.PeakBPS, series.LastSampleAt
	s.SampleCount, s.PointCount = series.SampleCount, len(series.Points)
	s.Missing, s.Invalid, s.Truncated = series.Missing, series.Invalid, series.Truncated
	s.Stale, s.Future = series.Stale, series.Item.LastClock > till
	s.PointsTruncated = s.PointCount > limit
	points := series.Points[max(0, s.PointCount-limit):]
	s.Points = make([]TrafficPoint, len(points))
	for i, p := range points {
		s.Points[i] = TrafficPoint{Clock: p.Clock, BPS: p.BPS}
	}
	var issues []string
	for _, flag := range []struct {
		set  bool
		code string
	}{
		{s.Missing, "traffic_missing"},
		{s.Invalid, "traffic_invalid"},
		{s.Truncated, "traffic_truncated"},
		{s.Stale, "traffic_stale"},
		{s.Future, "traffic_future"},
		{series.Item.LastClock == 0, "traffic_unsampled"},
		{s.PointsTruncated, "traffic_points_truncated"},
	} {
		if flag.set {
			issues = append(issues, flag.code)
		}
	}
	if len(issues) > 0 {
		s.Status = "partial"
	}
	return issues
}
