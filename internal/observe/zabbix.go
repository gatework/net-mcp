package observe

import (
	"context"
	"errors"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	nd "github.com/gatework/go-netdisco"
	z "github.com/gatework/go-zabbix"
	"github.com/gatework/netops/v2/operator"
)

var errIdentity = errors.New("observe: binding identity conflict")

func errorCode(err error) string {
	var req *z.RequestError
	switch {
	case errors.Is(err, errStorage):
		return "evidence_store_failed"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, errIdentity), errors.Is(err, nd.ErrIdentityMismatch):
		return "identity_conflict"
	case errors.Is(err, z.MetricErrorInvalidData), errors.Is(err, nd.ErrInvalidResponse):
		return "invalid_observation"
	case errors.Is(err, nd.ErrResponseTooLarge), errors.As(err, &req) && req.Kind == z.ErrorKindResponseLimit:
		return "upstream_response_too_large"
	default:
		return "upstream_unavailable"
	}
}

type hosts struct {
	Results []host `json:"results"`
}
type host struct {
	ID          string `json:"host_id"`
	Name        string `json:"name"`
	Host        string `json:"host"`
	Collecting  bool   `json:"collecting"`
	Maintenance string `json:"maintenance"`
}

func projectHost(h z.MonitoredHost) host {
	return host{string(h.ID), h.Name, h.Host, h.Collecting(), h.MaintenanceStatus}
}

type interfaces struct {
	Results []hostInterface `json:"results"`
}
type hostInterface struct {
	ID             string `json:"interface_id"`
	Type           string `json:"type"`
	Available      string `json:"available"`
	AddressMatches bool   `json:"address_matches"`
}

func (r *Runtime) interfaces(ctx context.Context, b binding) (interfaces, error) {
	id := z.HostID(b.Zabbix.HostID)
	rows, err := r.client.HostInterface().Get(ctx, z.HostInterfaceGetParams{HostIDs: []z.HostID{id}, Limit: 65, Output: z.Fields("hostid", "interfaceid", "type", "ip", "useip", "available")})
	if err != nil {
		return interfaces{}, err
	}
	out := interfaces{Results: []hostInterface{}}
	if len(rows) > 64 {
		return out, operator.ErrResult
	}
	for _, row := range rows {
		if row.HostID != id || row.InterfaceID == "" {
			return interfaces{}, errIdentity
		}
		ip, _ := netip.ParseAddr(row.IP)
		out.Results = append(out.Results, hostInterface{string(row.InterfaceID), row.Type, row.Available, row.UseIP == "1" && ip.Unmap() == b.Netdisco.Address})
	}
	return out, nil
}

type candidates struct {
	Results   []candidate `json:"results"`
	Truncated bool        `json:"truncated"`
}
type candidate struct {
	HostID string `json:"host_id"`
	ItemID string `json:"item_id"`
	Name   string `json:"name"`
	Units  string `json:"units"`
	Role   string `json:"role,omitempty"`
}

func (r *Runtime) candidates(ctx context.Context, b binding, query string, onlyPort bool) (response, error) {
	items, err := r.client.Metrics().Items(ctx, z.HostID(b.Zabbix.HostID), query)
	if err != nil {
		return response{}, err
	}
	out := candidates{Results: []candidate{}, Truncated: items.HasMore}
	for _, i := range items.Items {
		if string(i.HostID) != b.Zabbix.HostID {
			return response{}, errIdentity
		}
		row := candidate{HostID: b.Zabbix.HostID, ItemID: string(i.ID), Name: i.Name, Units: string(i.Units)}
		if onlyPort {
			for _, role := range []string{"inbound_bps", "outbound_bps"} {
				if matchesItem(role, i.Key, b.Zabbix.IfIndex) {
					row.Role = role
				}
			}
			if row.Role == "" {
				continue
			}
		}
		out.Results = append(out.Results, row)
	}
	if out.Truncated {
		return answer(out, "candidates_truncated"), nil
	}
	return answer(out), nil
}

func (r *Runtime) search(ctx context.Context, q string, rows []target) (response, error) {
	if strings.TrimSpace(q) == "" {
		return response{}, operator.ErrArguments
	}
	list, err := r.client.Metrics().Hosts(ctx, q)
	if err != nil {
		return response{}, err
	}
	allowed := map[string]bool{}
	for _, row := range rows {
		allowed[row.Zabbix.HostID] = true
	}
	result := hosts{Results: []host{}}
	for _, h := range list.Items {
		if allowed[string(h.ID)] {
			result.Results = append(result.Results, projectHost(h))
		}
	}
	if list.HasMore {
		return answer(result, "search_incomplete"), nil
	}
	return answer(result), nil
}

type sample struct {
	ItemID     string     `json:"item_id"`
	Role       string     `json:"role"`
	Status     string     `json:"status"`
	Units      string     `json:"units"`
	ObservedAt *time.Time `json:"observed_at"`
	Value      *string    `json:"value"`
}

type alert struct {
	EventID   string `json:"event_id"`
	TriggerID string `json:"trigger_id"`
	Clock     string `json:"clock"`
	Severity  string `json:"severity"`
	Value     string `json:"value,omitempty"`
}
type monitoring struct {
	Host     host     `json:"host"`
	Samples  []sample `json:"samples"`
	Triggers int      `json:"triggers"`
	Problems []alert  `json:"problems"`
	Events   []alert  `json:"events"`
	Window   window   `json:"window"`
}

func itemSample(item *z.Item, role string, b binding, now time.Time) (sample, error) {
	if string(item.HostID) != b.Zabbix.HostID || !matchesItem(role, item.Key, b.Zabbix.IfIndex) ||
		(item.ValueType != "0" && item.ValueType != "3") || role != "oper_status" && !z.RateUnit(item.Units).Valid() {
		return sample{}, errIdentity
	}
	s := sample{ItemID: string(item.ItemID), Role: role, Units: item.Units}
	clock, err := strconv.ParseInt(item.LastClock, 10, 64)
	ns, nsErr := strconv.ParseInt(item.LastNS, 10, 64)
	if err != nil && item.LastClock != "" || nsErr != nil && item.LastNS != "" || clock < 0 || ns < 0 || ns >= 1e9 || clock == 0 && ns != 0 {
		return s, z.MetricErrorInvalidData
	}
	if clock > 0 {
		at := time.Unix(clock, ns).UTC()
		s.ObservedAt = &at
		if validValue(role, item.LastValue) {
			s.Value = &item.LastValue
		}
	}
	switch {
	case item.Status != "0":
		s.Status = "disabled"
	case item.State != "0":
		s.Status = "unsupported"
	case s.ObservedAt == nil:
		s.Status = "missing"
	case s.Value == nil:
		s.Status = "invalid"
	case s.ObservedAt.After(now):
		s.Status = "future"
	case now.Sub(*s.ObservedAt) > time.Hour:
		s.Status = "stale"
	default:
		s.Status = "current"
	}
	return s, nil
}

func validValue(role, value string) bool {
	if role == "oper_status" {
		return len(value) == 1 && value[0] >= '1' && value[0] <= '7'
	}
	v, err := strconv.ParseFloat(value, 64)
	if err != nil || v < 0 || math.IsNaN(v) || math.IsInf(v, 0) || strings.ContainsAny(value, "xX_") {
		return false
	}
	if v == 0 {
		if i := strings.IndexAny(value, "eE"); i >= 0 {
			value = value[:i]
		}
		return !strings.ContainsAny(value, "123456789")
	}
	return true
}

func (m *monitoring) alerts(obs *z.Observation, ids []z.ItemID) []string {
	var codes []string
	if obs.Partial {
		codes = append(codes, "incomplete_alert_scope")
		if obs.Coverage.TriggersTruncated {
			codes = append(codes, "triggers_truncated")
		}
		if obs.Coverage.ProblemsTruncated {
			codes = append(codes, "problems_truncated")
		}
		if obs.Coverage.EventsTruncated {
			codes = append(codes, "events_truncated")
		}
	}
	visible := map[string]bool{}
	for _, t := range obs.Triggers {
		if len(t.Items) == 0 || slices.ContainsFunc(t.Items, func(i z.Item) bool { return i.HostID != obs.Host.HostID || !slices.Contains(ids, i.ItemID) }) {
			codes = append(codes, "trigger_outside_selection")
			continue
		}
		if t.Status != "0" || t.State != "0" {
			codes = append(codes, "trigger_inactive")
		}
		visible[string(t.TriggerID)] = true
	}
	m.Triggers = len(visible)
	if m.Triggers == 0 {
		codes = append(codes, "no_trigger_coverage")
	}
	for _, p := range obs.Problems {
		if visible[string(p.ObjectID)] {
			m.Problems = append(m.Problems, alert{string(p.EventID), string(p.ObjectID), p.Clock, p.Severity, ""})
		}
	}
	for _, e := range obs.Events {
		if visible[string(e.ObjectID)] {
			m.Events = append(m.Events, alert{string(e.EventID), string(e.ObjectID), e.Clock, e.Severity, e.Value})
		}
	}
	return codes
}

type metric struct {
	binding
	role string
}

func (r *Runtime) monitor(ctx context.Context, rows []target, w window, only string) (monitoring, []string, error) {
	selected := map[z.ItemID]metric{}
	var ids []z.ItemID
	for _, b := range rows {
		for _, role := range []string{"oper_status", "inbound_bps", "outbound_bps"} {
			if id := b.Zabbix.Items[role]; id != "" && (only == "" || id == only) {
				selected[z.ItemID(id)] = metric{b.binding, role}
				ids = append(ids, z.ItemID(id))
			}
		}
	}
	m := monitoring{Samples: []sample{}, Problems: []alert{}, Events: []alert{}, Window: w}
	if len(ids) > 64 {
		return m, nil, operator.ErrArguments
	}
	if len(ids) == 0 {
		return m, []string{"no_bound_items"}, nil
	}
	id := z.HostID(rows[0].Zabbix.HostID)
	obs, err := r.client.Metrics().Observe(ctx, z.ObservationQuery{HostID: id, ItemIDs: ids, From: w.From, Till: w.Till})
	if err != nil {
		return m, nil, err
	}
	h := obs.Host
	if h.HostID != id {
		return m, nil, errIdentity
	}
	m.Host = projectHost(z.MonitoredHost{ID: id, Host: h.Host, Name: h.Name, Status: h.Status, MaintenanceStatus: h.MaintenanceStatus, MaintenanceType: h.MaintenanceType})
	var codes []string
	if !m.Host.Collecting {
		codes = append(codes, "host_not_collecting")
	}
	for i := range obs.Items {
		item := &obs.Items[i]
		match := selected[item.ItemID]
		s, err := itemSample(item, match.role, match.binding, time.Now())
		if err != nil {
			return monitoring{}, nil, err
		}
		m.Samples = append(m.Samples, s)
		if s.Status != "current" {
			codes = append(codes, "sample_"+s.Status)
		}
	}
	if only == "" {
		codes = append(codes, m.alerts(&obs, ids)...)
	}
	return m, slices.Compact(codes), nil
}
