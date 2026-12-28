package observe

import (
	"context"
	"errors"
	"slices"
	"time"

	nd "github.com/gatework/go-netdisco"
	z "github.com/gatework/go-zabbix"
	"github.com/gatework/net-mcp/internal/netdisco"
	"github.com/gatework/netops/v2/operator"
)

func (r *Runtime) query(ctx context.Context, module, name string, q request, w window, rows []target, started time.Time) (response, error) {
	switch name {
	case "host.search":
		return r.search(ctx, q.Query, rows)
	case "endpoint.locate":
		return r.locate(ctx, q, w, rows, started)
	}
	var selected []target
	for _, row := range rows {
		if q.Device != "" && q.Device != row.DeviceID || q.Port != "" && q.Port != row.Port || q.HostID != "" && q.HostID != row.Zabbix.HostID {
			continue
		}
		if q.ItemID != "" && !owns(row.binding, q.ItemID, name == "item.get") {
			continue
		}
		selected = append(selected, row)
	}
	if len(selected) == 0 {
		return response{}, operator.ErrDenied
	}
	b := selected[0]
	switch name {
	case "refresh", "binding.check", "port.observe", "port.traffic":
		return r.port(ctx, module, name, b, w, started)
	case "binding.candidates", "item.search":
		return r.candidates(ctx, b.binding, q.Query, name == "binding.candidates")
	case "host.get":
		h, err := r.client.Metrics().Host(ctx, z.HostID(q.HostID))
		return answer(projectHost(h)), err
	case "interface.list":
		rows, err := r.interfaces(ctx, b.binding)
		return answer(rows), err
	case "item.get", "problem.list", "event.list":
		return r.alertQuery(ctx, name, q, selected, w)
	case "traffic", "traffic.batch":
		if q.ItemID != "" {
			q.Items = []string{q.ItemID}
		}
		result, codes, err := r.trafficBatch(ctx, selected, q.Items, w)
		return answer(result, codes...), err
	default:
		return response{}, operator.ErrArguments
	}
}

func owns(b binding, id string, includeStatus bool) bool {
	for role, v := range b.Zabbix.Items {
		if v == id && (includeStatus || role != "oper_status") {
			return true
		}
	}
	return false
}

func (r *Runtime) alertQuery(ctx context.Context, name string, q request, rows []target, w window) (response, error) {
	m, codes, err := r.monitor(ctx, rows, w, q.ItemID)
	if err != nil {
		return response{}, err
	}
	switch name {
	case "item.get":
		if len(m.Samples) != 1 {
			return response{}, errIdentity
		}
		return answer(m.Samples[0], codes...), nil
	case "problem.list":
		m.Events = []alert{}
	case "event.list":
		m.Problems = []alert{}
	}
	out := answer(m, codes...)
	if out.status == "ok" && len(m.Problems) > 0 {
		out.status = "findings"
	}
	return out, nil
}

// Snapshot keeps source evidence separate. A read of the Netdisco database
// does not imply that a device was polled at QueriedAt.
type Snapshot struct {
	Device     string              `json:"device"`
	Port       string              `json:"port"`
	Collection string              `json:"collection_id,omitempty"`
	QueriedAt  time.Time           `json:"queried_at"`
	Netdisco   *netdisco.PortState `json:"netdisco,omitempty"`
	Zabbix     *monitoring         `json:"zabbix,omitempty"`
	Traffic    *Traffic            `json:"traffic,omitempty"`
	Assessment string              `json:"assessment"`
	Issues     []string            `json:"issues"`
}

func (r *Runtime) port(ctx context.Context, module, name string, t target, w window, started time.Time) (response, error) {
	s := Snapshot{Device: t.DeviceID, Port: t.Port, QueriedAt: started, Issues: []string{}}
	if module != "zabbix" {
		source, cancel := context.WithTimeout(ctx, 10*time.Second)
		p, err := r.Netdisco.ReadPort(source, t.device.Mgmt, t.Netdisco.Port)
		cancel()
		if err != nil {
			if errors.Is(err, operator.ErrDenied) || errors.Is(err, nd.ErrIdentityMismatch) {
				return response{}, err
			}
			s.Issues = append(s.Issues, "netdisco_"+errorCode(err))
		} else {
			if p.IfIndex != nil && module == "assurance" && *p.IfIndex != t.Zabbix.IfIndex {
				return response{}, errIdentity
			}
			s.Netdisco = &p
			if p.IfIndex == nil {
				s.Issues = append(s.Issues, "unknown_if_index")
			}
			at := p.DiscoveredAt()
			if at.IsZero() || at.After(time.Now()) || time.Since(at) > time.Hour {
				s.Issues = append(s.Issues, "discovery_not_fresh")
			}
		}
	}
	if module != "netdisco" {
		if err := r.addMonitoring(ctx, &s, t, w, module == "assurance"); err != nil {
			return response{}, err
		}
	}
	if s.Netdisco == nil && s.Zabbix == nil {
		return response{nil, "error", s.Issues}, nil
	}
	if name == "port.traffic" || name == "refresh" && module != "netdisco" {
		r.addTraffic(ctx, &s, t, w)
	}
	s.assess(module, r.maxJoinSkew)
	if name == "refresh" {
		if err := r.save(ctx, module, t, &s); err != nil {
			return response{}, err
		}
	}
	return s.response(), nil
}

func (r *Runtime) addMonitoring(ctx context.Context, s *Snapshot, t target, w window, joint bool) error {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	if joint {
		list, err := r.interfaces(ctx, t.binding)
		if err != nil {
			if errors.Is(err, errIdentity) {
				return err
			}
			s.Issues = append(s.Issues, "interface_unverified")
		} else if !slices.ContainsFunc(list.Results, func(i hostInterface) bool { return i.Type == "2" && i.AddressMatches }) {
			if slices.ContainsFunc(list.Results, func(i hostInterface) bool { return i.Type == "2" }) {
				return errIdentity
			}
			s.Issues = append(s.Issues, "interface_unverified")
		}
	}
	m, codes, err := r.monitor(ctx, []target{t}, w, "")
	if err != nil {
		if errors.Is(err, errIdentity) || errors.Is(err, operator.ErrArguments) {
			return err
		}
		s.Issues = append(s.Issues, "zabbix_"+errorCode(err))
		return nil
	}
	if len(m.Samples) > 0 {
		s.Zabbix = &m
	}
	s.Issues = append(s.Issues, codes...)
	if t.Zabbix.Items["oper_status"] == "" {
		s.Issues = append(s.Issues, "oper_status_unbound")
	}
	return nil
}

func (r *Runtime) addTraffic(ctx context.Context, s *Snapshot, t target, w window) {
	var ids []string
	for _, role := range []string{"inbound_bps", "outbound_bps"} {
		if id := t.Zabbix.Items[role]; id != "" {
			ids = append(ids, id)
		} else {
			s.Issues = append(s.Issues, role+"_unbound")
		}
	}
	if len(ids) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	tr, codes, err := r.traffic(ctx, t.binding, ids, w)
	if err != nil {
		s.Issues = append(s.Issues, "traffic_"+errorCode(err))
		return
	}
	s.Traffic = &tr
	s.Issues = append(s.Issues, codes...)
}

func (s *Snapshot) assess(module string, maxJoinSkew time.Duration) {
	s.Assessment = "insufficient_evidence"
	if module != "assurance" {
		s.Assessment = "single_source"
		return
	}
	// Link agreement is independent of traffic and alert coverage.
	// The envelope still reports partial evidence for those missing sources.
	if s.Netdisco == nil || s.Netdisco.Oper == nil || s.Netdisco.IfIndex == nil || s.Zabbix == nil || !s.Zabbix.Host.Collecting ||
		slices.Contains(s.Issues, "discovery_not_fresh") || slices.Contains(s.Issues, "interface_unverified") {
		return
	}
	observed := *s.Netdisco.Oper
	if observed != "up" && observed != "down" {
		return
	}
	for _, sample := range s.Zabbix.Samples {
		if sample.Role != "oper_status" || sample.Value == nil || sample.Status != "current" {
			continue
		}
		// Freshness at each source does not imply a comparable pair. Only
		// oper_status participates in this judgment, never rates or alerts.
		discovered := s.Netdisco.DiscoveredAt()
		if discovered.IsZero() || sample.ObservedAt == nil || sample.ObservedAt.IsZero() {
			s.Issues = append(s.Issues, "source_time_unknown")
			return
		}
		if discovered.Sub(*sample.ObservedAt).Abs() > maxJoinSkew {
			s.Issues = append(s.Issues, "source_time_skew")
			return
		}
		reported := map[string]string{"1": "up", "2": "down"}[*sample.Value]
		if reported == "" {
			return
		}
		if observed != reported {
			s.Assessment = "conflicting_states"
			return
		}
		s.Assessment = "observed_" + observed
		return
	}
}

func (s *Snapshot) response() response {
	out := answer(*s, s.Issues...)
	if out.status == "ok" {
		switch {
		case s.Assessment == "conflicting_states", s.Assessment == "insufficient_evidence":
			out.status = "needs_review"
		case s.Assessment == "observed_down", s.Zabbix != nil && len(s.Zabbix.Problems) > 0:
			out.status = "findings"
		}
	}
	return out
}

type location struct {
	Results     []netdisco.Endpoint `json:"results"`
	Truncated   bool                `json:"truncated"`
	Observation *Snapshot           `json:"observation,omitempty"`
}

func (r *Runtime) locate(ctx context.Context, q request, w window, rows []target, started time.Time) (response, error) {
	positions, truncated, err := r.Netdisco.ResolveEndpoint(ctx, q.IP, q.MAC)
	if err != nil {
		return response{}, err
	}
	result := location{Results: []netdisco.Endpoint{}, Truncated: truncated}
	var matched target
	for _, p := range positions {
		for _, t := range rows {
			if t.Netdisco.Address.String() != p.Device || t.Netdisco.Port != p.Port {
				continue
			}
			result.Results = append(result.Results, p)
			matched = t
			break
		}
	}
	if truncated || len(positions) != 1 || len(result.Results) != 1 || positions[0].Status != "confirmed" {
		return response{result, "needs_review", []string{"endpoint_not_confirmed_or_unbound"}}, nil
	}
	out, err := r.port(ctx, "assurance", "port.observe", matched, w, started)
	if err != nil {
		return response{}, err
	}
	if snapshot, ok := out.value.(Snapshot); ok {
		result.Observation = &snapshot
	}
	out.value = result
	return out, nil
}
