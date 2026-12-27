package netdisco

import (
	"context"
	"net"
	"strings"
	"time"

	sdk "github.com/gatework/go-netdisco"
	"github.com/gatework/netops/v2/operator"
)

// Binding preserves IP association evidence separately from a switch sighting.
// Neither the matched MAC nor the learning router is part of the public row.
type Binding struct {
	Active   *bool   `json:"active"`
	TimeLast *string `json:"time_last"`
}

// Endpoint describes one visible switch location. Match groups rows without
// disclosing another identifier. Status applies to the complete association.
type Endpoint struct {
	Status   string   `json:"status"`
	Binding  *Binding `json:"binding,omitempty"`
	Match    int      `json:"match"`
	Device   string   `json:"device"`
	Port     string   `json:"port"`
	VLAN     string   `json:"vlan"`
	Active   *bool    `json:"active"`
	Uplink   *bool    `json:"uplink"`
	TimeLast *string  `json:"time_last"`
}

func macAddress(raw string) string {
	hw, err := net.ParseMAC(raw)
	if err != nil || len(hw) != 6 {
		return ""
	}
	return hw.String()
}

func exactNode(q string) sdk.NodeSearchOptions {
	return sdk.NodeSearchOptions{Q: q, Partial: new(false), Archived: new(false), ShowVendor: new(false), DevicePorts: new(false), PortContext: new(true)}
}

type candidate struct {
	mac       string
	binding   *Binding
	vrf       *string
	router    string
	ambiguous bool
}

func (s *Service) candidates(ctx context.Context, a scope, args object) ([]candidate, bool, error) {
	const maxCandidates = 8
	if raw := value(args, "mac"); raw != "" {
		mac := macAddress(raw)
		if mac == "" {
			return nil, false, operator.ErrArguments
		}
		return []candidate{{mac: mac}}, false, nil
	}
	ip := addr(value(args, "ip"))
	if !ip.IsValid() {
		return nil, false, operator.ErrArguments
	}
	result, err := s.reader.Nodes.Search(ctx, exactNode(ip.String()))
	if err != nil {
		return nil, false, err
	}
	if result.Kind() == sdk.NodeSearchEmpty {
		return nil, false, nil
	}
	rows, ok := result.ByAddress()
	if !ok {
		return nil, false, operator.ErrResult
	}
	seen := map[string]int{}
	var macs []candidate
	for _, m := range rows.MACs {
		// A NetBIOS name hit is not evidence of an IP-to-MAC mapping.
		r, ok := m.IP()
		if !ok || addr(r.IP) != ip || r.Activity() == sdk.ActivityHistorical {
			continue
		}
		// A sighting on a visible switch alone does not authorize the
		// address mapping learned by a different router.
		if !a.unrestricted && !a.permits(addr(field(r.RouterIP))) {
			continue
		}
		mac := macAddress(r.MAC)
		if mac == "" {
			continue
		}
		if i, ok := seen[mac]; ok {
			previous := &macs[i]
			// One MAC can be associated with the queried IP in different VRFs.
			// Never infer a unique binding by selecting an arbitrary first row.
			if previous.router != field(r.RouterIP) || !sameValue(previous.vrf, r.VRF) || !sameValue(previous.binding.Active, r.Active) || !sameValue(previous.binding.TimeLast, r.TimeLast) {
				previous.ambiguous = true
			}
			continue
		}
		if len(macs) == maxCandidates {
			return macs, true, nil
		}
		seen[mac] = len(macs)
		macs = append(macs, candidate{mac: mac, binding: &Binding{Active: r.Active, TimeLast: r.TimeLast}, vrf: r.VRF, router: field(r.RouterIP)})
	}
	return macs, false, nil
}

func sameValue[T comparable](a, b *T) bool {
	return a == b || a != nil && b != nil && *a == *b
}

// ResolveEndpoint performs the same bounded, scoped lookup as node.locate for
// joint diagnostics. The bool reports an incomplete result, including scans.
func (s *Service) ResolveEndpoint(ctx context.Context, ip, mac string) ([]Endpoint, bool, error) {
	if (ip == "") == (mac == "") {
		return nil, false, operator.ErrArguments
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	case <-ctx.Done():
		return nil, false, ctx.Err()
	}
	a, err := s.scope(ctx)
	if err != nil {
		return nil, false, err
	}
	p, err := s.locations(ctx, a, object{"ip": ip, "mac": mac})
	return p.Rows, p.Truncated, err
}

func (s *Service) locate(ctx context.Context, a scope, args object) (object, error) {
	p, err := s.locations(ctx, a, args)
	if err != nil {
		return nil, err
	}
	if p.Count == 1 && p.Rows[0].Status == "confirmed" {
		return portObservation(p, p.Rows[0].Device, p.Rows[0].Port), nil
	}
	return observation(p), nil
}

func (s *Service) locations(ctx context.Context, a scope, args object) (page[Endpoint], error) {
	macs, limited, err := s.candidates(ctx, a, args)
	if err != nil {
		return page[Endpoint]{}, err
	}
	p := newPage[Endpoint](args)
	match := 1
	ambiguous := len(macs) > 1
	for _, c := range macs {
		before := p.Count
		if err := s.addSightings(ctx, a, &p, match, c); err != nil {
			return page[Endpoint]{}, err
		}
		if p.Truncated {
			break
		}
		if p.Count > before {
			match++
		}
	}
	if limited && !p.Truncated {
		p.truncate("scan_budget")
	}
	if p.Count > 1 || p.Truncated || ambiguous {
		for i := range p.Rows {
			p.Rows[i].Status = "ambiguous"
		}
	}
	return p, nil
}

func (s *Service) addSightings(ctx context.Context, a scope, p *page[Endpoint], match int, c candidate) error {
	result, err := s.reader.Nodes.Search(ctx, exactNode(c.mac))
	if err != nil {
		return err
	}
	if result.Kind() == sdk.NodeSearchEmpty {
		return nil
	}
	rows, ok := result.ByMAC()
	if !ok {
		return operator.ErrResult
	}
	now := time.Now()
	for _, r := range rows.Sightings {
		if r.Activity() == sdk.ActivityHistorical || macAddress(r.MAC) != c.mac || !a.permits(addr(r.Switch)) || strings.TrimSpace(r.Port) == "" {
			continue
		}
		endpoint := Endpoint{Match: match, Device: r.Switch, Port: r.Port, VLAN: r.VLAN, Active: r.Active, Uplink: r.PortIsUplink, TimeLast: r.TimeLast, Binding: c.binding}
		endpoint.Status = endpoint.status(now)
		if c.ambiguous {
			endpoint.Status = "ambiguous"
			endpoint.Binding = nil
		}
		if !p.add(endpoint) {
			break
		}
	}
	return nil
}

func (e Endpoint) status(now time.Time) string {
	switchTime := observedAt(e.TimeLast)
	bindingTime := switchTime
	if e.Binding != nil {
		bindingTime = observedAt(e.Binding.TimeLast)
	}
	for _, stamp := range []time.Time{bindingTime, switchTime} {
		if !stamp.IsZero() && now.Sub(stamp) > time.Hour {
			return "stale"
		}
	}
	if switchTime.IsZero() || bindingTime.IsZero() || switchTime.After(now) || bindingTime.After(now) ||
		e.Active == nil || !*e.Active || e.Binding != nil && (e.Binding.Active == nil || !*e.Binding.Active) {
		return "unknown"
	}
	if e.Uplink == nil || *e.Uplink {
		return "candidate"
	}
	return "confirmed"
}

// Without an offset an installation-local timestamp cannot prove freshness.
func observedAt(value *string) time.Time {
	if value != nil {
		for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05Z07:00", "2006-01-02 15:04:05Z07", "2006-01-02 15:04:05Z0700"} {
			if stamp, err := time.Parse(layout, *value); err == nil {
				return stamp
			}
		}
	}
	return time.Time{}
}
