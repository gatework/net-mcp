package netdisco

import (
	"context"
	"net"
	"strings"

	sdk "github.com/gatework/go-netdisco"
	"github.com/gatework/netops/operator"
)

// Match distinguishes MACs in one answer without disclosing another identifier.
type location struct {
	Match    int     `json:"match"`
	Device   string  `json:"device"`
	Port     string  `json:"port"`
	VLAN     string  `json:"vlan"`
	Active   *bool   `json:"active"`
	Uplink   *bool   `json:"uplink"`
	TimeLast *string `json:"time_last"`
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

func (s *Service) candidates(ctx context.Context, a scope, args object) ([]string, bool, error) {
	const maxCandidates = 8
	if raw := value(args, "mac"); raw != "" {
		mac := macAddress(raw)
		if mac == "" {
			return nil, false, operator.ErrArguments
		}
		return []string{mac}, false, nil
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
	seen := map[string]bool{}
	var macs []string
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
		if mac == "" || seen[mac] {
			continue
		}
		if len(macs) == maxCandidates {
			return macs, true, nil
		}
		seen[mac] = true
		macs = append(macs, mac)
	}
	return macs, false, nil
}

func (s *Service) locate(ctx context.Context, a scope, args object) (object, error) {
	macs, limited, err := s.candidates(ctx, a, args)
	if err != nil {
		return nil, err
	}
	p := newPage[location](args)
	match := 1
	for _, mac := range macs {
		before := p.Count
		result, err := s.reader.Nodes.Search(ctx, exactNode(mac))
		if err != nil {
			return nil, err
		}
		rows, ok := result.ByMAC()
		if !ok {
			if result.Kind() == sdk.NodeSearchEmpty {
				continue
			}
			return nil, operator.ErrResult
		}
		for _, r := range rows.Sightings {
			if r.Activity() == sdk.ActivityHistorical {
				continue
			}
			if macAddress(r.MAC) != mac || !a.permits(addr(r.Switch)) || strings.TrimSpace(r.Port) == "" {
				continue
			}
			if !p.add(location{Match: match, Device: r.Switch, Port: r.Port, VLAN: r.VLAN, Active: r.Active, Uplink: r.PortIsUplink, TimeLast: r.TimeLast}) {
				break
			}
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
	if p.Count == 1 && !p.Truncated {
		return portObservation(p, p.Rows[0].Device, p.Rows[0].Port), nil
	}
	return observation(p), nil
}
