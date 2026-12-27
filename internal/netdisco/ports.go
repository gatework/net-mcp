package netdisco

import (
	"context"
	"strings"
	"unicode"
	"unicode/utf8"

	sdk "github.com/gatework/go-netdisco"
	"github.com/gatework/netops/v2/operator"
)

type portInfo struct {
	Device      string           `json:"device"`
	Port        string           `json:"port"`
	Up          *string          `json:"up"`
	Admin       *string          `json:"up_admin"`
	Speed       *string          `json:"speed"`
	Duplex      *string          `json:"duplex"`
	PVID        *int64           `json:"pvid"`
	STP         *string          `json:"stp"`
	Uplink      *bool            `json:"uplink"`
	Memberships page[membership] `json:"memberships"`
}

type membership struct {
	VLAN         int64   `json:"vlan"`
	Native       bool    `json:"native"`
	Tagged       bool    `json:"tagged"`
	LastDiscover *string `json:"last_discover"`
}

func portObservation(result any, device, port string) object {
	if utf8.RuneCountInString(port) > 256 || strings.TrimSpace(port) == "" || strings.IndexFunc(port, unicode.IsControl) >= 0 {
		return observation(result)
	}
	return observation(result, object{"operation": "netdisco.port.get", "arguments": object{"device": device, "port": port}})
}

func (a scope) portRef(args object) (sdk.PortRef, error) {
	ip, err := a.target(value(args, "device"))
	if err != nil {
		return sdk.PortRef{}, err
	}
	name := value(args, "port")
	ref, err := sdk.NewPortRef(ip, name)
	if err != nil || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return sdk.PortRef{}, operator.ErrArguments
	}
	return ref, nil
}

func (s *Service) port(ctx context.Context, a scope, args object) (object, error) {
	ref, err := a.portRef(args)
	if err != nil {
		return nil, err
	}
	row, err := s.reader.Ports.Get(ctx, ref)
	if err != nil {
		return nil, err
	}
	if addr(row.IP) != ref.Device() || row.Port != ref.Name() {
		return nil, operator.ErrResult
	}
	vlans, err := s.reader.Ports.PortVLANs(ctx, ref)
	if err != nil {
		return nil, err
	}
	out := portInfo{Device: row.IP, Port: row.Port, Up: row.Up, Admin: row.UpAdmin, Speed: row.Speed, Duplex: row.Duplex, PVID: row.PVID,
		STP: row.STP, Uplink: row.IsUplink, Memberships: newPage[membership](args)}
	for _, v := range vlans {
		if addr(v.IP) != ref.Device() || v.Port != ref.Name() {
			return nil, operator.ErrResult
		}
		out.Memberships.add(membership{VLAN: v.VLAN, Native: v.Native, Tagged: v.EgressTag, LastDiscover: v.LastDiscover})
	}
	return observation(out, object{"operation": "netdisco.port.issues", "arguments": object{"device": row.IP, "kind": "vlan_mismatch"}}), nil
}

type activeNode struct {
	Active   *bool   `json:"active"`
	Uplink   *bool   `json:"uplink"`
	MAC      string  `json:"mac"`
	VLAN     string  `json:"vlan"`
	TimeLast *string `json:"time_last"`
	Age      *string `json:"age"`
}

func (s *Service) nodes(ctx context.Context, a scope, args object) (object, error) {
	ref, err := a.portRef(args)
	if err != nil {
		return nil, err
	}
	rows, err := s.reader.Ports.ActiveNodesWithAge(ctx, ref)
	if err != nil {
		return nil, err
	}
	p := newPage[activeNode](args)
	for _, row := range rows {
		if !atPort(ref, row.Switch, row.Port) || inactive(row.Node) {
			return nil, operator.ErrResult
		}
		p.add(activeNode{Active: row.Active, Uplink: row.PortIsUplink, MAC: row.MAC, VLAN: row.VLAN, TimeLast: row.TimeLast, Age: row.TimeLastAge})
	}
	return portObservation(p, ref.Device().String(), ref.Name()), nil
}
