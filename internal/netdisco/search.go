package netdisco

import (
	"context"
	"net/netip"
	"strconv"
	"strings"
	"unicode"

	sdk "github.com/gatework/go-netdisco"
	"github.com/gatework/netops/v2/operator"
)

func (s *Service) searchOperations() []operator.Operation {
	flag := object{"type": "boolean"}
	port := input(object{"q": text(256), "partial": flag, "uplink": flag, "descr": flag, "ethernet": flag, "limit": listLimit()}, "q")
	vlan := input(object{"q": text(128), "limit": listLimit()}, "q")
	node := input(object{"q": text(256), "partial": flag, "archived": flag, "deviceports": flag, "port_context": flag, "show_vendor": flag,
		"daterange": object{"type": "string", "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2} to [0-9]{4}-[0-9]{2}-[0-9]{2}$"}, "age_invert": flag, "limit": listLimit()}, "q")
	byDevice := input(object{"device": text(45), "active_only": flag, "manufacturer": flag, "port_context": flag, "limit": listLimit()}, "device")
	byVLAN := input(object{"vlan": boundedInt(0, 4095), "active_only": flag, "manufacturer": flag, "limit": listLimit()}, "vlan")
	ops := []operator.Operation{
		s.read("port.search", "按文字、MAC 或数字 VLAN 搜索授权端口。", port, operator.ResultSchemaFor[page[portMatch]](), s.searchPorts),
		s.read("vlan.search", "按名称或编号搜索承载 VLAN 的设备。", vlan, operator.ResultSchemaFor[page[sdk.VLANSearchResult]](), s.searchVLANs),
		s.read("node.search", "按 MAC、地址、前缀或名称搜索终端，支持历史记录和路由来源。", node, operator.ResultSchemaFor[page[nodeMatch]](), s.searchNodes),
		s.read("device.nodes", "按设备查询 MAC 观测与厂商。", byDevice, operator.ResultSchemaFor[page[sighting]](), s.nodeRows),
		s.read("vlan.nodes", "按 VLAN 查询授权设备的终端。", byVLAN, operator.ResultSchemaFor[page[sighting]](), s.nodeRows),
	}
	return operator.DeclareAccess(ops, []operator.AccessGroup{
		{Effect: "collect", Scope: "device_filter", Permission: "online_read", Names: "port.search vlan.search"},
		{Effect: "collect", Scope: "device_filter", Permission: "sensitive_read", Names: "device.nodes vlan.nodes node.search"},
	})
}

func validQuery(v string) bool {
	return strings.TrimSpace(v) != "" && !strings.ContainsAny(v, "*%") && strings.IndexFunc(v, unicode.IsControl) < 0
}

type portMatch struct {
	IP    string              `json:"ip"`
	Port  string              `json:"port"`
	Name  *string             `json:"name"`
	Up    *string             `json:"up"`
	Admin *string             `json:"up_admin"`
	Speed *string             `json:"speed"`
	VLAN  *sdk.PortSearchVLAN `json:"port_vlans"`
	VLANs *string             `json:"vlan_agg"`
}

func (s *Service) searchPorts(ctx context.Context, a scope, args object) (object, error) {
	q := value(args, "q")
	if !validQuery(q) {
		return nil, operator.ErrArguments
	}
	rows, err := s.reader.Ports.Search(ctx, sdk.PortSearchOptions{Q: q, Partial: optBool(args, "partial"), Uplink: optBool(args, "uplink"), Description: optBool(args, "descr"), Ethernet: optBool(args, "ethernet")})
	if err != nil {
		return nil, err
	}
	p := newPage[portMatch](args)
	for _, r := range rows {
		if a.permits(addr(r.IP)) && r.Port != "" && !p.add(portMatch{IP: r.IP, Port: r.Port, Name: r.Name, Up: r.Up, Admin: r.UpAdmin, Speed: r.Speed, VLAN: r.PortVLANs, VLANs: r.VLANAggregate}) {
			break
		}
	}
	return observation(p), nil
}

func (s *Service) searchVLANs(ctx context.Context, a scope, args object) (object, error) {
	q := value(args, "q")
	if !validQuery(q) {
		return nil, operator.ErrArguments
	}
	rows, err := s.reader.VLANs.Search(ctx, sdk.VLANSearchOptions{Q: q})
	if err != nil {
		return nil, err
	}
	p := newPage[sdk.VLANSearchResult](args)
	for _, r := range rows {
		if a.permits(addr(r.IP)) && !p.add(r) {
			break
		}
	}
	return observation(p), nil
}

func (s *Service) nodeRows(ctx context.Context, a scope, args object) (object, error) {
	opts := sdk.NodeListOptions{ActiveOnly: optBool(args, "active_only")}
	if args["manufacturer"] == true {
		opts.Include = []sdk.NodeInclude{sdk.NodeIncludeManufacturer}
	}
	var rows []sdk.Node
	var target netip.Addr
	var err error
	vlan := optInt(args, "vlan")
	if vlan != nil {
		rows, err = s.reader.Nodes.InVLAN(ctx, *vlan, opts)
	} else {
		target, err = a.target(value(args, "device"))
		if err != nil {
			return nil, err
		}
		rows, err = s.reader.Nodes.OnDevice(ctx, target, sdk.DeviceNodesOptions{ActiveOnly: opts.ActiveOnly, Include: opts.Include, PortContext: optBool(args, "port_context")})
	}
	if err != nil {
		return nil, err
	}
	p := newPage[sighting](args)
	activeOnly := opts.ActiveOnly == nil || *opts.ActiveOnly
	for _, r := range rows {
		if activeOnly && inactive(r) {
			return nil, operator.ErrResult
		}
		if vlan == nil {
			if addr(r.Switch) != target {
				return nil, operator.ErrResult
			}
			p.add(nodeRow(r))
			continue
		}
		n, err := strconv.ParseUint(r.VLAN, 10, 12)
		if err != nil || int(n) != *vlan {
			return nil, operator.ErrResult
		}
		ip := addr(r.Switch)
		if !ip.IsValid() {
			return nil, operator.ErrResult
		}
		if a.permits(ip) {
			p.add(nodeRow(r))
		}
	}
	return observation(p), nil
}

type nodeMatch struct {
	Kind         string         `json:"kind"`
	Manufacturer *string        `json:"manufacturer,omitempty"`
	MAC          string         `json:"mac"`
	Sighting     *sighting      `json:"sighting,omitempty"`
	IP           string         `json:"ip,omitempty"`
	DNS          *string        `json:"dns,omitempty"`
	Router       *string        `json:"router,omitempty"`
	Active       *bool          `json:"active,omitempty"`
	VRF          *string        `json:"vrf,omitempty"`
	Last         *string        `json:"time_last,omitempty"`
	Interface    *interfaceInfo `json:"interface,omitempty"`
	Name         *string        `json:"name,omitempty"`
	SSID         string         `json:"ssid,omitempty"`
}

func (s *Service) searchNodes(ctx context.Context, a scope, args object) (object, error) {
	q := value(args, "q")
	if !validQuery(q) || !validReportNetwork("", value(args, "daterange"), nil) {
		return nil, operator.ErrArguments
	}
	result, err := s.reader.Nodes.Search(ctx, sdk.NodeSearchOptions{Q: q, Partial: optBool(args, "partial"), ShowVendor: optBool(args, "show_vendor"),
		Archived: optBool(args, "archived"), DevicePorts: optBool(args, "deviceports"), PortContext: optBool(args, "port_context"), DateRange: value(args, "daterange"), AgeInvert: optBool(args, "age_invert")})
	if err != nil {
		return nil, err
	}
	p := newPage[nodeMatch](args)
	if r, ok := result.ByMAC(); ok {
		addMACMatches(&p, a, r)
	}
	if r, ok := result.ByAddress(); ok {
		for _, m := range r.MACs {
			if v, ok := m.IP(); ok {
				addIPMatch(&p, a, *v)
			}
			if v, ok := m.NetBIOS(); ok && a.unrestricted {
				p.add(netBIOSMatch(*v))
			}
			if p.Truncated {
				break
			}
		}
	}
	return observation(p), nil
}

func addIPMatch(p *page[nodeMatch], a scope, r sdk.NodeIPSearchResult) {
	if a.unrestricted || a.permits(addr(field(r.RouterIP))) {
		p.add(nodeMatch{Kind: "address", Manufacturer: manufacturerName(r.Manufacturer), MAC: r.MAC, IP: r.IP, DNS: r.DNS, Router: r.RouterIP, Active: r.Active, VRF: r.VRF, Last: r.TimeLast})
	}
}

func netBIOSMatch(r sdk.NodeNetBIOSSearchResult) nodeMatch {
	return nodeMatch{Kind: "netbios", Manufacturer: manufacturerName(r.Manufacturer), MAC: r.MAC, IP: field(r.IP), Name: r.Name, Active: r.Active, Last: r.TimeLast}
}

func addMACMatches(p *page[nodeMatch], a scope, r *sdk.NodeMACResult) {
	for _, v := range r.Sightings {
		if a.permits(addr(v.Switch)) && !p.add(nodeMatch{Kind: "sighting", MAC: v.MAC, Sighting: new(nodeRow(v.Node))}) {
			return
		}
	}
	for _, v := range r.IPs {
		addIPMatch(p, a, v)
		if p.Truncated {
			return
		}
	}
	for _, v := range r.Ports {
		if row, ok := interfaceRow(addr(v.IP), v); ok && a.permits(addr(v.IP)) && !p.add(nodeMatch{Kind: "port", MAC: field(v.MAC), Interface: &row}) {
			return
		}
	}
	if !a.unrestricted {
		return
	}
	for _, v := range r.NetBIOS {
		if !p.add(netBIOSMatch(v)) {
			return
		}
	}
	for _, v := range r.Wireless {
		if !p.add(nodeMatch{Kind: "wireless", Manufacturer: manufacturerName(v.Manufacturer), MAC: v.MAC, SSID: v.SSID, Last: v.TimeLast}) {
			return
		}
	}
}
