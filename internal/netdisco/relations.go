package netdisco

import (
	"context"
	"net/netip"

	sdk "github.com/gatework/go-netdisco"
	"github.com/gatework/netops/v2/operator"
)

func optInt(args object, key string) *int {
	switch v := args[key].(type) {
	case float64:
		return new(int(v))
	case int:
		return &v
	}
	return nil
}

func optBool(args object, key string) *bool {
	v, ok := args[key].(bool)
	if !ok {
		return nil
	}
	return &v
}

func stringList(args object, key string) []string {
	switch v := args[key].(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			name, ok := item.(string)
			if !ok {
				return nil
			}
			out = append(out, name)
		}
		return out
	}
	return nil
}

func boundedInt(minimum, maximum int) object {
	return object{"type": "integer", "minimum": minimum, "maximum": maximum}
}

// A relation tied to one parent must never return a row for another parent.
// Search and topology endpoints instead filter independently attributable rows.
func relationList[K, T, R any](s *Service, name, description string, in object,
	target func(scope, object) (K, error), load func(context.Context, K) ([]T, error),
	project func(K, T) (R, bool)) operator.Operation {
	return s.read(name, description, in, operator.ResultSchemaFor[page[R]](), func(ctx context.Context, a scope, args object) (object, error) {
		k, err := target(a, args)
		if err != nil {
			return nil, err
		}
		rows, err := load(ctx, k)
		if err != nil {
			return nil, err
		}
		p := newPage[R](args)
		// A page limit caps output, not the identity checks on the parent.
		for _, row := range rows {
			data, ok := project(k, row)
			if !ok {
				return nil, operator.ErrResult
			}
			p.add(data)
		}
		return observation(p), nil
	})
}

func deviceRows[T, R any](s *Service, name, description string, load func(context.Context, netip.Addr) ([]T, error), project func(netip.Addr, T) (R, bool)) operator.Operation {
	in := input(object{"device": text(45), "limit": listLimit()}, "device")
	return relationList(s, "device."+name, description, in, func(a scope, args object) (netip.Addr, error) { return a.target(value(args, "device")) }, load, project)
}

type interfaceInfo struct {
	IP          string  `json:"ip"`
	Port        string  `json:"port"`
	Name        *string `json:"name"`
	Description *string `json:"description"`
	Up          *string `json:"up"`
	Admin       *string `json:"up_admin"`
	Speed       *string `json:"speed"`
	Duplex      *string `json:"duplex"`
	PVID        *int64  `json:"pvid"`
	Master      bool    `json:"is_master"`
	SlaveOf     *string `json:"slave_of"`
	Uplink      *bool   `json:"uplink"`
}

func interfaceRow(ip netip.Addr, r sdk.DevicePort) (interfaceInfo, bool) {
	out := interfaceInfo{
		IP: r.IP, Port: r.Port, Name: r.Name, Description: r.Description,
		Up: r.Up, Admin: r.UpAdmin, Speed: r.Speed, Duplex: r.Duplex, PVID: r.PVID,
		Master: r.IsMaster, SlaveOf: r.SlaveOf, Uplink: r.IsUplink,
	}
	return out, addr(r.IP) == ip && r.Port != ""
}

// Project inventory explicitly so serial numbers never enter the public
// schema, even as nullable fields.
type moduleInfo struct {
	IP           string  `json:"ip"`
	Index        int64   `json:"index"`
	Description  *string `json:"description"`
	Type         *string `json:"type"`
	Parent       *int64  `json:"parent"`
	Name         *string `json:"name"`
	Class        *string `json:"class"`
	Position     *int64  `json:"pos"`
	HWVersion    *string `json:"hw_ver"`
	FWVersion    *string `json:"fw_ver"`
	SWVersion    *string `json:"sw_ver"`
	Model        *string `json:"model"`
	FRU          *bool   `json:"fru"`
	Creation     *string `json:"creation"`
	LastDiscover *string `json:"last_discover"`
}

func moduleRow(ip netip.Addr, r sdk.DeviceModule) (moduleInfo, bool) {
	return moduleInfo{
		IP: r.IP, Index: r.Index, Description: r.Description, Type: r.Type, Parent: r.Parent,
		Name: r.Name, Class: r.Class, Position: r.Position, HWVersion: r.HWVersion,
		FWVersion: r.FWVersion, SWVersion: r.SWVersion, Model: r.Model, FRU: r.FRU,
		Creation: r.Creation, LastDiscover: r.LastDiscover,
	}, addr(r.IP) == ip
}

func (s *Service) deviceRelations() []operator.Operation {
	d := s.reader.Devices
	neighbors := input(object{
		"device": text(45), "scope": object{"type": "string", "enum": []string{"depth", "cloud", "all"}},
		"hops": boundedInt(1, 8), "vlan": boundedInt(1, 4095), "limit": listLimit(),
	}, "device")
	ops := []operator.Operation{
		deviceRows(s, "ips", "查询清单设备的接口地址和子网。", d.IPs, func(ip netip.Addr, r sdk.DeviceIP) (sdk.DeviceIP, bool) { return r, addr(r.IP) == ip }),
		deviceRows(s, "ports", "列出设备端口状态和聚合关系。", d.Ports, interfaceRow),
		deviceRows(s, "vlans", "列出设备已知的 VLAN。", d.VLANs, func(ip netip.Addr, r sdk.DeviceVLAN) (sdk.DeviceVLAN, bool) { return r, addr(r.IP) == ip }),
		deviceRows(s, "port_vlans", "查询设备各端口 VLAN 成员。", d.PortVLANs, func(ip netip.Addr, r sdk.DevicePortVLAN) (sdk.DevicePortVLAN, bool) { return r, addr(r.IP) == ip }),
		deviceRows(s, "modules", "查询设备硬件模块、型号和版本。", d.Modules, moduleRow),
		deviceRows(s, "power_modules", "查询设备 PoE 模块和供电统计。", d.PowerModules, func(ip netip.Addr, r sdk.DevicePowerModule) (sdk.DevicePowerModule, bool) { return r, addr(r.IP) == ip }),
		deviceRows(s, "powered_ports", "列出设备 PoE 端口的功率与状态。", d.PoweredPorts, func(ip netip.Addr, r sdk.DevicePortPower) (sdk.DevicePortPower, bool) { return r, addr(r.IP) == ip }),
		deviceRows(s, "wireless_ports", "列出无线端口、信道和功率。", d.WirelessPorts, func(ip netip.Addr, r sdk.DevicePortWireless) (sdk.DevicePortWireless, bool) {
			return r, addr(r.IP) == ip
		}),
		deviceRows(s, "ssids", "查询设备无线网络标识。", d.SSIDs, func(ip netip.Addr, r sdk.DevicePortSSID) (sdk.DevicePortSSID, bool) { return r, addr(r.IP) == ip }),
		s.read("device.neighbors", "按跳数或 VLAN 查询授权范围内的拓扑节点和连接。", neighbors, operator.ResultSchemaFor[topology](), s.neighbors),
	}
	return operator.DeclareAccess(ops, []operator.AccessGroup{
		{Effect: "collect", Scope: "device_filter", Permission: "online_read", Names: "device.ips device.ports device.vlans device.port_vlans device.modules device.power_modules device.powered_ports device.wireless_ports device.neighbors"},
		{Effect: "collect", Scope: "device_filter", Permission: "sensitive_read", Names: "device.ssids"},
	})
}

type topology struct {
	Nodes page[string] `json:"nodes"`
	Links page[edge]   `json:"links"`
}

type edge struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Speed string `json:"speed"`
}

func (s *Service) neighbors(ctx context.Context, a scope, args object) (object, error) {
	ip, err := a.target(value(args, "device"))
	if err != nil {
		return nil, err
	}
	opts := sdk.NeighborOptions{Scope: sdk.NeighborScope(value(args, "scope")), Hops: optInt(args, "hops"), VLAN: optInt(args, "vlan")}
	if _, present := args["vlan"]; present && (opts.VLAN == nil || *opts.VLAN < 1 || *opts.VLAN > 4095) {
		return nil, operator.ErrArguments
	}
	graph, err := s.reader.Devices.Neighbors(ctx, ip, opts)
	if err != nil {
		return nil, err
	}
	if graph.CenterNode != nil && addr(*graph.CenterNode) != ip {
		return nil, operator.ErrResult
	}
	p := topology{Nodes: newPage[string](args), Links: newPage[edge](args)}
	for _, node := range graph.Data.Nodes {
		if a.permits(addr(node.ID)) && !p.Nodes.add(node.ID) {
			break
		}
	}
	p.Links.remaining = p.Nodes.remaining
	for _, e := range graph.Data.Links {
		if a.permits(addr(e.FromID)) && a.permits(addr(e.ToID)) && !p.Links.add(edge{From: e.FromID, To: e.ToID, Speed: e.Speed}) {
			break
		}
	}
	return observation(p), nil
}
