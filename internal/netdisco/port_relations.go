package netdisco

import (
	"context"

	sdk "github.com/gatework/go-netdisco"
	"github.com/gatework/netops/v2/operator"
)

func portRows[T, R any](s *Service, name, desc string, load func(context.Context, sdk.PortRef) ([]T, error), project func(sdk.PortRef, T) (R, bool)) operator.Operation {
	in := input(object{"device": text(45), "port": text(256), "limit": listLimit()}, "device", "port")
	return relationList(s, "port."+name, desc, in, scope.portRef, load, project)
}

func portRelation[T, R any](s *Service, name, desc string, load func(context.Context, sdk.PortRef) (T, error), project func(scope, sdk.PortRef, T) (R, bool)) operator.Operation {
	in := input(object{"device": text(45), "port": text(256)}, "device", "port")
	return s.read("port."+name, desc, in, operator.ResultSchemaFor[R](), func(ctx context.Context, a scope, args object) (object, error) {
		ref, err := a.portRef(args)
		if err != nil {
			return nil, err
		}
		r, err := load(ctx, ref)
		if err != nil {
			return nil, err
		}
		out, ok := project(a, ref, r)
		if !ok {
			return nil, operator.ErrDenied
		}
		return observation(out), nil
	})
}

func atPort(ref sdk.PortRef, ip, port string) bool {
	return addr(ip) == ref.Device() && port == ref.Name()
}

type portProperties struct {
	ErrorDisableCause *string `json:"error_disable_cause"`
	RawSpeed          *int64  `json:"raw_speed"`
	FastStart         *bool   `json:"faststart"`
	IfIndex           *int64  `json:"ifindex"`
	AuthState         *string `json:"auth_state"`
	PortStatus        *string `json:"port_status"`
}

type portEvent struct {
	ID       int64   `json:"id"`
	Action   *string `json:"action"`
	Creation *string `json:"creation"`
}

func (s *Service) portRelations() []operator.Operation {
	p := s.reader.Ports
	ops := []operator.Operation{
		portRows(s, "vlans", "查询端口承载的 VLAN 详情。", p.VLANs, func(ref sdk.PortRef, r sdk.DeviceVLAN) (sdk.DeviceVLAN, bool) { return r, addr(r.IP) == ref.Device() }),
		portRows(s, "port_vlans", "查询端口 VLAN 原生和标签属性。", p.PortVLANs, func(ref sdk.PortRef, r sdk.DevicePortVLAN) (sdk.DevicePortVLAN, bool) {
			return r, atPort(ref, r.IP, r.Port)
		}),
		portRows(s, "ssids", "查询端口广播的 SSID 和 BSSID。", p.SSIDs, func(ref sdk.PortRef, r sdk.DevicePortSSID) (sdk.DevicePortSSID, bool) {
			return r, atPort(ref, r.IP, r.Port)
		}),
		portRows(s, "logs", "查询端口操作类型和时间，省略日志正文及操作者。", p.Logs, func(ref sdk.PortRef, r sdk.DevicePortLog) (portEvent, bool) {
			return portEvent{ID: r.ID, Action: r.Action, Creation: r.Creation}, atPort(ref, field(r.IP), field(r.Port))
		}),
		portRelation(s, "power", "查询端口 PoE 状态。", p.Power, func(_ scope, ref sdk.PortRef, r sdk.DevicePortPower) (sdk.DevicePortPower, bool) {
			return r, atPort(ref, r.IP, r.Port)
		}),
		portRelation(s, "wireless", "查询端口无线信道和功率。", p.Wireless, func(_ scope, ref sdk.PortRef, r sdk.DevicePortWireless) (sdk.DevicePortWireless, bool) {
			return r, atPort(ref, r.IP, r.Port)
		}),
		portRelation(s, "properties", "查询端口属性、认证状态和错误禁用原因。", p.Properties, func(_ scope, ref sdk.PortRef, r sdk.DevicePortProperties) (portProperties, bool) {
			return portProperties{ErrorDisableCause: r.ErrorDisableCause, RawSpeed: r.RawSpeed, FastStart: r.FastStart, IfIndex: r.IfIndex, AuthState: r.PAEAuthConfigState, PortStatus: r.PAEPortStatus}, atPort(ref, r.IP, r.Port)
		}),
		portRelation(s, "aggregate_master", "查找端口所在聚合组的主接口。", p.AggregateMaster, func(_ scope, ref sdk.PortRef, r sdk.DevicePort) (interfaceInfo, bool) {
			return interfaceRow(ref.Device(), r)
		}),
		portRelation(s, "neighbor", "查询端口直接相连的授权邻居。", p.Neighbor, func(a scope, _ sdk.PortRef, r sdk.Device) (deviceInfo, bool) {
			return describe(r), a.permits(addr(r.IP))
		}),
		portRelation(s, "last_node", "查询该端口最近发现的终端。", p.LastNode, func(_ scope, ref sdk.PortRef, r sdk.LastNode) (sighting, bool) { return sightingAt(ref, r.Node) }),
		portRows(s, "node_history", "查询端口历史及当前 MAC 记录。", p.Nodes, sightingAt),
		portRows(s, "active_nodes", "查询端口活跃 MAC 和时间范围。", p.ActiveNodes, func(ref sdk.PortRef, r sdk.Node) (sighting, bool) {
			row, ok := sightingAt(ref, r)
			return row, ok && !inactive(r)
		}),
		portRows(s, "nodes_with_age", "查询含观测时长的端口历史和当前 MAC。", p.NodesWithAge, func(ref sdk.PortRef, r sdk.NodeWithAge) (sighting, bool) {
			row, ok := sightingAt(ref, r.Node)
			row.Age = r.TimeLastAge
			return row, ok
		}),
	}
	return operator.DeclareAccess(ops, []operator.AccessGroup{
		{Effect: "collect", Scope: "device_filter", Permission: "online_read", Names: "port.vlans port.port_vlans port.power port.wireless port.properties port.aggregate_master port.neighbor"},
		{Effect: "collect", Scope: "device_filter", Permission: "sensitive_read", Names: "port.ssids port.logs port.last_node port.node_history port.active_nodes port.nodes_with_age"},
	})
}

type sighting struct {
	MAC          string  `json:"mac"`
	Device       string  `json:"device"`
	Port         string  `json:"port"`
	VLAN         string  `json:"vlan"`
	Active       *bool   `json:"active"`
	First        *string `json:"time_first"`
	Last         *string `json:"time_last"`
	Age          *string `json:"age,omitempty"`
	Uplink       *bool   `json:"uplink,omitempty"`
	Manufacturer *string `json:"manufacturer,omitempty"`
}

func inactive(r sdk.Node) bool {
	return r.Activity() == sdk.ActivityHistorical
}

func manufacturerName(m *sdk.Manufacturer) *string {
	if m == nil {
		return nil
	}
	return m.Company
}

func nodeRow(r sdk.Node) sighting {
	out := sighting{MAC: r.MAC, Device: r.Switch, Port: r.Port, VLAN: r.VLAN, Active: r.Active, First: r.TimeFirst, Last: r.TimeLast, Uplink: r.PortIsUplink}
	out.Manufacturer = manufacturerName(r.Manufacturer)
	return out
}

func sightingAt(ref sdk.PortRef, r sdk.Node) (sighting, bool) {
	return nodeRow(r), atPort(ref, r.Switch, r.Port)
}
