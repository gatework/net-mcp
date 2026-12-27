package netdisco

import (
	"context"
	"net/netip"
	"strings"
	"time"

	sdk "github.com/gatework/go-netdisco"
	"github.com/gatework/netops/v2/operator"
)

type duplicateNetwork struct {
	Subnet string `json:"subnet"`
	Count  int64  `json:"count"`
}

type addressBinding struct {
	IP        string  `json:"ip"`
	MAC       *string `json:"mac"`
	DNS       *string `json:"dns"`
	TimeFirst *string `json:"time_first"`
	TimeLast  *string `json:"time_last"`
	Active    *bool   `json:"active"`
	Node      *bool   `json:"node"`
}

type nodeAddressCount struct {
	Device  string `json:"device"`
	Port    string `json:"port"`
	MAC     string `json:"mac"`
	IPCount int64  `json:"ip_count"`
}

type discoveredNeighbor struct {
	Device     string  `json:"device"`
	Port       string  `json:"port"`
	PeerDevice string  `json:"peer_device"`
	PeerPort   *string `json:"peer_port"`
	PeerType   *string `json:"peer_type"`
}

func (s *Service) networkReports() []operator.Operation {
	r := s.reader.Reports
	return []operator.Operation{
		s.typedReport(reportSpec{
			name: "ip.duplicateprivatenetworks", description: "查询全环境重复出现的私有网段及出现次数。", environment: true,
		}, fixedReport(r.DuplicatePrivateNetworks), func(row sdk.DuplicatePrivateNetworkRow) (duplicateNetwork, reportOwner) {
			return duplicateNetwork{Subnet: row.Subnet, Count: row.Count}, reportOwner{}
		}),
		s.typedReport(reportSpec{
			name: "ip.ipinventory", description: "查询指定网段的 IP 和 MAC 绑定。仅 IPv4 支持包含从未使用的地址。",
			environment: true, sensitive: true, params: subnetParams(true), required: "subnet",
		}, s.reportIPInventory, func(row sdk.IPInventoryRow) (addressBinding, reportOwner) {
			return addressBinding{
				IP: row.IP, MAC: row.MAC, DNS: row.DNS, TimeFirst: row.TimeFirst,
				TimeLast: row.TimeLast, Active: row.Active, Node: row.Node,
			}, reportOwner{}
		}),
		s.typedReport(reportSpec{
			name: "ip.subnets", description: "查看全环境各网段的地址数与利用率。Netdisco 2.117002 忽略 age_invert。",
			environment: true, params: subnetParams(false),
		}, s.reportSubnets, func(row sdk.SubnetUtilizationRow) (sdk.SubnetUtilizationRow, reportOwner) {
			return row, reportOwner{}
		}),
		s.typedReport(reportSpec{
			name: "node.nodemultiips", description: "查询有多个活跃 IP 的 MAC、交换机、端口及地址数。", sensitive: true,
		}, fixedReport(r.NodesWithMultipleIPs), func(row sdk.NodeMultipleIPsRow) (nodeAddressCount, reportOwner) {
			return nodeAddressCount{
				Device: row.Switch, Port: row.Port, MAC: row.MAC, IPCount: row.IPCount,
			}, portOwner(row.Switch, row.Port)
		}),
		s.typedReport(reportSpec{
			name: "node.nodesdiscovered", description: "列出两端均可见的 LLDP/CDP 邻居，可按对端标识或平台筛选。",
			sensitive: true, params: object{
				"remote_id":   text(128),
				"remote_type": object{"type": "array", "items": text(128), "minItems": 1, "maxItems": 16},
				"aps":         object{"type": "boolean"}, "phones": object{"type": "boolean"}, "matchall": object{"type": "boolean"},
			},
		}, func(ctx context.Context, args object) ([]sdk.DiscoveredNodeRow, error) {
			return r.DiscoveredNodes(ctx, &sdk.DiscoveredNodesOptions{
				RemoteID: value(args, "remote_id"), RemoteTypes: stringList(args, "remote_type"),
				IncludeAPs: optBool(args, "aps"), IncludePhones: optBool(args, "phones"), MatchAll: optBool(args, "matchall"),
			})
		}, func(row sdk.DiscoveredNodeRow) (discoveredNeighbor, reportOwner) {
			return discoveredNeighbor{
				Device: row.IP, Port: row.Port, PeerDevice: field(row.RemoteIP), PeerPort: row.RemotePort, PeerType: row.RemoteType,
			}, linkOwner(row.IP, field(row.RemoteIP))
		}),
	}
}

func subnetParams(inventory bool) object {
	props := object{
		"subnet":     text(49),
		"daterange":  object{"type": "string", "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2} to [0-9]{4}-[0-9]{2}-[0-9]{2}$"},
		"age_invert": object{"type": "boolean"},
	}
	if inventory {
		props["never"] = object{"type": "boolean"}
		props["upstream_limit"] = object{
			"type": "integer", "minimum": 1, "maximum": 8192,
			"description": "Netdisco 返回的地址数上限。limit 另行限制工具输出条数。",
		}
	}
	return props
}

// Validate before dispatch because the server can silently substitute a
// different network for invalid inputs and for IPv6 with 'never' enabled.
func validReportNetwork(subnet, dates string, never *bool) bool {
	if dates != "" {
		from, to, _ := strings.Cut(dates, " to ")
		start, startErr := time.Parse(time.DateOnly, from)
		end, endErr := time.Parse(time.DateOnly, to)
		if startErr != nil || endErr != nil || start.After(end) {
			return false
		}
	}
	if subnet == "" {
		return true
	}
	prefix, err := netip.ParsePrefix(subnet)
	ip := prefix.Addr()
	if err != nil {
		ip, err = netip.ParseAddr(subnet)
		if err != nil || ip.Zone() != "" {
			return false
		}
	}
	return never == nil || !*never || ip.Is4()
}

func (s *Service) reportIPInventory(ctx context.Context, args object) ([]sdk.IPInventoryRow, error) {
	opts := sdk.IPInventoryOptions{
		Subnet: value(args, "subnet"), DateRange: value(args, "daterange"),
		AgeInvert: optBool(args, "age_invert"), Never: optBool(args, "never"), Limit: optInt(args, "upstream_limit"),
	}
	if opts.Subnet == "" || !validReportNetwork(opts.Subnet, opts.DateRange, opts.Never) {
		return nil, operator.ErrArguments
	}
	return s.reader.Reports.IPInventory(ctx, &opts)
}

func (s *Service) reportSubnets(ctx context.Context, args object) ([]sdk.SubnetUtilizationRow, error) {
	opts := sdk.SubnetUtilizationOptions{
		Subnet: value(args, "subnet"), DateRange: value(args, "daterange"), AgeInvert: optBool(args, "age_invert"),
	}
	if !validReportNetwork(opts.Subnet, opts.DateRange, nil) {
		return nil, operator.ErrArguments
	}
	return s.reader.Reports.SubnetUtilization(ctx, &opts)
}
