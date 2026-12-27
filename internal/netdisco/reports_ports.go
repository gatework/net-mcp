package netdisco

import (
	"context"

	sdk "github.com/gatework/go-netdisco"
	"github.com/gatework/netops/v2/operator"
)

type portStatus struct {
	Device string  `json:"device"`
	Port   string  `json:"port"`
	State  *string `json:"state"`
}

type reportLink struct {
	Device     string `json:"device"`
	Port       string `json:"port"`
	PeerDevice string `json:"peer_device"`
	PeerPort   string `json:"peer_port"`
}

type duplexMismatch struct {
	reportLink
	Duplex     *string `json:"duplex"`
	PeerDuplex *string `json:"peer_duplex"`
}

type vlanMismatch struct {
	reportLink
	VLANs     []string `json:"vlans"`
	PeerVLANs []string `json:"peer_vlans"`
	OnlyLocal string   `json:"only_local"`
	OnlyPeer  string   `json:"only_peer"`
}

func (r reportLink) owner() reportOwner {
	if r.Port == "" || r.PeerPort == "" {
		return reportOwner{}
	}
	return linkOwner(r.Device, r.PeerDevice)
}

type portNodeCount struct {
	Device   string `json:"device"`
	Port     string `json:"port"`
	MACCount int64  `json:"mac_count"`
}

func (s *Service) portReports() []operator.Operation {
	r := s.reader.Reports
	return []operator.Operation{
		s.typedReport(reportSpec{name: "port.duplexmismatch", description: "核对链路两端双工模式不一致的端口。"},
			fixedReport(r.DuplexMismatches), func(row sdk.DuplexMismatchRow) (duplexMismatch, reportOwner) {
				link := reportLink{Device: row.LeftIP, Port: row.LeftPort, PeerDevice: row.RightIP, PeerPort: row.RightPort}
				return duplexMismatch{reportLink: link, Duplex: row.LeftDuplex, PeerDuplex: row.RightDuplex}, link.owner()
			}),
		s.typedReport(reportSpec{name: "port.halfduplex", description: "查询当前以半双工模式运行的端口。"},
			fixedReport(r.HalfDuplexPorts), func(row sdk.HalfDuplexPortRow) (portStatus, reportOwner) {
				return portStatus{Device: row.IP, Port: row.Port, State: row.Duplex}, portOwner(row.IP, row.Port)
			}),
		s.typedReport(reportSpec{name: "port.portadmindown", description: "查看配置为关闭的端口。"},
			fixedReport(r.AdministrativelyDownPorts), func(row sdk.AdministrativelyDownPortRow) (portStatus, reportOwner) {
				return portStatus{Device: row.IP, Port: row.Port, State: row.UpAdmin}, portOwner(row.IP, row.Port)
			}),
		s.typedReport(reportSpec{name: "port.portblocking", description: "查询生成树阻塞或异常端口。"},
			fixedReport(r.BlockingPorts), func(row sdk.BlockingPortRow) (portStatus, reportOwner) {
				return portStatus{Device: row.IP, Port: row.Port, State: row.STP}, portOwner(row.IP, row.Port)
			}),
		s.typedReport(reportSpec{
			name: "port.portmultinodes", description: "查找连接多个活跃终端的有线端口，可按 VLAN 过滤。",
			params: object{"vlan": boundedInt(0, 4095)},
		}, func(ctx context.Context, args object) ([]sdk.PortMultipleNodesRow, error) {
			return r.PortsWithMultipleNodes(ctx, optInt(args, "vlan"))
		}, func(row sdk.PortMultipleNodesRow) (portNodeCount, reportOwner) {
			return portNodeCount{Device: row.IP, Port: row.Port, MACCount: row.MACCount}, portOwner(row.IP, row.Port)
		}),
		s.typedReport(reportSpec{name: "port.portserrordisabled", description: "查询错误禁用端口和禁用原因。"},
			fixedReport(r.ErrorDisabledPorts), func(row sdk.ErrorDisabledPortRow) (portStatus, reportOwner) {
				return portStatus{Device: row.IP, Port: row.Port, State: &row.Reason}, portOwner(row.IP, row.Port)
			}),
		s.typedReport(reportSpec{
			name: "port.portswithmostvlans", description: "查询承载 VLAN 数超过阈值的端口。",
			params: object{"threshold": boundedInt(0, 4095)},
		}, func(ctx context.Context, args object) ([]sdk.PortVLANCountRow, error) {
			return r.PortsWithMostVLANs(ctx, optInt(args, "threshold"))
		}, func(row sdk.PortVLANCountRow) (sdk.PortVLANCountRow, reportOwner) {
			return row, portOwner(row.IP, row.Port)
		}),
		s.typedReport(reportSpec{name: "port.portvlanmismatch", description: "比较链路两端 VLAN 成员，保留各端独有的 VLAN。"},
			fixedReport(r.VLANMismatches), func(row sdk.VLANMismatchRow) (vlanMismatch, reportOwner) {
				link := reportLink{
					Device: field(row.LeftIP), Port: field(row.LeftPort),
					PeerDevice: field(row.RightIP), PeerPort: field(row.RightPort),
				}
				return vlanMismatch{
					reportLink: link, VLANs: row.LeftVLANs, PeerVLANs: row.RightVLANs,
					OnlyLocal: row.OnlyLeftVLANs, OnlyPeer: row.OnlyRightVLANs,
				}, link.owner()
			}),
	}
}
