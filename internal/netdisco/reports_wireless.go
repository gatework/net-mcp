package netdisco

import (
	"context"

	sdk "github.com/gatework/go-netdisco"
	"github.com/gatework/netops/v2/operator"
)

type ssidAdvertisement struct {
	Device    string  `json:"device"`
	Port      string  `json:"port"`
	SSID      *string `json:"ssid"`
	BSSID     string  `json:"bssid"`
	Broadcast *bool   `json:"broadcast"`
}

type radioPower struct {
	Device   string   `json:"device"`
	Port     string   `json:"port"`
	Channel  int64    `json:"channel"`
	Power    *int64   `json:"power"`
	PowerDBm *float64 `json:"power_dbm"`
}

func ssidCount(row sdk.SSIDSummaryRow) (sdk.SSIDSummaryRow, reportOwner) {
	return row, reportOwner{}
}

func (s *Service) wirelessReports() []operator.Operation {
	r := s.reader.Reports
	return []operator.Operation{
		s.typedReport(reportSpec{
			name: "port.portssid.summary", description: "汇总全环境端口的 SSID 和广播状态。",
			environment: true, sensitive: true,
		}, fixedReport(r.SSIDSummary), ssidCount),
		s.typedReport(reportSpec{
			name: "port.portssid.detail", description: "按 SSID 查询通告端口和 BSSID。空字符串指定空名称。",
			params: object{"ssid": object{"type": "string", "maxLength": 128}}, required: "ssid", sensitive: true,
		}, func(ctx context.Context, args object) ([]sdk.SSIDPortRow, error) {
			return r.SSIDPorts(ctx, value(args, "ssid"))
		}, func(row sdk.SSIDPortRow) (ssidAdvertisement, reportOwner) {
			if row.Port == nil {
				return ssidAdvertisement{}, reportOwner{}
			}
			return ssidAdvertisement{
				Device: row.IP, Port: row.Port.Port, SSID: row.SSID, BSSID: row.BSSID, Broadcast: row.Broadcast,
			}, portOwner(row.IP, row.Port.Port)
		}),
		s.typedReport(reportSpec{
			name: "wireless.apchanneldist", description: "统计全环境 AP 无线信道分布。", environment: true,
		}, fixedReport(r.APChannelDistribution), func(row sdk.APChannelDistributionRow) (sdk.APChannelDistributionRow, reportOwner) {
			return row, reportOwner{}
		}),
		s.typedReport(reportSpec{name: "wireless.apclients", description: "查看 AP 各无线端口的客户端数量。"},
			fixedReport(r.APClients), func(row sdk.APClientsRow) (portNodeCount, reportOwner) {
				if row.Ports == nil {
					return portNodeCount{}, reportOwner{}
				}
				return portNodeCount{Device: row.IP, Port: row.Ports.Port, MACCount: row.MACCount}, portOwner(row.IP, row.Ports.Port)
			}),
		s.typedReport(reportSpec{name: "wireless.apradiochannelpower", description: "查询 AP 各无线端口使用的信道和功率。"},
			fixedReport(r.APRadioChannelPower), func(row sdk.APRadioChannelPowerRow) (radioPower, reportOwner) {
				return radioPower{
					Device: row.IP, Port: row.Port, Channel: row.Channel, Power: row.Power, PowerDBm: row.PowerDBm,
				}, portOwner(row.IP, row.Port)
			}),
		s.typedReport(reportSpec{
			name: "wireless.ssidinventory", description: "查询全环境 SSID 清单与广播数量。", environment: true, sensitive: true,
		}, fixedReport(r.SSIDInventory), ssidCount),
	}
}
