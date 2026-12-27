package netdisco

import (
	"context"

	sdk "github.com/gatework/go-netdisco"
	"github.com/gatework/netops/v2/operator"
)

func vlanListRow(row sdk.DeviceVLANListRow) (sdk.DeviceVLANListRow, reportOwner) {
	return row, deviceOwner(row.IP)
}

func chunkSize() object {
	return object{
		"type": "integer", "minimum": 1, "maximum": 4096,
		"description": "每个字符串中包含的 VLAN 数。limit 单独限制设备行数。",
	}
}

func (s *Service) vlanReports() []operator.Operation {
	r := s.reader.Reports
	return []operator.Operation{
		s.typedReport(reportSpec{name: "vlan.devicevlancount", description: "查询每台设备登记的 VLAN 数。"},
			fixedReport(r.DeviceVLANCount), func(row sdk.DeviceVLANCountRow) (sdk.DeviceVLANCountRow, reportOwner) {
				return row, deviceOwner(row.IP)
			}),
		s.typedReport(reportSpec{
			name: "vlan.vlaninventory", description: "统计全环境各 VLAN 的设备与端口数量。", environment: true,
		}, fixedReport(r.VLANInventory), func(row sdk.VLANInventoryRow) (sdk.VLANInventoryRow, reportOwner) {
			return row, reportOwner{}
		}),
		s.typedReport(reportSpec{
			name: "vlan.vlanmultiplenames", description: "查找全环境使用多个名称的 VLAN。", environment: true,
		}, fixedReport(r.VLANMultipleNames), func(row sdk.VLANMultipleNamesRow) (sdk.VLANMultipleNamesRow, reportOwner) {
			return row, reportOwner{}
		}),
		s.typedReport(reportSpec{
			name: "vlan.vlansneverconfigured", description: "查找设备上未加入任何端口的 VLAN。", params: object{"chunk_size": chunkSize()},
		}, func(ctx context.Context, args object) ([]sdk.DeviceVLANListRow, error) {
			return r.VLANsNeverConfigured(ctx, optInt(args, "chunk_size"))
		}, vlanListRow),
		s.typedReport(reportSpec{
			name: "vlan.vlansonlyuplinks", description: "查找仅用于上联的 VLAN。", params: object{"chunk_size": chunkSize()},
		}, func(ctx context.Context, args object) ([]sdk.DeviceVLANListRow, error) {
			return r.VLANsOnlyOnUplinks(ctx, optInt(args, "chunk_size"))
		}, vlanListRow),
		s.typedReport(reportSpec{
			name: "vlan.vlansunused", description: "查找一段时间内没有启用接入口的 VLAN。",
			params: object{"chunk_size": chunkSize(), "since": reportInterval()},
		}, func(ctx context.Context, args object) ([]sdk.DeviceVLANListRow, error) {
			return r.UnusedVLANs(ctx, &sdk.UnusedVLANsOptions{ChunkSize: optInt(args, "chunk_size"), Since: value(args, "since")})
		}, vlanListRow),
	}
}
