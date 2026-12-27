package netdisco

import (
	"context"

	sdk "github.com/gatework/go-netdisco"
	"github.com/gatework/netops/v2/operator"
)

// Leave contacts, serial numbers, free-form details and SNMP classes out
// of inventory reports. Only stable device and platform fields are needed.
type reportPlatform struct {
	IP       string  `json:"ip"`
	Name     *string `json:"name"`
	Location *string `json:"location"`
	Model    *string `json:"model"`
	Vendor   *string `json:"vendor"`
	OS       *string `json:"os"`
	Version  *string `json:"version"`
	Creation *string `json:"creation,omitempty"`
}

type reportAddress struct {
	IP    string  `json:"ip"`
	Name  *string `json:"name"`
	DNS   *string `json:"dns"`
	Alias string  `json:"alias,omitempty"`
}

type reportAddressCount struct {
	IP    string `json:"ip"`
	Name  string `json:"name"`
	Count int64  `json:"count"`
}

func inventoryReport(row sdk.DeviceInventoryRow) (reportPlatform, reportOwner) {
	return reportPlatform{
		IP: row.IP, Name: row.DeviceName, Model: row.Model, Vendor: row.Vendor,
		OS: row.OS, Version: row.Version, Location: row.Location,
	}, deviceOwner(row.IP)
}

func (s *Service) deviceReports() []operator.Operation {
	r := s.reader.Reports
	return []operator.Operation{
		s.typedReport(reportSpec{name: "device.deviceaddrnodns", description: "查询缺少 DNS 记录的设备接口地址。"},
			fixedReport(r.DeviceAddressesWithoutDNS), func(row sdk.DeviceAddressWithoutDNSRow) (reportAddress, reportOwner) {
				return reportAddress{IP: row.IP, Name: row.Name, DNS: row.DNS, Alias: row.Alias}, deviceOwner(row.IP)
			}),
		s.typedReport(reportSpec{name: "device.devicebylocation", description: "按位置查看设备清单和型号。"},
			fixedReport(r.DevicesByLocation), func(row sdk.DeviceLocationRow) (sdk.DeviceLocationRow, reportOwner) {
				return row, deviceOwner(row.IP)
			}),
		s.typedReport(reportSpec{name: "device.devicednsmismatch", description: "查找设备名称与 DNS 不一致的设备。"},
			fixedReport(r.DeviceDNSMismatches), func(row sdk.DeviceDNSMismatchRow) (reportAddress, reportOwner) {
				return reportAddress{IP: row.IP, DNS: row.DNS, Name: row.Name}, deviceOwner(row.IP)
			}),
		s.typedReport(reportSpec{name: "device.deviceinventory", description: "查询设备及机箱的型号、厂商和系统版本。"},
			fixedReport(r.DeviceInventory), inventoryReport),
		s.typedReport(reportSpec{name: "device.devicemultipleaddresses", description: "查看具有多个接口地址的设备和地址数。"},
			fixedReport(r.DevicesWithMultipleAddresses), func(row sdk.DeviceMultipleAddressesRow) (reportAddressCount, reportOwner) {
				return reportAddressCount{IP: row.IP, Name: row.DeviceName, Count: row.Count}, deviceOwner(row.IP)
			}),
		s.typedReport(reportSpec{name: "device.devicepoestatus", description: "查看设备的 PoE 模块、功率和供电端口统计。"},
			fixedReport(r.DevicePoEStatus), func(row sdk.DevicePoEStatusRow) (sdk.DevicePowerModule, reportOwner) {
				return row.DevicePowerModule, deviceOwner(row.IP)
			}),
		s.typedReport(reportSpec{name: "device.devicesharedaddresses", description: "查看全环境多台设备共享的接口地址及数量。", environment: true},
			fixedReport(r.SharedDeviceAddresses), func(row sdk.SharedDeviceAddressRow) (sdk.SharedDeviceAddressRow, reportOwner) {
				return row, reportOwner{}
			}),
		s.typedReport(reportSpec{name: "device.devicesmissingmodeloros", description: "列出缺少型号或操作系统的设备。"},
			fixedReport(r.DevicesMissingModelOrOS), inventoryReport),
		s.typedReport(reportSpec{
			name: "device.portutilization", description: "查询设备端口使用量，可调整停用端口计为空闲的时间。",
			params: object{
				"age_num":  boundedInt(1, 31),
				"age_unit": object{"type": "string", "enum": []string{"days", "weeks", "months", "years"}},
			},
		}, func(ctx context.Context, args object) ([]sdk.PortUtilizationRow, error) {
			return r.PortUtilization(ctx, &sdk.PortUtilizationOptions{AgeNum: optInt(args, "age_num"), AgeUnit: value(args, "age_unit")})
		}, func(row sdk.PortUtilizationRow) (sdk.PortUtilizationRow, reportOwner) {
			return row, deviceOwner(row.IP)
		}),
		s.typedReport(reportSpec{
			name: "device.recentlyaddeddevices", description: "查询一段时间内新登记的设备。", params: object{"since": reportInterval()},
		}, func(ctx context.Context, args object) ([]sdk.RecentlyAddedDeviceRow, error) {
			return r.RecentlyAddedDevices(ctx, value(args, "since"))
		}, func(row sdk.RecentlyAddedDeviceRow) (reportPlatform, reportOwner) {
			return reportPlatform{
				IP: row.IP, Name: &row.DeviceName, Model: row.Model, Vendor: row.Vendor, Location: row.Location,
				Creation: row.Creation, OS: row.OS, Version: row.OSVersion,
			}, deviceOwner(row.IP)
		}),
	}
}
