package netdisco

import (
	"context"
	"net/netip"
	"strings"
	"unicode"

	sdk "github.com/gatework/go-netdisco"
	"github.com/gatework/netops/operator"
)

type deviceInfo struct {
	IP           string  `json:"ip"`
	Name         *string `json:"name"`
	DNS          *string `json:"dns"`
	Model        *string `json:"model"`
	Vendor       *string `json:"vendor"`
	OS           *string `json:"os"`
	OSVersion    *string `json:"os_version"`
	LastDiscover *string `json:"last_discover"`
	LastMACSuck  *string `json:"last_macsuck"`
	LastARPNip   *string `json:"last_arpnip"`
}

func describe(d sdk.Device) deviceInfo {
	return deviceInfo{IP: d.IP, Name: d.Name, DNS: d.DNS, Model: d.Model, Vendor: d.Vendor, OS: d.OS,
		OSVersion: d.OSVersion, LastDiscover: d.LastDiscover, LastMACSuck: d.LastMACSuck, LastARPNip: d.LastARPNip}
}

func (a scope) target(raw string) (netip.Addr, error) {
	ip := addr(raw)
	if !ip.IsValid() {
		return netip.Addr{}, operator.ErrArguments
	}
	if !a.permits(ip) {
		return netip.Addr{}, operator.ErrDenied
	}
	return ip, nil
}

func (s *Service) device(ctx context.Context, a scope, args object) (object, error) {
	ip, err := a.target(value(args, "device"))
	if err != nil {
		return nil, err
	}
	d, err := s.reader.Devices.Get(ctx, ip)
	if err != nil {
		return nil, err
	}
	if addr(d.IP) != ip {
		return nil, operator.ErrResult
	}
	return observation(describe(d)), nil
}

func (s *Service) search(ctx context.Context, a scope, args object) (object, error) {
	for _, k := range []string{"name", "model", "vendor"} {
		if field, ok := args[k].(string); ok && (strings.TrimSpace(field) == "" || strings.ContainsAny(field, "*%") || strings.IndexFunc(field, unicode.IsControl) >= 0) {
			return nil, operator.ErrArguments
		}
	}
	const pageSize = 100
	opts := sdk.DeviceSearchOptions{
		Name: value(args, "name"), Models: []string{value(args, "model")}, Vendors: []string{value(args, "vendor")}, MatchAll: new(true),
		Fields: []sdk.DeviceField{sdk.DeviceFieldIP, sdk.DeviceFieldName, sdk.DeviceFieldDNS, sdk.DeviceFieldModel, sdk.DeviceFieldVendor,
			sdk.DeviceFieldOS, sdk.DeviceFieldOSVersion, sdk.DeviceFieldLastDiscover, sdk.DeviceFieldLastMACSuck, sdk.DeviceFieldLastARPNip},
		Page: &sdk.PageOptions{Limit: pageSize},
	}
	if ip := value(args, "ip"); ip != "" {
		target, err := a.target(ip)
		if err != nil {
			return nil, err
		}
		opts.IP = target.String()
	}
	p := newPage[deviceInfo](args)
	// Bound sparse scoped searches independently of the visible result count.
	for i := range 5 {
		opts.Page.Offset = i * pageSize
		rows, err := s.reader.Devices.Search(ctx, opts)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			ip := addr(row.IP)
			if a.permits(ip) && (opts.IP == "" || ip.String() == opts.IP) && !p.add(describe(row.Device)) {
				break
			}
		}
		if p.Truncated || len(rows) < pageSize {
			break
		}
		if i == 4 {
			p.truncate("scan_budget")
		}
	}
	if p.Count == 0 {
		return observation(p), nil
	}
	return observation(p, object{"operation": "netdisco.device.get", "arguments": object{"device": p.Rows[0].IP}}), nil
}
