package netdisco

import (
	"context"
	"net/netip"
	"slices"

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

func deviceSearchInput() object {
	props := object{"q": text(128), "ip": text(45), "limit": listLimit(), "matchall": object{"type": "boolean", "default": true}}
	var filters []any
	for _, key := range []string{"name", "location", "dns", "description", "mac", "model", "vendor", "models", "vendors", "os", "os_ver", "layers"} {
		props[key] = text(128)
		if slices.Contains([]string{"models", "vendors", "os", "os_ver", "layers"}, key) {
			props[key] = object{"type": "array", "items": text(128), "minItems": 1, "maxItems": 16}
		}
		filters = append(filters, object{"required": []string{key}})
	}
	schema := input(props)
	// Netdisco ignores q when explicit conditions are present. An exact IP
	// must also remain a hard constraint when combined with another filter.
	schema["oneOf"] = []any{
		object{"required": []string{"q"}},
		object{"anyOf": append([]any{object{"required": []string{"ip"}}}, filters...)},
	}
	schema["not"] = object{
		"required": []string{"ip", "matchall"}, "anyOf": filters,
		"properties": object{"matchall": object{"const": false}},
	}
	return schema
}

func deviceConditions(args object) (sdk.DeviceSearchOptions, error) {
	conditions := 0
	for key, v := range args {
		if key == "limit" || key == "matchall" {
			continue
		}
		conditions++
		if str, ok := v.(string); ok && !validQuery(str) {
			return sdk.DeviceSearchOptions{}, operator.ErrArguments
		}
		for _, str := range stringList(args, key) {
			if !validQuery(str) {
				return sdk.DeviceSearchOptions{}, operator.ErrArguments
			}
		}
	}
	if conditions == 0 || (conditions > 1 && args["q"] != nil) {
		return sdk.DeviceSearchOptions{}, operator.ErrArguments
	}
	if conditions > 1 && args["ip"] != nil && args["matchall"] == false {
		return sdk.DeviceSearchOptions{}, operator.ErrArguments
	}
	opts := sdk.DeviceSearchOptions{Q: value(args, "q"), Name: value(args, "name"), Location: value(args, "location"), DNS: value(args, "dns"), Description: value(args, "description"),
		MAC: value(args, "mac"), Models: slices.Concat([]string{value(args, "model")}, stringList(args, "models")), Vendors: slices.Concat([]string{value(args, "vendor")}, stringList(args, "vendors")),
		OS: stringList(args, "os"), OSVersions: stringList(args, "os_ver"), Layers: stringList(args, "layers"), MatchAll: optBool(args, "matchall")}
	if opts.MatchAll == nil {
		opts.MatchAll = new(true)
	}
	return opts, nil
}

func (s *Service) search(ctx context.Context, a scope, args object) (object, error) {
	opts, err := deviceConditions(args)
	if err != nil {
		return nil, err
	}
	const pageSize, maxPages = 100, 5
	opts.Fields = []sdk.DeviceField{sdk.DeviceFieldIP, sdk.DeviceFieldName, sdk.DeviceFieldDNS, sdk.DeviceFieldModel, sdk.DeviceFieldVendor,
		sdk.DeviceFieldOS, sdk.DeviceFieldOSVersion, sdk.DeviceFieldLastDiscover, sdk.DeviceFieldLastMACSuck, sdk.DeviceFieldLastARPNip}
	opts.Page = &sdk.PageOptions{Limit: pageSize}
	if ip := value(args, "ip"); ip != "" {
		target, err := a.target(ip)
		if err != nil {
			return nil, err
		}
		opts.IP = target.String()
	}
	p := newPage[deviceInfo](args)
	// Bound sparse scoped searches independently of the visible result count.
	for i := range maxPages {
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
		if i+1 == maxPages {
			p.truncate("scan_budget")
		}
	}
	if p.Count == 0 {
		return observation(p), nil
	}
	return observation(p, object{"operation": "netdisco.device.get", "arguments": object{"device": p.Rows[0].IP}}), nil
}
