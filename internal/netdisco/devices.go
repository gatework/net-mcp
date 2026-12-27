package netdisco

import (
	"context"
	"encoding/hex"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	sdk "github.com/gatework/go-netdisco"
	"github.com/gatework/netops/v2/operator"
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

func deviceFilterText(length int) object {
	schema := text(length)
	schema["pattern"] = `\S`
	schema["not"] = object{"enum": []string{"0", "false"}}
	return schema
}

func deviceSearchInput() object {
	q := deviceFilterText(128)
	q["not"] = object{"pattern": `^\s*(0|false)\s*$`}
	props := object{"q": q, "ip": deviceFilterText(45), "limit": listLimit(), "matchall": object{"type": "boolean", "default": true}}
	var filters []any
	for _, key := range []string{"name", "location", "dns", "description", "mac", "model", "vendor", "models", "vendors", "os", "os_ver", "layers"} {
		props[key] = deviceFilterText(128)
		if slices.Contains([]string{"models", "vendors", "os", "os_ver", "layers"}, key) {
			item := text(128)
			item["pattern"] = `\S`
			if key == "layers" {
				item["pattern"] = "^0*[1-7]$"
			}
			props[key] = object{
				"type": "array", "items": item, "minItems": 1, "maxItems": 16,
				"not": object{"enum": []any{[]string{"0"}, []string{"false"}}},
			}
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

func validDeviceFilter(args object, key string) bool {
	switch key {
	case "q", "ip", "name", "location", "dns", "description", "model", "vendor":
		s := value(args, key)
		if !validQuery(s) {
			return false
		}
		if key == "q" {
			s = strings.TrimSpace(s)
		}
		return s != "0" && s != "false"
	case "mac":
		raw := value(args, key)
		var mac net.HardwareAddr
		var err error
		if len(raw) == 12 {
			mac, err = hex.DecodeString(raw)
		} else {
			mac, err = net.ParseMAC(raw)
		}
		return err == nil && len(mac) == 6 && mac.String() != "00:00:00:00:00:00"
	case "models", "vendors", "os", "os_ver", "layers":
		values := stringList(args, key)
		if len(values) == 0 || len(values) == 1 && (values[0] == "0" || values[0] == "false") {
			return false
		}
		for _, v := range values {
			if !validQuery(v) {
				return false
			}
			if key == "layers" {
				n, err := strconv.ParseUint(v, 10, 8)
				if err != nil || n < 1 || n > 7 {
					return false
				}
			}
		}
		return true
	}
	return false
}

// A missing scalar must not add an empty selection to a repeated filter.
func selections(args object, key string) []string {
	many := stringList(args, key+"s")
	if v := value(args, key); v != "" {
		return slices.Concat([]string{v}, many)
	}
	return many
}

func deviceConditions(args object) (sdk.DeviceSearchOptions, error) {
	conditions := 0
	for key := range args {
		switch key {
		case "limit":
			continue
		case "matchall":
			if optBool(args, key) == nil {
				return sdk.DeviceSearchOptions{}, operator.ErrArguments
			}
		default:
			if !validDeviceFilter(args, key) {
				return sdk.DeviceSearchOptions{}, operator.ErrArguments
			}
			conditions++
		}
	}
	if conditions == 0 || (conditions > 1 && args["q"] != nil) {
		return sdk.DeviceSearchOptions{}, operator.ErrArguments
	}
	if conditions > 1 && args["ip"] != nil && args["matchall"] == false {
		return sdk.DeviceSearchOptions{}, operator.ErrArguments
	}
	opts := sdk.DeviceSearchOptions{Q: value(args, "q"), Name: value(args, "name"), Location: value(args, "location"), DNS: value(args, "dns"), Description: value(args, "description"),
		MAC: value(args, "mac"), Models: selections(args, "model"), Vendors: selections(args, "vendor"),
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
	// All validates every received page and rejects duplicate canonical
	// addresses across pages. Stop the iterator at the existing scan budget
	// even when most rows are outside the caller's authorized inventory.
	scanned := 0
	for row, err := range s.reader.Devices.All(ctx, opts) {
		if err != nil {
			return nil, err
		}
		scanned++
		ip := addr(row.IP)
		if a.permits(ip) && (opts.IP == "" || ip.String() == opts.IP) && !p.add(describe(row.Device)) {
			break
		}
		if scanned == maxPages*pageSize {
			p.truncate("scan_budget")
			break
		}
	}
	if p.Count == 0 {
		return observation(p), nil
	}
	return observation(p, object{"operation": "netdisco.device.get", "arguments": object{"device": p.Rows[0].IP}}), nil
}
