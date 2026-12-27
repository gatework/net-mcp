package netdisco

import (
	"context"
	"maps"
	"net/netip"
	"slices"

	"github.com/gatework/netops/v2/operator"
)

// Report inputs are fixed per SDK method. A caller never chooses an upstream
// path, report tag, free-form query or output schema.
type reportSpec struct {
	name        string
	description string
	params      object
	required    string
	environment bool
	sensitive   bool
}

func (s *Service) reportOperations() []operator.Operation {
	return slices.Concat(
		s.deviceReports(),
		s.networkReports(),
		s.portReports(),
		s.vlanReports(),
		s.wirelessReports(),
	)
}

type reportQuery[T any] func(context.Context, object) ([]T, error)

// A link always requires both ends. A missing peer cannot turn a link into
// a single-device observation, even when the caller selected the local IP.
type reportOwner struct {
	device netip.Addr
	peer   netip.Addr
	link   bool
}

func deviceOwner(ip string) reportOwner {
	return reportOwner{device: addr(ip)}
}

func portOwner(ip, port string) reportOwner {
	if port == "" {
		return reportOwner{}
	}
	return deviceOwner(ip)
}

func linkOwner(ip, peer string) reportOwner {
	return reportOwner{device: addr(ip), peer: addr(peer), link: true}
}

func (o reportOwner) visible(a scope, target netip.Addr) bool {
	if !a.permits(o.device) || (o.link && !a.permits(o.peer)) {
		return false
	}
	return !target.IsValid() || o.device == target || o.peer == target
}

func fixedReport[T any](fetch func(context.Context) ([]T, error)) reportQuery[T] {
	return func(ctx context.Context, _ object) ([]T, error) { return fetch(ctx) }
}

func (s *Service) typedReport[T, R any](
	spec reportSpec,
	load reportQuery[T],
	project func(T) (R, reportOwner),
) operator.Operation {
	name := "report." + spec.name
	access := operator.AccessGroup{Effect: "collect", Permission: "online_read", Scope: "device_filter", Names: name}
	if spec.sensitive {
		access.Permission = "sensitive_read"
	}
	props := object{"limit": listLimit()}
	if spec.environment {
		access.Scope = "environment"
	} else {
		props["device"] = text(45)
	}
	maps.Copy(props, spec.params)
	in := input(props)
	if spec.required != "" {
		in["required"] = []string{spec.required}
	}

	run := func(ctx context.Context, a scope, args object) (object, error) {
		var target netip.Addr
		if raw := value(args, "device"); raw != "" {
			ip, err := a.target(raw)
			if err != nil {
				return nil, err
			}
			target = ip
		}
		rows, err := load(ctx, args)
		if err != nil {
			return nil, err
		}
		p := newPage[R](args)
		for _, row := range rows {
			record, owner := project(row)
			if !spec.environment && !owner.visible(a, target) {
				continue
			}
			if !p.add(record) {
				break
			}
		}
		// The IP inventory API has a separate upstream cap and no offset.
		if limit := optInt(args, "upstream_limit"); limit != nil && len(rows) >= *limit && !p.Truncated {
			p.truncate("upstream_limit")
		}
		return observation(p), nil
	}
	if spec.environment {
		run = environmentQuery(run)
	}
	op := s.read(name, spec.description, in, operator.ResultSchemaFor[page[R]](), run)
	return operator.DeclareAccess([]operator.Operation{op}, []operator.AccessGroup{access})[0]
}

func reportInterval() object {
	return object{
		"type":        "string",
		"pattern":     "^[1-9][0-9]{0,3} (hour|day|week|month|year)s?$",
		"description": "正整数加时间单位，例如 2 weeks 或 3 months。",
	}
}
