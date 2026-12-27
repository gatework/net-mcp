package netdisco

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	sdk "github.com/gatework/go-netdisco"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/operator"
)

type object = map[string]any

const (
	maxResult    = 64 << 10
	defaultLimit = 25
	maxLimit     = 100
)

func input(props object, required ...string) object {
	schema := object{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		schema["required"] = required
	}
	return schema
}

func text(length int) object {
	return object{"type": "string", "minLength": 1, "maxLength": length}
}

// Netdisco's Perl filters treat the literal string "0" as absent.
func nonzeroText(length int) object {
	schema := text(length)
	schema["not"] = object{"const": "0"}
	return schema
}

func listLimit() object {
	return object{"type": "integer", "minimum": 1, "maximum": maxLimit, "default": defaultLimit}
}

func value(args object, key string) string {
	s, _ := args[key].(string)
	return s
}

type query func(context.Context, scope, object) (object, error)

// Operations returns the native, credential-free query catalog. Personal
// catalogs expose only ordinary reads that can be filtered by inventory.
func (s *Service) Operations() []operator.Operation {
	node := input(object{"ip": text(45), "mac": text(17), "limit": listLimit()})
	node["oneOf"] = []any{object{"required": []string{"ip"}}, object{"required": []string{"mac"}}}
	search := deviceSearchInput()
	port := func() object {
		return input(object{"device": text(45), "port": text(256), "limit": listLimit()}, "device", "port")
	}
	kinds := object{"type": "string", "enum": []string{"error_disabled", "stp_blocking", "duplex_mismatch", "vlan_mismatch"}}
	issues := input(object{"kind": kinds, "device": text(45), "limit": listLimit()}, "kind")
	ops := []operator.Operation{
		s.read("node.locate", "在 Netdisco 用一个精确 IP 或 MAC 定位终端。分别检查 binding 和交换机观测，只有 confirmed 表示一小时内有唯一且非上联的活跃位置。", node, operator.ResultSchemaFor[page[Endpoint]](), s.locate),
		s.read("device.search", "用 q 或指定名称、管理 IP、厂商等条件筛选 Netdisco 设备，二者互斥。默认同时匹配。管理 IP 与其他条件组合时必须同时匹配。", search, operator.ResultSchemaFor[page[deviceInfo]](), s.search),
		s.read("device.get", "按管理 IP 查询 Netdisco 设备及最近发现、MAC 和 ARP 采集时间。", input(object{"device": text(45)}, "device"), operator.ResultSchemaFor[deviceInfo](), s.device),
		s.read("port.get", "按管理 IP 和原始接口名查询 Netdisco 端口状态、速率、双工、PVID 和 VLAN 成员。", port(), operator.ResultSchemaFor[portInfo](), s.port),
		s.read("port.issues", "查 Netdisco 错误禁用、STP 阻塞、双工或 VLAN 不一致报表，可按设备 IP 筛选。", issues, operator.ResultSchemaFor[page[portIssue]](), s.issues),
	}
	if s.personal == nil {
		ops = append(ops, s.read("port.nodes", "列出 Netdisco 指定端口活跃列表中的 MAC、VLAN、上联标记和观测时间。active 为空表示活跃状态未知。", port(), operator.ResultSchemaFor[page[activeNode]](), s.nodes))
	}
	ops = operator.DeclareAccess(ops, []operator.AccessGroup{
		{Effect: "collect", Permission: "online_read", Scope: "device_filter", Names: "node.locate device.search device.get port.get port.issues"},
		{Effect: "collect", Permission: "sensitive_read", Scope: "device_filter", Names: "port.nodes"},
	})
	ops = append(ops, s.deviceRelations()...)
	ops = append(ops, s.portRelations()...)
	ops = append(ops, s.searchOperations()...)
	ops = append(ops, s.reportOperations()...)
	ops = append(ops, s.administrativeReads()...)
	if s.personal != nil {
		ops = slices.DeleteFunc(ops, func(op operator.Operation) bool {
			permission, scope := op.ManagedAccess()
			return permission != "online_read" || scope != "device_filter"
		})
	}
	return ops
}

// Registry validation uses JSON values, but Invoke receives the original
// Go arguments. Normalize uncommon inputs (named strings, typed slices,
// json.Number) so a validated filter cannot silently disappear.
func readArguments(args object) (object, error) {
	for _, arg := range args {
		switch arg.(type) {
		case string, bool, int, float64, []string:
			continue
		}
		raw, err := json.Marshal(args)
		var wire object
		if err != nil || json.Unmarshal(raw, &wire) != nil {
			return nil, operator.ErrArguments
		}
		return wire, nil
	}
	return args, nil
}

func (s *Service) read(name, description string, in, out object, run query) operator.Operation {
	id := module + "." + name
	return operator.Operation{ID: id, Description: description, Effect: "collect", InputSchema: in, OutputSchema: out,
		Invoke: func(ctx context.Context, args object) (object, error) {
			ctx, cancel := context.WithTimeout(ctx, queryTimeout)
			defer cancel()
			select {
			case s.slots <- struct{}{}:
				defer func() { <-s.slots }()
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			a, err := s.scope(ctx)
			if err != nil {
				return nil, err
			}
			args, err = readArguments(args)
			if err != nil {
				return nil, err
			}
			doc, err := run(ctx, a, args)
			if err != nil {
				return queryFailure(id, err)
			}
			doc["schema"] = id + ".v1"
			b, err := json.Marshal(doc)
			if err != nil {
				return nil, operator.ErrResult
			}
			if len(b) > maxResult {
				return nil, failure.New(failure.CodeLimit, module).Because("result_budget")
			}
			return doc, nil
		}}
}

func queryFailure(id string, err error) (object, error) {
	var code string
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return nil, err
	case errors.Is(err, sdk.ErrInvalidArgument):
		return nil, operator.ErrArguments
	case errors.Is(err, sdk.ErrInvalidResponse):
		return nil, operator.ErrResult
	case errors.Is(err, sdk.ErrResponseTooLarge):
		code = "upstream_response_too_large"
	case sdk.IsNotFound(err):
		code = "not_found"
	default:
		return nil, err
	}
	doc := observation(nil)
	doc["schema"] = id + ".v1"
	doc["status"] = "error"
	doc["issues"] = []object{{"code": code}}
	return doc, nil
}

func observation(result any, next ...object) object {
	if next == nil {
		next = []object{}
	}
	return object{"status": "ok", "result": result, "evidence": []object{{"source": "netdisco", "queried_at": time.Now().UTC(), "live_device": false}},
		"issues": []object{}, "next_actions": next}
}

// A page counts visible rows only. Stop at whole rows and leave space for
// envelope metadata, a fixed-size object header and one drill-down action.
type page[T any] struct {
	Rows        []T    `json:"results"`
	Count       int    `json:"count"`
	Limit       int    `json:"limit"`
	Truncated   bool   `json:"truncated"`
	TruncatedBy string `json:"truncated_by,omitempty"`
	remaining   int
}

func newPage[T any](args object) page[T] {
	n := defaultLimit
	if limit := optInt(args, "limit"); limit != nil {
		n = *limit
	}
	return page[T]{Rows: []T{}, Limit: n, remaining: maxResult - 4096}
}

func (p *page[T]) truncate(reason string) {
	p.Truncated, p.TruncatedBy = true, reason
}

func (p *page[T]) add(row T) bool {
	if p.Truncated {
		return false
	}
	if p.Count >= p.Limit {
		p.truncate("count")
		return false
	}
	b, err := json.Marshal(row)
	if err != nil || len(b)+1 > p.remaining {
		p.truncate("bytes")
		return false
	}
	p.remaining -= len(b) + 1
	p.Rows = append(p.Rows, row)
	p.Count++
	return true
}

// QueryCatalog returns descriptions and schemas without a live installation.
// Only the runtime may attach handlers after loading the caller's scope.
func QueryCatalog() []operator.Operation {
	s := &Service{reader: new(sdk.Client)}
	ops := s.Operations()
	for i := range ops {
		ops[i].Invoke = nil
	}
	return ops
}
