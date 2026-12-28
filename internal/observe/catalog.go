package observe

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/operator"
)

type object = map[string]any
type request struct {
	Device     string   `json:"device"`
	Port       string   `json:"port"`
	HostID     string   `json:"host_id"`
	ItemID     string   `json:"item_id"`
	Items      []string `json:"item_ids"`
	Query      string   `json:"query"`
	IP         string   `json:"ip"`
	MAC        string   `json:"mac"`
	Since      string   `json:"since"`
	From       *int64   `json:"from"`
	Till       *int64   `json:"till"`
	Collection string   `json:"collection_id"`
	Other      string   `json:"other_id"`
	Before     string   `json:"before"`
}
type window struct {
	From int64 `json:"from"`
	Till int64 `json:"till"`
}

func (q request) interval(now time.Time) (window, error) {
	if q.From != nil || q.Till != nil {
		if q.Since != "" || q.From == nil || q.Till == nil || *q.From < 0 || *q.Till > now.Unix() || *q.From > *q.Till || *q.Till-*q.From > 31*86400 {
			return window{}, operator.ErrArguments
		}
		return window{*q.From, *q.Till}, nil
	}
	d := time.Hour
	if q.Since != "" {
		var err error
		d, err = time.ParseDuration(q.Since)
		if err != nil || d < time.Second || d > 31*24*time.Hour {
			return window{}, operator.ErrArguments
		}
	}
	return window{now.Add(-d).Unix(), now.Unix()}, nil
}

type route struct {
	name, description, required, optional string
	schema                                object
}

func routes(module string) []route {
	common := []route{
		{"collections", "列出获准查看的本地证据批次，不访问上游。", "", "before", operator.ResultSchemaFor[batchPage]()},
		{"model", "按批次 ID 读取历史证据，不刷新。", "collection_id", "", operator.ResultSchemaFor[Snapshot]()},
		{"refresh", "在线读取绑定的单端口并显式保存独立证据批次，不触发设备发现。", "device port", "since from till", operator.ResultSchemaFor[Snapshot]()},
	}
	if module == "netdisco" {
		return common
	}
	common = append(common, route{"port.observe", "按清单设备 ID 与端口读取观测，区分采样时间、开放问题和窗口事件。", "device port", "since from till", operator.ResultSchemaFor[Snapshot]()},
		route{"binding.check", "核验显式绑定的来源、监控项归属和接口索引，缺失数据不可推断为正常。", "device port", "", operator.ResultSchemaFor[Snapshot]()})
	if module == "assurance" {
		return append(common,
			route{"binding.candidates", "列出已授权主机上的速率候选项，仅供人工复核。", "device port", "query", operator.ResultSchemaFor[candidates]()},
			route{"endpoint.locate", "按精确 IP 或 MAC 定位。仅唯一、活跃、近期且显式绑定的接入口可联合诊断。", "", "ip mac since from till", operator.ResultSchemaFor[location]()},
			route{"port.traffic", "校验 Netdisco 端口与绑定，再查询 Zabbix 收发速率。", "device port", "since from till", operator.ResultSchemaFor[Snapshot]()},
			route{"compare", "按两个明确的批次 ID 比较相同绑定的观测。", "collection_id other_id", "", operator.ResultSchemaFor[comparison]()})
	}
	return append(common,
		route{"host.search", "按主机名搜索已授权且已绑定的 Zabbix 主机。", "query", "", operator.ResultSchemaFor[hosts]()},
		route{"host.get", "按绑定的 Zabbix 主机 ID 查询监控状态。", "host_id", "", operator.ResultSchemaFor[host]()},
		route{"interface.list", "列出绑定主机的接口及可用性。", "host_id", "", operator.ResultSchemaFor[interfaces]()},
		route{"item.search", "在指定主机搜索速率候选项，候选项不会自动绑定。", "host_id", "query", operator.ResultSchemaFor[candidates]()},
		route{"item.get", "按主机和监控项 ID 查询已绑定的单项观测。", "host_id item_id", "", operator.ResultSchemaFor[sample]()},
		route{"problem.list", "列出已绑定监控项的未解决问题，包含窗口前发生的问题。", "host_id", "port", operator.ResultSchemaFor[monitoring]()},
		route{"event.list", "列出已绑定监控项的窗口内事件。", "host_id", "port since from till", operator.ResultSchemaFor[monitoring]()},
		route{"traffic", "按主机、速率监控项和时间范围获取流量。", "host_id item_id", "since from till", operator.ResultSchemaFor[Traffic]()},
		route{"traffic.batch", "批量读取同一主机已绑定的收发速率（最多 64 项），逐项报告失败。", "host_id item_ids", "since from till", operator.ResultSchemaFor[Traffic]()})
}

func (s route) input() object {
	props := object{}
	for k := range strings.FieldsSeq(s.required + " " + s.optional) {
		switch k {
		case "from", "till":
			props[k] = object{"type": "integer", "minimum": 0, "maximum": 9223372036854775}
		case "item_ids":
			props[k] = object{"type": "array", "minItems": 1, "maxItems": 64, "uniqueItems": true, "items": object{"type": "string", "pattern": numberID.String()}}
		case "host_id", "item_id":
			props[k] = object{"type": "string", "pattern": numberID.String()}
		default:
			props[k] = object{"type": "string", "minLength": 1, "maxLength": 256}
		}
	}
	schema := object{"type": "object", "properties": props, "additionalProperties": false}
	if s.required != "" {
		schema["required"] = strings.Fields(s.required)
	}
	if s.name == "endpoint.locate" {
		schema["oneOf"] = []any{object{"required": []string{"ip"}}, object{"required": []string{"mac"}}}
	}
	return schema
}

// Operations returns the reviewed catalog available to this installation.
func (r *Runtime) Operations(module string) []operator.Operation {
	var ops []operator.Operation
	switch module {
	case "netdisco":
		if r.Netdisco == nil {
			return nil
		}
		ops = r.Netdisco.Operations()
	case "zabbix", "assurance":
		if r.client == nil || module == "assurance" && r.Netdisco == nil {
			return nil
		}
	default:
		return nil
	}
	if len(r.bindings) == 0 {
		return ops
	}
	var extra []operator.Operation
	var groups []operator.AccessGroup
	for _, s := range routes(module) {
		effect, permission := "collect", "online_read"
		switch s.name {
		case "model", "collections", "compare":
			effect, permission = "read", "read"
		case "refresh":
			permission = "collect"
		}
		groups = append(groups, operator.AccessGroup{Effect: effect, Permission: permission, Scope: "device_filter", Names: s.name})
		extra = append(extra, operator.Operation{ID: module + "." + s.name, Description: s.description, Effect: effect, InputSchema: s.input(), OutputSchema: s.schema,
			Invoke: func(ctx context.Context, args object) (object, error) { return r.invoke(ctx, module, s.name, args) }})
	}
	return append(ops, operator.DeclareAccess(extra, groups)...)
}

type response struct {
	value  any
	status string
	codes  []string
}

func answer(value any, codes ...string) response {
	status := "ok"
	if len(codes) > 0 {
		status = "partial"
	}
	return response{value, status, codes}
}

func (r *Runtime) invoke(ctx context.Context, module, name string, args object) (object, error) {
	data, err := json.Marshal(args)
	var q request
	if err != nil || json.Unmarshal(data, &q) != nil {
		return nil, operator.ErrArguments
	}
	started := time.Now().UTC()
	w, err := q.interval(started)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	inv, err := r.inventory.Read(ctx, r.path)
	if err != nil {
		return nil, operator.ErrDenied
	}
	rows := r.visible(ctx, module, inv)
	if len(rows) == 0 {
		return nil, operator.ErrDenied
	}
	var out response
	mode := "online"
	switch name {
	case "model", "collections", "compare":
		mode = "historical"
		out, err = r.history(ctx, module, q, rows)
	default:
		select {
		case r.slots <- struct{}{}:
			defer func() { <-r.slots }()
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		out, err = r.query(ctx, module, name, q, w, rows, started)
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		if errors.Is(err, operator.ErrArguments) || errors.Is(err, operator.ErrDenied) || errors.Is(err, operator.ErrResult) {
			return nil, err
		}
		out = response{nil, "error", []string{errorCode(err)}}
	}
	issues := []object{}
	for _, code := range out.codes {
		issues = append(issues, object{"code": code})
	}
	doc := object{"schema": module + "." + name + ".v1", "status": out.status, "result": out.value, "issues": issues, "next_actions": out.continuations(module, name),
		"evidence": []object{{"source": module, "mode": mode, "queried_at": started, "live_device": false}}}
	raw, e := json.Marshal(doc)
	if e != nil {
		return nil, operator.ErrResult
	}
	if len(raw) > 1<<20 {
		return nil, failure.New(failure.CodeLimit, module).Because("result_budget")
	}
	return doc, nil
}

type target struct {
	binding
	device device.Device
}

func (r *Runtime) visible(ctx context.Context, module string, inv *device.Inventory) []target {
	var rows []target
	for _, b := range r.bindings {
		d, ok := inv.Lookup(b.DeviceID)
		if ok && d.Mgmt == b.Netdisco.Address && r.allowed(ctx, module, d) {
			rows = append(rows, target{b, d})
		}
	}
	return rows
}
