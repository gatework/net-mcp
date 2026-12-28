package server

import (
	"context"
	"encoding/json"
	"maps"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	fabricoperator "github.com/gatework/fabric/operator"
	"github.com/gatework/netops/v2/operator"
)

// Publish only static examples for authorized routes. Dynamic evidence is
// always obtained through an audited operation, never a resource URI.
func registerFabricGuides(srv *mcp.Server, items []capability) {
	type example struct {
		Operation string         `json:"operation"`
		Tool      string         `json:"tool"`
		Arguments map[string]any `json:"arguments"`
	}
	var examples []example
	risk := false
	for _, c := range items {
		if !usesFabricIdentity(c.Operation) {
			continue
		}
		args := map[string]any{"collection_id": "collection-id"}
		switch c.Operation {
		case "fabric.collections":
			args = map[string]any{}
		case fabricCompliance:
			args = map[string]any{"fabric_collection_id": "fabric-batch", "baseline_collection_id": "baseline-batch", "subject_id": "device-ref"}
		case "fabric.baseline.evaluate", "fabric.baseline.explain", "fabric.intent.drift", "fabric.maintenance.assess":
			args["subject_id"] = "device-ref"
		case "fabric.retry.review":
			args["previous_collection_id"] = "previous-batch"
		case "fabric.region.evaluate":
			args["region"], args["previous_collection_id"] = "west", "previous-batch"
		case "fabric.path.trace":
			args["source_id"], args["target_id"] = "source-endpoint-ref", "target-endpoint-ref"
		case "fabric.risk.evaluate", "fabric.risk.list", "fabric.risk.explain":
			if c.Operation == "fabric.risk.explain" {
				args["subject_id"] = "peer-ref"
			}
			risk = true
			args["rule_id"] = "fabric.nve_peer_down"
		case "fabric.risk.compare", "fabric.risk.recheck":
			args = map[string]any{"before": "older-evaluation-id", "after": "newer-evaluation-id"}
			if c.Operation == "fabric.risk.recheck" {
				args["subject_id"], args["rule_id"] = "peer-ref", "fabric.nve_peer_down"
			}
		case "fabric.evidence.explain":
			args["evidence_id"] = "evidence-id"
		case "fabric.collect.preview", "fabric.refresh.one":
			args["subject_id"], args["dimension"] = "device-ref", []string{"vpc"}
		case "fabric.change.preview":
			args["change"], args["vni"] = "vlan_vni_add", 10001
			args["source_id"], args["target_id"] = "source-object-id", "target-object-id"
		}
		if c.Tool == readTool || c.Tool == runTool {
			args = map[string]any{"operation": c.Operation, "arguments": args}
		}
		examples = append(examples, example{c.Operation, c.Tool, args})
	}
	if len(examples) != 0 {
		registerJSON(srv, "gatework://fabric/examples", "Fabric examples", "已授权的固定批次查询示例。请替换占位 ID。", map[string]any{
			"schema": "fabric.examples.v1", "examples": examples,
		})
	}
	if risk {
		registerJSON(srv, "gatework://fabric/risk-rules", "Fabric risk rules", "归档规则、覆盖条件与判定说明。以固定评估中记录的实际版本和判定为准。", map[string]any{
			"schema": "fabric.risk-rules.v1", "rules": fabricoperator.ArchivedRules(), "examples": map[string]string{
				"fabric.nve_peer_down":            "NVE 对端不可用",
				"fabric.nve_vni_down":             "VNI 未运行",
				"fabric.bgp_session_down":         "BGP 邻接未建立",
				"fabric.ospf_not_full":            "OSPF 邻接未达到 Full",
				"fabric.vpc_unhealthy":            "vPC 域未满足接入要求",
				"fabric.port_channel_member_down": "聚合成员未加入",
			},
			"interpretation": "缺少可比证据时保留未知。仅以同范围内更新的正向观测确认恢复。",
		})
	}
}

func registerJSON(server *mcp.Server, uri, name, description string, value any) {
	// Only validated schema fragments or static descriptors reach registration.
	raw, err := json.Marshal(value)
	if err != nil {
		panic("invalid projected catalog")
	}
	text := string(raw)
	resource := &mcp.Resource{URI: uri, Name: name, MIMEType: "application/json", Description: description}
	server.AddResource(resource, func(ctx context.Context, _ *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{URI: uri, MIMEType: resource.MIMEType, Text: text}}}, nil
	})
}

// Direct Fabric tools share the same deeply nested evidence structures. Keep
// the typed page, envelope and every field name in tools/list. Serve the full
// wire schema only for an operation in this authorized compact projection.
func compactFabricSchema(srv *mcp.Server, tool *mcp.Tool, op operator.Operation) {
	if !fabricoperator.IsAtomic(op.ID) {
		return
	}
	fields, _ := op.OutputSchema["properties"].(map[string]any)
	result, _ := fields["result"].(map[string]any)
	variants, _ := result["anyOf"].([]any)
	if len(variants) == 0 {
		return
	}
	page, _ := variants[0].(map[string]any)
	props, _ := page["properties"].(map[string]any)
	if props["coverage"] == nil || props["gap_count"] == nil {
		return
	}
	shape := maps.Clone(page)
	summary := make(map[string]any, len(props))
	for key, value := range props {
		node, _ := value.(map[string]any)
		typ, ok := node["type"]
		if !ok {
			return
		}
		summary[key] = map[string]any{"type": typ}
	}
	shape["properties"] = summary
	envelope := operator.WithResultSchema(shape)
	projected, _ := envelope["properties"].(map[string]any)
	for _, key := range []string{"operation", "result_version"} {
		if fields[key] != nil {
			projected[key] = fields[key]
		}
	}
	uri := "gatework://fabric/schemas/" + op.ID
	registerJSON(srv, uri, op.ID+" output schema", "当前授权操作的完整 JSON 输出契约。", tool.OutputSchema)
	tool.Meta["gatework.dev/output_schema"] = uri
	tool.OutputSchema = wireSchema(envelope)
}
