package server

import (
	"context"
	"encoding/json"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	fabricoperator "github.com/gatework/fabric/operator"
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
		if !fabricQuery(c.Operation) && c.Operation != "fabric.collect.preview" {
			continue
		}
		args := map[string]any{"collection_id": "collection-id"}
		switch c.Operation {
		case "fabric.risk.evaluate", "fabric.risk.list":
			risk = true
			args["rule_id"] = "fabric.nve_peer_down"
		case "fabric.risk.compare":
			args = map[string]any{"before": "older-evaluation-id", "after": "newer-evaluation-id"}
		case "fabric.evidence.explain":
			args["evidence_id"] = "evidence-id"
		case "fabric.collect.preview":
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
