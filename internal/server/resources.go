package server

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/netops/v2/operator"
)

// A resource is a directory, never a second execution path. Only use the
// operations and argument names already projected for this particular view.
type capability struct {
	Operation   string   `json:"operation"`
	Tool        string   `json:"tool"`
	Description string   `json:"description"`
	Effect      string   `json:"effect"`
	Permission  string   `json:"permission,omitempty"`
	Inputs      []string `json:"inputs"`
	Required    any      `json:"required,omitempty"`
	Tables      any      `json:"tables,omitempty"`
}

type directory map[string][]capability

func (d directory) add(op operator.Operation, tool, permission string) {
	module, action, _ := strings.Cut(op.ID, ".")
	props, _ := op.InputSchema["properties"].(map[string]any)
	item := capability{Operation: op.ID, Tool: tool, Description: op.Description, Effect: op.Effect, Permission: permission,
		Inputs: append([]string{}, slices.Sorted(maps.Keys(props))...), Required: op.InputSchema["required"]}
	if action == "model" || action == "reproject" {
		table, _ := props["table"].(map[string]any)
		item.Tables = table["enum"]
	}
	d[module] = append(d[module], item)
}

func (d directory) register(server *mcp.Server) {
	for module, items := range d {
		slices.SortFunc(items, func(a, b capability) int { return strings.Compare(a.Operation, b.Operation) })
		uri := "gatework://capabilities/" + module
		resource := &mcp.Resource{URI: uri, Name: module + " capabilities", MIMEType: "application/json", Description: "当前授权范围内的操作、调用入口、参数与模型表。"}
		// Validated operation schemas are JSON values. Encode once per projection,
		// retaining no request, device identity, path or credential.
		raw, err := json.Marshal(struct {
			Schema     string       `json:"schema"`
			Module     string       `json:"module"`
			Operations []capability `json:"operations"`
		}{"gatework.capabilities.v1", module, items})
		if err != nil {
			panic("invalid projected catalog")
		}
		text := string(raw)
		server.AddResource(resource, func(ctx context.Context, _ *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{URI: uri, MIMEType: resource.MIMEType, Text: text}}}, nil
		})
	}
}

func serverCapabilities() *mcp.ServerCapabilities {
	return &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}, Resources: &mcp.ResourceCapabilities{}}
}

func annotations(op operator.Operation) *mcp.ToolAnnotations {
	permission, _ := op.ManagedAccess()
	a := &mcp.ToolAnnotations{ReadOnlyHint: permission == "online_read" || op.Effect == "read" || op.Effect == "operator_cli" ||
		strings.HasPrefix(op.ID, "netdisco.") && op.ID != "netdisco.refresh" && (op.Effect == "collect" || op.Effect == "verify")}
	_, action, _ := strings.Cut(op.ID, ".")
	switch action {
	case "current", "collections", "members", "model", "reproject", "compare":
		if op.Effect == "read" {
			a.OpenWorldHint = new(false)
		}
	case "refresh":
		if op.Effect == "collect" {
			a.OpenWorldHint = new(true)
		}
	}
	// Wireless atomic reads are pinned to local evidence.
	if op.Effect == "read" && strings.HasPrefix(op.ID, "wireless.") && wirelessEvidenceRead(action) {
		a.OpenWorldHint = new(false)
		a.IdempotentHint = true
	}
	if op.Effect == "operator_cli" {
		a.OpenWorldHint = new(false)
	}
	return a
}

func wirelessEvidenceRead(action string) bool {
	switch action {
	case "controller.list", "controller.get", "ap.list", "ap.get", "radio.list", "bss.list", "client.list",
		"client.associations", "auth.sessions", "client.diagnose", "assessment.list", "risk.list", "risk.compare":
		return true
	}
	return false
}
