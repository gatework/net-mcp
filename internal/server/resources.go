package server

import (
	"maps"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/netops/v2/operator"
)

// A resource is a directory, never a second execution path. Only use the
// operations and argument names already projected for this particular view.
type capability struct {
	Fingerprint string   `json:"sha256"`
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
	contract, err := operator.DescribeContract(op)
	if err != nil {
		panic("invalid projected operation")
	}
	item := capability{Fingerprint: contract.Fingerprint, Operation: op.ID, Tool: tool, Description: op.Description, Effect: op.Effect, Permission: permission,
		Inputs: append([]string{}, slices.Sorted(maps.Keys(props))...), Required: op.InputSchema["required"]}
	if action == "model" || action == "reproject" {
		table, _ := props["table"].(map[string]any)
		item.Tables = table["enum"]
	}
	d[module] = append(d[module], item)
}

func (d directory) register(server *mcp.Server, audit catalogAudit) {
	// Build the suite strictly from this already authorized view, including
	// compact dispatch entry points. Do not consult the global registry.
	if len(d) == 0 {
		return
	}
	views := maps.Clone(d)
	var suite []capability
	for _, items := range d {
		suite = append(suite, items...)
	}
	views["suite"] = suite
	for module, items := range views {
		slices.SortFunc(items, func(a, b capability) int { return strings.Compare(a.Operation, b.Operation) })
		registerJSON(server, "gatework://capabilities/"+module, module+" capabilities", "当前授权范围内的操作、调用入口、参数与模型表。", struct {
			Schema     string       `json:"schema"`
			Module     string       `json:"module"`
			Operations []capability `json:"operations"`
		}{"gatework.capabilities.v1", module, items})
		if module == "fabric" {
			// Include the optional Baseline correlation only in a directory
			// that already advertises both domains in this authorized view.
			examples := items
			for _, candidate := range d["netops"] {
				if candidate.Operation == fabricCompliance {
					examples = append(slices.Clip(items), candidate)
					break
				}
			}
			registerFabricGuides(server, examples)
			registerFabricReceipts(server, items, audit)
		}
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
	case "port.check", "clock.check", "access.check", "uplink.check":
		if op.Effect == "read" && strings.HasPrefix(op.ID, "netops.") {
			a.OpenWorldHint = new(false)
			a.IdempotentHint = true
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
	if usesFabricIdentity(op.ID) {
		live := op.Effect == "collect"
		a.OpenWorldHint = new(live)
		a.ReadOnlyHint = !live
		a.IdempotentHint = !live
		a.DestructiveHint = new(false)
	}
	if op.Effect == "operator_cli" {
		a.OpenWorldHint = new(false)
	}
	return a
}

func wirelessEvidenceRead(action string) bool {
	switch action {
	case "coverage", "redundancy", "controller.list", "controller.get", "collection.resolve", "ap.list", "ap.get", "ap.peers", "ap.check", "radio.list", "bss.list", "config.aps", "config.services", "service.check", "radio.check", "client.list",
		"client.associations", "auth.sessions", "client.diagnose", "assessment.list", "risk.summary", "risk.list", "risk.compare":
		return true
	}
	return false
}
