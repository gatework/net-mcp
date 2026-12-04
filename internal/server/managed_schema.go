package server

import (
	"maps"
	"slices"
	"strings"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/operator"
)

// A catalog view may include a query while withholding its file or export
// mode. Its advertised schema and runtime checks use the same argument grants.
type argumentGrants struct{ artifacts, export bool }

func (m *Managed) argumentGrants(id Identity) argumentGrants {
	return m.catalogArguments(id.Policy.CatalogAccess(id.Token))
}

func (m *Managed) catalogArguments(key security.CatalogAccess) argumentGrants {
	return argumentGrants{
		artifacts: m.ceiling["sensitive_read"] && fullCoverage(key, "sensitive_read"),
		export:    m.ceiling["save"] && key.Allows(m.module, "save", true),
	}
}

func (g argumentGrants) allows(op operator.Operation, key string) bool {
	return (g.artifacts || !artifactInput(op, key)) && (g.export || key != "export" || op.Effect == "operator_cli")
}

func (g argumentGrants) project(op operator.Operation) (operator.Operation, bool) {
	if g.export && g.artifacts {
		return op, true
	}
	props, _ := op.InputSchema["properties"].(map[string]any)
	var hidden []string
	for key := range props {
		if !g.allows(op, key) {
			hidden = append(hidden, key)
		}
	}
	if len(hidden) == 0 {
		return op, true
	}
	schema := maps.Clone(op.InputSchema)
	if !availableInputs(schema, hidden) {
		return op, false
	}
	properties := maps.Clone(props)
	for _, key := range hidden {
		delete(properties, key)
	}
	schema["properties"] = properties
	for _, logic := range []string{"oneOf", "anyOf"} {
		choices, ok := schema[logic].([]any)
		if !ok {
			continue
		}
		var allowed []any
		for _, choice := range choices {
			node, _ := choice.(map[string]any)
			if availableInputs(node, hidden) {
				allowed = append(allowed, choice)
			}
		}
		if len(allowed) == 0 {
			return op, false
		}
		schema[logic] = allowed
	}
	if node, ok := schema["not"].(map[string]any); ok && !availableInputs(node, hidden) {
		delete(schema, "not")
	}
	op.InputSchema = schema
	op.Description = projectedDescription(op, hidden)
	return op, true
}

// Drop usage examples that require a withheld parameter. The descriptions
// are native catalog text, never text supplied by a caller or a device.
func projectedDescription(op operator.Operation, hidden []string) string {
	var kept strings.Builder
	for sentence := range strings.SplitAfterSeq(op.Description, "。") {
		if !slices.ContainsFunc(hidden, func(field string) bool { return strings.Contains(sentence, field) }) {
			kept.WriteString(sentence)
		}
	}
	if kept.Len() == 0 {
		return op.ID
	}
	return kept.String()
}

func availableInputs(node map[string]any, hidden []string) bool {
	switch required := node["required"].(type) {
	case []string:
		return !slices.ContainsFunc(required, func(s string) bool { return slices.Contains(hidden, s) })
	case []any:
		return !slices.ContainsFunc(required, func(k any) bool { s, _ := k.(string); return slices.Contains(hidden, s) })
	default:
		return true
	}
}
