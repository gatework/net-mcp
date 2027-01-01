package server

import (
	"maps"
	"slices"
	"strings"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/v2/operator"
)

// A catalog view may include a query while withholding its file or export
// mode. Its advertised schema and runtime checks use the same argument grants.
type argumentGrants struct {
	artifacts, export, wirelessSensitive, pathPolicy bool
	identityFields                                   map[string]bool
	diagnosis                                        operator.DiagnosisAccess
}

func (m *Managed) argumentGrants(id Identity) argumentGrants {
	return m.catalogArguments(id.Policy.CatalogAccess(id.Token))
}

func (m *Managed) catalogArguments(key security.CatalogAccess) argumentGrants {
	return argumentGrants{
		pathPolicy:        m.pathPolicyVisible(key),
		diagnosis:         m.diagnosisAccess(key),
		identityFields:    fabricFields(func(f string) bool { return m.ceiling[f] && key.Field(f) }),
		wirelessSensitive: m.ceiling["sensitive_read"] && key.Allows("wireless", "sensitive_read", true),
		artifacts:         m.ceiling["sensitive_read"] && fullCoverage(key, "sensitive_read"),
		export:            m.ceiling["save"] && key.Allows(m.module, "save", true),
	}
}

func workflowLookupID(id string) bool {
	return id == "fabric.workflow" || id == "fabric.workflow.refresh" || id == "fabric.workflow.refresh.preview"
}

func fabricLookup(id string) bool {
	return workflowLookupID(id) || id == "fabric.object.resolve" || id == "fabric.endpoint.lookup" || id == "fabric.route.receipts" || id == "fabric.route.lookup"
}

func (g argumentGrants) allows(op operator.Operation, key string) bool {
	if op.ID == diagnosisID {
		switch key {
		case "since", "until":
			return g.diagnosis.StationHistory
		case "account":
			return g.diagnosis.Account
		case "policy-snapshot", "service":
			return g.diagnosis.PolicySnapshot
		}
	}
	if op.ID == pathID && (key == "policy-snapshot" || key == "service") {
		return g.pathPolicy
	}
	if workflowLookupID(op.ID) {
		switch key {
		case "source":
			return g.identityFields["ip"] || g.identityFields["mac"]
		case "target":
			return g.identityFields["ip"] || g.identityFields["mac"] || g.identityFields["hostname"]
		}
	}
	if fabricLookup(op.ID) {
		switch key {
		case "ip", "mac":
			return g.identityFields[key]
		case "name":
			return g.identityFields["hostname"]
		}
	}
	if strings.HasPrefix(op.ID, "wireless.") && (key == "include_sensitive" || key == "user" || key == "ssid") && !g.wirelessSensitive {
		return false
	}
	return (g.artifacts || !artifactInput(op, key)) && (g.export || key != "export" || op.Effect == "operator_cli")
}

func (g argumentGrants) project(op operator.Operation) (operator.Operation, bool) {
	if op.ID != pathID && op.ID != diagnosisID && !fabricLookup(op.ID) && g.export && g.artifacts && g.wirelessSensitive {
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
	if op.ID == diagnosisID && slices.Contains(hidden, "account") && properties["target"] != nil {
		schema["required"] = []string{"target"}
	}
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
	projectProhibition(schema, hidden, op.ID)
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

// Register the same bounds for native validation, discovery and execution.
// Never widen a provider's stricter constraint or mutate its personal catalog.
func managedInputSchema(schema map[string]any) map[string]any {
	props, _ := schema["properties"].(map[string]any)
	if props["rounds"] == nil && props["parallel"] == nil {
		return schema
	}
	out := maps.Clone(schema)
	props = maps.Clone(props)
	out["properties"] = props
	for key, upper := range map[string]int{"parallel": maxParallel, "rounds": maxRounds} {
		field, ok := props[key].(map[string]any)
		if !ok {
			continue
		}
		field = maps.Clone(field)
		props[key] = field
		if n, ok := wireNumber(field["maximum"]); !ok || n > float64(upper) {
			field["maximum"] = upper
		}
		if n, ok := wireNumber(field["minimum"]); key == "parallel" && (!ok || n < 1) {
			field["minimum"] = 1
		}
		if n, ok := wireNumber(field["default"]); ok && (n > float64(upper) || key == "parallel" && n < 1) {
			delete(field, "default")
		}
	}
	return out
}

// FiremonAI is a fixed-environment personal catalog. Reuse the HTTP argument
// projection so file and export modes cannot be reached through compact calls.
func FiremonAI(ops []operator.Operation) []operator.Operation {
	var visible []operator.Operation
	for _, op := range ops {
		permission, scope := op.ManagedAccess()
		if !strings.HasPrefix(op.ID, "firemon.") || scope != "environment" || op.Effect != permission || (permission != "read" && permission != "plan") {
			continue
		}
		if item, ok := (argumentGrants{}).project(op); ok {
			visible = append(visible, item)
		}
	}
	return visible
}

// Keep fleet requests exclusive to the managed plan/submit lifecycle. Apply
// the same input contract to direct tools, compact dispatch and discovery.
func interactiveSchema(schema map[string]any) map[string]any {
	fields, _ := schema["properties"].(map[string]any)
	sel, ok := fields["select"].(map[string]any)
	if !ok {
		return schema
	}
	out := maps.Clone(managedInputSchema(schema))
	bounded, _ := out["properties"].(map[string]any)
	props := maps.Clone(bounded)
	out["properties"] = props
	selection := maps.Clone(sel)
	if n, ok := wireNumber(selection["minItems"]); !ok || n < 1 {
		selection["minItems"] = 1
	}
	props["select"] = selection
	delete(props, "cloud-target")
	if props["all"] != nil {
		delete(props, "all")
		if choices, ok := out["oneOf"].([]any); ok {
			out["oneOf"] = slices.DeleteFunc(slices.Clone(choices), func(v any) bool {
				row, _ := v.(map[string]any)
				return !availableInputs(row, []string{"all"})
			})
		}
	}
	if availableInputs(out, []string{"select"}) {
		switch required := out["required"].(type) {
		case []any:
			out["required"] = append(slices.Clone(required), "select")
		case []string:
			out["required"] = append(slices.Clone(required), "select")
		default:
			out["required"] = []string{"select"}
		}
	}
	return out
}

func projectProhibition(schema map[string]any, hidden []string, id string) {
	if node, ok := schema["not"].(map[string]any); ok {
		if !availableInputs(node, hidden) {
			delete(schema, "not")
		} else if fabricLookup(id) {
			// A prohibited combination that mentions a withheld lookup
			// key is unreachable. Never leak hidden fields via schema logic.
			if choices, ok := node["anyOf"].([]any); ok {
				allowed := slices.DeleteFunc(slices.Clone(choices), func(v any) bool {
					term, _ := v.(map[string]any)
					return !availableInputs(term, hidden)
				})
				if len(allowed) == 0 {
					delete(schema, "not")
				} else {
					logic := maps.Clone(node)
					logic["anyOf"] = allowed
					schema["not"] = logic
				}
			}
		}
	}
}
