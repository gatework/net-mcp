package server

import (
	"cmp"
	"context"
	"maps"
	"reflect"
	"strings"

	"github.com/gatework/netops/v2/operator"
)

// BindCatalogs gives the endpoints built for one listener access to each
// other's advertised operations. No identity or grants are shared across calls.
func BindCatalogs(endpoints map[string]*Managed, environment string, native []operator.Operation) {
	byID := make(map[string]operator.Operation, len(native))
	for _, op := range native {
		byID[op.ID] = op
	}
	for _, endpoint := range endpoints {
		endpoint.native = byID
		endpoint.environment = cmp.Or(environment, "default")
		endpoint.endpoints = endpoints
	}
}

// projectSuggestion checks the same declarations and request-specific argument
// scope as invocation, without acquiring a job slot or running the provider.
func (m *Managed) projectSuggestion(ctx context.Context, id Identity, row map[string]any) bool {
	operation, _ := row["operation"].(string)
	module, _, found := strings.Cut(operation, ".")
	if !found {
		return false
	}
	path := "/mcp/" + module
	target := m.endpoints[path]
	if target == nil || target.environment != m.environment || id.Policy.Environment() != m.environment || id.Token.Environment != m.environment {
		return false
	}
	op, ok := target.registry.suggestion(operation)
	if !ok || !target.visible(id, op) {
		return false
	}
	op, ok = target.argumentGrants(id).project(op)
	if !ok {
		return false
	}
	if target.access[operation].Scope == "change" {
		return false
	}
	bound, args, hasHTTP, ok := suggestionArgs(row, m.environment, operation, path)
	if !ok {
		return false
	}
	name := nativeName(operation)
	var visible []operator.Operation
	if target.access[operation].Scope == "catalog" {
		if p, err := target.projection(ctx, id); err == nil && p != nil {
			visible = p.visible
		}
	}
	if _, code := target.authorizeArgs(ctx, id, op, bound, visible); code != "" {
		return false
	}
	nativeArgs := maps.Clone(bound)
	if _, explicit := args["environment"]; explicit {
		nativeArgs["environment"] = m.environment
	}
	if _, hasCLI := row["cli"]; hasCLI {
		source, ok := m.native[operation]
		if !ok {
			return false
		}
		cliArgs := maps.Clone(nativeArgs)
		cliArgs["environment"] = m.environment
		if !renderSuggestion(row, source, cliArgs) {
			return false
		}
	}
	if hasHTTP {
		row["http"] = map[string]any{"endpoint": path, "tool": name, "arguments": maps.Clone(bound)}
	}
	if len(nativeArgs) > 0 || args != nil {
		row["arguments"] = nativeArgs
	}
	return true
}

func suggestionArgs(row map[string]any, environment, operation, path string) (bound, args map[string]any, hasHTTP, ok bool) {
	args, ok = row["arguments"].(map[string]any)
	if !ok && row["arguments"] != nil {
		return nil, nil, false, false
	}
	bound = maps.Clone(args)
	if bound == nil {
		bound = map[string]any{}
	}
	if env, exists := bound["environment"]; exists {
		if env != environment {
			return nil, nil, false, false
		}
		delete(bound, "environment")
	}
	name := nativeName(operation)
	var h any
	h, hasHTTP = row["http"]
	if hasHTTP {
		wire, ok := h.(map[string]any)
		if !ok || wire["endpoint"] != path || wire["tool"] != name || !reflect.DeepEqual(wire["arguments"], bound) {
			return nil, nil, false, false
		}
	}
	return bound, args, hasHTTP, true
}

// An action embedded in evidence must be callable in this projected session.
func (r *catalogRegistry) stdioSuggestion(grants operator.Grants, row map[string]any) bool {
	id, _ := row["operation"].(string)
	op, ok := r.suggestion(id)
	if !ok {
		return false
	}
	if permitted, err := grants.Permits(op.Effect); err != nil || !permitted {
		return false
	}
	args, ok := row["arguments"].(map[string]any)
	if !ok && row["arguments"] != nil || r.ValidateArguments(id, args) != nil {
		return false
	}
	if _, present := row["http"]; present {
		module, _, _ := strings.Cut(id, ".")
		env, _ := args["environment"].(string)
		if _, _, _, valid := suggestionArgs(row, env, id, "/mcp/"+module); !valid {
			return false
		}
	}
	if _, present := row["cli"]; present {
		return renderSuggestion(row, op, args)
	}
	return true
}

// Always render CLI arguments from the same validated operation and scope as
// the structured action. Never forward a provider-supplied argument vector.
func renderSuggestion(row map[string]any, op operator.Operation, args map[string]any) bool {
	argv, err := op.CommandLine(args)
	if err != nil {
		return false
	}
	// Preserve the suite entry point when a cross-module query generated
	// it. Only the known literal prefix can survive, never supplied flags.
	if original, ok := row["cli"].([]any); ok && len(original) >= 2 && original[0] == "netops" && original[1] == "swtele" && len(argv) > 0 && argv[0] == "swtele" {
		argv = append([]string{"netops"}, argv...)
	}
	row["cli"] = argv
	return true
}
