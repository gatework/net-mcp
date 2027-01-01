package server

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/wireless/inspect"
)

const wirelessResolver = "wireless.collection.resolve"

// Never advertise discovery based on the operation name alone. Both readers
// must be visible, and the projected resolver must accept this exact operation.
func (idx *operationIndex) collectionReader(id string) (catalogEntry, bool) {
	short, wireless := strings.CutPrefix(id, "wireless.")
	if !wireless {
		return catalogEntry{}, false
	}
	target, ok := idx.byID[id]
	if !ok || target.op.Effect != "read" || target.entrypoint() != readTool || !schemaLists(target.op.InputSchema["required"], "collection_id") {
		return catalogEntry{}, false
	}
	e, ok := idx.byID[wirelessResolver]
	if !ok || e.op.Effect != "read" {
		return catalogEntry{}, false
	}
	props, _ := e.op.InputSchema["properties"].(map[string]any)
	operation, _ := props["operation"].(map[string]any)
	return e, schemaLists(operation["enum"], short)
}

func schemaLists(list any, want string) bool {
	switch values := list.(type) {
	case []string:
		return slices.Contains(values, want)
	case []any:
		return slices.Contains(values, any(want))
	}
	return false
}

// Only the compact read wrapper can request discovery. The two native
// operations still run their own authorization, validation and audit.
func (idx *operationIndex) resolveFirstPage(ctx context.Context, req *mcp.CallToolRequest, e catalogEntry, raw json.RawMessage, audit catalogAudit) (*mcp.CallToolResult, error) {
	resolver, visible := idx.collectionReader(e.op.ID)
	args := map[string]any{}
	if !visible || !decodeArguments(raw, &args) {
		return catalogResult(ctx, audit, "netops.operation.read", "invalid_arguments", nil), nil
	}
	if !validFirstPage(e, args) {
		return firstPageFailure(ctx, audit, e, args), nil
	}
	lookup := map[string]any{"operation": strings.TrimPrefix(e.op.ID, "wireless.")}
	for _, key := range []string{"environment", "device_key", "rule"} {
		if v, ok := args[key]; ok {
			lookup[key] = v
		}
	}
	params, valid := resolver.checkedRead(lookup)
	if !valid {
		return catalogResult(ctx, audit, "netops.operation.read", "invalid_arguments", nil), nil
	}
	ctx = inspect.WithCollectionGuard(ctx)
	reply, err := idx.invokeEntry(ctx, req, resolver, params)
	if err != nil || reply == nil || reply.IsError {
		return reply, err
	}
	var doc collectionSelection
	if !doc.decode(reply) {
		return failure(ctx, e.op.ID, "invalid_result"), nil
	}
	page := doc.Result
	if doc.Status != "ok" || page.Total != 1 || len(page.Rows) != 1 || page.Offset != 0 || page.NextOffset != 0 || !page.Rows[0].Recommended {
		// Forward the resolver's evidence gaps and scoped recovery actions.
		// A missing or ambiguous batch must never trigger a second read.
		return reply, nil
	}
	scope, choice := page.Scope, page.Rows[0]
	device, _ := lookup["device_key"].(string)
	rule, _ := lookup["rule"].(string)
	if !scope.AuthorizedOnly || scope.Operation != lookup["operation"] || scope.DeviceKey != device || scope.Rule != rule ||
		scope.Environment == "" || lookup["environment"] != nil && scope.Environment != lookup["environment"] ||
		scope.Devices < 1 || choice.Devices != scope.Devices || choice.CompleteDevices != scope.Devices || choice.CollectionID == "" {
		return failure(ctx, e.op.ID, "invalid_result"), nil
	}
	args["collection_id"] = choice.CollectionID
	props, _ := e.op.InputSchema["properties"].(map[string]any)
	if props["environment"] != nil {
		// An implicit personal environment must not drift between the two calls.
		args["environment"] = scope.Environment
	}
	params, valid = e.checkedRead(args)
	if !valid {
		return failure(ctx, e.op.ID, "invalid_result"), nil
	}
	return idx.invokeEntry(ctx, req, e, params)
}

// Describe the caller's own first-page arguments. Asking for the native
// collection_id here would defeat discovery. Do not mutate the catalog.
func firstPageFailure(ctx context.Context, audit catalogAudit, e catalogEntry, args map[string]any) *mcp.CallToolResult {
	const id = "netops.operation.read"
	if audit != nil && audit(ctx, id, "denied", "invalid_arguments") != nil {
		return failure(ctx, id, "audit_unavailable")
	}
	op := e.op
	op.InputSchema = maps.Clone(op.InputSchema)
	props, _ := op.InputSchema["properties"].(map[string]any)
	props = maps.Clone(props)
	delete(props, "collection_id")
	required := []string{}
	for key := range props {
		if schemaLists(op.InputSchema["required"], key) {
			required = append(required, key)
		}
	}
	slices.Sort(required)
	op.InputSchema["properties"], op.InputSchema["required"] = props, required
	err := operator.ErrArguments
	if raw, ok := args["target"]; ok && props["target"] != nil {
		target, _ := raw.(string)
		macOnly := op.ID == "wireless.auth.sessions" || op.ID == "wireless.service.check"
		if _, invalid := inspect.ExactTarget(target, macOnly); invalid != nil {
			err = cli.WithIssue(err, "target", "invalid_value")
		}
	}
	return validationFailure(ctx, op, err, args)
}

func validFirstPage(e catalogEntry, args map[string]any) bool {
	if _, pinned := args["collection_id"]; pinned {
		return false
	}
	if offset, ok := args["offset"]; ok && offset != float64(0) {
		return false
	}
	// Check all other required fields before accessing any evidence. This
	// placeholder is local to the schema and native filter checks.
	args["collection_id"] = "validation-only"
	body, ok := e.checkedRead(args)
	delete(args, "collection_id")
	var input inspect.ActionArguments
	return ok && json.Unmarshal(body, &input) == nil &&
		inspect.ValidateQuery(strings.TrimPrefix(e.op.ID, "wireless."), input.Query) == nil
}

// Reject malformed or out-of-scope payloads locally. Neither validation
// messages nor the requested identifier may cross the protocol boundary.
func (e catalogEntry) checkedRead(args map[string]any) (json.RawMessage, bool) {
	if e.validate(args) != nil {
		return nil, false
	}
	body, err := json.Marshal(args)
	return body, err == nil
}

type collectionSelection struct {
	Operation string                                 `json:"operation"`
	Status    string                                 `json:"status"`
	Result    inspect.Page[inspect.CollectionChoice] `json:"result"`
}

func (d *collectionSelection) decode(reply *mcp.CallToolResult) bool {
	body, ok := reply.StructuredContent.(json.RawMessage)
	return ok && json.Unmarshal(body, d) == nil && d.Operation == wirelessResolver
}
