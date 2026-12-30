package server

import (
	"context"
	"maps"
	"slices"
	"sync"

	"github.com/gatework/netops/v2/operator"
)

// catalogRegistry adds transport-specific defaults and suggestion filtering.
// The operation registry owns both validation and execution.
type catalogRegistry struct {
	*operator.Registry
	suggestions map[string]func() operator.Operation
}

// suggestion returns a private, read-only descriptor. The registry still
// validates every argument and the transport rechecks the caller's grants.
// Neither identity nor projected fields belong in this index.
func (r *catalogRegistry) suggestion(id string) (operator.Operation, bool) {
	get, ok := r.suggestions[id]
	if !ok {
		return operator.Operation{}, false
	}
	return get(), true
}

func newCatalogRegistry(ops []operator.Operation) (*catalogRegistry, error) {
	ops = slices.Clone(ops)
	for i, op := range ops {
		switch op.ID {
		case "firemon.search", "firemon.search.live", "firemon.search.plan", "firemon.change.plan":
			if op.Invoke == nil {
				continue
			}
			// Default only at the MCP boundary, after validation. An existing
			// approval file retains its original review and interpretation.
			ops[i].Invoke = func(ctx context.Context, args map[string]any) (map[string]any, error) {
				if _, supplied := args["strict"]; !supplied && args["plan-file"] == nil {
					args = maps.Clone(args)
					if args == nil {
						args = map[string]any{}
					}
					args["strict"] = true
				}
				return op.Invoke(ctx, args)
			}
		}
	}
	r, err := operator.NewRegistry(ops)
	if err != nil {
		return nil, err
	}
	// Lookup deep-copies both schemas. Do that at most once per registered
	// action used in a continuation, never once per row or untrusted ID.
	index := make(map[string]func() operator.Operation, len(ops))
	for i := range ops {
		id := ops[i].ID
		index[id] = sync.OnceValue(func() operator.Operation {
			op, _ := r.Lookup(id)
			op.Invoke, op.OutputSchema = nil, nil
			return op
		})
	}
	return &catalogRegistry{Registry: r, suggestions: index}, nil
}
