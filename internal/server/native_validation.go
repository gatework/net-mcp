package server

import (
	"context"
	"maps"
	"slices"

	"github.com/gatework/netops/v2/operator"
)

// catalogRegistry adds transport-specific defaults and suggestion filtering.
// The operation registry owns both validation and execution.
type catalogRegistry struct{ *operator.Registry }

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
	return &catalogRegistry{Registry: r}, nil
}
