package server

import (
	"encoding/json"
	"sync"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/gatework/netops/operator"
)

// Published registries validate during Call; newer suites also expose the
// same checks without invoking a provider. Cache standalone validators per
// registry for filtering suggestions and rechecking projected results.
type catalogRegistry struct {
	*operator.Registry
	schemas sync.Map
}

func newCatalogRegistry(ops []operator.Operation) (*catalogRegistry, error) {
	r, err := operator.NewRegistry(ops)
	if err != nil {
		return nil, err
	}
	return &catalogRegistry{Registry: r}, nil
}

func (r *catalogRegistry) ValidateArguments(id string, args map[string]any) error {
	if native, ok := any(r.Registry).(interface {
		ValidateArguments(id string, args map[string]any) error
	}); ok {
		return native.ValidateArguments(id, args)
	}
	op, ok := r.Lookup(id)
	if !ok {
		return operator.ErrNotFound
	}
	if args == nil {
		args = map[string]any{}
	}
	if !r.validate("in:"+id, op.InputSchema, args) {
		return operator.ErrArguments
	}
	return nil
}

func (r *catalogRegistry) ValidateResult(id string, result map[string]any) error {
	if native, ok := any(r.Registry).(interface {
		ValidateResult(id string, result map[string]any) error
	}); ok {
		return native.ValidateResult(id, result)
	}
	op, ok := r.Lookup(id)
	if !ok {
		return operator.ErrNotFound
	}
	if !r.validate("out:"+id, op.OutputSchema, result) {
		return operator.ErrResult
	}
	return nil
}

func (r *catalogRegistry) validate(key string, declaration, value map[string]any) bool {
	entry, ok := r.schemas.Load(key)
	if !ok {
		create := sync.OnceValue(func() *jsonschema.Resolved {
			body, err := json.Marshal(declaration)
			var schema jsonschema.Schema
			if err != nil || json.Unmarshal(body, &schema) != nil {
				return nil
			}
			resolved, err := schema.Resolve(nil)
			if err != nil {
				return nil
			}
			return resolved
		})
		entry, _ = r.schemas.LoadOrStore(key, create)
	}
	resolve, ok := entry.(func() *jsonschema.Resolved)
	if !ok {
		return false
	}
	schema := resolve()
	body, err := json.Marshal(value)
	var wire map[string]any
	return schema != nil && err == nil && json.Unmarshal(body, &wire) == nil && wire != nil && schema.Validate(wire) == nil
}
