package server

import "github.com/gatework/netops/operator"

// catalogRegistry adds only transport-specific suggestion filtering.
// The operation registry owns both validation and execution.
type catalogRegistry struct{ *operator.Registry }

func newCatalogRegistry(ops []operator.Operation) (*catalogRegistry, error) {
	r, err := operator.NewRegistry(ops)
	if err != nil {
		return nil, err
	}
	return &catalogRegistry{Registry: r}, nil
}
