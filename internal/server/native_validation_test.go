package server

import (
	"errors"
	"fmt"
	"testing"

	"github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/operator"
)

func TestNativeUsageIsDistinctFromProviderFailure(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		err  error
		code string
	}{
		{"typed selector rejection", fmt.Errorf("%w: provider detail", cli.ErrUsage), "invalid_arguments"},
		{"device error", errors.New("device rejected --select"), "operation_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			op := operator.Operation{ID: "netops.check", InputSchema: map[string]any{"properties": map[string]any{"select": map[string]any{"type": "array"}}}}
			result, code := managedResult(t.Context(), op, map[string]any{"select": []string{"site=campus"}}, nil, tc.err, nil, nil)
			if !result.IsError || code != tc.code {
				t.Fatalf("returned error=%v, code %s", result.IsError, code)
			}
		})
	}
}
