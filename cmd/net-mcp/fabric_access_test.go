package main

import (
	"slices"
	"strings"
	"testing"

	fabric "github.com/gatework/fabric/operator"
	"github.com/gatework/net-mcp/internal/server"
)

// Native HTTP permissions and the routing audit must agree on the same
// operations. Withdrawing an entry also retires its fallback permission.
func TestFabricReviewedAccess(t *testing.T) {
	t.Parallel()
	rules := reviewedAccessRules(t)
	for _, op := range fabric.OperationsForEnvironment("lab", "artifacts") {
		permission, scope := op.ManagedAccess()
		want := []string{server.AccessFingerprint(op), permission, scope}
		if permission == "" || scope == "" || !slices.Equal(rules[op.ID], want) {
			t.Errorf("reviewed %s = %v, native declaration = %v", op.ID, rules[op.ID], want)
		}
		delete(rules, op.ID)
	}
	for id := range rules {
		if strings.HasPrefix(id, "fabric.") {
			t.Errorf("reviewed access for withdrawn operation %s", id)
		}
	}
}
