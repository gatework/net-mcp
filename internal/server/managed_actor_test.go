package server

import (
	"testing"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/v2/operator"
)

func TestIdentityBindsNativeActorPerRequest(t *testing.T) {
	t.Parallel()
	parent := t.Context()
	first := WithIdentity(parent, Identity{Token: security.Token{Actor: "alice"}})
	second := WithIdentity(first, Identity{Token: security.Token{Actor: "bob"}})
	if operator.ManagedActor(parent) != "" || operator.ManagedActor(first) != "alice" || operator.ManagedActor(second) != "bob" {
		t.Fatal("request principal missing or shared across invocations")
	}
	if _, ok := caller(first); ok || operator.DeviceAuthorization(first) != nil {
		t.Fatal("a name alone must not confer authority")
	}
}
