package main

import (
	"testing"

	"github.com/gatework/firemon/operator"
	"github.com/gatework/net-mcp/internal/server"
	native "github.com/gatework/netops/v2/operator"
)

func TestFiremonAICatalog(t *testing.T) {
	t.Parallel()
	nativeOps := operator.OperationsForEnvironment("lab", t.TempDir())
	ops := server.FiremonAI(nativeOps)
	r, err := native.NewRegistry(ops)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"search", "search.plan", "change.plan", "audit", "cache.status"} {
		if _, ok := r.Lookup("firemon." + id); !ok {
			t.Errorf("operation %q missing", id)
		}
	}
	for _, op := range ops {
		permission, scope := op.ManagedAccess()
		if scope != "environment" || permission != op.Effect || (permission != "read" && permission != "plan") {
			t.Errorf("unexpected grant on %s", op.ID)
		}
		fields, _ := op.InputSchema["properties"].(map[string]any)
		switch op.ID {
		case "firemon.search", "firemon.search.plan", "firemon.change.plan":
			if fields["strict"] == nil {
				t.Errorf("%s does not advertise strict evaluation", op.ID)
			}
		}
		for _, key := range []string{"file", "management-ip", "device-config", "device-dns-file", "verbose", "export", "environment", "plan-file", "cloud-snapshot", "reviewed-script", "mapping", "topology", "predefined-service"} {
			if fields[key] != nil {
				t.Errorf("%s permits %s", op.ID, key)
			}
		}
	}
	for _, id := range []string{"collect", "change.show", "order.verify", "change.verify", "change.apply", "change.prepare", "change.execute", "parse", "search.live", "migrate.template"} {
		if _, ok := r.Lookup("firemon." + id); ok {
			t.Errorf("unexpected %s", id)
		}
	}
	args := map[string]any{"src": "10.0.0.5", "dst": "198.51.100.20", "service": "443"}
	if err := r.ValidateArguments("firemon.search", args); err != nil {
		t.Fatal(err)
	}
	args["device-dns-file"] = "private.json"
	if err := r.ValidateArguments("firemon.search", args); err == nil {
		t.Fatal("private file input accepted")
	}
}
