package server

import (
	"testing"

	fabric "github.com/gatework/fabric/operator"
	"github.com/gatework/netops/v2/operator"
)

func TestWorkflowRefreshCatalogAndScope(t *testing.T) {
	t.Parallel()
	count := 0
	for _, item := range fabric.OperationsForEnvironment("lab", "artifacts") {
		if !workflowLookupID(item.ID) {
			continue
		}
		count++
		projected, ok := (argumentGrants{}).project(item)
		if !ok || !usesFabricIdentity(item.ID) {
			t.Fatalf("missing scoped entrypoint %s", item.ID)
		}
		perm, scope := item.ManagedAccess()
		if scope != "device_filter" || perm != item.Effect {
			t.Fatalf("wrong grants %s %s %s", item.ID, perm, scope)
		}
		args := map[string]any{"context_ref": "a_context_reference"}
		if item.ID == "fabric.workflow.refresh" {
			if item.Effect != "collect" || !interactiveOperation(item) {
				t.Fatal("not an explicit collection")
			}
			if operator.InputValidator(projected.InputSchema)(args) == nil {
				t.Fatal("missing digest accepted")
			}
			args["digest"] = "abcdefghijklmnopqrstuvwx"
		} else if item.Effect != "read" {
			t.Fatal("preview or workflow can contact devices")
		}
		if err := operator.InputValidator(projected.InputSchema)(args); err != nil {
			t.Fatal(item.ID, err)
		}
		args["target"] = "192.0.2.1"
		if operator.InputValidator(projected.InputSchema)(args) == nil {
			t.Fatal("projected query accepted a hidden target")
		}
	}
	if count != 3 {
		t.Fatalf("expected three workflow operations, got %d", count)
	}
}

func TestWorkflowRefreshFiltersRecomputedActions(t *testing.T) {
	t.Parallel()
	next := func() []any { return []any{map[string]any{"operation": "restricted"}} }
	inner := map[string]any{"actions": next()}
	doc := map[string]any{"next_actions": next(), "result": map[string]any{"workflow": inner}}
	if !projectActions("fabric.workflow.refresh", doc, func(map[string]any) bool { return false }) || len(actionList(inner["actions"])) > 0 || len(actionList(doc["next_actions"])) > 0 {
		t.Fatal("restricted action survived projection")
	}
}

func actionList(v any) []any {
	a, _ := v.([]any)
	return a
}

func TestWorkflowRefreshRespectsInteractiveLimit(t *testing.T) {
	t.Parallel()
	for _, n := range []int{maxTargets, maxTargets + 1} {
		targets := make([]any, n)
		doc := map[string]any{"result": map[string]any{"targets": targets}, "next_actions": []any{map[string]any{"operation": "fabric.workflow.refresh"}}}
		projectActions("fabric.workflow.refresh.preview", doc, func(map[string]any) bool { return true })
		if (len(actionList(doc["next_actions"])) > 0) != (n <= maxTargets) {
			t.Fatalf("unexpected suggestion for %d targets", n)
		}
	}
}
