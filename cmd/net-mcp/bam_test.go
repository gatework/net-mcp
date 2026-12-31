package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/net-mcp/internal/server"
	"github.com/gatework/netops-cli/suite"
	"github.com/gatework/netops/v2/operator"
)

// Exercise the provider's real cache-miss contract through the stdio catalog
// and the bound HTTP catalog. Neither path may discard the view or cross scopes.
func TestStdioBAMRefreshKeepsDeclaredScope(t *testing.T) {
	root := t.TempDir()
	for _, env := range []string{"regional", "lab"} {
		dir := filepath.Join(root, "environments", env)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		config := "environment: " + env + "\nbam: {url: https://" + env + ".example.test, configuration_id: 1}\n"
		if err := os.WriteFile(filepath.Join(dir, "bam.yml"), []byte(config), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("BAM_CONFIG", "")
	t.Setenv("GATEWORK_DATA_HOME", root)
	t.Setenv("GATEWORK_CONFIG_HOME", root)
	t.Setenv("GATEWORK_ENVIRONMENT", "regional")
	ops, closeSession := suite.Session()
	defer closeSession()
	for _, tc := range []struct {
		name string
		ops  []operator.Operation
		env  string
	}{
		{"default environment", ops, "regional"},
		{"explicit environment", ops, "lab"},
		{"bound HTTP", bamOperations("lab", ""), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg, err := operator.NewRegistry(tc.ops)
			if err != nil {
				t.Fatal(err)
			}
			args := map[string]any{"view": int64(10)}
			if tc.env == "lab" {
				args["environment"] = "lab"
			}
			result, err := reg.Call(t.Context(), "bam.dns.zone.list", args, nil)
			if err != nil {
				t.Fatal(err)
			}
			data, err := json.Marshal(result)
			if err != nil {
				t.Fatal(err)
			}
			type action struct {
				Operation string `json:"operation"`
				Arguments struct {
					View        int64  `json:"view"`
					Environment string `json:"environment"`
				} `json:"arguments"`
			}
			var doc struct {
				Actions  []action `json:"next_actions"`
				Evidence struct {
					Next action `json:"next_action"`
				} `json:"evidence"`
			}
			if err = json.Unmarshal(data, &doc); err != nil {
				t.Fatal(err)
			}
			a := doc.Evidence.Next
			if len(doc.Actions) != 1 || doc.Actions[0] != a || a.Operation != "bam.dns.zone.list.refresh" || a.Arguments.Environment != tc.env || a.Arguments.View != 10 {
				t.Fatalf("refresh lost query scope: %+v", doc)
			}
		})
	}
}

// HTTP uses the native declarations. The routing audit reads the manifest
// independently, so check both directions even when ManagedAccess is present.
func TestBAMReviewedAccess(t *testing.T) {
	t.Parallel()
	rules := reviewedAccessRules(t)
	for _, op := range bamOperations("lab", "artifacts") {
		permission, scope := op.ManagedAccess()
		want := []string{server.AccessFingerprint(op), permission, scope}
		if permission == "" || scope == "" || !slices.Equal(rules[op.ID], want) {
			t.Errorf("reviewed %s = %v, native declaration = %v", op.ID, rules[op.ID], want)
		}
		if op.ID == "bam.patrol" || op.ID == "bam.review" {
			if permission != "read" || scope != "environment" || !slices.Equal(op.Route, strings.Split(op.ID, ".")) || operator.InputValidator(op.InputSchema)(map[string]any{"live": true}) == nil {
				t.Fatalf("patrol must be offline: %v", op.Route)
			}
		} else if slices.Contains(op.Route, "--offline") != (permission == "read") {
			t.Errorf("%s has unexpected read mode for %s: %v", op.ID, permission, op.Route)
		}
		delete(rules, op.ID)
	}
	for id := range rules {
		if strings.HasPrefix(id, "bam.") {
			t.Errorf("reviewed access for withdrawn operation %s", id)
		}
	}
}
