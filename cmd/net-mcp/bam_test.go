package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/gatework/netops-cli/suite"
	"github.com/gatework/netops/operator"
)

// Exercise the provider's real cache-miss contract through the stdio catalog
// and the bound HTTP catalog. Neither path may discard the view or cross scopes.
func TestStdioBAMRefreshKeepsDeclaredScope(t *testing.T) {
	root := t.TempDir()
	config := filepath.Join(root, "bam.yml")
	if err := os.WriteFile(config, []byte("bam: {url: https://bam.example.test, configuration_id: 1}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BAM_CONFIG", config)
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
