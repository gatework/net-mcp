package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckRejectsContractDrift(t *testing.T) {
	const advertised = `{"tool":"lab_read","session":"one","profile":"viewer","transport":"stdio","input_schema":{"type":"object","required":["id"]},"schema":{"type":"object","required":["result"]}}`
	const called = `{"tool":"lab_read","session":"one","profile":"viewer","transport":"stdio","arguments":{"id":"A"},"document":{"result":{"id":"A"},"status":"ok"}}`
	for _, tc := range []struct {
		name, lines string
		ok          bool
	}{
		{"valid", advertised + called, true},
		{"other client", advertised + strings.Replace(called, "one", "two", 1), false},
		{"other role", advertised + strings.Replace(called, "viewer", "admin", 1), false},
		{"other transport", advertised + strings.Replace(called, "stdio", "http", 1), false},
		{"before list", called + advertised, false},
		{"wrong argument", advertised + strings.Replace(called, "id", "other", 1), false},
		{"input drift", advertised + strings.Replace(advertised, "id", "new", 1) + called, false},
		{"output drift", advertised + strings.Replace(advertised, "result", "changed", 1) + called, false},
		{"invalid response", advertised + strings.Replace(called, "result", "other", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "fixture")
			if err := os.WriteFile(path, []byte(tc.lines), 0600); err != nil {
				t.Fatal(err)
			}
			if err := check("lab", path, nil); (err == nil) != tc.ok {
				t.Fatalf("unexpected validation: %v", err)
			}
		})
	}
}

func TestNoFormRequiresVerifiedHandoff(t *testing.T) {
	const advertised = `{"tool":"baseline_change_plan","session":"one","profile":"planner","transport":"http","input_schema":{"type":"object"},"schema":{"type":"object"}}`
	const called = `{"tool":"baseline_change_plan","session":"one","profile":"planner","transport":"http","arguments":{},"document":{"operation":"baseline.change.plan","status":"requires_operator","result":null,"issues":[{"code":"confirmation_required","message":"未保存","cli_template":"baseline change --plan","instructions":"请核对范围"}],"next_actions":[]}}`
	for _, tc := range []struct {
		name, from, to string
		ok             bool
	}{
		{"handoff", "", "", true},
		{"unrelated", "baseline_change_plan", "baseline_read", false},
		{"wrong operation", "baseline.change.plan", "baseline.survey.draft", false},
		{"wrong reason", "confirmation_required", "missing_grant", false},
		{"no instructions", "请核对范围", "", false},
		{"automatic followup", `"next_actions":[]`, `"next_actions":[{}]`, false},
		{"wrote file", `"next_actions":[]`, `"artifacts":[{}]`, false},
		{"reported success", `"requires_operator","result":null`, `"ok","result":{}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "trace")
			data := strings.ReplaceAll(advertised+called, tc.from, tc.to)
			if err := os.WriteFile(path, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			if err := check("baseline", path, nil); (err == nil) != tc.ok {
				t.Fatalf("unexpected validation: %v", err)
			}
		})
	}
}
