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
