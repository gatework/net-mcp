package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/term"
)

func TestSuiteMachineOutput(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		command, operation, status string
		code                       int
	}{
		{"suite --json", "net-mcp.help", "ok", 0},
		{"--format=json suite status --help", "net-mcp.help", "ok", 0},
		{"evidnce list --json", "cli.query", "invalid", 2},
		{"suite typo --json", "netops.suite", "invalid", 2},
		{"suite typo --help --format json", "netops.suite", "invalid", 2},
		{"suite status unexpected --json", "netops.suite.status", "invalid", 2},
		{"suite status --unknown --json", "netops.suite.status", "invalid", 2},
		{"--json suite status --format text", "netops.suite.status", "invalid", 2},
	} {
		var out, diag bytes.Buffer
		code := runCommand(t.Context(), strings.Fields(tc.command), &out, &diag)
		var doc struct {
			Schema, Operation, Status string
			RequestID                 string `json:"request_id"`
			Version                   int    `json:"result_version"`
		}
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil || code != tc.code || doc.Schema != term.OperationSchema || doc.RequestID == "" || doc.Version != 1 || doc.Operation != tc.operation || doc.Status != tc.status {
			t.Errorf("%s: exit %d, document %+v, decode %v", tc.command, code, doc, err)
		}
	}
}
