package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/v2/term"
)

type managementDocument struct {
	Schema   string            `json:"schema"`
	Status   string            `json:"status"`
	Result   json.RawMessage   `json:"result"`
	Issues   []term.Issue      `json:"issues"`
	Evidence []json.RawMessage `json:"evidence"`
	Next     []json.RawMessage `json:"next_actions"`
}

func managementJSON(t *testing.T, want int, args ...string) managementDocument {
	t.Helper()
	var out, diag bytes.Buffer
	code := runCommand(t.Context(), args, &out, &diag)
	if code != want || diag.Len() != 0 {
		t.Fatalf("exit %d, expected %d with no diagnostics, got %d diagnostic bytes", code, want, diag.Len())
	}
	var doc managementDocument
	if json.Unmarshal(out.Bytes(), &doc) != nil || doc.Schema == "" || len(doc.Result) == 0 || doc.Issues == nil || doc.Evidence == nil || doc.Next == nil {
		t.Fatal("expected one complete result document")
	}
	if strings.Contains(out.String(), "nmcp_") || strings.Contains(out.String(), "private-marker") || strings.Contains(out.String(), `"secret":`) {
		t.Fatal("sensitive data in result")
	}
	if code == term.ExitOK {
		if doc.Status != "ok" || len(doc.Issues) != 0 || bytes.Equal(doc.Result, []byte("null")) {
			t.Fatal("unexpected success document")
		}
	} else if doc.Status != "error" || len(doc.Issues) != 1 || doc.Issues[0].Code == "" || !bytes.Equal(doc.Result, []byte("null")) || !strings.HasSuffix(doc.Schema, ".error.v1") {
		t.Fatal("unexpected failure document")
	}
	return doc
}

func TestControlJSONValidation(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		{"token", "issue", "--json", "--actor", "user"},
		{"--json", "token", "issue", "--actor", "private-marker"},
		{"--format=json", "audit", "show"},
		{"--format", "json", "change", "approve"},
		{"token", "rotate", "--format=json", "--id", "sample", "--out", "relative"},
		{"token", "private-marker", "--json"},
		{"audit", "show", "--id", "private-marker", "--format", "json"},
		{"audit", "list", "--limit", "0", "--json"},
		{"audit", "export", "--after", "-1", "--json"},
		{"change", "approve", "--id", "x", "--digest", "private-marker", "--json"},
		{"change", "issue-token", "--id", "x", "--json"},
	} {
		doc := managementJSON(t, term.ExitUsage, args...)
		if doc.Issues[0].Code != "invalid_arguments" {
			t.Errorf("issue %v", doc.Issues)
		}
	}
	invalid := managementJSON(t, term.ExitUsage, "audit", "list", "--socket", "private-marker", "--json")
	if invalid.Issues[0].Code != "invalid_configuration" {
		t.Fatal("configuration error not distinguished")
	}
	for _, args := range [][]string{
		{"--version", "--json"}, {"--json", "--version"},
		{"--json", "query", "--help"},
		{"--format=json", "config", "--help"},
		{"--profile", "lab", "--config", "missing", "--json", "query", "--help"},
		{"--config=missing", "--profile=lab", "evidence", "--help", "--format=json"},
	} {
		managementJSON(t, term.ExitOK, args...)
	}
	managementJSON(t, term.ExitOK, "token", "issue", "--help", "--json")
}

func TestRunCommandStdioRouting(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		{"--config", "query", "--catalog", "zabbix", "--version"},
		{"--catalog", "netdisco", "--config", "config", "--version"},
	} {
		var out, diag bytes.Buffer
		if code := runCommand(t.Context(), args, &out, &diag); code != term.ExitOK || diag.Len() != 0 || !strings.HasPrefix(out.String(), "net-mcp ") {
			t.Fatal("unexpected stdio routing")
		}
	}
}

func TestControlJSONCancellation(t *testing.T) {
	t.Parallel()
	canceled, stop := context.WithCancel(t.Context())
	stop()
	expired, cancel := context.WithDeadline(t.Context(), time.Unix(0, 0))
	defer cancel()
	args := []string{"token", "list", "--socket", filepath.Join(t.TempDir(), "sock"), "--json"}
	for _, tc := range []struct {
		ctx   context.Context
		code  int
		issue string
	}{{canceled, term.ExitInterrupted, "interrupted"}, {expired, term.ExitError, "timeout"}} {
		var out, diag bytes.Buffer
		code := runCommand(tc.ctx, args, &out, &diag)
		var doc managementDocument
		if code != tc.code || diag.Len() != 0 || json.Unmarshal(out.Bytes(), &doc) != nil || len(doc.Issues) != 1 || doc.Issues[0].Code != tc.issue {
			t.Errorf("expected %s", tc.issue)
		}
	}
}

func controlTestDirectory(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "mcp-json-") //nolint:usetesting // Darwin limits the Unix socket path to 104 bytes.
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestControlJSONIntegration(t *testing.T) {
	dir := controlTestDirectory(t)
	socket := filepath.Join(dir, "sock")
	cfg := filepath.Join(dir, "policy.yml")
	uid := strconv.Itoa(os.Geteuid())
	policy := fmt.Sprintf("environment: lab\nmaintainers: [%q]\nusers: {%q: alice}\nactors: {alice: [{role: viewer, modules: [fabric]}]}\n", uid, uid)
	if err := os.WriteFile(cfg, []byte(policy), 0600); err != nil {
		t.Fatal(err)
	}
	store, err := security.Open(t.Context(), filepath.Join(t.TempDir(), "control.sqlite"), "lab")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	stop, err := startControl(t.Context(), socket, store, cfg, time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	t.Setenv("NET_MCP_CONTROL_SOCKET", socket)
	issue := func(file string, args ...string) string {
		t.Helper()
		path := filepath.Join(dir, file)
		doc := managementJSON(t, term.ExitOK, append(args, "--out", path)...)
		var result struct {
			Token     security.Token
			Delivered bool
		}
		if json.Unmarshal(doc.Result, &result) != nil || !result.Delivered || result.Token.ID == "" || result.Token.Actor != "alice" {
			t.Fatal("missing metadata")
		}
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("expected private file")
		}
		data, err := os.ReadFile(path)
		if err != nil || !bytes.HasPrefix(data, []byte("nmcp_")) {
			t.Fatal("missing credential file")
		}
		return result.Token.ID
	}
	original := issue("private-marker-a", "token", "issue", "--actor", "alice", "--json")
	rotated := issue("private-marker-b", "token", "rotate", "--id", original, "--format=json")
	if original == rotated {
		t.Fatal("rotation did not replace token")
	}
	doc := managementJSON(t, term.ExitOK, "token", "list", "--json")
	if doc.Schema != "net-mcp.token.list.v1" || !bytes.Contains(doc.Result, []byte(rotated)) {
		t.Fatal("missing token metadata")
	}
	managementJSON(t, term.ExitOK, "token", "revoke", "--id", rotated, "--json")
	for _, action := range []string{"list", "export"} {
		doc = managementJSON(t, term.ExitOK, "audit", action, "--format=json", "--limit", "1")
		var result struct{ Events []security.Event }
		if json.Unmarshal(doc.Result, &result) != nil || len(result.Events) == 0 || (action == "export" && len(result.Events) < 3) || (action == "list" && len(result.Events) > 1) {
			t.Fatal("unexpected event count")
		}
	}
	doc = managementJSON(t, term.ExitOK, "audit", "show", "--id", "1", "--json")
	if !bytes.Contains(doc.Result, []byte("token.issue")) {
		t.Fatal("unexpected audit event")
	}
	denied := managementJSON(t, term.ExitError, "change", "approve", "--id", "private-marker", "--json")
	if denied.Issues[0].Code != "permission_denied" {
		t.Fatal("expected structured control permission error")
	}
	managementJSON(t, term.ExitUsage, "token", "issue", "--actor", "alice", "--out", filepath.Join(dir, "private-marker-a"), "--json")
	// The legacy export remains one complete event per line.
	var out bytes.Buffer
	if err := runControl(t.Context(), []string{"audit", "export", "--limit", "1"}, &out); err != nil || bytes.Count(out.Bytes(), []byte("\n")) < 3 {
		t.Fatal("missing JSON Lines export")
	}
	for line := range strings.SplitSeq(strings.TrimSpace(out.String()), "\n") {
		if !json.Valid([]byte(line)) {
			t.Fatal("malformed JSON Lines event")
		}
	}
}

func TestControlJSONLostReply(t *testing.T) {
	t.Parallel()
	dir := controlTestDirectory(t)
	socket := filepath.Join(dir, "sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := listener.Accept()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		var r controlRequest
		if json.NewDecoder(conn).Decode(&r) != nil || r.Action != "change.issue-token" || r.Output != "" {
			t.Error("unexpected control request")
		}
	}()
	dst := filepath.Join(dir, "private-marker")
	doc := managementJSON(t, term.ExitUndecided, "change", "issue-token", "--id", "change", "--json", "--out", dst, "--socket", socket)
	<-done
	if _, err := os.Stat(dst); !errors.Is(err, os.ErrNotExist) || doc.Issues[0].Code != "write_unconfirmed" {
		t.Fatal("ambiguous reply must require reconciliation")
	}
}
