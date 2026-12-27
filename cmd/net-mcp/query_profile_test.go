package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/v2/term"
)

func TestQueryProfileManagedServer(t *testing.T) {
	var calls atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var rpc struct {
			ID     int
			Method string
		}
		if json.NewDecoder(r.Body).Decode(&rpc) != nil || rpc.Method != "host.get" || r.Header.Get("Authorization") != "Bearer integration-zabbix-token" {
			t.Error("profile did not use the managed provider")
			http.Error(w, "unexpected", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":[{"hostid":"101","host":"leaf","name":"west","status":"0","maintenance_status":"0"}]}`, rpc.ID)
	}))
	t.Cleanup(up.Close)
	base, store := observeServer(t, up.URL, "")
	_, token, err := store.Issue(t.Context(), "fixture", "joint", security.Limits{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	path := ndFile(t, filepath.Join(t.TempDir(), "net-mcp.yml"), "version: 1\nprofiles:\n  lab: "+base+"\n")
	t.Setenv("NET_MCP_CONFIG", path)
	t.Setenv("NET_MCP_BEARER_TOKEN", token)
	t.Setenv("GATEWORK_LOG_LEVEL", "debug")
	for _, tc := range []struct {
		host, want string
		exit       int
	}{
		{"101", "leaf", term.ExitOK}, {"102", "permission_denied", term.ExitError},
	} {
		var out, diag bytes.Buffer
		args := []string{"--format=json", "query", "zabbix", "host", "get", "--host-id", tc.host, "--profile", "lab"}
		code := runCommand(t.Context(), args, &out, &diag)
		var doc ndArgs
		if code != tc.exit || json.Unmarshal(out.Bytes(), &doc) != nil || !strings.Contains(out.String(), tc.want) {
			t.Errorf("host %s: exit %d, status %v, expected %s", tc.host, code, doc["status"], tc.want)
		}
		for _, s := range []string{token, "integration-zabbix-token", base, up.URL} {
			if strings.Contains(out.String()+diag.String(), s) {
				t.Fatal("credentials or endpoint reached CLI streams")
			}
		}
	}
	if calls.Load() != 1 {
		t.Fatal("out-of-scope request reached provider")
	}
}
