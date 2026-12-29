package querycli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/gatework/netops/v2/term"
)

func TestProfileHTTPFailure(t *testing.T) {
	for _, tc := range []struct {
		status int
		code   string
	}{
		{http.StatusTooManyRequests, "rate_limited"},
		{http.StatusUnauthorized, "permission_denied"},
		{http.StatusForbidden, "permission_denied"},
		{http.StatusBadGateway, "operation_failed"},
	} {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			var n atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var msg struct{ Method string }
				if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
					t.Error(err)
				}
				// SDK discovery and initialization are separate protocol calls.
				if msg.Method == "server/discover" {
					http.Error(w, "unsupported", http.StatusNotFound)
					return
				}
				if msg.Method != "initialize" {
					t.Errorf("unexpected call %s", msg.Method)
				}
				n.Add(1)
				http.Error(w, "fixture-secret", tc.status)
			}))
			defer srv.Close()
			t.Setenv("NET_MCP_CONFIG", configFile(t, t.TempDir(), "net-mcp.yml", "version: 1\nprofiles: {lab: "+srv.URL+"}\n"))
			t.Setenv("NET_MCP_BEARER_TOKEN", "fixture-secret")
			doc := runJSON(t, "zabbix", term.ExitError, "host", "get", "--host-id", "101", "--profile", "lab", "--json")
			if n.Load() != 1 || issueCode(doc) != tc.code || doc["result"] != nil {
				t.Fatalf("requests=%d expected %s and no result, got %v", n.Load(), tc.code, doc)
			}
		})
	}
}
