package netdisco_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gatework/net-mcp/internal/netdisco"
	"github.com/gatework/net-mcp/internal/netdiscochange"
)

const accountConfig = `environment: lab
url: https://netdisco.example
read_token: fixture-reader-only
read_username: monitor
management:
  user: {username: writer, token: fixture-writer-only}
  service_accounts: {sensor: {token_acl: sensor_hosts}}
`

func TestNetdiscoManagementReader(t *testing.T) {
	if _, err := netdisco.NewManaged([]byte(accountConfig), "lab", "", false); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"0", "", "WRITER", "Sensor"} {
		cfg := strings.Replace(accountConfig, "monitor", name, 1)
		if _, err := netdisco.NewManaged([]byte(cfg), "lab", "", false); err == nil {
			t.Errorf("accepted management reader %q", name)
		}
	}
}

func TestNetdiscoExplicitAccountGrant(t *testing.T) {
	for _, tc := range []struct {
		name, hint                string
		permanent, omitPermanence bool
		want                      netdiscochange.Status
	}{
		{"matching grant", `"01234567"`, false, false, "verified"},
		{"wrong hint", `"12345678"`, false, false, "unconfirmed"},
		{"missing hint", "null", false, false, "unconfirmed"},
		{"missing lifetime", `"01234567"`, false, true, "unconfirmed"},
		{"wrong lifetime", `"01234567"`, true, false, "unconfirmed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var posts atomic.Int32
			const key = "test-only-01234567"
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.Method == http.MethodGet {
					acl := "old_hosts"
					if posts.Load() > 0 {
						acl = "sensor_hosts"
					}
					_, _ = fmt.Fprintf(w, `[{"username":"sensor","admin":false,"port_control":false,"ldap":false,"radius":false,"tacacs":false,"token_auth_only":true,"token_hint":%s,"token_acl":%q,"token_permanent":%t}]`, tc.hint, acl, tc.permanent)
					return
				}
				var data map[string]any
				if json.NewDecoder(req.Body).Decode(&data) != nil || data["token_acl"] != "sensor_hosts" {
					t.Error("configured ACL not sent")
				}
				posts.Add(1)
				if tc.omitPermanence {
					_, _ = fmt.Fprintf(w, `{"username":"sensor","api_key":%q,"token_acl":"sensor_hosts"}`, key)
					return
				}
				_, _ = fmt.Fprintf(w, `{"username":"sensor","api_key":%q,"token_acl":"sensor_hosts","permanent":%t}`, key, tc.permanent)
			}))
			defer up.Close()
			cfg := strings.Replace(accountConfig, "https://netdisco.example", up.URL, 1)
			service, err := netdisco.NewManaged([]byte(cfg), "lab", "", false)
			if err != nil {
				t.Fatal(err)
			}
			ctx := t.Context()
			raw := `{"input":{"username":"sensor","request_id":"grant"}}`
			review, _, _, err := service.ReviewManagement(ctx, "token_issue", raw)
			if err != nil {
				t.Fatal(err)
			}
			review, err = service.FreezeAccount(ctx, review)
			if err != nil || !strings.Contains(review, `"effective_acl": "sensor_hosts"`) {
				t.Fatal("could not freeze configured ACL", err)
			}
			var recorded string
			record := func(receipt string) error { recorded = receipt; return nil }
			deliveries := 0
			out, err := service.ExecuteManagement(ctx, review, record, func(value string) {
				deliveries++
				if value != key {
					t.Error("unexpected secret")
				}
			})
			if err != nil || out.Status != tc.want || recorded == "" || out.Receipt != recorded || posts.Load() != 1 {
				t.Errorf("outcome %+v want %s err %v", out, tc.want, err)
			}
			if tc.want == "verified" && deliveries != 1 || tc.want != "verified" && deliveries != 0 {
				t.Errorf("%d secret deliveries for %s", deliveries, out.Status)
			}
		})
	}
}
