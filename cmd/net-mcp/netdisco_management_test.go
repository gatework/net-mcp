package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/net-mcp/internal/security"
)

const managementFixture = `read_username: integration-reader
management:
  single_device_verified: true
  admin_read: {username: mcp-adminread, token: mcp-adminread-fixture-only-key}
  queue: {username: mcp-queue, token: mcp-queue-fixture-only-key}
  import: {username: mcp-import, token: mcp-import-fixture-only-key}
  field: {username: mcp-field, token: mcp-field-fixture-only-key}
  user: {username: mcp-user, token: mcp-user-fixture-only-key}
  fields: {owner: device, jack: port}
  service_accounts: {sensor: {}}
`

const managementGrants = "netdisco_collect,netdisco_queue_read,netdisco_user_read,netdisco_queue_delete,netdisco_field_write,netdisco_import,netdisco_token_issue,netdisco_token_revoke"

func ndManagement(t *testing.T, base string) *ndFixture {
	t.Helper()
	uid := strconv.Itoa(os.Geteuid())
	policy := strings.ReplaceAll(ndPolicy, "environment: lab", "environment: lab\nusers: {\""+uid+"\": admin}")
	policy = strings.ReplaceAll(policy, "sensitive_read, discover", "sensitive_read, discover, "+managementGrants)
	return ndConfigured(t, base, managementFixture+ndDiscovery, policy, "discover,sensitive_read,"+managementGrants)
}

func (f *ndFixture) privileged(t *testing.T, permissions string, scope ...string) *mcp.ClientSession {
	t.Helper()
	_, secret, err := f.store.Issue(t.Context(), "fixture", "admin", security.Limits{Modules: []string{"netdisco"}, Permissions: strings.Split(permissions, ","), Scope: scope}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return testSession(t, f.base+netdiscoEndpoint, secret)
}

func (f *ndFixture) approved(t *testing.T, s *mcp.ClientSession, action string, args ndArgs) ndArgs {
	t.Helper()
	doc := ndCall(t, s, "netdisco_"+action+"_change_prepare", args, "pending")
	result := doc["result"].(ndArgs)
	id := result["change_id"].(string)
	c, err := f.store.Change(t.Context(), id)
	if err != nil || c.Plan.Action != action || !strings.Contains(c.Plan.Review, args["request_id"].(string)) || strings.Contains(c.Plan.Review, "fixture-only-key") {
		t.Fatal("missing or unsafe private review", err)
	}
	if action == "queue_delete" && !strings.Contains(c.Plan.Review, "跳过记录") {
		t.Fatal("deletion missing skiplist impact")
	}
	if err = f.store.Approve(t.Context(), id, "admin", strconv.Itoa(os.Geteuid()), c.Plan.Digest, time.Minute); err != nil {
		t.Fatal(err)
	}
	return ndArgs{"change_id": id}
}

func (f *ndFixture) collectToken(t *testing.T, change ndArgs) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "nd-issue-") //nolint:usetesting // Darwin socket names are limited to 104 bytes.
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "control.sock")
	stop, err := startControl(t.Context(), socket, f.store, f.policy, time.Minute, f.issuer)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	path := filepath.Join(dir, "token")
	var out bytes.Buffer
	run := func(dst string) error {
		return runControl(t.Context(), []string{"change", "issue-token", "--socket", socket, "--id", change["change_id"].(string), "--out", dst}, &out)
	}
	ndFile(t, path, "in use")
	if err = run(path); err == nil {
		t.Fatal("overwrote an existing destination")
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err = run(path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("missing private token file")
	}
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 {
		t.Fatal("secret not delivered")
	}
	if run(path+"-copy") == nil || out.Len() != 0 {
		t.Fatal("redelivered token or wrote stdout")
	}
	if _, err = os.Stat(path + "-copy"); !os.IsNotExist(err) {
		t.Fatal("failed delivery left a file")
	}
	return string(raw)
}

func TestNetdiscoServiceAccount(t *testing.T) {
	const secret = "fixture-issued-sensitive-1a2b3c4d"
	var issued, revoked, admin atomic.Bool
	var posts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer mcp-user-fixture-only-key" {
			t.Error("wrong credential")
		}
		switch r.URL.Path {
		case "/api/v1/users":
			hint := "null"
			if issued.Load() && !revoked.Load() {
				hint = `"1a2b3c4d"`
			}
			_, _ = fmt.Fprintf(w, `[{"username":"sensor","admin":%t,"port_control":false,"ldap":false,"radius":false,"tacacs":false,"token_auth_only":true,"token_hint":%s,"token_acl":"","token_permanent":false}]`, admin.Load(), hint)
		case "/api/v1/user":
			posts.Add(1)
			var data ndArgs
			if json.NewDecoder(r.Body).Decode(&data) != nil || data["username"] != "sensor" {
				t.Error("wrong target")
			}
			if data["revoke"] == true {
				revoked.Store(true)
				_, _ = io.WriteString(w, `{"username":"sensor","revoked":true}`)
			} else {
				issued.Store(true)
				_, _ = fmt.Fprintf(w, `{"username":"sensor","api_key":%q,"permanent":false}`, secret)
			}
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}))
	defer srv.Close()
	f := ndManagement(t, srv.URL)
	s := f.privileged(t, "netdisco_token_issue,netdisco_token_revoke")
	if slices.Contains(sessionNames(t, s), "netdisco_token_issue_change_execute") {
		t.Fatal("MCP can issue")
	}
	input := ndArgs{"request_id": "first", "username": "sensor"}
	admin.Store(true)
	ndCall(t, s, "netdisco_token_issue_change_prepare", input, "requires_operator")
	admin.Store(false)
	id := f.approved(t, s, "token_issue", input)
	ndCall(t, s, "netdisco_token_revoke_change_execute", id, "error")
	if f.collectToken(t, id) != secret {
		t.Fatal("wrong service token")
	}
	state := ndCall(t, s, "netdisco_token_issue_change_verify", id, "verified")
	rid := f.approved(t, s, "token_revoke", ndArgs{"request_id": "second", "username": "sensor"})
	ndCall(t, s, "netdisco_token_revoke_change_execute", rid, "verified")
	ndCall(t, s, "netdisco_token_revoke_change_execute", rid, "verified")
	if posts.Load() != 2 || !revoked.Load() {
		t.Fatal("unexpected token requests")
	}
	events, err := f.store.Events(t.Context(), security.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	c, err := f.store.Change(t.Context(), id["change_id"].(string))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal([]any{c, state, events})
	if bytes.Contains(b, []byte("1a2b3c4d")) || bytes.Contains(b, []byte("fixture-only-key")) {
		t.Fatal("secret disclosed in MCP, plan or audit")
	}
	other := f.approved(t, s, "token_revoke", ndArgs{"request_id": "changed", "username": "sensor"})
	admin.Store(true)
	ndCall(t, s, "netdisco_token_revoke_change_execute", other, "failed")
	if posts.Load() != 2 {
		t.Fatal("role drift went unchecked")
	}
}

func TestNetdiscoExplicitGrants(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, `[]`)
	}))
	defer srv.Close()
	f := ndManagement(t, srv.URL)
	for _, s := range []*mcp.ClientSession{f.session(t, "admin", netdiscoEndpoint), f.session(t, "regular", netdiscoEndpoint)} {
		names := sessionNames(t, s)
		for _, name := range []string{"netdisco_token_issue_change_prepare", "netdisco_queue_jobs", "netdisco_user_list", "netdisco_macsuck_change_prepare"} {
			if slices.Contains(names, name) {
				t.Fatalf("wildcard enabled %s", name)
			}
		}
	}
	s := f.privileged(t, managementGrants, "site=west")
	names := sessionNames(t, s)
	if slices.Contains(names, "netdisco_user_list") || slices.Contains(names, "netdisco_queue_status") || slices.Contains(names, "netdisco_token_revoke_change_prepare") || !slices.Contains(names, "netdisco_queue_jobs") {
		t.Fatal(names)
	}
	ndCall(t, s, "netdisco_queue_jobs", ndArgs{}, "error")
	ndCall(t, s, "netdisco_queue_jobs", ndArgs{"device": "192.0.2.11"}, "error")
	for _, tc := range []struct {
		action string
		in     ndArgs
	}{
		{"macsuck", ndArgs{"device_id": "sw2"}},
		{"arpnip", ndArgs{"extra": "arbitrary"}},
		{"queue_delete", ndArgs{}}, {"queue_delete", ndArgs{"action": "0"}}, {"queue_delete", ndArgs{"status": "queued"}},
		{"field_write", ndArgs{"field": "owner", "value": "0"}}, {"field_write", ndArgs{"field": "jack", "value": "x", "port": "0"}},
		{"field_write", ndArgs{"field": "other", "value": "x"}},
		{"import_nodes", ndArgs{"nodes": []any{ndArgs{"mac": "invalid", "port": "Gi1", "vlan": 100}}}},
		{"import_arps", ndArgs{"arps": []any{ndArgs{"mac": "02:00:00:00:00:02", "ip": "invalid"}}}},
	} {
		tc.in["request_id"] = "test"
		if tc.in["device_id"] == nil {
			tc.in["device_id"] = "sw1"
		}
		ndCall(t, s, "netdisco_"+tc.action+"_change_prepare", tc.in, "error")
	}
	if hits.Load() != 0 {
		t.Fatal("invalid inputs reached Netdisco")
	}
}

func TestNetdiscoManagementJournal(t *testing.T) {
	var posts atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/object/device/192.0.2.10":
			_, _ = io.WriteString(w, `{"ip":"192.0.2.10","custom_fields":{"owner":"unrelated"}}`)
		case "/api/v1/queue/jobs":
			if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer mcp-field-fixture-only-key" {
				t.Error("unexpected queue call")
			}
			var batch []ndArgs
			if json.NewDecoder(r.Body).Decode(&batch) != nil || len(batch) != 1 || batch[0]["action"] != "cf_owner" || batch[0]["extra"] != "reviewed" || batch[0]["device"] != "192.0.2.10" {
				t.Error("payload differs from reviewed change")
			}
			posts.Add(1)
			_, _ = io.WriteString(w, `{"success":true}`)
		default:
			t.Errorf("unexpected API %s", r.URL.Path)
		}
	}))
	defer up.Close()
	f := ndManagement(t, up.URL)
	_, bearer, err := f.store.Issue(t.Context(), "fixture", "admin", security.Limits{Modules: []string{"netdisco"}, Permissions: []string{"netdisco_field_write", "discover"}, Scope: []string{"site=west"}}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	s := testSession(t, f.base+"/mcp", bearer)
	args := ndArgs{"request_id": "update", "device_id": "sw1", "field": "owner", "value": "reviewed"}
	id := f.approved(t, s, "field_write", args)
	ndCall(t, s, "netops_operation_run", ndArgs{"operation": "netdisco.field_write.change.execute", "arguments": id}, "error")
	ndCall(t, s, "netdisco_change_execute", id, "error")
	ndCall(t, f.privileged(t, "netdisco_field_write"), "netdisco_field_write_change_execute", id, "error")
	if posts.Load() != 0 {
		t.Fatal("cross-identity or indirect execution")
	}
	for range 2 {
		doc := ndCall(t, s, "netdisco_field_write_change_execute", id, "unconfirmed")
		if strings.Contains(fmt.Sprint(doc), "reviewed") {
			t.Fatal("raw approval data escaped")
		}
	}
	verify := ndCall(t, s, "netops_operation_run", ndArgs{"operation": "netdisco.field_write.change.verify", "arguments": id}, "unconfirmed")
	if posts.Load() != 1 || verify["result"].(ndArgs)["observation"].(ndArgs)["matches"] != false {
		t.Fatal("unconfirmed write replayed or misreported")
	}
	args["request_id"] = "new"
	other := f.approved(t, s, "field_write", args)
	ndFile(t, f.path, "changed: true\n")
	ndCall(t, s, "netdisco_field_write_change_execute", other, "error")
	if posts.Load() != 1 {
		t.Fatal("stale approval executed")
	}
}

func TestNetdiscoUnprovenAccount(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Error("unverified account reached POST")
		}
		_, _ = io.WriteString(w, `[{"username":"sensor","token_auth_only":true,"token_hint":null}]`)
	}))
	defer server.Close()
	f := ndManagement(t, server.URL)
	s := f.privileged(t, "netdisco_token_revoke")
	ndCall(t, s, "netdisco_token_revoke_change_prepare", ndArgs{"request_id": "action", "username": "sensor"}, "requires_operator")
	ndCall(t, s, "netdisco_token_revoke_change_prepare", ndArgs{"request_id": "action", "username": "mcp-user"}, "error")
}

func TestNetdiscoTokenHandoffAuthorization(t *testing.T) {
	for _, scenario := range []string{"revoked token", "removed peer", "removed permission"} {
		t.Run(scenario, func(t *testing.T) {
			duringPost := make(chan func(), 1)
			account := &accountFixture{afterPost: func() {
				select {
				case update := <-duringPost:
					update()
				default:
					t.Error("duplicate token issuance")
				}
			}}
			f := newAccountFixture(t, account)
			session := f.privileged(t, "netdisco_token_issue")
			ref := f.approved(t, session, "token_issue", ndArgs{"username": "sensor", "request_id": "handoff"})
			id := ref["change_id"].(string)
			change, err := f.store.Change(t.Context(), id)
			if err != nil {
				t.Fatal(err)
			}
			policy, err := os.ReadFile(f.policy)
			if err != nil {
				t.Fatal(err)
			}
			// Change authorization while the one upstream POST is in progress.
			duringPost <- func() {
				var err error
				switch scenario {
				case "revoked token":
					err = f.store.Revoke(t.Context(), "fixture", change.TokenID)
				case "removed peer":
					binding := fmt.Sprintf("users: {%q: admin}", strconv.Itoa(os.Geteuid()))
					updated := strings.Replace(string(policy), binding, "users: {}", 1)
					err = os.WriteFile(f.policy, []byte(updated), 0600)
				case "removed permission":
					updated := strings.Replace(string(policy), "netdisco_token_issue,", "", 1)
					err = os.WriteFile(f.policy, []byte(updated), 0600)
				}
				if err != nil {
					t.Error(err)
				}
			}
			dir, err := os.MkdirTemp("/tmp", "nd-handoff-") //nolint:usetesting // Darwin limits socket paths to 104 bytes.
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			socket := filepath.Join(dir, "control.sock")
			stop, err := startControl(t.Context(), socket, f.store, f.policy, time.Minute, f.issuer)
			if err != nil {
				t.Fatal(err)
			}
			defer stop()
			req := controlRequest{Action: "change.issue-token", ID: id}
			reply, err := controlRPC(t.Context(), socket, req)
			if err == nil || reply.Secret != "" {
				t.Error("delivered secret after authority changed")
			}
			stored, err := f.store.Change(t.Context(), id)
			if err != nil || stored.Status != "verified" {
				t.Fatalf("lost verified grant: %s %v", stored.Status, err)
			}
			if err = os.WriteFile(f.policy, policy, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := controlRPC(t.Context(), socket, req); err == nil || account.posts.Load() != 1 {
				t.Error("approval reused")
			}
			events, err := f.store.Events(t.Context(), security.Filter{ChangeID: id})
			if err != nil || !slices.ContainsFunc(events, func(e security.Event) bool {
				return e.Operation == req.Action && e.Decision == "delivery_failed" && e.Module == "netdisco"
			}) {
				t.Error("missing delivery failure in change audit", err)
			}
		})
	}
}

func TestNetdiscoVerifyPreservesDeletionReceipt(t *testing.T) {
	var deletes, observations atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodDelete:
			deletes.Add(1)
			_, _ = io.WriteString(w, `{"deleted":7}`)
		case r.URL.Path == "/api/v1/queue/jobs":
			switch observations.Add(1) {
			case 1:
				http.Error(w, "private backend error", http.StatusServiceUnavailable)
			case 2:
				http.Error(w, "forbidden", http.StatusForbidden)
			case 3:
				_, _ = io.WriteString(w, `[{"job":1,"device":"192.0.2.11","action":"macsuck"}]`)
			default:
				_, _ = io.WriteString(w, `[]`)
			}
		default:
			_, _ = io.WriteString(w, `{"ip":"192.0.2.10"}`)
		}
	}))
	defer up.Close()
	f := ndManagement(t, up.URL)
	s := f.privileged(t, "netdisco_queue_delete")
	ref := f.approved(t, s, "queue_delete", ndArgs{"device_id": "sw1", "request_id": "verify", "action": "macsuck"})
	exec := ndCall(t, s, "netdisco_queue_delete_change_execute", ref, "accepted")["result"].(ndArgs)
	doc := ndCall(t, s, "netdisco_queue_delete_change_verify", ref, "accepted")
	result := doc["result"].(ndArgs)
	obs := result["observation"].(ndArgs)
	if result["deleted_jobs"] != float64(7) || exec["receipt"] == nil || result["receipt"] != exec["receipt"] || deletes.Load() != 1 {
		t.Error("verification dropped the durable count or reissued DELETE")
	}
	if obs["correlation"] != "unavailable" || obs["remaining_jobs"] != nil {
		t.Error("invented a queue observation")
	}
	raw, _ := json.Marshal(doc)
	if strings.Contains(string(raw), "private backend error") {
		t.Error("leaked upstream failure")
	}
	// A denial or a contradictory observation cannot count as a temporary outage.
	const verify = "netdisco_queue_delete_change_verify"
	ndCall(t, s, verify, ref, "error")
	ndCall(t, s, verify, ref, "error")
	after := ndCall(t, s, verify, ref, "accepted")["result"].(ndArgs)
	if after["receipt"] != exec["receipt"] || after["deleted_jobs"] != float64(7) || deletes.Load() != 1 {
		t.Error("repeated verification changed the original outcome")
	}
	if remaining := after["observation"].(ndArgs)["remaining_jobs"]; remaining != float64(0) {
		t.Errorf("expected a confirmed empty queue after recovery, got %v", remaining)
	}
}
