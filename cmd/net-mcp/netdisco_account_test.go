package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const sampleKey = "local-only-test-01234567"

// The fixture may change the effective ACL independently of the gateway.
type accountFixture struct {
	acl       atomic.Value
	hint      atomic.Value
	posts     atomic.Int32
	afterPost func()
}

func (a *accountFixture) serve(w http.ResponseWriter, req *http.Request) {
	if req.Method == http.MethodGet {
		_, _ = fmt.Fprintf(w, `[{"username":"sensor","admin":false,"port_control":false,"ldap":false,"radius":false,"tacacs":false,"token_auth_only":true,"token_hint":%s,"token_acl":%q,"token_permanent":false}]`, a.hint.Load(), a.acl.Load())
		return
	}
	var data ndArgs
	if json.NewDecoder(req.Body).Decode(&data) != nil || data["username"] != "sensor" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	a.posts.Add(1)
	a.hint.Store(`"01234567"`)
	if data["revoke"] == true {
		a.hint.Store("null")
	}
	if a.afterPost != nil {
		a.afterPost()
	}
	if data["revoke"] == true {
		_, _ = io.WriteString(w, `{"username":"sensor","revoked":true}`)
	} else {
		_, _ = fmt.Fprintf(w, `{"username":"sensor","api_key":%q,"permanent":false,"token_acl":%q}`, sampleKey, a.acl.Load())
	}
}

func newAccountFixture(t *testing.T, a *accountFixture) *ndFixture {
	t.Helper()
	a.acl.Store("sensor_hosts")
	a.hint.Store("null")
	srv := httptest.NewServer(http.HandlerFunc(a.serve))
	t.Cleanup(srv.Close)
	return ndManagement(t, srv.URL)
}

func (f *ndFixture) accountIssuer(t *testing.T, id ndArgs) func(context.Context) (string, error) {
	t.Helper()
	key := id["change_id"].(string)
	c, err := f.store.Change(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	token, err := f.store.Token(t.Context(), c.TokenID)
	if err != nil {
		t.Fatal(err)
	}
	return func(ctx context.Context) (string, error) { return f.issuer(ctx, token, key) }
}

func TestNetdiscoFrozenAccountGrant(t *testing.T) {
	for _, phase := range []string{"before dispatch", "after acknowledgement", "after delivery"} {
		t.Run(phase, func(t *testing.T) {
			a := new(accountFixture)
			if phase == "after acknowledgement" {
				a.afterPost = func() { a.acl.Store("") }
			}
			f := newAccountFixture(t, a)
			s := f.privileged(t, "netdisco_token_issue")
			id := f.approved(t, s, "token_issue", ndArgs{"username": "sensor", "request_id": "freeze"})
			c, err := f.store.Change(t.Context(), id["change_id"].(string))
			if err != nil || !strings.Contains(c.Plan.Review, "sensor_hosts") || !strings.Contains(c.Plan.Review, `"version": 1`) {
				t.Error("review did not freeze the effective grant and version", err)
			}
			if phase == "before dispatch" {
				a.acl.Store("other")
			}
			secret, err := f.accountIssuer(t, id)(t.Context())
			if phase == "after delivery" {
				if err != nil || secret != sampleKey {
					t.Fatal("initial delivery failed", err)
				}
				a.acl.Store("other")
				result := ndCall(t, s, "netdisco_token_issue_change_verify", id, "verified")["result"].(ndArgs)
				if result["observation"].(ndArgs)["matches"] != false {
					t.Error("drifted ACL matched")
				}
				return
			}
			if err == nil || secret != "" {
				t.Error("released key despite drifting ACL")
			}
			if phase == "before dispatch" {
				if a.posts.Load() != 0 {
					t.Error("POST after grant drift")
				}
			} else {
				ndCall(t, s, "netdisco_token_issue_change_verify", id, "unconfirmed")
			}
		})
	}
}

func TestNetdiscoRevokeRequiresNullHint(t *testing.T) {
	a := new(accountFixture)
	a.afterPost = func() { a.hint.Store(`""`) }
	f := newAccountFixture(t, a)
	s := f.privileged(t, "netdisco_token_revoke")
	id := f.approved(t, s, "token_revoke", ndArgs{"username": "sensor", "request_id": "revoke"})
	ndCall(t, s, "netdisco_token_revoke_change_execute", id, "unconfirmed")
	result := ndCall(t, s, "netdisco_token_revoke_change_verify", id, "unconfirmed")["result"].(ndArgs)
	e := result["observation"].(ndArgs)
	if e["matches"] != nil || e["correlation"] != "unavailable" {
		t.Fatal("invalid hint presented as proof", e)
	}
}

func TestNetdiscoConcurrentAccountDispatch(t *testing.T) {
	a := new(accountFixture)
	entered, release := make(chan struct{}), make(chan struct{})
	a.afterPost = func() {
		if a.posts.Load() == 1 {
			close(entered)
			<-release
		}
	}
	f := newAccountFixture(t, a)
	s := f.privileged(t, "netdisco_token_issue,netdisco_token_revoke")
	id := f.approved(t, s, "token_issue", ndArgs{"username": "sensor", "request_id": "first"})
	revoke := f.approved(t, s, "token_revoke", ndArgs{"username": "sensor", "request_id": "second"})
	issue := f.accountIssuer(t, id)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	winner := make(chan bool, 1)
	go func() { key, err := issue(ctx); winner <- key == sampleKey && err == nil }()
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if key, err := issue(ctx); err == nil || key != "" {
		t.Error("duplicate owner received a key")
	}
	ndCall(t, s, "netdisco_token_revoke_change_execute", revoke, "error")
	close(release)
	if !<-winner || a.posts.Load() != 1 {
		t.Fatal("expected exactly one issuance")
	}
	ndCall(t, s, "netdisco_token_revoke_change_execute", revoke, "verified")
	if a.posts.Load() != 2 {
		t.Error("busy attempt consumed revoke approval")
	}
}
