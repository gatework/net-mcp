package server

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/gatework/net-mcp/internal/netdiscochange"
	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/term"
)

type testDeletion struct {
	Management
	count  int64
	mode   string
	cancel context.CancelFunc
	calls  int
}

func (d *testDeletion) ReviewManagement(context.Context, netdiscochange.Action, string) (string, []device.Device, string, error) {
	dev := device.Device{ID: "switch", Mgmt: netip.MustParseAddr("192.0.2.10")}
	return `{"version":1,"operation":"queue_delete"}`, []device.Device{dev}, dev.ID, nil
}

func (d *testDeletion) ExecuteManagement(_ context.Context, _ string, record func(string) error, _ func(string)) (netdiscochange.Outcome, error) {
	d.calls++
	switch d.mode {
	case "panic-before":
		panic("PRIVATE")
	case "exit-before":
		runtime.Goexit()
	}
	if d.mode != "missing" {
		if err := record("receipt"); err != nil {
			return netdiscochange.Outcome{}, err
		}
	}
	outcome := netdiscochange.Outcome{Receipt: "receipt", Status: netdiscochange.StatusAccepted, DeletedJobs: &d.count}
	switch d.mode {
	case "panic-after":
		d.cancel()
		panic("PRIVATE")
	case "exit-after":
		d.cancel()
		runtime.Goexit()
	case "cancel":
		d.cancel()
	case "changed":
		outcome.Receipt = "other"
	}
	return outcome, nil
}

func TestNetdiscoDeletionAcknowledgement(t *testing.T) {
	for _, tc := range []struct {
		name, mode              string
		count                   int64
		wantStatus, wantReceipt string
	}{
		{"canceled after zero", "cancel", 0, "accepted", "receipt.0"},
		{"canceled after success", "cancel", 3, "accepted", "receipt.3"},
		{"missing receipt", "missing", 3, "unconfirmed", ""},
		{"panic before receipt", "panic-before", 3, "unconfirmed", ""},
		{"panic after receipt", "panic-after", 3, "unconfirmed", "receipt"},
		{"goexit before receipt", "exit-before", 3, "unconfirmed", ""},
		{"goexit after receipt", "exit-after", 3, "unconfirmed", "receipt"},
		{"wrong receipt", "changed", 3, "unconfirmed", "receipt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			store, err := security.Open(t.Context(), filepath.Join(dir, "security.sqlite"), "lab")
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			file := filepath.Join(dir, "policy.yml")
			const policy = "environment: lab\nactors: {alice: [{role: admin, modules: [netdisco], permissions: [netdisco_queue_delete]}]}\n"
			if err := os.WriteFile(file, []byte(policy), 0600); err != nil {
				t.Fatal(err)
			}
			token, _, err := store.Issue(t.Context(), "fixture", "alice", security.Limits{Permissions: []string{"netdisco_queue_delete"}}, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(security.WithRequestID(t.Context(), "fixture-request"))
			defer cancel()
			provider := &testDeletion{count: tc.count, mode: tc.mode, cancel: cancel}
			m := managedChanges{module: "netdisco", action: "queue_delete", limits: NewLimits(), store: store, management: provider, policyPath: file, checkConfig: func() error { return nil }, ceiling: map[string]bool{"netdisco_queue_delete": true}}
			c, err := m.prepare(ctx, token, "request")
			if err != nil {
				t.Fatal(err)
			}
			if err = store.Approve(ctx, c.ID, "alice", "500", c.Plan.Digest, time.Minute); err != nil {
				t.Fatal(err)
			}
			for _, callCtx := range []context.Context{ctx, t.Context()} {
				got, err := m.apply(callCtx, token, c.ID)
				if err != nil || got.Status != tc.wantStatus || got.Receipt != tc.wantReceipt {
					t.Errorf("status %q receipt %q error %v", got.Status, got.Receipt, err)
				}
			}
			if tc.wantStatus == "unconfirmed" {
				current, err := store.Change(t.Context(), c.ID)
				if err != nil {
					t.Fatal(err)
				}
				doc := term.OperationDocument("netdisco.queue_delete.change.execute", "request", managementStatus("netdisco.queue_delete.change.execute", current))
				if doc["status"] != "needs_review" || doc["result"].(map[string]any)["change_id"] != c.ID {
					t.Fatal("missing recovery reference")
				}
			}
			if provider.calls != 1 {
				t.Errorf("dispatched %d times", provider.calls)
			}
			events, err := store.Events(t.Context(), security.Filter{ChangeID: c.ID})
			if err != nil {
				t.Fatal(err)
			}
			results := 0
			for _, e := range events {
				if e.Operation == "change.result" {
					results++
					if e.Decision != tc.wantStatus || e.RequestID != "fixture-request" || e.Receipt != security.ReceiptID("netdisco", tc.wantReceipt) {
						t.Fatalf("bad completion audit: %+v", e)
					}
				}
			}
			if results != 1 {
				t.Fatalf("got %d durable result events", results)
			}
			if tc.wantStatus == "accepted" {
				if err := store.FinishDeletion(t.Context(), c.ID, "receipt", tc.count); err != nil {
					t.Error("replaying the same acknowledgement failed", err)
				}
				if err := store.FinishDeletion(t.Context(), c.ID, "receipt", tc.count+1); err == nil {
					t.Error("replaced the acknowledged count")
				}
			}
		})
	}
}

type testAccountReview struct {
	Management
	lookups int
}

func (*testAccountReview) ReviewManagement(context.Context, netdiscochange.Action, string) (string, []device.Device, string, error) {
	return `{"version":1,"operation":"token_issue"}`, nil, "user:sensor", nil
}

func (p *testAccountReview) FreezeAccount(context.Context, string) (string, error) {
	p.lookups++
	return `{"version":1,"operation":"token_issue","effective_acl":""}`, nil
}

func TestNetdiscoAuthorizeBeforeAccountLookup(t *testing.T) {
	dir := t.TempDir()
	store, err := security.Open(t.Context(), filepath.Join(dir, "security.sqlite"), "lab")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	file := filepath.Join(dir, "policy.yml")
	const policy = "environment: lab\nactors: {alice: [{role: admin, modules: [netdisco], permissions: [netdisco_token_issue]}]}\n"
	if err := os.WriteFile(file, []byte(policy), 0600); err != nil {
		t.Fatal(err)
	}
	active, err := store.LoadPolicy(file)
	if err != nil {
		t.Fatal(err)
	}
	provider := new(testAccountReview)
	call, _ := NetdiscoManagement(provider, store, file, map[string]bool{"netdisco_token_issue": true}, NewLimits(), [32]byte{}, func() error { return nil })
	for _, scope := range [][]string{{"site=west"}, nil} {
		token, _, err := store.Issue(t.Context(), "fixture", "alice", security.Limits{Scope: scope, Permissions: []string{"netdisco_token_issue"}}, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		ctx := WithIdentity(t.Context(), Identity{Token: token, Policy: active})
		doc, err := call(ctx, "token_issue", "prepare", "input")
		if scope != nil {
			if err == nil || provider.lookups != 0 {
				t.Fatal("scoped account triggered upstream lookup", err)
			}
		} else if err != nil || provider.lookups != 1 || doc["status"] != "pending" {
			t.Fatal("authorized review did not look up live account", err)
		}
	}
}

func TestTokenIssuerIsolatesProvider(t *testing.T) {
	t.Parallel()
	for _, stop := range []func(){func() { panic("PRIVATE") }, runtime.Goexit} {
		issue := TokenIssuer(func(context.Context, security.Token, string) (string, error) {
			stop()
			return "PRIVATE", nil
		})
		secret, err := issue.Issue(t.Context(), security.Token{}, "fixture")
		if secret != "" || err == nil || err.Error() == "PRIVATE" {
			t.Fatalf("unexpected result from interrupted issuer")
		}
	}
}
