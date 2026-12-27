package security

import (
	"bytes"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/netops/v2/operator"
)

func TestIdentityKeySurvivesReopen(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "security.sqlite")
	scope := func(path string) []byte {
		t.Helper()
		store, err := Open(ctx, path, "lab")
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		scoped, err := store.WithCaller(ctx, operator.Caller{Actor: "alice", TokenID: "id", PolicyDigest: "policy", Managed: true, Environment: "lab"})
		if err != nil {
			t.Fatal(err)
		}
		got, _ := operator.CallerFrom(scoped)
		return got.Key
	}
	first := scope(path)
	if len(first) != 32 || !bytes.Equal(first, scope(path)) || bytes.Equal(first, scope(filepath.Join(t.TempDir(), "security.sqlite"))) {
		t.Fatal("deployment scope not stable across restart")
	}
}

func TestExplicitFabricFieldGrants(t *testing.T) {
	t.Parallel()
	p, err := compilePolicy([]byte("environment: lab\nactors:\n  a: [{role: viewer, modules: [fabric], fields: [mac]}]\n  b: [{role: admin, modules: [fabric]}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	token := Token{Environment: "lab", Actor: "a", ExpiresAt: time.Now().Add(time.Hour)}
	none := p.CatalogAccess(token)
	if none.Field("mac") {
		t.Fatal("unscoped token must not grant plaintext")
	}
	token.Limits.Fields = []string{"ip", "mac"}
	a := p.CatalogAccess(token)
	token.Actor = "b"
	b := p.CatalogAccess(token)
	if !a.Field("mac") || a.Field("ip") || b.Field("mac") || b.Field("hostname") {
		t.Fatal("implicit or lost field authorization")
	}
	token.Actor = "a"
	token.Limits.Modules = []string{"wireless"}
	limited := p.CatalogAccess(token)
	if limited.Field("mac") {
		t.Fatal("token limits ignored")
	}
	for _, g := range []string{"fields: [other]", "fields: [mac], scope: [site=west]", "fields: [ip], permissions: [collect]"} {
		if _, err := compilePolicy([]byte("environment: lab\nactors:\n  a: [{role: admin, modules: [fabric], " + g + "}]\n")); err == nil {
			t.Fatal("invalid field grant", g)
		}
	}
}
