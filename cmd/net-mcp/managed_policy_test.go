package main

import (
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestLivePolicyReloadInvalidatesCatalog(t *testing.T) {
	base, socket := managedFixture(t)
	token := fixtureToken(t, socket, "bob")
	uri := base + bamEndpoint
	client := testSession(t, uri, token.Secret)
	const privileged = "bam_deploy_submit"
	if !slices.Contains(sessionNames(t, client), privileged) {
		t.Fatal("fixture administrator has no deployment handoff")
	}
	path := filepath.Join(os.Getenv("HOME"), "policy.yml")
	current, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	narrowed := strings.Replace(string(current), "role: admin", "role: viewer", 1)
	if err := os.WriteFile(path, []byte(narrowed), 0600); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(sessionNames(t, client), privileged) {
		t.Fatal("previously connected client retained admin catalog")
	}
	if err := os.WriteFile(path, []byte("bad: policy"), 0600); err != nil {
		t.Fatal(err)
	}
	serveStatus(t, uri, token.Secret, "", http.StatusServiceUnavailable)
	if err := os.WriteFile(path, current, 0600); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(sessionNames(t, client), privileged) {
		t.Fatal("valid restored policy did not recover")
	}
}
