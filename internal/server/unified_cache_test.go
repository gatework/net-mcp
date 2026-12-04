package server

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/net-mcp/internal/security"
)

func TestUnifiedHotHitWhileColdProjectionBuilds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.yml")
	if err := os.WriteFile(path, []byte("environment: lab\nactors: {alice: [{role: admin, modules: [netops]}]}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	p, err := security.LoadPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	module, err := NewManaged("netops", "test", "", path, nil, nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	u := NewUnified(map[string]*Managed{"/mcp/netops": module})
	hot := Identity{Policy: p, Token: security.Token{Actor: "alice", Environment: "lab", ExpiresAt: time.Now().Add(time.Hour)}}
	slot, builder := u.reserve(p.CatalogAccess(hot.Token))
	if !builder {
		t.Fatal("first entry was already reserved")
	}
	slot.server = mcp.NewServer(&mcp.Implementation{Name: "warm", Version: "1"}, nil)
	close(slot.ready)
	cold := hot
	cold.Token.Limits.Permissions = []string{"read"}
	coldKey := p.CatalogAccess(cold.Token)

	module.mu.Lock()
	release := sync.OnceFunc(module.mu.Unlock)
	defer release()
	done := make(chan struct{})
	go func() { defer close(done); u.View(cold) }()
	for deadline := time.Now().Add(3 * time.Second); ; {
		if u.mu.TryRLock() {
			started := u.views[coldKey] != nil
			u.mu.RUnlock()
			if started {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("cold reservation unavailable while its projection is building")
		}
		time.Sleep(time.Millisecond)
	}
	hit := make(chan *mcp.Server, 1)
	go func() { hit <- u.View(hot) }()
	select {
	case found := <-hit:
		if found != slot.server {
			t.Fatal("warm catalog changed")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("warm authorization blocked behind cold build")
	}
	if _, builder := u.reserve(coldKey); builder {
		t.Fatal("duplicated the in-flight builder")
	}
	release()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("cold build did not finish")
	}
	// Fill the remaining slots, then evict only the oldest (hot) matrix.
	names := []string{"read", "online_read", "plan", "verify", "save", "watch", "deploy"}
	for mask := 2; mask <= 64; mask++ {
		token := cold.Token
		token.Limits.Permissions = nil
		for i, name := range names {
			if mask&(1<<i) != 0 {
				token.Limits.Permissions = append(token.Limits.Permissions, name)
			}
		}
		entry, build := u.reserve(p.CatalogAccess(token))
		if !build {
			t.Fatal("duplicate fixture permission matrix", mask)
		}
		close(entry.ready)
	}
	if len(u.views) != 64 || u.views[coldKey] == nil || u.views[p.CatalogAccess(hot.Token)] != nil {
		t.Fatal("overflow did not preserve all but the oldest catalog")
	}

}
