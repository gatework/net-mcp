package server

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/synctest"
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
	slot, builder, err := u.directory.reserve(t.Context(), p.CatalogAccess(hot.Token))
	if err != nil || !builder {
		t.Fatal("first entry was already reserved")
	}
	slot.value = mcp.NewServer(&mcp.Implementation{Name: "warm", Version: "1"}, nil)
	close(slot.ready)
	cold := hot
	cold.Token.Limits.Permissions = []string{"read"}
	coldKey := p.CatalogAccess(cold.Token)

	module.projections.mu.Lock()
	release := sync.OnceFunc(module.projections.mu.Unlock)
	defer release()
	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, err := u.View(t.Context(), cold); err != nil {
			t.Error(err)
		}
	}()
	for deadline := time.Now().Add(3 * time.Second); ; {
		if u.directory.mu.TryRLock() {
			started := u.directory.views[coldKey] != nil
			u.directory.mu.RUnlock()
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
	go func() {
		v, err := u.View(t.Context(), hot)
		if err != nil {
			t.Error(err)
		}
		hit <- v
	}()
	select {
	case found := <-hit:
		if found != slot.value {
			t.Fatal("warm catalog changed")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("warm authorization blocked behind cold build")
	}
	if _, builder, err := u.directory.reserve(t.Context(), coldKey); err != nil || builder {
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
		entry, build, err := u.directory.reserve(t.Context(), p.CatalogAccess(token))
		if err != nil || !build {
			t.Fatal("duplicate fixture permission matrix", mask)
		}
		close(entry.ready)
	}
	if len(u.directory.views) != 64 || u.directory.views[coldKey] == nil || u.directory.views[p.CatalogAccess(hot.Token)] != nil {
		t.Fatal("overflow did not preserve all but the oldest catalog")
	}

}

func TestViewCacheCancellationAndFailure(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var cache viewCache[int]
		var key security.CatalogAccess
		release := make(chan struct{})
		calls := 0
		build := func(security.CatalogAccess) (int, error) {
			calls++
			<-release
			return 42, nil
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 2)
		for range 2 {
			go func() { _, err := cache.get(ctx, key, build); done <- err }()
		}
		synctest.Wait()
		cancel()
		for range 2 {
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
		}
		close(release)
		if value, err := cache.get(t.Context(), key, build); err != nil || value != 42 || calls != 1 {
			t.Fatalf("lost shared build %v %v %v", value, err, calls)
		}
		var retry viewCache[int]
		if _, err := retry.get(t.Context(), key, func(security.CatalogAccess) (int, error) { panic("PRIVATE") }); err == nil || err.Error() == "PRIVATE" {
			t.Fatalf("bad build failure %v", err)
		}
		if value, err := retry.get(t.Context(), key, build); err != nil || value != 42 {
			t.Fatalf("retry failed %v %v", value, err)
		}
	})
}

func TestViewCacheFullCancellation(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "policy.yml")
	if err := os.WriteFile(path, []byte("environment: lab\nactors: {alice: [{role: admin, modules: [netops]}]}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	p, err := security.LoadPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		var cache viewCache[int]
		names := []string{"read", "online_read", "plan", "verify", "save", "watch", "deploy"}
		key := func(mask int) security.CatalogAccess {
			token := security.Token{Actor: "alice", Environment: "lab", ExpiresAt: time.Now().Add(time.Hour)}
			for i, name := range names {
				if mask&(1<<i) != 0 {
					token.Limits.Permissions = append(token.Limits.Permissions, name)
				}
			}
			return p.CatalogAccess(token)
		}
		for i := range len(cache.slots) {
			slot, first, err := cache.reserve(t.Context(), key(i+1))
			if err != nil || !first {
				t.Fatal(err)
			}
			if i == 0 {
				defer close(slot.ready)
			} else {
				close(slot.ready)
			}
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { _, _, err := cache.reserve(ctx, key(65)); done <- err }()
		synctest.Wait()
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		if len(cache.views) != 64 || cache.views[key(1)] == nil || cache.views[key(65)] != nil {
			t.Fatal("canceled wait evicted live catalog")
		}
	})
}
