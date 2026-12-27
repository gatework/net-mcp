package targets

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestCacheReload(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "inventory.yml")
	put := func(body string) {
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var c Cache
	put("devices: [{id: sw1, mgmt: 192.0.2.1}]")
	first, err := c.Read(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			got, err := c.Read(t.Context(), path)
			if err != nil || first != got {
				t.Error("unexpected generation", err)
			}
		})
	}
	wg.Wait()
	put("devices: [{id: sw2, mgmt: 192.0.2.1}]")
	next, err := c.Read(t.Context(), path)
	if err != nil || next == first || next.All()[0].ID != "sw2" {
		t.Fatal("missed inventory update", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.Read(ctx, path); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	put("devices: [{id: sw2, mgmt: 192.0.2.1}, {id: sw2, mgmt: 192.0.2.2}]")
	if _, err := c.Read(t.Context(), path); err == nil {
		t.Fatal("duplicate device accepted")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(t.Context(), path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("stale fallback", err)
	}
}
