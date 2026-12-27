// Package targets shares strict inventory loading across scoped operations.
package targets

import (
	"context"
	"sync"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/store/disk"
)

// Cache retains one immutable decoded inventory. Re-read the bytes even on a
// hit so deletion, permission changes and equal-size rewrites take effect.
type Cache struct {
	mu        sync.Mutex
	digest    string
	inventory *device.Inventory
}

func (c *Cache) Read(ctx context.Context, path string) (*device.Inventory, error) {
	body, digest, err := disk.ReadFile(ctx, path, 1<<20)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if c.inventory != nil && digest == c.digest {
		return c.inventory, nil
	}
	rows, err := inventory.DecodeFile(body)
	if err != nil {
		return nil, err
	}
	inv, report := device.New(rows)
	if len(report.Rejected) != 0 {
		return nil, inventory.ErrInvalid
	}
	c.digest, c.inventory = digest, inv
	return inv, nil
}
