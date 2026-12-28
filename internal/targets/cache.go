// Package targets shares strict inventory loading across scoped operations.
package targets

import (
	"context"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/inventory"
)

// Cache shares one immutable inventory and checks the file on each request.
type Cache struct{ reader inventory.FileReader }

func (c *Cache) Read(ctx context.Context, path string) (*device.Inventory, error) {
	return c.reader.ReadFile(ctx, path)
}
