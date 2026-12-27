package server

import (
	"context"
	"errors"
	"sync"

	"github.com/gatework/net-mcp/internal/security"
)

// viewCache stores only immutable projections of the startup catalog. The key
// never contains a request, target, token or identity. Slots include in-flight
// work so even a succession of canceled requests cannot start unbounded builds.
type viewCache[T any] struct {
	mu    sync.RWMutex
	views map[security.CatalogAccess]*viewBuild[T]
	slots [64]security.CatalogAccess
	next  int
}

type viewBuild[T any] struct {
	ready chan struct{}
	value T
	err   error
}

// Only a cold miss starts a goroutine. The caller and every follower can
// leave independently. Publication always wakes waiters, including on Goexit.
func (b *viewBuild[T]) start(build func() (T, error)) {
	go func() {
		defer func() {
			_ = recover()
			close(b.ready)
		}()
		b.err = errors.New("catalog build failed")
		b.value, b.err = build()
	}()
}

func (b *viewBuild[T]) wait(ctx context.Context) (T, error) {
	select {
	case <-ctx.Done():
	case <-b.ready:
		if ctx.Err() == nil {
			return b.value, b.err
		}
	}
	var zero T
	return zero, ctx.Err()
}

// Failed builds can be replaced on the next request. A successful projection
// with no visible operations is a normal negative hit.
func (b *viewBuild[T]) reusable() bool {
	if b == nil {
		return false
	}
	select {
	case <-b.ready:
		return b.err == nil
	default:
		return true
	}
}

func (c *viewCache[T]) get(ctx context.Context, key security.CatalogAccess, build func(security.CatalogAccess) (T, error)) (T, error) {
	entry, first, err := c.reserve(ctx, key)
	if err != nil {
		var zero T
		return zero, err
	}
	if first {
		entry.start(func() (T, error) { return build(key) })
	}
	return entry.wait(ctx)
}

func (c *viewCache[T]) reserve(ctx context.Context, key security.CatalogAccess) (*viewBuild[T], bool, error) {
	c.mu.RLock()
	slot := c.views[key]
	c.mu.RUnlock()
	if slot.reusable() {
		return slot, false, nil
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		c.mu.Lock()
		slot = c.views[key]
		if slot.reusable() {
			c.mu.Unlock()
			return slot, false, nil
		}
		if slot == nil && len(c.views) == len(c.slots) {
			oldest := c.slots[c.next]
			done := c.views[oldest].ready
			select {
			case <-done:
				delete(c.views, oldest)
			default:
				c.mu.Unlock()
				select {
				case <-ctx.Done():
					return nil, false, ctx.Err()
				case <-done:
					continue
				}
			}
		}
		if c.views == nil {
			c.views = make(map[security.CatalogAccess]*viewBuild[T])
		}
		if slot == nil {
			c.slots[c.next] = key
			c.next = (c.next + 1) % len(c.slots)
		}
		slot = &viewBuild[T]{ready: make(chan struct{})}
		c.views[key] = slot
		c.mu.Unlock()
		return slot, true, nil
	}
}
