package server

import (
	"context"
	"errors"
	"testing"
)

func TestOnlineTargetAdmission(t *testing.T) {
	b := NewLimits()
	ctx := t.Context()
	allow := func(keys []string, write bool) func() {
		t.Helper()
		release, err := b.acquire(ctx, keys, write, 1)
		if err != nil {
			t.Fatal(err)
		}
		return release
	}
	deny := func(keys []string, write bool) {
		t.Helper()
		if _, err := b.acquire(ctx, keys, write, 1); !errors.Is(err, errRateLimited) {
			t.Fatalf("expected rate limit: %v", err)
		}
	}
	first := allow([]string{"edge"}, false)
	other := allow([]string{"edge", "core"}, false)
	deny([]string{"edge"}, false)
	deny([]string{"core"}, true)
	deny(nil, false)
	first()
	other()
	write := allow([]string{"edge"}, true)
	deny([]string{"edge"}, false)
	allow([]string{"core"}, false)()
	write()
	fleet := allow(nil, false)
	deny([]string{"edge"}, false)
	fleet()
	deny(make([]string, maxTargets+1), true)
}

func TestChangeRetryCanCancel(t *testing.T) {
	b := NewLimits()
	ctx := t.Context()
	done, err := b.beginChange(ctx, "change")
	if err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := b.beginChange(cancelled, "change"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	done()
	finish, err := b.beginChange(ctx, "change")
	if err != nil || finish == nil {
		t.Fatalf("released change: %v", err)
	}
	finish()
}
