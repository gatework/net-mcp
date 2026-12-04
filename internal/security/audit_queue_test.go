package security

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestAuditBatchFailureAndClose(t *testing.T) {
	ctx := t.Context()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "state.sqlite"), "lab")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.ExecContext(ctx, `CREATE TRIGGER deny_event BEFORE INSERT ON events WHEN NEW.operation='deny' BEGIN SELECT RAISE(FAIL,'failed durable audit'); END`); err != nil {
		t.Fatal(err)
	}
	s.writer <- struct{}{}
	unblock := sync.OnceFunc(func() { <-s.writer })
	defer func() { unblock(); _ = s.Close() }()
	appendEvent := func(ctx context.Context, op string) chan error {
		result := make(chan error, 1)
		go func() { result <- s.Record(ctx, Event{Operation: op, Decision: "started"}) }()
		return result
	}
	await := func(want int, closing bool) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
			q := &s.audits
			q.mu.Lock()
			ok := q.done != nil && len(q.pending) == want && q.closed == closing
			q.mu.Unlock()
			if ok {
				return
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatal("audit queue did not reach expected state", want, closing)
	}
	// Hold one write transaction so the next three non-cancelled events land
	// in one known batch. A failed insertion must deny all of their callers.
	first := appendEvent(ctx, "first")
	await(0, false)
	waiters := []chan error{appendEvent(ctx, "next"), appendEvent(ctx, "deny"), appendEvent(ctx, "last")}
	cancelCtx, cancel := context.WithCancel(ctx)
	canceled := appendEvent(cancelCtx, "canceled")
	await(4, false)
	cancel()
	if err = <-canceled; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	closed := make(chan error, 1)
	go func() { closed <- s.Close() }()
	await(4, true)
	if err = s.Record(ctx, Event{Operation: "late", Decision: "started"}); !errors.Is(err, ErrUnavailable) {
		t.Fatal("accepted after close", err)
	}
	unblock()
	if err = <-first; err != nil {
		t.Fatal(err)
	}
	for _, done := range waiters {
		if err = <-done; err == nil {
			t.Fatal("acknowledged rolled-back batch")
		}
	}
	select {
	case err = <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("close did not drain the audit worker")
	}
	next, err := Open(ctx, s.path, "lab")
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	rows, err := next.Events(ctx, Filter{})
	if err != nil || len(rows) != 1 || rows[0].Operation != "first" {
		t.Fatal("unexpected durable records", rows, err)
	}
}
