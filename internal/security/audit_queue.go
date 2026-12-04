package security

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"time"
)

const (
	maxAuditPending = 256
	maxAuditBatch   = 64
)

type auditReply struct {
	timing WriteTiming
	err    error
}

type auditAppend struct {
	canceled <-chan struct{}
	event    Event
	start    time.Time
	reply    chan auditReply
}

type auditQueue struct {
	mu      sync.Mutex
	pending []*auditAppend
	done    chan struct{}
	closed  bool
}

// RecordTimed acknowledges an independent audit event only after its FULL
// commit. Related credential and change transitions retain their own transaction.
func (s *Store) RecordTimed(ctx context.Context, e Event) (WriteTiming, error) {
	if err := ctx.Err(); err != nil {
		return WriteTiming{}, err
	}
	if e.Operation == "" || e.Decision == "" {
		return WriteTiming{}, errors.New("security: missing audit operation or decision")
	}
	if e.RequestID == "" {
		e.RequestID, _ = ctx.Value(requestIDKey{}).(string)
	}
	r := &auditAppend{canceled: ctx.Done(), event: e, start: time.Now(), reply: make(chan auditReply, 1)}
	q := &s.audits
	q.mu.Lock()
	if q.closed || len(q.pending) >= maxAuditPending {
		q.mu.Unlock()
		return WriteTiming{}, ErrUnavailable
	}
	q.pending = append(q.pending, r)
	if q.done == nil {
		q.done = make(chan struct{})
		// Store.Close drains this bounded worker. It must inherit neither the
		// initiating request's cancellation nor its identity and request ID.
		go s.flushAudit(context.Background()) //nolint:contextcheck,gosec // Store-owned shared commit.
	}
	q.mu.Unlock()
	select {
	case result := <-r.reply:
		if err := ctx.Err(); err != nil {
			return result.timing, err
		}
		return result.timing, result.err
	case <-ctx.Done():
		return WriteTiming{Wait: time.Since(r.start)}, ctx.Err()
	}
}

func (s *Store) flushAudit(ctx context.Context) {
	q := &s.audits
	for {
		q.mu.Lock()
		n := min(len(q.pending), maxAuditBatch)
		if n == 0 {
			q.pending = nil
			close(q.done)
			q.done = nil
			q.mu.Unlock()
			return
		}
		batch := q.pending[:n:n]
		q.pending = q.pending[n:]
		q.mu.Unlock()
		s.commitAudit(ctx, batch)
	}
}

func (s *Store) commitAudit(parent context.Context, batch []*auditAppend) {
	// Separate callers share this commit. A disconnected client cannot
	// cancel another caller's durable acknowledgement.
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	start := time.Now()
	timing, err := s.timedWrite(ctx, func(tx *sql.Tx) error {
		for _, r := range batch {
			select {
			case <-r.canceled:
				continue
			default:
			}
			if err := insertEvent(ctx, tx, r.event); err != nil {
				return err
			}
		}
		return nil
	})
	for _, r := range batch {
		result := auditReply{timing: timing, err: err}
		result.timing.Wait += start.Sub(r.start)
		r.reply <- result
	}
}

func (q *auditQueue) close() {
	q.mu.Lock()
	q.closed = true
	done := q.done
	q.mu.Unlock()
	if done != nil {
		<-done
	}
}
