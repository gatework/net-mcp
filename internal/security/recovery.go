package security

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"maps"
	"sync"
	"time"

	"github.com/gatework/netops/v2/store/disk"
)

// ServeLease excludes a second server for this environment and reconciles abandoned
// execution claims. The lease must remain held until in-flight calls have stopped.
func (s *Store) ServeLease(ctx context.Context) (io.Closer, error) {
	lock, err := disk.Lock(ctx, s.path+".serve.lock", time.Second)
	if err != nil {
		return nil, fmt.Errorf("security: acquire server lease: %w", err)
	}
	if err = s.write(ctx, func(tx *sql.Tx) error { return interruptRunning(ctx, tx) }); err != nil {
		return nil, errors.Join(err, lock.Close())
	}
	return lock, nil
}

func interruptRunning(ctx context.Context, tx *sql.Tx) error {
	// Copy the recorded targets and native receipt directly into the journal. A
	// concurrent reader observes either the old state or every reconciliation event.
	_, err := tx.ExecContext(ctx, `INSERT INTO events(`+eventColumns+`)
SELECT ?, '', actor, '', token, module, 'change.recover','unconfirmed','interrupted',changes.id,j.value,receipt,0
FROM changes JOIN json_each(changes.plan,'$.targets') AS j WHERE status='running'`, time.Now().UnixMilli())
	if err != nil {
		return fmt.Errorf("security: audit interrupted changes: %w", err)
	}
	_, err = tx.ExecContext(ctx, "UPDATE changes SET status='unconfirmed' WHERE status='running'")
	return errors.Join(err)
}

// Receipt resolves a native execution ID to its authenticated target set.
// Multiple matches cannot establish ownership and fail closed.
func (s *Store) Receipt(ctx context.Context, module, receipt string) (Change, error) {
	if receipt == "" {
		return Change{}, ErrDenied
	}
	q := "SELECT " + changeColumns + " FROM changes WHERE module=? AND receipt=? AND 1=(SELECT COUNT(*) FROM changes WHERE module=? AND receipt=?)"
	return scanChange(s.db.QueryRowContext(ctx, q, module, receipt, module, receipt))
}

// A repair holds no credentials or command content. A serving process owns
// the exclusive lease. Restart recovery handles any process-local backlog.
type claimOwner struct{ token, actor, module, digest, request string }
type claimRepairs struct {
	mu      sync.Mutex
	pending map[string]claimOwner
}

// InterruptClaim reconciles an abandoned dispatch after its provider stops.
// A failed commit is retried only as a journal operation, never as a dispatch.
func (s *Store) InterruptClaim(ctx context.Context, t Token, id string, p Plan) (Change, error) {
	request, _ := ctx.Value(requestIDKey{}).(string)
	owner := claimOwner{token: t.ID, actor: t.Actor, module: p.Module, digest: p.Digest, request: request}
	c, err := s.resolveClaim(ctx, id, owner)
	if err != nil && !errors.Is(err, ErrDenied) {
		s.repairs.mu.Lock()
		if s.repairs.pending == nil {
			s.repairs.pending = make(map[string]claimOwner)
		}
		s.repairs.pending[id] = owner
		s.repairs.mu.Unlock()
	}
	return c, err
}

func (s *Store) reconcile(ctx context.Context, id string) error {
	s.repairs.mu.Lock()
	pending := maps.Clone(s.repairs.pending)
	s.repairs.mu.Unlock()
	for key, owner := range pending {
		if id != "" && key != id {
			continue
		}
		if _, err := s.resolveClaim(ctx, key, owner); err != nil {
			return err
		}
		s.repairs.mu.Lock()
		delete(s.repairs.pending, key)
		s.repairs.mu.Unlock()
	}
	return nil
}

func (s *Store) resolveClaim(ctx context.Context, id string, owner claimOwner) (Change, error) {
	ctx = WithRequestID(ctx, owner.request)
	var c Change
	err := s.write(ctx, func(tx *sql.Tx) error {
		var err error
		c, err = scanChange(tx.QueryRowContext(ctx, "SELECT "+changeColumns+" FROM changes WHERE id=?", id))
		if err != nil {
			return err
		}
		if c.TokenID != owner.token || c.Actor != owner.actor || c.Plan.Module != owner.module || c.Plan.Digest != owner.digest {
			return ErrDenied
		}
		if c.Status != "running" {
			return nil
		}
		// Preserve the durable native receipt, including one recorded immediately
		// before the provider exited. State and audit change in the same transaction.
		if _, err := tx.ExecContext(ctx, "UPDATE changes SET status='unconfirmed' WHERE id=? AND status='running'", id); err != nil {
			return fmt.Errorf("security: reconcile interrupted claim: %w", err)
		}
		c.Status = "unconfirmed"
		return c.audit(ctx, tx, "change.result", c.Status)
	})
	if err != nil {
		return Change{}, err
	}
	return c, nil
}
