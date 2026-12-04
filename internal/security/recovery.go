package security

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/gatework/netops/store/disk"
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
