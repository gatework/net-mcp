package security

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"

	"github.com/gatework/netops/v2/operator"
)

// Initialize inside the existing database transaction. Never silently replace
// a malformed key, and never expose the root to a tool or an HTTP response.
func (s *Store) loadIdentityKey(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, "CREATE TABLE IF NOT EXISTS identity_key (singleton INTEGER PRIMARY KEY CHECK(singleton = 1), secret BLOB NOT NULL CHECK(length(secret)=32))")
	if err != nil {
		return err
	}
	var key []byte
	err = tx.QueryRowContext(ctx, "SELECT secret FROM identity_key WHERE singleton=1").Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		rand.Read(s.identityKey[:])
		_, err = tx.ExecContext(ctx, "INSERT INTO identity_key VALUES(1,?)", s.identityKey[:])
		return err
	}
	if err != nil || len(key) != len(s.identityKey) {
		return ErrUnavailable
	}
	copy(s.identityKey[:], key)
	return nil
}

// WithCaller scopes a pseudonymization key to a validated managed identity.
func (s *Store) WithCaller(ctx context.Context, caller operator.Caller) (context.Context, error) {
	if !caller.Managed || caller.Environment != s.environment {
		return ctx, ErrDenied
	}
	scoped, err := operator.ScopeCaller(caller, s.identityKey[:])
	if err != nil {
		return ctx, ErrDenied
	}
	return operator.WithCaller(ctx, scoped), nil
}
