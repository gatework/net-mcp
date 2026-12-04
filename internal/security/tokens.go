package security

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Token contains only public credential metadata. The bearer is returned once at issuance.
type Token struct {
	ID          string    `json:"id"`
	Actor       string    `json:"actor"`
	Environment string    `json:"environment"`
	Limits      Limits    `json:"limits"`
	ExpiresAt   time.Time `json:"expires_at"`
	Revoked     bool      `json:"revoked"`
}

func newID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Store) issue(ctx context.Context, tx *sql.Tx, by, actor string, limits Limits, ttl time.Duration) (Token, string, error) {
	if !identifier.MatchString(actor) || ttl <= 0 || !identifier.MatchString(by) {
		return Token{}, "", errors.New("security: invalid token request")
	}
	if err := limits.validate(); err != nil {
		return Token{}, "", err
	}
	b, err := json.Marshal(limits)
	if err != nil {
		return Token{}, "", fmt.Errorf("security: encode token scope: %w", err)
	}
	expiry := time.Now().Add(ttl).UTC().Truncate(time.Millisecond)
	t := Token{ID: newID(), Actor: actor, Limits: limits, Environment: s.environment, ExpiresAt: expiry}
	secret := make([]byte, 32)
	rand.Read(secret)
	bearer := "nmcp_" + hex.EncodeToString(secret)
	digest := sha256.Sum256([]byte(bearer))
	_, err = tx.ExecContext(ctx, "INSERT INTO tokens(id,actor,digest,limits,expires) VALUES(?,?,?,?,?)", t.ID, actor, digest[:], string(b), expiry.UnixMilli())
	if err != nil {
		return Token{}, "", fmt.Errorf("security: issue token: %w", err)
	}
	err = insertEvent(ctx, tx, Event{Actor: by, TokenID: t.ID, Operation: "token.issue", Decision: "issued", Subject: actor})
	return t, bearer, err
}

// Issue creates a cryptographically random bearer and records the issuance.
func (s *Store) Issue(ctx context.Context, by, actor string, limits Limits, ttl time.Duration) (Token, string, error) {
	var t Token
	var secret string
	err := s.write(ctx, func(tx *sql.Tx) error {
		var err error
		t, secret, err = s.issue(ctx, tx, by, actor, limits, ttl)
		return err
	})
	if err != nil {
		return Token{}, "", err
	}
	return t, secret, nil
}

type scanner interface{ Scan(dest ...any) error }

func (s *Store) scanToken(row scanner) (Token, error) {
	var t Token
	var scope []byte
	var expires int64
	err := row.Scan(&t.ID, &t.Actor, &scope, &expires, &t.Revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return Token{}, ErrDenied
	}
	if err != nil {
		return Token{}, errors.Join(ErrUnavailable, err)
	}
	if err = json.Unmarshal(scope, &t.Limits); err != nil {
		return Token{}, errors.Join(ErrUnavailable, err)
	}
	t.Environment = s.environment
	t.ExpiresAt = time.UnixMilli(expires).UTC()
	return t, nil
}

const metadataQuery = "SELECT id,actor,limits,expires,revoked FROM tokens"

// Authenticate verifies a named bearer and its current status.
func (s *Store) Authenticate(ctx context.Context, bearer string) (Token, error) {
	if len(bearer) != 69 {
		return Token{}, ErrDenied
	}
	h := sha256.Sum256([]byte(bearer))
	t, err := s.scanToken(s.db.QueryRowContext(ctx, metadataQuery+" WHERE digest=?", h[:]))
	if err != nil {
		return Token{}, err
	}
	if t.Revoked || !t.ExpiresAt.After(time.Now()) {
		return Token{}, ErrDenied
	}
	return t, nil
}

// Active checks an existing credential at a later operation boundary.
func (s *Store) Active(ctx context.Context, t Token) error {
	current, err := s.Token(ctx, t.ID)
	if err != nil {
		return err
	}
	if current.Actor != t.Actor || current.Environment != t.Environment || current.Revoked || !current.ExpiresAt.After(time.Now()) {
		return ErrDenied
	}
	return nil
}

// Token looks up credential metadata, including its current expiration or revocation.
func (s *Store) Token(ctx context.Context, id string) (Token, error) {
	return s.scanToken(s.db.QueryRowContext(ctx, metadataQuery+" WHERE id=?", id))
}

// Tokens lists credential metadata in stable order.
func (s *Store) Tokens(ctx context.Context) ([]Token, error) {
	rows, err := s.db.QueryContext(ctx, metadataQuery+" ORDER BY actor,id")
	if err != nil {
		return nil, fmt.Errorf("security: list tokens: %w", err)
	}
	defer rows.Close()
	list := []Token{}
	for rows.Next() {
		t, err := s.scanToken(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, t)
	}
	return list, errors.Join(rows.Err())
}

func revoke(ctx context.Context, tx *sql.Tx, by, id string) error {
	r, err := tx.ExecContext(ctx, "UPDATE tokens SET revoked=1 WHERE id=? AND revoked=0", id)
	if err != nil {
		return fmt.Errorf("security: revoke: %w", err)
	}
	n, err := r.RowsAffected()
	if err != nil {
		return fmt.Errorf("security: revocation: %w", err)
	}
	if n != 1 {
		return ErrDenied
	}
	return insertEvent(ctx, tx, Event{Actor: by, TokenID: id, Operation: "token.revoke", Decision: "revoked"})
}

// Revoke invalidates a token for new requests including pending approvals.
func (s *Store) Revoke(ctx context.Context, by, id string) error {
	return s.write(ctx, func(tx *sql.Tx) error { return revoke(ctx, tx, by, id) })
}

// Rotate replaces a credential and invalidates its predecessor in one transaction.
func (s *Store) Rotate(ctx context.Context, by, id string, ttl time.Duration) (Token, string, error) {
	var next Token
	var secret string
	err := s.write(ctx, func(tx *sql.Tx) error {
		old, err := s.scanToken(tx.QueryRowContext(ctx, metadataQuery+" WHERE id=?", id))
		if err != nil {
			return err
		}
		if err = revoke(ctx, tx, by, id); err != nil {
			return err
		}
		next, secret, err = s.issue(ctx, tx, by, old.Actor, old.Limits, ttl)
		return err
	})
	if err != nil {
		return Token{}, "", err
	}
	return next, secret, nil
}
