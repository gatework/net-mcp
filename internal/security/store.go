package security

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite" // register the portable SQLite driver

	"github.com/gatework/netops/v2/store/disk"
)

//go:embed schema.sql
var schema string

const applicationID = 1196903763

// Store persists credentials, security events, and change state for one environment.
type Store struct {
	repairs     claimRepairs
	policies    policyCache
	audits      auditQueue
	writer      chan struct{}
	identityKey [32]byte
	db          *sql.DB
	environment string
	path        string
}

// Open opens or initializes an environment's private security database.
func Open(ctx context.Context, path, environment string) (*Store, error) {
	if !identifier.MatchString(environment) || path == "" {
		return nil, errors.New("security: invalid environment or database path")
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("security: path: %w", err)
	}
	if err = prepareFile(path); err != nil {
		return nil, err
	}
	u := url.URL{Scheme: "file", Path: filepath.ToSlash(path)}
	db, err := sql.Open("sqlite", u.String()+"?mode=rw&_txlock=immediate&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_pragma=synchronous(FULL)")
	if err != nil {
		return nil, fmt.Errorf("security: open database: %w", err)
	}
	s := &Store{db: db, environment: environment, path: path, writer: make(chan struct{}, 1)}
	if err = s.initialize(ctx); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return s, nil
}

func prepareFile(path string) error {
	if err := validateParent(path, true); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := disk.PrepareDir(dir); err != nil {
		return err
	}
	if err := ProtectedParent(path); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err == nil {
		if err = errors.Join(f.Close(), disk.SyncDir(dir)); err != nil {
			return err
		}
	} else if !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("security: create database: %w", err)
	}
	for _, suffix := range []string{"", "-shm", "-wal", "-journal"} {
		i, err := os.Lstat(path + suffix)
		if suffix != "" && errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("security: check database: %w", err)
		}
		if !trustedOwner(i) || !i.Mode().IsRegular() || i.Mode().Perm()&0o077 != 0 {
			return errors.New("security: unsafe database file")
		}
	}
	return nil
}

// CheckPrivateFile verifies the credential source supplied by the deployment.
func CheckPrivateFile(path string) error {
	if !filepath.IsAbs(path) {
		return errors.New("security: expected an absolute private file path")
	}
	if err := ProtectedParent(path); err != nil {
		return err
	}
	i, err := os.Lstat(path)
	if err != nil || !trustedOwner(i) || !i.Mode().IsRegular() || i.Mode().Perm()&0o077 != 0 {
		return errors.New("security: unsafe private file")
	}
	return nil
}

// Environment identifies the database and its native operation catalog.
func (s *Store) Environment() string { return s.environment }

// CollectionJobs names a private sibling of the service journal, never an artifact directory.
func (s *Store) CollectionJobs() string {
	return filepath.Join(filepath.Dir(s.path), "collection-jobs")
}

// Close releases the database handle.
func (s *Store) Close() error { s.audits.close(); return errors.Join(s.db.Close()) }

func (s *Store) initialize(ctx context.Context) error {
	err := s.write(ctx, func(tx *sql.Tx) error {
		var n, app, version int
		if err := tx.QueryRowContext(ctx, "SELECT (SELECT COUNT(*) FROM sqlite_schema),application_id,user_version FROM pragma_application_id,pragma_user_version").Scan(&n, &app, &version); err != nil {
			return fmt.Errorf("security: inspect database: %w", err)
		}
		if n == 0 && app == 0 && version == 0 {
			if _, err := tx.ExecContext(ctx, schema); err != nil {
				return fmt.Errorf("security: create schema: %w", err)
			}
			if _, err := tx.ExecContext(ctx, "INSERT INTO meta VALUES (?)", s.environment); err != nil {
				return fmt.Errorf("security: initialize environment: %w", err)
			}
			_, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA application_id=%d; PRAGMA user_version=1", applicationID))
			if err != nil {
				return err
			}
			return s.loadIdentityKey(ctx, tx)
		}
		if app != applicationID || version != 1 {
			return errors.New("security: unrecognized database")
		}
		var name string
		if err := tx.QueryRowContext(ctx, "SELECT environment FROM meta").Scan(&name); err != nil {
			return fmt.Errorf("security: read environment: %w", err)
		}
		if name != s.environment {
			return errors.New("security: database belongs to another environment")
		}
		return s.loadIdentityKey(ctx, tx)
	})
	if err != nil {
		return err
	}
	var mode string
	if err = s.db.QueryRowContext(ctx, "PRAGMA journal_mode=WAL").Scan(&mode); err != nil {
		return fmt.Errorf("security: journal mode: %w", err)
	}
	if mode != "wal" {
		return errors.New("security: WAL unavailable")
	}
	// Additive index also applies to existing version-one databases.
	_, err = s.db.ExecContext(ctx, "CREATE INDEX IF NOT EXISTS events_retention ON events(stamp,id)")
	return errors.Join(err)
}

// WriteTiming measures acquisition of the SQLite write transaction and its final commit.
type WriteTiming struct {
	Wait   time.Duration
	Commit time.Duration
}

func (s *Store) write(ctx context.Context, fn func(*sql.Tx) error) error {
	_, err := s.timedWrite(ctx, fn)
	return err
}

func (s *Store) timedWrite(ctx context.Context, fn func(*sql.Tx) error) (WriteTiming, error) {
	start := time.Now()
	// SQLite admits one writer. Queue locally with context cancellation so
	// contending requests do not occupy independent connections in busy waits.
	select {
	case s.writer <- struct{}{}:
		defer func() { <-s.writer }()
	case <-ctx.Done():
		return WriteTiming{Wait: time.Since(start)}, ctx.Err()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	timing := WriteTiming{Wait: time.Since(start)}
	if err != nil {
		return timing, fmt.Errorf("security: begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // A completed transaction has already released its resources.
	if err = fn(tx); err != nil {
		return timing, err
	}
	start = time.Now()
	err = tx.Commit()
	timing.Commit = time.Since(start)
	return timing, errors.Join(err)
}
