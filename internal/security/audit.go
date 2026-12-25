package security

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"time"
)

// Event records allowlisted security metadata; there is no raw request, result or bearer field.
type Event struct {
	ID         int64     `json:"id"`
	At         time.Time `json:"at"`
	RequestID  string    `json:"request_id,omitempty"`
	Actor      string    `json:"actor,omitempty"`
	Subject    string    `json:"subject,omitempty"`
	TokenID    string    `json:"token_id,omitempty"`
	Module     string    `json:"module,omitempty"`
	Operation  string    `json:"operation"`
	Decision   string    `json:"decision"`
	Code       string    `json:"code,omitempty"`
	ChangeID   string    `json:"change_id,omitempty"`
	Device     string    `json:"device,omitempty"`
	Receipt    string    `json:"receipt,omitempty"`
	DurationMS int64     `json:"duration_ms,omitempty"`
}

// Filter selects an ordered, bounded audit page.
type Filter struct {
	ID, After               int64
	Limit                   int
	Actor, Device, ChangeID string
	Since, Until            time.Time
}

const eventColumns = "stamp,request_id,actor,subject,token_id,module,operation,decision,code,change_id,device,receipt,duration_ms"

type requestIDKey struct{}

// WithRequestID correlates durable change transitions with the authenticated service request.
func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, requestIDKey{}, id)
}

func insertEvent(ctx context.Context, tx *sql.Tx, e Event) error {
	if e.Operation == "" || e.Decision == "" {
		return errors.New("security: missing audit operation or decision")
	}
	if e.RequestID == "" {
		e.RequestID, _ = ctx.Value(requestIDKey{}).(string)
	}
	_, err := tx.ExecContext(ctx, "INSERT INTO events("+eventColumns+") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
		time.Now().UnixMilli(), e.RequestID, e.Actor, e.Subject, e.TokenID, e.Module, e.Operation, e.Decision, e.Code, e.ChangeID, e.Device, e.Receipt, e.DurationMS)
	return errors.Join(err)
}

// Record appends a durable, server-timestamped event.
func (s *Store) Record(ctx context.Context, e Event) error {
	_, err := s.RecordTimed(ctx, e)
	return err
}

// Events returns matching events, ordered by ID. After is an exclusive cursor.
func (s *Store) Events(ctx context.Context, f Filter) ([]Event, error) {
	if f.Limit == 0 {
		f.Limit = 100
	}
	if f.Limit < 1 || f.Limit > 1000 {
		return nil, errors.New("security: audit page size outside 1..1000")
	}
	q := "SELECT id," + eventColumns + " FROM events WHERE id>?"
	args := []any{f.After}
	if f.ID != 0 {
		q += " AND id=?"
		args = append(args, f.ID)
	}
	if f.Actor != "" {
		q += " AND actor=?"
		args = append(args, f.Actor)
	}
	if f.Device != "" {
		q += " AND device=?"
		args = append(args, f.Device)
	}
	if f.ChangeID != "" {
		q += " AND change_id=?"
		args = append(args, f.ChangeID)
	}
	if !f.Since.IsZero() {
		q += " AND stamp>=?"
		args = append(args, f.Since.UnixMilli())
	}
	if !f.Until.IsZero() {
		q += " AND stamp<=?"
		args = append(args, f.Until.UnixMilli())
	}
	rows, err := s.db.QueryContext(ctx, q+" ORDER BY id LIMIT ?", append(args, f.Limit)...)
	if err != nil {
		return nil, fmt.Errorf("security: query audit: %w", err)
	}
	defer rows.Close()
	list := []Event{}
	for rows.Next() {
		var e Event
		var stamp int64
		err := rows.Scan(&e.ID, &stamp, &e.RequestID, &e.Actor, &e.Subject, &e.TokenID, &e.Module, &e.Operation, &e.Decision, &e.Code, &e.ChangeID, &e.Device, &e.Receipt, &e.DurationMS)
		if err != nil {
			return nil, fmt.Errorf("security: read audit: %w", err)
		}
		e.Receipt = ReceiptID(e.Module, e.Receipt)
		e.At = time.UnixMilli(stamp).UTC()
		list = append(list, e)
	}
	return list, errors.Join(rows.Err())
}

// Prune removes old audit records except those tied to an unresolved execution.
func (s *Store) Prune(ctx context.Context, retention time.Duration) error {
	if retention <= 0 {
		return errors.New("security: expected positive audit retention")
	}
	cutoff := time.Now().Add(-retention).UnixMilli()
	var afterStamp int64 = math.MinInt64
	var afterID int64
	for {
		// Advance over protected rows too. The timestamp/id cursor avoids
		// rescanning old unresolved changes on every batch.
		rows, err := s.db.QueryContext(ctx, "SELECT stamp,id FROM events WHERE (stamp,id)>(?,?) AND stamp<? ORDER BY stamp,id LIMIT 256", afterStamp, afterID, cutoff)
		if err != nil {
			return fmt.Errorf("security: select audit retention batch: %w", err)
		}
		stamp, id, n, err := retentionEnd(rows)
		if err != nil || n == 0 {
			return err
		}
		err = s.write(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `DELETE FROM events WHERE (stamp,id)>(?,?) AND (stamp,id)<=(?,?) AND NOT EXISTS
(SELECT 1 FROM changes WHERE changes.id=events.change_id AND status IN ('pending','approved','running','unconfirmed','partial'))`, afterStamp, afterID, stamp, id)
			return errors.Join(err)
		})
		if err != nil || n < 256 {
			return err
		}
		afterStamp, afterID = stamp, id
	}
}

func retentionEnd(rows *sql.Rows) (stamp, id int64, n int, err error) {
	defer rows.Close()
	for rows.Next() {
		if err := rows.Scan(&stamp, &id); err != nil {
			return 0, 0, 0, fmt.Errorf("security: read retention cursor: %w", err)
		}
		n++
	}
	return stamp, id, n, errors.Join(rows.Err())
}
