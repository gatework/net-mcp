package security

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/net-mcp/internal/netdiscochange"
	"github.com/gatework/netops/v2/device"
)

// Plan freezes the provider-owned plan, targets, and exact operator-visible review.
// Digest binds the review, action and resolved devices. Reference identifies the native plan.
type Plan struct {
	Module    string          `json:"module"`
	Action    string          `json:"action"`
	Reference string          `json:"reference"`
	Digest    string          `json:"digest"`
	Review    string          `json:"review"`
	Targets   []string        `json:"targets"`
	Devices   []device.Device `json:"devices,omitempty"`
}

// Change binds a prepared plan to its initiating token.
type Change struct {
	ID              string    `json:"id"`
	Actor           string    `json:"actor"`
	TokenID         string    `json:"token_id"`
	Status          string    `json:"status"`
	Receipt         string    `json:"receipt,omitempty"`
	Plan            Plan      `json:"plan"`
	ApprovalExpires time.Time `json:"approval_expires,omitzero"`
}

// ReceiptID returns the public part of a native receipt. Netdisco appends
// private correlation data for the gateway's own verification requests.
func ReceiptID(module, receipt string) string {
	if module == "netdisco" {
		receipt, _, _ = strings.Cut(receipt, ".")
	}
	return receipt
}

// Permission maps each reviewed action to its independent grant.
func (p Plan) Permission() string {
	if p.Module != "netdisco" {
		return p.Action
	}
	return netdiscochange.Action(p.Action).Permission()
}

func (p Plan) validAction() bool {
	if p.Module != "netdisco" {
		return p.Action == "deploy" || p.Action == "rollback"
	}
	action := netdiscochange.Action(p.Action)
	if !action.Valid() {
		return false
	}
	if action != netdiscochange.ActionDiscover {
		var frozen struct {
			Version      int                   `json:"version"`
			Action       netdiscochange.Action `json:"operation"`
			EffectiveACL *string               `json:"effective_acl"`
		}
		if json.Unmarshal([]byte(p.Review), &frozen) != nil || frozen.Version != netdiscochange.ReviewVersion || frozen.Action != action {
			return false
		}
		if action == netdiscochange.ActionTokenIssue && frozen.EffectiveACL == nil {
			return false
		}
	}
	if action.IsAccount() {
		return len(p.Devices) == 0 && len(p.Targets) == 1 && strings.HasPrefix(p.Targets[0], "user:") &&
			identifier.MatchString(strings.TrimPrefix(p.Targets[0], "user:"))
	}
	return len(p.Devices) == 1 && p.Devices[0].Mgmt.IsValid()
}

func (p Plan) document() (string, error) {
	raw, err := hex.DecodeString(p.Digest)
	if err != nil || len(raw) != sha256.Size || hex.EncodeToString(raw) != p.Digest || p.Reference == "" || !slices.Contains(modules[:], p.Module) ||
		!p.validAction() || len(p.Review) == 0 || len(p.Review) > 4<<20 || len(p.Targets) == 0 || slices.Contains(p.Targets, "") {
		return "", errors.New("security: invalid reviewed plan")
	}
	if len(p.Devices) > 0 {
		if len(p.Devices) != len(p.Targets) {
			return "", errors.New("security: incomplete target identities")
		}
		for i, d := range p.Devices {
			if d.ID != p.Targets[i] {
				return "", errors.New("security: mismatched target identity")
			}
		}
	}
	b, err := json.Marshal(p)
	return string(b), errors.Join(err)
}

const changeColumns = "id,token,actor,status,expires,receipt,plan"

func scanChange(row scanner) (Change, error) {
	var c Change
	var expires int64
	var plan []byte
	err := row.Scan(&c.ID, &c.TokenID, &c.Actor, &c.Status, &expires, &c.Receipt, &plan)
	if errors.Is(err, sql.ErrNoRows) {
		return Change{}, ErrDenied
	}
	if err != nil {
		return Change{}, fmt.Errorf("security: read change: %w", err)
	}
	if expires != 0 {
		c.ApprovalExpires = time.UnixMilli(expires).UTC()
	}
	err = json.Unmarshal(plan, &c.Plan)
	return c, errors.Join(err)
}

// Change reads a prepared change. The caller must authorize any disclosure.
func (s *Store) Change(ctx context.Context, id string) (Change, error) {
	if err := s.reconcile(ctx, id); err != nil {
		return Change{}, err
	}
	return scanChange(s.db.QueryRowContext(ctx, "SELECT "+changeColumns+" FROM changes WHERE id=?", id))
}

func active(ctx context.Context, tx *sql.Tx, id, actor string) error {
	var ok bool
	err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM tokens WHERE id=? AND actor=? AND revoked=0 AND expires>?)", id, actor, time.Now().UnixMilli()).Scan(&ok)
	if err != nil {
		return fmt.Errorf("security: recheck token: %w", err)
	}
	if !ok {
		return ErrDenied
	}
	return nil
}

// Prepare creates an immutable pending request. Retries of the same plan reuse it.
func (s *Store) Prepare(ctx context.Context, t Token, p Plan) (Change, error) {
	if err := s.reconcile(ctx, ""); err != nil {
		return Change{}, err
	}
	doc, err := p.document()
	if err != nil {
		return Change{}, err
	}
	var c Change
	err = s.write(ctx, func(tx *sql.Tx) error {
		if err := active(ctx, tx, t.ID, t.Actor); err != nil {
			return err
		}
		r, err := tx.ExecContext(ctx, `INSERT INTO changes(id,token,actor,module,digest,action,plan,status)
VALUES(?,?,?,?,?,?,?,'pending') ON CONFLICT(token,module,digest,action) DO NOTHING`, newID(), t.ID, t.Actor, p.Module, p.Digest, p.Action, doc)
		if err != nil {
			return fmt.Errorf("security: prepare change: %w", err)
		}
		c, err = scanChange(tx.QueryRowContext(ctx, "SELECT "+changeColumns+" FROM changes WHERE token=? AND module=? AND digest=? AND action=?", t.ID, p.Module, p.Digest, p.Action))
		if err != nil {
			return err
		}
		if !c.Plan.matches(doc) {
			return ErrDenied
		}
		n, err := r.RowsAffected()
		if err != nil {
			return fmt.Errorf("security: prepare change: %w", err)
		}
		if n == 0 {
			return nil
		}
		return c.audit(ctx, tx, "change.prepare", "pending")
	})
	return c, err
}

func (p Plan) matches(document string) bool {
	actual, err := p.document()
	return err == nil && actual == document
}

func (c Change) audit(ctx context.Context, tx *sql.Tx, op, decision string) error {
	for _, d := range c.Plan.Targets {
		e := Event{Actor: c.Actor, TokenID: c.TokenID, Module: c.Plan.Module, Operation: op, Decision: decision, ChangeID: c.ID, Device: d, Receipt: c.Receipt}
		if err := insertEvent(ctx, tx, e); err != nil {
			return err
		}
	}
	return nil
}

// Approve records the independent OS-authenticated review of the exact digest.
func (s *Store) Approve(ctx context.Context, id, actor, peer, digest string, ttl time.Duration) error {
	if ttl <= 0 || !validUID(peer) {
		return ErrDenied
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		c, err := scanChange(tx.QueryRowContext(ctx, "SELECT "+changeColumns+" FROM changes WHERE id=?", id))
		if err != nil {
			return err
		}
		if c.Plan.Module == "netdisco" && !c.Plan.validAction() {
			return ErrDenied
		}
		if actor != c.Actor || digest != c.Plan.Digest || c.Status != "pending" && !(c.Status == "approved" && !c.ApprovalExpires.After(time.Now())) {
			return ErrDenied
		}
		if err = active(ctx, tx, c.TokenID, actor); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "UPDATE changes SET status='approved',expires=? WHERE id=?", time.Now().Add(ttl).UnixMilli(), id)
		if err != nil {
			return fmt.Errorf("security: approve: %w", err)
		}
		if err = c.audit(ctx, tx, "change.approve", "approved"); err != nil {
			return err
		}
		return insertEvent(ctx, tx, Event{Actor: "uid-" + peer, Subject: actor, TokenID: c.TokenID, Module: c.Plan.Module, Operation: "control.confirm", Decision: "approved", ChangeID: c.ID})
	})
}

// Claim consumes the confirmation and journals intent before the caller starts I/O.
// Only a true result permits a provider write. Later calls return the recorded state.
func (s *Store) Claim(ctx context.Context, t Token, id string, p Plan) (Change, bool, error) {
	// The target admission lock is held by the caller. A failed repair must
	// never be mistaken for a free slot for another write.
	if err := s.reconcile(ctx, ""); err != nil {
		return Change{}, false, err
	}
	doc, err := p.document()
	if err != nil {
		return Change{}, false, err
	}
	var c Change
	var won bool
	err = s.write(ctx, func(tx *sql.Tx) error {
		if err := active(ctx, tx, t.ID, t.Actor); err != nil {
			return err
		}
		var err error
		c, err = scanChange(tx.QueryRowContext(ctx, "SELECT "+changeColumns+" FROM changes WHERE id=? AND token=? AND actor=?", id, t.ID, t.Actor))
		if err != nil {
			return err
		}
		if !c.Plan.matches(doc) {
			return ErrDenied
		}
		switch c.Status {
		case "pending":
			return ErrDenied
		case "approved":
			if !c.ApprovalExpires.After(time.Now()) {
				return ErrDenied
			}
		default:
			return nil
		}
		if _, err = tx.ExecContext(ctx, "UPDATE changes SET status='running' WHERE id=?", id); err != nil {
			return fmt.Errorf("security: claim: %w", err)
		}
		c.Status, won = "running", true
		return c.audit(ctx, tx, "change.execute", "running")
	})
	return c, won && err == nil, err
}

// AttachReceipt persists the native execution identifier before the first write.
func (s *Store) AttachReceipt(ctx context.Context, id, receipt string) error {
	if !identifier.MatchString(receipt) {
		return errors.New("security: invalid native receipt")
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		c, err := scanChange(tx.QueryRowContext(ctx, "SELECT "+changeColumns+" FROM changes WHERE id=?", id))
		if err != nil {
			return err
		}
		if c.Status != "running" || c.Receipt != "" && c.Receipt != receipt {
			return ErrDenied
		}
		if c.Receipt == receipt {
			return nil
		}
		if _, err = tx.ExecContext(ctx, "UPDATE changes SET receipt=? WHERE id=?", receipt, id); err != nil {
			return fmt.Errorf("security: attach native receipt: %w", err)
		}
		c.Receipt = receipt
		return c.audit(ctx, tx, "change.receipt", "running")
	})
}

// Finish persists the native receipt and execution outcome. Unknown outcomes never release the claim.
func (s *Store) Finish(ctx context.Context, id, status, receipt string) error {
	return s.finish(ctx, id, status, receipt, nil)
}

// FinishDeletion stores the acknowledged jobs count as private receipt metadata.
// An acknowledged zero says nothing about changes to the backend skiplist.
func (s *Store) FinishDeletion(ctx context.Context, id, receipt string, count int64) error {
	if count < 0 {
		return ErrDenied
	}
	return s.finish(ctx, id, "accepted", receipt, &count)
}

func (s *Store) finish(ctx context.Context, id, status, receipt string, deleted *int64) error {
	allowed := []string{"completed", "failed", "partial", "unconfirmed", "verified", "accepted"}
	if !slices.Contains(allowed, status) || ((status == "completed" || status == "verified" || status == "accepted") && receipt == "") {
		return errors.New("security: invalid execution result")
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		c, err := scanChange(tx.QueryRowContext(ctx, "SELECT "+changeColumns+" FROM changes WHERE id=?", id))
		if err != nil {
			return err
		}
		if !c.validOutcome(status, deleted) {
			return ErrDenied
		}
		finalReceipt := receipt
		if deleted != nil {
			finalReceipt += "." + strconv.FormatInt(*deleted, 10)
		}
		if c.Status == status && c.Receipt == finalReceipt {
			return nil
		}
		if c.Status != "running" || c.Receipt != "" && receipt != "" && receipt != c.Receipt {
			return ErrDenied
		}
		if finalReceipt == "" {
			finalReceipt = c.Receipt
		}
		if _, err = tx.ExecContext(ctx, "UPDATE changes SET status=?,receipt=? WHERE id=?", status, finalReceipt, id); err != nil {
			return fmt.Errorf("security: complete change: %w", err)
		}
		c.Receipt = finalReceipt
		return c.audit(ctx, tx, "change.result", status)
	})
}

func (c Change) validOutcome(status string, deleted *int64) bool {
	if c.Plan.Module != "netdisco" {
		return deleted == nil && status != "accepted"
	}
	out := netdiscochange.Outcome{Status: netdiscochange.Status(status), Receipt: c.Receipt, DeletedJobs: deleted}
	return c.Plan.validAction() && out.ValidFor(netdiscochange.Action(c.Plan.Action))
}
