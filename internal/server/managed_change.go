package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"time"

	"github.com/gatework/net-mcp/internal/netdiscochange"
	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/operator"
)

type managedChanges struct {
	limits       *Limits
	store        *security.Store
	policyPath   string
	ceiling      map[string]bool
	module       string
	review       operator.ReviewPlanFunc
	execute      operator.ExecutePlanFunc
	discovery    Discovery
	management   Management
	action       netdiscochange.Action
	configDigest [32]byte
	deliver      func(string)
	checkConfig  func() error
}

func addManagedChanges(ops []operator.Operation, store *security.Store, policyPath string, ceiling map[string]bool, limits *Limits) []operator.Operation {
	if !ceiling["deploy"] && !ceiling["rollback"] {
		return ops
	}
	for _, op := range ops {
		review, execute := op.ManagedChange()
		if review == nil || execute == nil {
			review, execute = op.ManagedChangeForEnvironment(store.Environment(), "")
		}
		if review == nil || execute == nil {
			continue
		}
		module, _, _ := strings.Cut(op.ID, ".")
		m := managedChanges{limits: limits, store: store, policyPath: policyPath, ceiling: ceiling, module: module, review: review, execute: execute}
		for _, route := range op.ManagedRoutes() {
			id := route.ID
			route.Invoke = func(ctx context.Context, args map[string]any) (map[string]any, error) {
				who, ok := caller(ctx)
				if !ok {
					return nil, operator.ErrDenied
				}
				ctx = security.WithRequestID(ctx, who.RequestID)
				var c security.Change
				var err error
				switch id {
				case module + ".change.prepare":
					ref, _ := args["reference"].(string)
					c, err = m.prepare(ctx, who.Token, ref)
				case module + ".change.execute":
					changeID, _ := args["change_id"].(string)
					c, err = m.apply(ctx, who.Token, changeID)
				default:
					return nil, operator.ErrDenied
				}
				if err != nil {
					return nil, err
				}
				return changeStatus(id, c), nil
			}
			ops = append(ops, route)
		}
	}
	return ops
}

func changeStatus(id string, c security.Change) map[string]any {
	value := map[string]any{"change_id": c.ID, "status": c.Status, "reference": c.Plan.Reference, "digest": c.Plan.Digest, "targets": c.Plan.Targets, "action": c.Plan.Action}
	if c.Receipt != "" {
		value["receipt"] = security.ReceiptID(c.Plan.Module, c.Receipt)
	}
	return map[string]any{"schema": id + ".v1", "status": c.Status, "result": value, "evidence": []any{}, "issues": []any{}, "next_actions": []any{}}
}

func (m managedChanges) inspect(ctx context.Context, token security.Token, reference string) (security.Plan, error) {
	if m.management != nil {
		return m.inspectManagement(ctx, token, reference)
	}
	review, ds, action, err := m.review(ctx, reference)
	if err != nil {
		return security.Plan{}, operator.ErrDenied
	}
	p := security.Plan{Module: m.module, Action: action, Reference: reference, Review: review, Devices: ds}
	for _, d := range ds {
		p.Targets = append(p.Targets, d.ID)
	}
	if len(ds) > maxTargets {
		return security.Plan{}, errRateLimited
	}
	if err = m.authorize(ctx, token, p); err != nil {
		return security.Plan{}, err
	}
	// The provider independently re-computes this review digest immediately before execution.
	raw, err := json.Marshal(struct {
		Review  string
		Targets []device.Device
		Action  string
	}{review, ds, action})
	if err != nil {
		return security.Plan{}, errors.Join(err)
	}
	sum := sha256.Sum256(raw)
	p.Digest = hex.EncodeToString(sum[:])
	return p, nil
}

func (m managedChanges) authorize(ctx context.Context, t security.Token, p security.Plan) error {
	isUser := m.management != nil && netdiscochange.Action(p.Action).IsAccount()
	if p.Module != m.module || (len(p.Devices) == 0) != isUser || !m.ceiling[p.Permission()] {
		return operator.ErrDenied
	}
	if err := m.store.Active(ctx, t); err != nil {
		return err
	}
	policy, err := m.store.LoadPolicy(m.policyPath)
	if err != nil {
		return err
	}
	if !policy.Permits(t, m.module, p.Permission(), p.Devices) {
		return operator.ErrDenied
	}
	return nil
}

func (m managedChanges) prepare(ctx context.Context, t security.Token, reference string) (security.Change, error) {
	p, err := m.inspect(ctx, t, reference)
	if err != nil {
		return security.Change{}, err
	}
	return m.store.Prepare(ctx, t, p)
}

func (m managedChanges) apply(ctx context.Context, t security.Token, id string) (security.Change, error) {
	old, err := m.store.Change(ctx, id)
	if err != nil {
		return security.Change{}, err
	}
	if old.Actor != t.Actor || old.TokenID != t.ID || old.Plan.Module != m.module || m.management != nil && old.Plan.Action != m.action.String() || m.discovery != nil && old.Plan.Action != "discover" {
		return security.Change{}, operator.ErrDenied
	}
	switch old.Status {
	case "pending":
		return security.Change{}, operator.ErrDenied
	case "approved":
	default:
		return m.existing(ctx, t, old)
	}
	ref := old.Plan.Reference
	if m.management != nil {
		ref = old.Plan.Review
	}
	p, err := m.inspect(ctx, t, ref)
	if err != nil {
		return security.Change{}, err
	}
	if p.Digest != old.Plan.Digest {
		return security.Change{}, operator.ErrDenied
	}
	done, err := m.limits.beginChange(ctx, id)
	if err != nil {
		return security.Change{}, err
	}
	if done == nil {
		current, err := m.store.Change(ctx, id)
		if err != nil {
			return security.Change{}, err
		}
		return m.existing(ctx, t, current)
	}
	defer done()
	keys := deviceKeys(p.Devices)
	if m.management != nil && len(p.Devices) == 0 {
		keys = []string{"netdisco:" + p.Targets[0]}
	}
	release, err := m.limits.acquire(ctx, keys, true, 1)
	if err != nil {
		return security.Change{}, err
	}
	defer release()
	if m.management != nil {
		err = m.recheckManagement(ctx, t, p)
	} else if m.discovery != nil {
		err = m.recheckDiscovery(ctx, t, p)
	} else {
		err = security.CheckPrivateFile(os.Getenv("GATEWORK_DEPLOY_ENV_FILE"))
	}
	if err != nil {
		return security.Change{}, err
	}
	c, won, err := m.store.Claim(ctx, t, id, p)
	if err != nil || !won {
		return c, err
	}
	return m.runClaimed(ctx, t, id, p)
}

// Read a recorded attempt without requiring an expired native plan for an
// environment-wide grant. Device-scoped credentials must still resolve its targets.
func (m managedChanges) existing(ctx context.Context, t security.Token, c security.Change) (security.Change, error) {
	if m.management != nil {
		return c, m.recheckManagement(ctx, t, c.Plan)
	}
	if m.discovery != nil {
		if err := m.recheckDiscovery(ctx, t, c.Plan); err != nil {
			return security.Change{}, err
		}
		return c, nil
	}
	policy, err := m.store.LoadPolicy(m.policyPath)
	if err != nil {
		return security.Change{}, err
	}
	if m.ceiling[c.Plan.Action] && policy.Permits(t, m.module, c.Plan.Action, nil) {
		return c, m.store.Active(ctx, t)
	}
	p, err := m.inspect(ctx, t, c.Plan.Reference)
	if err != nil {
		return security.Change{}, err
	}
	if p.Digest != c.Plan.Digest {
		return security.Change{}, operator.ErrDenied
	}
	return c, nil
}

// runClaimed runs only for the claim winner. Reconcile before releasing the
// target reservation, even when the executor panics, exits or loses its reply.
func (m managedChanges) runClaimed(ctx context.Context, t security.Token, id string, p security.Plan) (result security.Change, err error) {
	defer func() {
		if result.Status != "" && result.Status != "running" {
			return
		}
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		// Finish only transitions a running claim and preserves any attached
		// receipt. Re-read even on failure: an earlier commit may have won.
		finishErr := m.store.Finish(cleanup, id, "unconfirmed", "")
		current, readErr := m.store.Change(cleanup, id)
		if readErr != nil || current.Status == "running" {
			err = errors.Join(security.ErrUnavailable, err, finishErr, readErr)
			return
		}
		result, err = current, nil
	}()
	result, err, _ = isolated(func() (security.Change, error) {
		return m.dispatch(ctx, t, id, p)
	})
	return result, err
}

func (m managedChanges) dispatch(ctx context.Context, t security.Token, id string, p security.Plan) (security.Change, error) {
	record := func(receipt string) error {
		check := m.authorize
		if m.management != nil {
			check = m.recheckManagement
		} else if m.discovery != nil {
			check = m.recheckDiscovery
		}
		if err := check(ctx, t, p); err != nil {
			return err
		}
		return m.store.AttachReceipt(ctx, id, receipt)
	}
	var receipt, status string
	var runErr error
	var deleted *int64
	if m.management != nil {
		outcome, err := m.management.ExecuteManagement(ctx, p.Review, record, m.deliver)
		receipt, status, deleted, runErr = outcome.Receipt, outcome.Status.String(), outcome.DeletedJobs, err
		if err == nil && !outcome.ValidFor(m.action) {
			status, deleted = netdiscochange.StatusUnconfirmed.String(), nil
		}
	} else if m.discovery != nil {
		receipt, status, runErr = m.discovery.Submit(ctx, p.Devices[0].Mgmt, record)
	} else {
		receipt, status, runErr = m.execute(ctx, p.Reference, t.Actor, p.Digest, record)
	}
	// The device may already have accepted a command when the client disappears.
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	current, err := m.store.Change(cleanup, id)
	if err != nil {
		return security.Change{}, err
	}
	if current.Receipt == "" {
		// A provider cannot report success without journaling intent before the write.
		status = "failed"
		if receipt != "" || runErr == nil {
			status = "unconfirmed"
		}
	} else if runErr != nil || receipt != current.Receipt {
		status = "unconfirmed"
	} else if ctx.Err() != nil && (m.module != "netdisco" || status != "accepted" && status != "verified") {
		// A canceled reply cannot invalidate an acknowledged Netdisco
		// write. Retain deletion counts for later inspection.
		status = "unconfirmed"
	}
	if deleted != nil && status == "accepted" {
		err = m.store.FinishDeletion(cleanup, id, current.Receipt, *deleted)
	} else {
		err = m.store.Finish(cleanup, id, status, current.Receipt)
	}
	if err != nil {
		return security.Change{}, err
	}
	return m.store.Change(cleanup, id)
}
