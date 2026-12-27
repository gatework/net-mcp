package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/net-mcp/internal/netdiscochange"
	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
)

// Management supplies reviewed Netdisco operations without access to the journal.
type Management interface {
	ReviewManagement(ctx context.Context, action netdiscochange.Action, raw string) (string, []device.Device, string, error)
	FreezeAccount(ctx context.Context, review string) (string, error)
	ExecuteManagement(ctx context.Context, review string, record func(string) error, deliver func(string)) (netdiscochange.Outcome, error)
	ObserveManagement(ctx context.Context, review, receipt string) (any, error)
}

// TokenIssuer is for the authenticated local control channel only.
type TokenIssuer func(ctx context.Context, t security.Token, id string) (string, error)

// Issue isolates the management socket from issuer failures outside MCP.
// A failed callback cannot deliver a secret, even after the grant committed.
func (issue TokenIssuer) Issue(ctx context.Context, token security.Token, id string) (string, error) {
	secret, err, returned := isolated(func() (string, error) { return issue(ctx, token, id) })
	if !returned || err != nil || secret == "" {
		return "", operator.ErrDenied
	}
	return secret, nil
}

// NetdiscoManagement separates the public journal calls from local delivery.
func NetdiscoManagement(provider Management, store *security.Store, path string, ceiling map[string]bool, limits *Limits, digest [32]byte, check func() error) (func(context.Context, string, string, string) (map[string]any, error), TokenIssuer) {
	m := managedChanges{management: provider, module: "netdisco", store: store, limits: limits, policyPath: path, ceiling: ceiling, configDigest: digest, checkConfig: check}
	return m.managementCall, m.issueToken
}

func (m managedChanges) reviewManagement(ctx context.Context, t security.Token, raw string) (security.Plan, error) {
	if m.checkConfig == nil || m.checkConfig() != nil {
		return security.Plan{}, operator.ErrDenied
	}
	review, devices, target, err := m.management.ReviewManagement(ctx, m.action, raw)
	if err != nil {
		return security.Plan{}, err
	}
	p := security.Plan{Module: m.module, Action: m.action.String(), Targets: []string{target}, Devices: devices, Review: review}
	if err := m.authorize(ctx, t, p); err != nil {
		return security.Plan{}, err
	}
	return p, nil
}

func (m managedChanges) inspectManagement(ctx context.Context, t security.Token, raw string) (security.Plan, error) {
	p, err := m.reviewManagement(ctx, t, raw)
	if err != nil {
		return security.Plan{}, err
	}
	return m.sealManagement(t, p)
}

func (m managedChanges) sealManagement(t security.Token, p security.Plan) (security.Plan, error) {
	// The projection exposes only a reference. The full non-secret review is
	// kept in the private journal and shown at the management terminal.
	data, err := json.Marshal([]any{m.configDigest, t.Actor, t.ID, p})
	if err != nil {
		return security.Plan{}, operator.ErrResult
	}
	digest := sha256.Sum256(data)
	p.Digest = hex.EncodeToString(digest[:])
	p.Reference = p.Digest[:32]
	return p, nil
}

func (m managedChanges) recheckManagement(ctx context.Context, t security.Token, p security.Plan) error {
	if p.Module != m.module || p.Action != m.action.String() {
		return operator.ErrDenied
	}
	now, err := m.inspectManagement(ctx, t, p.Review)
	if err != nil || now.Digest != p.Digest || p.Review != now.Review {
		return operator.ErrDenied
	}
	return nil
}

func (m managedChanges) managementCall(ctx context.Context, action, phase, ref string) (map[string]any, error) {
	who, ok := caller(ctx)
	if !ok {
		return nil, operator.ErrDenied
	}
	ctx = security.WithRequestID(ctx, who.RequestID)
	m.action = netdiscochange.Action(action)
	id := "netdisco." + action + ".change." + phase
	var c security.Change
	var err error
	switch phase {
	case "prepare":
		p, e := m.reviewManagement(ctx, who.Token, ref)
		if e != nil {
			return nil, e
		}
		if m.action.IsAccount() {
			release, e := m.limits.acquire(ctx, []string{"service:netdisco"}, false, 1)
			if e != nil {
				return nil, e
			}
			defer release()
			p.Review, e = m.management.FreezeAccount(ctx, p.Review)
			if e != nil {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				doc := changeStatus(id, security.Change{Status: "requires_operator", Plan: p})
				doc["issues"] = []map[string]string{{"code": "service_account_unverified", "message": "无法确认现有服务账号及权限，请在管理主机核实。未提交变更。"}}
				return doc, nil
			}
		}
		p, e = m.sealManagement(who.Token, p)
		if e != nil {
			return nil, e
		}
		c, err = m.store.Prepare(ctx, who.Token, p)
	case "execute":
		if m.action == netdiscochange.ActionTokenIssue {
			return nil, operator.ErrDenied
		}
		c, err = m.apply(ctx, who.Token, ref)
	case "verify":
		return m.verifyManagement(ctx, who.Token, id, ref)
	default:
		return nil, operator.ErrDenied
	}
	if err != nil {
		return nil, err
	}
	return managementStatus(id, c), nil
}

func managementStatus(id string, c security.Change) map[string]any {
	doc := discoveryStatus(id, c)
	if c.Plan.Action == netdiscochange.ActionQueueDelete.String() && c.Status == netdiscochange.StatusAccepted.String() {
		_, count, ok := strings.Cut(c.Receipt, ".")
		if n, err := strconv.ParseInt(count, 10, 64); ok && err == nil {
			result, _ := doc["result"].(map[string]any)
			result["deleted_jobs"] = n
		}
		doc["issues"] = []map[string]string{{"code": "skiplist_not_counted", "message": "返回数量仅含任务，无法确认受影响的跳过记录数。"}}
	}
	return doc
}

func (m managedChanges) verifyManagement(ctx context.Context, t security.Token, id, ref string) (map[string]any, error) {
	c, err := m.store.Change(ctx, ref)
	if err != nil || c.Actor != t.Actor || c.TokenID != t.ID || m.recheckManagement(ctx, t, c.Plan) != nil {
		return nil, operator.ErrDenied
	}
	doc := managementStatus(id, c)
	if c.Receipt == "" || c.Status == "failed" || c.Status == "running" {
		return doc, nil
	}
	release, err := m.limits.acquire(ctx, []string{"service:netdisco"}, false, 1)
	if err != nil {
		return nil, err
	}
	defer release()
	data, err := m.management.ObserveManagement(ctx, c.Plan.Review, c.Receipt)
	if err != nil {
		return nil, err
	}
	result, _ := doc["result"].(map[string]any)
	result["observation"] = data
	return doc, nil
}

// Only the winning dispatch can populate this call-local secret. A duplicate,
// interrupted or unverified attempt cannot recover a previous delivery.
func (m managedChanges) issueToken(ctx context.Context, t security.Token, id string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	m.action = netdiscochange.ActionTokenIssue
	var secret string
	m.deliver = func(key string) { secret = key }
	c, err := m.apply(ctx, t, id)
	if err != nil || c.Status != netdiscochange.StatusVerified.String() || secret == "" || ctx.Err() != nil {
		return "", operator.ErrDenied
	}
	return secret, nil
}
