package server

import (
	"context"
	"net/netip"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
)

// Discovery is narrower than a general-purpose device change executor.
// Its only writable input is the single address frozen in the reviewed plan.
type Discovery interface {
	Ready() bool
	Review(ctx context.Context, reference string) (string, []device.Device, string, error)
	Submit(ctx context.Context, ip netip.Addr, record func(string) error) (string, string, error)
	Observe(ctx context.Context, ip netip.Addr, receipt string) (any, error)
}

// DiscoveryHandler binds a provider to the existing token-bound approval,
// claim, recovery and audit journal without enabling general deployment.
func DiscoveryHandler(provider Discovery, store *security.Store, policyPath string, ceiling map[string]bool, limits *Limits, check func() error) func(context.Context, string, string) (map[string]any, error) {
	m := managedChanges{limits: limits, store: store, policyPath: policyPath, ceiling: ceiling, module: "netdisco",
		discovery: provider, review: provider.Review, checkConfig: check}
	return m.discoveryCall
}

func (m managedChanges) discoveryCall(ctx context.Context, operation, ref string) (map[string]any, error) {
	who, ok := caller(ctx)
	if !ok || m.checkConfig == nil || m.checkConfig() != nil {
		return nil, operator.ErrDenied
	}
	ctx = security.WithRequestID(ctx, who.RequestID)
	id := m.module + ".change." + operation
	if !m.discovery.Ready() {
		if operation != "prepare" {
			return nil, operator.ErrDenied
		}
		plan, err := m.inspect(ctx, who.Token, ref)
		if err != nil {
			return nil, err
		}
		doc := changeStatus(id, security.Change{Status: "requires_operator", Plan: plan})
		doc["issues"] = []map[string]string{{"code": "manual_discovery_required", "message": "请由运维人员在 Netdisco 管理端核对单设备范围和租户转发后处理。未提交作业。"}}
		return doc, nil
	}
	var c security.Change
	var err error
	switch operation {
	case "prepare":
		c, err = m.prepare(ctx, who.Token, ref)
	case "execute":
		c, err = m.apply(ctx, who.Token, ref)
	case "verify":
		return m.verifyDiscovery(ctx, who.Token, id, ref)
	default:
		return nil, operator.ErrDenied
	}
	if err != nil {
		return nil, err
	}
	return discoveryStatus(id, c), nil
}

func discoveryStatus(id string, c security.Change) map[string]any {
	doc := changeStatus(id, c)
	switch c.Status {
	case "unconfirmed":
		doc["issues"] = []map[string]string{{"code": "write_unconfirmed", "message": "提交结果未确认，请用原 change_id 核对，勿重新提交。"}}
	case "accepted":
		doc["issues"] = []map[string]string{{"code": "worker_not_confirmed", "message": "Netdisco 已受理请求，尚不能确认后台完成。"}}
	}
	return doc
}

func (m managedChanges) verifyDiscovery(ctx context.Context, t security.Token, id, changeID string) (map[string]any, error) {
	c, err := m.store.Change(ctx, changeID)
	if err != nil || c.Actor != t.Actor || c.TokenID != t.ID || c.Plan.Module != m.module || len(c.Plan.Devices) != 1 {
		return nil, operator.ErrDenied
	}
	if err = m.recheckDiscovery(ctx, t, c.Plan); err != nil {
		return nil, err
	}
	doc := discoveryStatus(id, c)
	if c.Receipt == "" || c.Status == "failed" {
		return doc, nil
	}
	release, err := m.limits.acquire(ctx, []string{"service:netdisco"}, false, 1)
	if err != nil {
		return nil, err
	}
	defer release()
	observation, err := m.discovery.Observe(ctx, c.Plan.Devices[0].Mgmt, c.Receipt)
	if err != nil {
		return nil, err
	}
	result, _ := doc["result"].(map[string]any)
	result["observation"] = observation
	return doc, nil
}

func (m managedChanges) recheckDiscovery(ctx context.Context, t security.Token, p security.Plan) error {
	if m.checkConfig == nil || m.checkConfig() != nil || len(p.Devices) != 1 || p.Action != "discover" {
		return operator.ErrDenied
	}
	now, err := m.inspect(ctx, t, p.Reference)
	if err != nil || now.Digest != p.Digest {
		return operator.ErrDenied
	}
	return nil
}
