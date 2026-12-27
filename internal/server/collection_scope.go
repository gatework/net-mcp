package server

import (
	"context"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/net-mcp/internal/targets"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
)

func observationModule(name string) bool {
	switch name {
	case "baseline", "wireless", "fabric", "swtele":
		return true
	}
	return false
}

// These collect effects only process local artifacts. Bulk lifecycle tools
// have their own permission and worker-side checks.
func offlineProjection(id string) bool {
	switch id {
	case "wireless.cache.import", "baseline.cache.import", "fabric.cache.import", "swtele.cache.import", "swtele.ledger.build", "swtele.ledger.backfill":
		return true
	}
	return false
}

func targetKey(d device.Device) string { return cache.DeviceKey(d, d.Labels["view"]) }

// Recheck credentials at provider boundaries, including later watch rounds.
func (m *Managed) collectionPolicy(ctx context.Context, id Identity) *security.Policy {
	if m.store == nil || m.store.Active(ctx, id.Token) != nil {
		return nil
	}
	policy, err := m.store.LoadPolicy(m.policyPath)
	if err != nil || policy.Environment() != m.store.Environment() {
		return nil
	}
	return policy
}

// Freeze identities independently of both the user's selector and provider
// inventory reload. Never silently narrow a denied positive selection.
func (m *Managed) boundTargets(ctx context.Context, id Identity, permission string, args map[string]any) (context.Context, string) {
	return freezeTargets(ctx, args, &m.inventoryCache, m.inventory, func(actual []device.Device, dims []string) bool {
		if !m.permitsTargets(id, permission, actual, dims) {
			return false
		}
		// A watch session may outlive the initiating RPC. ValidateTargets
		// checks the executing context. Bound this credential lookup separately.
		check, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		current := id
		current.Policy = m.collectionPolicy(check, id)
		return current.Policy != nil && m.permitsTargets(current, permission, actual, dims)
	})
}

func freezeTargets(ctx context.Context, args map[string]any, cache *targets.Cache, path string, permits func([]device.Device, []string) bool) (context.Context, string) {
	include, err := selectors(args, "select")
	if err != nil || len(include) == 0 || args["all"] == true {
		return ctx, "invalid_arguments"
	}
	exclude, err := selectors(args, "exclude")
	if err != nil {
		return ctx, "invalid_arguments"
	}
	sel, err := device.ParseSelection(include, exclude)
	if err != nil {
		return ctx, "invalid_arguments"
	}
	inv, err := cache.Read(ctx, path)
	if err != nil {
		return ctx, "permission_denied"
	}
	targets := inv.Select(sel)
	dims, err := selectors(args, "dimension")
	if err != nil {
		return ctx, "invalid_arguments"
	}
	if len(targets) == 0 || len(targets) > maxTargets || !permits(targets, dims) {
		return ctx, "permission_denied"
	}
	if len(targets) == inv.Len() && (len(targets) > 1 || !explicitTarget(include, targets[0])) {
		return ctx, "permission_denied"
	}
	var exact []string
	for _, d := range targets {
		exact = append(exact, "ip="+d.Mgmt.String())
	}
	args["select"] = exact
	delete(args, "exclude")
	delete(args, "all")
	ctx = context.WithValue(ctx, reservedAddressesKey{}, deviceKeys(targets))
	guard := guardSelection(targets, false)
	return collection.WithTargetGuard(ctx, func(actual []device.Device) error {
		if guard(actual) != nil || !permits(actual, dims) ||
			slices.ContainsFunc(actual, func(d device.Device) bool { return !sel.Match(d) }) {
			return operator.ErrDenied
		}
		return nil
	}), ""
}

func guardSelection(want []device.Device, exact bool) func([]device.Device) error {
	keys := make([]string, 0, len(want))
	for _, d := range want {
		keys = append(keys, targetKey(d))
	}
	slices.Sort(keys)
	return func(ds []device.Device) error {
		if len(ds) == 0 || len(ds) > len(keys) || exact && len(ds) != len(keys) {
			return operator.ErrDenied
		}
		seen := map[string]bool{}
		for _, d := range ds {
			key := targetKey(d)
			if _, ok := slices.BinarySearch(keys, key); !ok || seen[key] {
				return operator.ErrDenied
			}
			seen[key] = true
		}
		return nil
	}
}

func (m *Managed) permitsTargets(id Identity, permission string, targets []device.Device, dims []string) bool {
	switch permission {
	case "watch+collect":
		return id.Policy.Permits(id.Token, m.module, "watch", targets) && id.Policy.PermitsCollection(id.Token, m.module, targets, dims)
	case "collect":
		return id.Policy.PermitsCollection(id.Token, m.module, targets, dims)
	case "online_read":
		return len(dims) == 0 && id.Policy.Permits(id.Token, m.module, permission, targets)
	}
	return false
}

func explicitTarget(include []string, d device.Device) bool {
	if len(include) != 1 {
		return false
	}
	if include[0] == "id="+d.ID {
		return true
	}
	raw := strings.TrimPrefix(include[0], "ip=")
	ip, err := netip.ParseAddr(raw)
	return err == nil && ip == d.Mgmt
}

// PersonalCollections applies the same interactive target limits to the local
// full and compact catalogs. A personal session cannot submit fleet jobs.
func PersonalCollections(ops []operator.Operation, env bootstrap.Env) []operator.Operation {
	ops = slices.Clone(ops)
	var inventory targets.Cache
	for i, op := range ops {
		if !interactiveOperation(op) {
			continue
		}
		ops[i].Invoke = func(ctx context.Context, args map[string]any) (map[string]any, error) {
			if !interactiveLimits(args) {
				return nil, operator.ErrArguments
			}
			name, _ := args["environment"].(string)
			profile, err := env.ReadEnvironment(ctx, name, "")
			if err != nil || profile == nil || profile.Inventory == "" {
				return nil, operator.ErrDenied
			}
			args = maps.Clone(args)
			ctx, code := freezeTargets(ctx, args, &inventory, profile.Inventory, func([]device.Device, []string) bool { return true })
			switch code {
			case "":
				return op.Invoke(operator.WithParallelLimit(ctx, maxParallel), args)
			case "invalid_arguments":
				return nil, operator.ErrArguments
			default:
				return nil, operator.ErrDenied
			}
		}
	}
	return ops
}

func interactiveOperation(op operator.Operation) bool {
	module, _, _ := strings.Cut(op.ID, ".")
	return observationModule(module) && (op.Effect == "collect" || op.Effect == "watch") && !offlineProjection(op.ID)
}

func interactiveLimits(args map[string]any) bool {
	if v, ok := wireNumber(args["rounds"]); ok && v > maxRounds {
		return false
	}
	v, ok := wireNumber(args["parallel"])
	return !ok || v >= 1 && v <= maxParallel
}
