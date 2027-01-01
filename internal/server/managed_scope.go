package server

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/patrol"
	wireless "github.com/gatework/wireless/operator"
)

func (m *Managed) authorizeArgs(ctx context.Context, id Identity, op operator.Operation, args map[string]any, visible []operator.Operation) (context.Context, string) {
	rule := m.access[op.ID]
	if v, ok := args["operation"]; rule.Scope == "catalog" && ok && !visibleReference(visible, v) {
		return ctx, "permission_denied"
	}
	// Artifact imports/exports and raw evidence can refer to a shared
	// environment directory. Treat file arguments as a separate disclosure.
	grants := m.argumentGrants(id)
	for key := range args {
		if !grants.allows(op, key) {
			return ctx, "permission_denied"
		}
	}
	// Reject caller input before inventory expansion can erase invalid fields
	// or a malformed online call can consume a shared device reservation.
	if err := m.registry.ValidateArguments(op.ID, args); err != nil {
		return ctx, "invalid_arguments"
	}
	if !interactiveLimits(args) {
		return ctx, "invalid_arguments"
	}
	if strings.HasPrefix(op.ID, "wireless.") && args["include_sensitive"] == true && grants.wirelessSensitive {
		ctx = wireless.WithSensitiveRead(ctx)
	}
	ctx, code := m.authorizeScope(ctx, id, op, rule, args)
	if code == "" && (rule.Scope == "inventory" || interactiveOperation(op)) && m.registry.ValidateArguments(op.ID, args) != nil {
		return ctx, "invalid_arguments"
	}
	return ctx, code
}

// The RPC decoder uses float64, while persisted evidence preserves json.Number.
func wireNumber(value any) (float64, bool) {
	switch n := value.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		if err != nil {
			return math.Inf(1), true
		}
		return f, true
	default:
		return 0, false
	}
}

// The exact projected directory is shared with search and describe. A module
// endpoint supplies only its own operations, the unified endpoint all grants.
func visibleReference(visible []operator.Operation, value any) bool {
	name, ok := value.(string)
	return ok && slices.ContainsFunc(visible, func(op operator.Operation) bool { return op.ID == name })
}

func (m *Managed) authorizeScope(ctx context.Context, id Identity, op operator.Operation, rule access, args map[string]any) (context.Context, string) {
	// A live read contacts the same devices as an explicit collection.
	// Reserve and freeze its targets before any provider sees the request.
	if interactiveOperation(op) {
		switch {
		case op.ID == "fabric.workflow.refresh" && rule.Scope == "device_filter" && rule.Permission == "collect":
			scoped, err := m.withFabricIdentity(ctx, id)
			if err != nil {
				return ctx, "permission_denied"
			}
			scoped = m.withDeviceFilter(scoped, id, op, "read")
			return m.boundCollectionTargets(scoped, id, "collect", op.ID, args)
		case op.ID == "fabric.refresh.one" && rule.Scope == "device_filter" && rule.Permission == "collect":
			return m.authorizeFabricRefresh(ctx, id, op, args)
		case rule.Scope == "inventory" && rule.Permission == "collect", (rule.Scope == "inventory" || rule.Scope == "device_filter") && rule.Permission == "online_read":
			ctx, code := m.boundCollectionTargets(ctx, id, rule.Permission, op.ID, args)
			if code != "" {
				return ctx, code
			}
			return m.withDeviceFilter(ctx, id, op, rule.Permission), ""
		case (rule.Scope == "environment" || rule.Scope == "observation") &&
			(rule.Permission == "collect" || rule.Permission == "watch+collect" || rule.Permission == "collect+plan"):
			return m.boundCollectionTargets(ctx, id, rule.Permission, op.ID, args)
		default:
			return ctx, "permission_denied"
		}
	}
	switch rule.Scope {
	case "observation":
		return m.boundCollectionTargets(ctx, id, rule.Permission, op.ID, args)
	case "environment":
		if m.module == "netdisco" {
			if !id.Policy.Permits(id.Token, m.module, rule.Permission, nil) {
				return ctx, "permission_denied"
			}
			return m.withDeviceFilter(ctx, id, op, rule.Permission), ""
		}
		ctx = freezeAddressSelection(ctx, op, args)
	case "inventory":
		if err := m.selectTargets(ctx, id, rule.Permission, args); err != nil {
			if errors.Is(err, operator.ErrArguments) {
				return ctx, "invalid_arguments"
			}
			return ctx, "permission_denied"
		}
		ctx = m.withDeviceFilter(ctx, id, op, rule.Permission)
	case "receipt":
		ref, _ := args["reference"].(string)
		return m.authorizeReceipt(ctx, id, op, ref)
	case "diagnostic_sources":
		return m.authorizeDiagnosis(ctx, id, op, args)
	case "path_sources":
		ctx = m.pathScope(ctx, id, op)
		if pathPolicyDenied(ctx, args) {
			return ctx, "permission_denied"
		}
		return ctx, ""
	case "device_filter":
		return m.authorizeDeviceFilter(ctx, id, op, rule.Permission), ""
	}
	return ctx, ""
}

func (m *Managed) authorizeDeviceFilter(ctx context.Context, id Identity, op operator.Operation, permission string) context.Context {
	if op.ID == m.module+".patrol" || op.ID == m.module+".review" {
		key := id.Policy.CatalogAccess(id.Token)
		if key.Allows(m.module, permission, true) {
			ctx = patrol.WithFullSchedule(ctx, m.module)
		}
	}
	if op.ID == fabricCompliance {
		return withComplianceFilter(ctx, id, op)
	}
	return m.withDeviceFilter(ctx, id, op, permission)
}

// Freeze the current inventory target and independently authorize the
// historical member used to recover its alias. Both checks include all
// implicit configuration reads, including a provider-initiated retry.
func (m *Managed) authorizeFabricRefresh(ctx context.Context, id Identity, op operator.Operation, args map[string]any) (context.Context, string) {
	scoped, err := m.withFabricIdentity(ctx, id)
	if err != nil {
		return ctx, "permission_denied"
	}
	scoped, code := m.boundCollectionTargets(scoped, id, "collect", op.ID, args)
	if code != "" {
		return ctx, code
	}
	dims, err := selectors(args, "dimension")
	if err != nil || len(dims) == 0 {
		return ctx, "invalid_arguments"
	}
	previous := operator.DeviceAuthorization(ctx)
	return op.WithDeviceAuthorization(scoped, func(source string, d device.Device) bool {
		return source == "fabric" && d.ID != "" && (previous == nil || previous(source, d)) &&
			id.Policy.PermitsCollection(id.Token, source, []device.Device{d}, dims)
	}), ""
}

// Authorize each historical device in all three domains so a site change
// between collection times cannot enlarge the intersection.
func withComplianceFilter(ctx context.Context, id Identity, op operator.Operation) context.Context {
	prior := operator.DeviceAuthorization(ctx)
	return op.WithDeviceAuthorization(ctx, func(module string, d device.Device) bool {
		if d.ID == "" || prior != nil && !prior(module, d) || module != "baseline" && module != "fabric" {
			return false
		}
		targets := []device.Device{d}
		return id.Policy.Permits(id.Token, "netops", "sensitive_read", targets) &&
			id.Policy.Permits(id.Token, "fabric", "read", targets) &&
			id.Policy.Permits(id.Token, "baseline", "sensitive_read", targets)
	})
}

func (m *Managed) authorizeReceipt(ctx context.Context, id Identity, op operator.Operation, ref string) (context.Context, string) {
	if !id.Policy.Permits(id.Token, m.module, "verify", nil) || m.module == "netops" && !m.crossModule(id, "verify") {
		return m.scopedReceipt(ctx, id, op, ref)
	}
	if m.module == "wireless" {
		ctx = m.withWirelessVerification(ctx, id, op, nil)
	}
	return ctx, ""
}

func (m *Managed) scopedReceipt(ctx context.Context, id Identity, op operator.Operation, ref string) (context.Context, string) {
	change, err := m.store.Receipt(ctx, m.module, ref)
	if err != nil || change.Actor != id.Token.Actor || len(change.Plan.Devices) == 0 ||
		!id.Policy.Permits(id.Token, m.module, "verify", change.Plan.Devices) {
		return ctx, "permission_denied"
	}
	inv, err := m.inventoryCache.Read(ctx, m.inventory)
	if err != nil {
		return ctx, "permission_denied"
	}
	targets := make(map[string]device.Device, len(change.Plan.Devices))
	for _, pinned := range change.Plan.Devices {
		current, ok := inv.ByAddr(pinned.Mgmt)
		if !ok || current.ID != pinned.ID || current.Platform != pinned.Platform ||
			!id.Policy.Permits(id.Token, m.module, "verify", []device.Device{current}) {
			return ctx, "permission_denied"
		}
		if m.module == "wireless" && !sameReceiptScope(current, pinned) {
			return ctx, "permission_denied"
		}
		targets[pinned.ID] = current
	}
	if m.module == "wireless" {
		return m.withWirelessVerification(ctx, id, op, targets), ""
	}
	if m.module == "netops" {
		// The native report can also contain inventory rows excluded from delivery.
		ctx = op.WithDeviceAuthorization(ctx, func(module string, d device.Device) bool {
			current, ok := targets[d.ID]
			return module == m.module && ok && current.Mgmt.Unmap() == d.Mgmt.Unmap()
		})
	}
	return ctx, ""
}

// Verification crosses a device boundary more than once. Restrict every
// callback to the admitted scope and the currently active credential. Ordinary
// offline reads continue to use the request's in-memory device filter.
func (m *Managed) withWirelessVerification(ctx context.Context, id Identity, op operator.Operation, targets map[string]device.Device) context.Context {
	prior := operator.DeviceAuthorization(ctx)
	return op.WithDeviceAuthorization(ctx, func(module string, d device.Device) bool {
		if module != "wireless" || d.ID == "" || prior != nil && !prior(module, d) {
			return false
		}
		// An environment-wide admission skipped the actor-owned receipt check.
		// If narrowed during execution it must be authorized again from scratch.
		var scope []device.Device
		if targets != nil {
			pinned, ok := targets[d.ID]
			if !ok || pinned.Mgmt.Unmap() != d.Mgmt.Unmap() || pinned.Platform != d.Platform || !sameReceiptScope(pinned, d) {
				return false
			}
			scope = []device.Device{d}
		}
		if !id.Policy.Permits(id.Token, module, "verify", scope) {
			return false
		}
		check, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		policy := m.collectionPolicy(check, id)
		return policy != nil && policy.Permits(id.Token, module, "verify", scope)
	})
}

func sameReceiptScope(a, b device.Device) bool {
	return a.Site == b.Site && a.Role == b.Role && maps.Equal(a.Labels, b.Labels)
}

func (m *Managed) withDeviceFilter(ctx context.Context, id Identity, op operator.Operation, permission string) context.Context {
	prior := operator.DeviceAuthorization(ctx)
	return op.WithDeviceAuthorization(ctx, func(module string, d device.Device) bool {
		if (m.module == "wireless" || m.module == "fabric") && (module != m.module || prior != nil && !prior(module, d)) {
			return false
		}
		var ds []device.Device
		if d.ID != "" {
			ds = []device.Device{d}
		}
		return id.Policy.Permits(id.Token, m.module, permission, ds) &&
			(module == m.module || id.Policy.Permits(id.Token, module, permission, ds))
	})
}

// These are registered file inputs in the seven provider schemas. A handoff
// formats argv only and does not dereference an artifact.
func artifactInput(op operator.Operation, key string) bool {
	if op.Effect == "operator_cli" {
		return false
	}
	switch key {
	case "device-dns-file", "management-ip", "verbose":
		// Firemon's verbose cloud report embeds the raw snapshot. The
		// management address can only describe an offline configuration.
		return strings.HasPrefix(op.ID, "firemon.")
	case "baseline", "cloud-snapshot", "configs", "device-config", "file", "forwarding", "hits", "hits-dir", "intent", "mapping", "plan-file", "policy", "predefined-service", "report", "reviewed-script", "topology":
		return true
	case "targets":
		return strings.HasPrefix(op.ID, "baseline.")
	}
	return false
}

func selectors(args map[string]any, key string) ([]string, error) {
	v, ok := args[key]
	if !ok {
		return nil, nil
	}
	rows, ok := v.([]any)
	if !ok || len(rows) == 0 || len(rows) > 256 {
		return nil, operator.ErrArguments
	}
	out := make([]string, len(rows))
	for i, row := range rows {
		var good bool
		out[i], good = row.(string)
		if !good {
			return nil, operator.ErrArguments
		}
	}
	return out, nil
}

// Only providers declaring exact-address selection on their live read path use
// this scope. Endpoints, clients and artifact names are not device identities.
func (m *Managed) selectTargets(ctx context.Context, id Identity, permission string, args map[string]any) error {
	include, err := selectors(args, "select")
	if err != nil {
		return err
	}
	exclude, err := selectors(args, "exclude")
	if err != nil {
		return err
	}
	sel, err := device.ParseSelection(include, exclude)
	if err != nil {
		return operator.ErrArguments
	}
	inv, err := m.inventoryCache.Read(ctx, m.inventory)
	if err != nil {
		return security.ErrDenied
	}
	var targets []string
	for _, d := range inv.Select(sel) {
		if !id.Policy.Permits(id.Token, m.module, permission, []device.Device{d}) {
			continue
		}
		targets = append(targets, "ip="+d.Mgmt.String())
	}
	if len(targets) == 0 || len(targets) > 64 {
		return security.ErrDenied
	}
	args["select"] = targets
	delete(args, "exclude")
	return nil
}
