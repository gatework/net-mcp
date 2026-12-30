package server

import (
	"context"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	fabric "github.com/gatework/fabric/operator"
	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/net-mcp/internal/targets"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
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
	case "firemon.cache.import", "firemon.hits.import", "wireless.cache.import", "baseline.cache.import", "fabric.cache.import", "swtele.cache.import", "swtele.ledger.build", "swtele.ledger.backfill":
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
	return m.boundCollectionTargets(ctx, id, permission, "", args)
}

func (m *Managed) boundCollectionTargets(ctx context.Context, id Identity, permission, operation string, args map[string]any) (context.Context, string) {
	request := targetRequest{operation: operation, args: args}
	return freezeTargets(ctx, request, &m.inventoryCache, m.inventory, func(actual []device.Device, dims []string) bool {
		if operation == "fabric.workflow.refresh" && !id.Policy.Permits(id.Token, "fabric", "read", actual) {
			return false
		}
		if !m.permitsTargets(id, permission, actual, dims) {
			return false
		}
		// A watch session may outlive the initiating RPC. ValidateTargets
		// checks the executing context. Bound this credential lookup separately.
		check, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		current := id
		current.Policy = m.collectionPolicy(check, id)
		return current.Policy != nil && (operation != "fabric.workflow.refresh" || current.Policy.Permits(current.Token, "fabric", "read", actual)) && m.permitsTargets(current, permission, actual, dims)
	})
}

type targetRequest struct {
	operation string
	args      map[string]any
	personal  bool
}

// Resolve a device key against the same inventory snapshot used for selection.
// Only the authorization layer sees the internal selector and fixed dimension.
// The provider receives the original request and must match its frozen target.
func (r targetRequest) selection(ctx context.Context, cache *targets.Cache, path string) (*device.Inventory, map[string]any, string) {
	var key string
	if r.operation == "baseline.refresh.one" {
		for name, value := range r.args {
			if name != "device_key" {
				if _, ok := value.(string); !r.personal || name != "environment" || !ok {
					return nil, nil, "invalid_arguments"
				}
			}
		}
		key, _ = r.args["device_key"].(string)
		if !evidence.Digest(key).Valid() {
			return nil, nil, "invalid_arguments"
		}
	}
	inv, err := cache.Read(ctx, path)
	if err != nil {
		return nil, nil, "permission_denied"
	}
	if r.operation == "fabric.workflow.refresh" {
		return r.workflowSelection(ctx, inv)
	}
	if r.operation == "fabric.refresh.one" {
		return r.fabricSelection(ctx, inv)
	}
	if key == "" {
		return inv, r.args, ""
	}
	for _, d := range inv.All() {
		if targetKey(d) == key {
			return inv, map[string]any{"select": []any{"ip=" + d.Mgmt.String()}, "dimension": []any{"configuration"}}, ""
		}
	}
	return nil, nil, "permission_denied"
}

// The caller sees only the historical alias. Reserve the exact current
// identity independently of the provider's pinned-batch check. Configuration
// is a compulsory probe even when the caller only requested a runtime table.
func (r targetRequest) fabricSelection(ctx context.Context, inv *device.Inventory) (*device.Inventory, map[string]any, string) {
	for name := range r.args {
		if name != "collection_id" && name != "subject_id" && name != "dimension" && !(r.personal && name == "environment") {
			return nil, nil, "invalid_arguments"
		}
	}
	subject, _ := r.args["subject_id"].(string)
	batch, _ := r.args["collection_id"].(string)
	dims, err := selectors(r.args, "dimension")
	if err != nil || len(dims) == 0 || subject == "" || batch == "" {
		return nil, nil, "invalid_arguments"
	}
	if !slices.Contains(dims, "configuration") {
		dims = append(dims, "configuration")
	}
	caller, ok := operator.CallerFrom(ctx)
	if !ok || len(caller.Key) != 32 {
		return nil, nil, "permission_denied"
	}
	for _, d := range inv.All() {
		if !fabric.MatchesDeviceReference(caller, d, subject) {
			continue
		}
		requested := make([]any, len(dims))
		for i, dim := range dims {
			requested[i] = dim
		}
		return inv, map[string]any{"select": []any{"ip=" + d.Mgmt.String()}, "dimension": requested}, ""
	}
	return nil, nil, "permission_denied"
}

func freezeTargets(ctx context.Context, request targetRequest, cache *targets.Cache, path string, permits func([]device.Device, []string) bool) (context.Context, string) {
	// A cloud account is not an inventory device. Never let a selected
	// firewall act as authorization for a separate cloud target.
	if _, ok := request.args["cloud-target"]; ok {
		return ctx, "invalid_arguments"
	}
	inv, args, code := request.selection(ctx, cache, path)
	if code != "" {
		return ctx, code
	}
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
	case "collect+plan":
		return id.Policy.Permits(id.Token, m.module, "plan", targets) && id.Policy.PermitsCollection(id.Token, m.module, targets, dims)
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
		if op.ID == "netops.settings.explain" {
			ops[i].Invoke = func(ctx context.Context, args map[string]any) (map[string]any, error) {
				return op.Invoke(operator.WithParallelLimit(ctx, maxParallel), args)
			}
		}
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
			request := targetRequest{operation: op.ID, args: args, personal: true}
			ctx, code := freezeTargets(ctx, request, &inventory, profile.Inventory, func([]device.Device, []string) bool { return true })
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
	module, action, _ := strings.Cut(op.ID, ".")
	// Queue operations have an independently authorized frozen preview.
	if strings.HasPrefix(action, "collection.") || offlineProjection(op.ID) {
		return false
	}
	if !observationModule(module) && module != "netops" && module != "firemon" {
		return false
	}
	switch op.Effect {
	case "collect", "collect+plan", "watch":
		return true
	}
	return false
}

func interactiveLimits(args map[string]any) bool {
	if v, ok := wireNumber(args["rounds"]); ok && v > maxRounds {
		return false
	}
	v, ok := wireNumber(args["parallel"])
	return !ok || v >= 1 && v <= maxParallel
}

// Resolve only the devices already bound to the reviewed, caller-scoped
// preview. Match each alias exactly once in today's authorized inventory.
func (r targetRequest) workflowSelection(ctx context.Context, inv *device.Inventory) (*device.Inventory, map[string]any, string) {
	caller, ok := operator.CallerFrom(ctx)
	if !ok {
		return nil, nil, "permission_denied"
	}
	subjects, dims, err := fabric.WorkflowRefreshSelection(ctx, r.args)
	if err != nil || len(subjects) == 0 || len(subjects) > maxTargets || len(dims) == 0 {
		return nil, nil, "permission_denied"
	}
	var include, dimensions []any
	devices := inv.All()
	seen := map[string]bool{}
	for _, subject := range subjects {
		matched := 0
		for _, d := range devices {
			if fabric.MatchesDeviceReference(caller, d, subject) {
				key := "ip=" + d.Mgmt.String()
				if seen[key] {
					return nil, nil, "permission_denied"
				}
				include = append(include, key)
				seen[key] = true
				matched++
			}
		}
		if matched != 1 {
			return nil, nil, "permission_denied"
		}
	}
	for _, dim := range dims {
		dimensions = append(dimensions, dim)
	}
	return inv, map[string]any{"select": include, "dimension": dimensions}, ""
}
