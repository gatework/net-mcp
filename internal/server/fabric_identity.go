package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"

	fabric "github.com/gatework/fabric/operator"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/operator"
)

const fabricCompliance = "netops.fabric.compliance"

func fabricQuery(id string) bool {
	return strings.HasPrefix(id, "fabric.") && (id == "fabric.patrol" || id == "fabric.review" || fabric.IsAtomic(id) || id == "fabric.collect.preview" || id == "fabric.collections")
}

// Use one scoped key for direct review and authorized cross-module handoff.
// Only Fabric operations participate in the separate Fabric resource catalog.
func needsScopedCaller(id string) bool {
	return usesFabricIdentity(id) || isSummary(id)
}

func usesFabricIdentity(id string) bool {
	return isOverview(id) || fabricQuery(id) || id == fabricCompliance
}

// Unprojected legacy reports may contain identifiers inside opaque vendor text.
// Authorize the whole result before registration, never redact serialized JSON.
func requiresFabricFields(id string) bool {
	switch id {
	case "netops.locate", "netops.diagnose", "netops.diagnose.endpoint", "netops.path", "netops.check", "netops.compare",
		"netops.change.show", "netops.change.verify":
		return true
	case "fabric.change.apply", "fabric.settings.import", "fabric.refresh", "fabric.current", "fabric.collections", "fabric.collect.preview":
		return false
	}
	return strings.HasPrefix(id, "fabric.") && !fabricQuery(id) && !strings.HasPrefix(id, "fabric.collection.")
}

func fabricFields(allowed func(string) bool) map[string]bool {
	fields := map[string]bool{}
	for _, name := range operator.IdentityFields() {
		if allowed(name) {
			fields[name] = true
		}
	}
	return fields
}

func personalIdentity(ops []operator.Operation, grants operator.Grants) error {
	if !slices.ContainsFunc(ops, func(op operator.Operation) bool { return needsScopedCaller(op.ID) }) {
		return nil
	}
	var root []byte
	if path := os.Getenv("GATEWORK_IDENTITY_KEY_FILE"); path != "" {
		key, err := operator.LoadIdentityKey(path)
		if err != nil {
			return err
		}
		root = key
	} else {
		root = make([]byte, 32)
		rand.Read(root)
	}
	raw, err := json.Marshal(grants)
	if err != nil {
		return err
	}
	base := operator.Caller{
		Actor:         fmt.Sprintf("uid-%d", os.Geteuid()),
		PolicyDigest:  fmt.Sprintf("%x", sha256.Sum256(raw)),
		Fields:        fabricFields(func(name string) bool { return grants[name] }),
		SensitiveRead: grants["sensitive_read"],
	}
	for i, item := range ops {
		if !needsScopedCaller(item.ID) {
			continue
		}
		ops[i].Invoke = func(ctx context.Context, args map[string]any) (map[string]any, error) {
			caller := base
			home, _ := os.UserHomeDir()
			app := "fabric"
			if isSummary(item.ID) {
				app, _, _ = strings.Cut(item.ID, ".")
			}
			env := bootstrap.Env{App: app, Home: home, Environ: bootstrap.Environ(os.Environ())}
			name, _ := args["environment"].(string)
			resolved, _, _, err := env.ApplicationEnvironment(ctx, name)
			if err != nil {
				return nil, err
			}
			caller.Environment = resolved
			scoped, err := operator.ScopeCaller(caller, root)
			if err != nil {
				return nil, err
			}
			if isOverview(item.ID) {
				ctx = personalPatrol(ctx, ops, grants)
			} else if app != "fabric" {
				// The key must match the aggregate handoff. A direct summary
				// does not inherit the Fabric grants used to scope that key.
				scoped.Fields, scoped.SensitiveRead = nil, false
			}
			return item.Invoke(operator.WithCaller(ctx, scoped), args)
		}
	}
	return nil
}

func (m *Managed) withFabricIdentity(ctx context.Context, id Identity) (context.Context, error) {
	caller := operator.Caller{
		Actor: id.Token.Actor, TokenID: id.Token.ID, Environment: id.Token.Environment,
		PolicyDigest: id.Policy.Digest(), Managed: true,
	}
	key := id.Policy.CatalogAccess(id.Token)
	caller.Fields = fabricFields(func(name string) bool { return m.ceiling[name] && key.Field(name) })
	caller.SensitiveRead = m.ceiling["sensitive_read"] && key.Allows("fabric", "sensitive_read", true)
	scoped, err := m.store.WithCaller(ctx, caller)
	if err != nil || m.module == "netops" || m.module == "fabric" {
		return scoped, err
	}
	bound, ok := operator.CallerFrom(scoped)
	if !ok {
		return ctx, operator.ErrDenied
	}
	bound.Fields, bound.SensitiveRead = nil, false
	return operator.WithCaller(scoped, bound), nil
}
