package server

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"

	"github.com/gatework/netops/operator"
)

//go:embed reviewed_access.json
var reviewedAccess []byte

// AccessFingerprint identifies the exact published routing and wire contract.
// The environment name is injected by the deployment and is not a permission.
func AccessFingerprint(op operator.Operation) string {
	route := slices.Clone(op.Route)
	for i := range route {
		if i > 0 && route[i-1] == "--environment" {
			route[i] = "<environment>"
		}
		if strings.HasPrefix(route[i], "--environment=") {
			route[i] = "--environment=<environment>"
		}
	}
	raw, err := json.Marshal([]any{op.ID, op.Effect, route, op.InputSchema, op.OutputSchema})
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func accessDeclarations(module string, ops []operator.Operation) map[string]access {
	var manifest map[string][]string
	if err := json.Unmarshal(reviewedAccess, &manifest); err != nil {
		panic("invalid embedded access declarations")
	}
	out := map[string]access{}
	for _, op := range ops {
		if !strings.HasPrefix(op.ID, module+".") {
			continue
		}
		c, found := manifest[op.ID]
		if found && len(c) == 3 && c[0] == AccessFingerprint(op) {
			scope := c[2]
			switch scope {
			case "device_filter", "receipt":
				scope = "environment"
				if module == "netops" && !strings.HasPrefix(op.ID, "netops.inventory.list") {
					scope = "cross_module"
				}
			case "inventory":
				scope = "environment"
			}
			out[op.ID] = access{c[1], scope}
		}
	}
	return out
}
