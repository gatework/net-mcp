package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/operator"
)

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
