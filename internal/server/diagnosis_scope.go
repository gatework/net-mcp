package server

import (
	"context"
	"slices"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/v2/operator"
)

const (
	diagnosisID      = "netops.diagnose"
	stationHistoryID = "wireless.timeline"
)

// The required diagnostic sources have already passed the all-device check.
// Additional joins need their own environmental grants and a local reader.
func (m *Managed) diagnosisAccess(key security.CatalogAccess) operator.DiagnosisAccess {
	if m.module != "netops" || m.environment == "" || !m.ceiling["read"] || !key.Allows("netops", "read", true) {
		return operator.DiagnosisAccess{}
	}
	return operator.DiagnosisAccess{
		Account:             m.ceiling["sensitive_read"] && key.Allows("wireless", "sensitive_read", true) && m.pathReadVisible(key, "wireless.client.associations") && m.endpoints["/mcp/wireless"].ceiling["sensitive_read"],
		StationHistory:      m.pathReadVisible(key, diagnosisID) && m.pathReadVisible(key, stationHistoryID),
		AddressRegistration: key.Allows("bam", "read", true) && m.pathReadVisible(key, "bam.ip"),
		PolicySnapshot:      m.pathPolicyVisible(key),
	}
}

func bindDiagnosis(ctx context.Context, access operator.DiagnosisAccess, args map[string]any) (context.Context, string) {
	ctx = operator.WithDiagnosisAccess(ctx, access)
	access = operator.DiagnosisAccessFromContext(ctx)
	_, since := args["since"]
	_, until := args["until"]
	_, account := args["account"]
	_, snapshot := args["policy-snapshot"]
	_, service := args["service"]
	if (since || until) && !access.StationHistory ||
		account && !access.Account || (snapshot || service) && !access.PolicySnapshot {
		return ctx, "permission_denied"
	}
	return ctx, ""
}

// A personal catalog can be a subset of the suite. Do not infer access
// from a grant alone when the underlying reader has been removed.
func bindPersonalDiagnosis(visible []operator.Operation, sensitive bool) []operator.Operation {
	has := func(id string) bool {
		return slices.ContainsFunc(visible, func(op operator.Operation) bool {
			return op.ID == id && op.Effect == "read" && personalPermission(op) == "read"
		})
	}
	access := operator.DiagnosisAccess{
		Account:             sensitive && has("wireless.client.associations"),
		StationHistory:      has(diagnosisID) && has(stationHistoryID),
		AddressRegistration: has("bam.ip"),
		PolicySnapshot:      has("firemon.search"),
	}
	for i, op := range visible {
		if op.ID != diagnosisID {
			continue
		}
		projected, ok := (argumentGrants{diagnosis: access}).project(op)
		if !ok {
			return slices.Delete(visible, i, i+1)
		}
		projected.Invoke = func(ctx context.Context, args map[string]any) (map[string]any, error) {
			ctx, code := bindDiagnosis(ctx, access, args)
			if code != "" {
				return nil, operator.ErrDenied
			}
			return op.Invoke(ctx, args)
		}
		visible[i] = projected
	}
	return visible
}

func (m *Managed) authorizeDiagnosis(ctx context.Context, id Identity, op operator.Operation, args map[string]any) (context.Context, string) {
	if id.Token.Environment != m.environment || id.Policy.Environment() != m.environment {
		return ctx, "permission_denied"
	}
	switch op.ID {
	case diagnosisID:
		return bindDiagnosis(ctx, m.argumentGrants(id).diagnosis, args)
	case endpointDiagnosis:
		// Endpoint review uses the complete source grants already checked
		// by sourcesVisible and has no optional wireless selectors.
		return ctx, ""
	default:
		return ctx, "permission_denied"
	}
}
