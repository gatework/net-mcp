package server

import (
	"slices"

	"github.com/gatework/netops/v2/operator"
)

// BaselineReview reports whether this exact native operation may be offered
// through the existing controlled directory alongside the atomic catalog.
// The only apply operation formats an operator handoff.
func BaselineReview(op operator.Operation) bool {
	switch op.ID {
	case "baseline.status", "baseline.waivers", "baseline.standard.show", "baseline.standard.suggest", "baseline.standard.preview", "baseline.policy.impact", "baseline.capabilities", "baseline.change.show":
		return op.Effect == "read"
	case "baseline.standard.save", "baseline.change.plan", "baseline.change.export", "baseline.check.export", "baseline.report.export":
		return op.Effect == "plan"
	case "baseline.change.apply":
		return op.Effect == "operator_cli"
	}
	return false
}

func atomicBaseline(ops []operator.Operation) bool {
	return slices.ContainsFunc(ops, func(op operator.Operation) bool { return op.ID == "baseline.assess" })
}

// The module endpoint stays limited to its native tools. Only the unified
// directory combines the granted review operations with the atomic surface.
func (m *Managed) directOperations(p *projection) ([]operator.Operation, map[string]bool) {
	if !m.atomicBaseline {
		return p.visible, p.available
	}
	visible := slices.DeleteFunc(slices.Clone(p.visible), BaselineReview)
	available := make(map[string]bool, len(visible))
	for _, op := range visible {
		available[nativeName(op.ID)] = true
	}
	return visible, available
}
