package infer

import (
	"context"
	"slices"
	"strings"

	"github.com/fixora/kubectl-fixora/internal/analyzer"
	"github.com/fixora/kubectl-fixora/internal/fix"
	"github.com/fixora/kubectl-fixora/internal/kube"
)

// kubeReader is an alias so tests can pass nil without importing kube.
type kubeReader = kube.Reader

// Result is one inferrer's proposal plus the provenance shown to the user.
type Result struct {
	Options          fix.ConcreteOptions
	EphemeralCache   *fix.EphemeralCache
	ConnectionConfig *fix.ConnectionConfig
	ReadinessPath    *fix.ReadinessPath
	Guardrail        string // guardrail token added to the plan
	Warning          string // surfaced in the plan and reviewed before shadow
}

// Inferrer derives concrete patch values for one strategy.
type Inferrer interface {
	Name() string
	Handles(plan fix.Plan) bool
	Infer(ctx context.Context, r kubeReader, f analyzer.Finding, p fix.Plan) (Result, bool, error)
}

// Concrete runs the first registered inferrer that handles the plan. It
// returns the original plan and false unless the concretized result comes back
// concrete and eligible or a controller-specific source review proposal.
func Concrete(ctx context.Context, r kubeReader, f analyzer.Finding, p fix.Plan) (fix.Plan, bool) {
	return concreteWith(ctx, r, f, p, registered, false)
}

// ConcreteWithForceRisky is Concrete with the CLI/MCP operator's explicit
// risky-plan override carried through inference. Without this, an inferred
// candidate could silently lose the override while replacing placeholders.
func ConcreteWithForceRisky(ctx context.Context, r kubeReader, f analyzer.Finding, p fix.Plan, forceRisky bool) (fix.Plan, bool) {
	return concreteWith(ctx, r, f, p, registered, forceRisky)
}

func concreteWith(ctx context.Context, r kubeReader, f analyzer.Finding, p fix.Plan, set []Inferrer, forceRisky bool) (fix.Plan, bool) {
	for _, in := range set {
		if !in.Handles(p) {
			continue
		}
		result, ok, err := in.Infer(ctx, r, f, p)
		if err != nil || !ok {
			continue
		}
		result.Options.ForceRisky = result.Options.ForceRisky || forceRisky
		candidate := fix.Concretize(p, result.Options)
		if result.EphemeralCache != nil {
			candidate = fix.WithEphemeralCachePatch(p, *result.EphemeralCache)
		}
		if result.ConnectionConfig != nil {
			candidate = fix.WithConnectionConfigPatch(p, *result.ConnectionConfig)
		}
		if result.ReadinessPath != nil {
			candidate = fix.WithReadinessPathPatch(p, *result.ReadinessPath)
		}
		if !candidate.ApplyEligible && !(slices.Contains(candidate.Guardrails, "controller-review-only") && candidate.PatchTemplate != "" && !strings.Contains(candidate.PatchTemplate, "TODO_") && candidate.Strategy != "runtime" && candidate.Strategy != "security") {
			continue
		}
		if result.Guardrail != "" {
			candidate.Guardrails = append(candidate.Guardrails, result.Guardrail)
		}
		// Inferred repairs are always verified against a shadow candidate before
		// delivery. This keeps MCP and CLI from taking a shortcut merely because
		// a value was inferred deterministically.
		candidate.Guardrails = append(candidate.Guardrails, "shadow-required")
		if result.Warning != "" {
			candidate.Warnings = append(candidate.Warnings, result.Warning)
		}
		return candidate, true
	}
	return p, false
}
