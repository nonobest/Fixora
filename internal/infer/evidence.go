// Package infer fills fix.Plan patch placeholders from evidence already
// gathered on an analyzer.Finding, plus targeted cluster reads. It exists so
// `fix` can produce an applyable patch with no AI provider reachable.
//
// Every inferrer declines rather than guesses, and no inferred plan is adopted
// unless fix.Concretize returns it ApplyEligible. Callers force shadow
// verification on for any inferred plan.
package infer

import (
	"strings"

	"github.com/fixora/kubectl-fixora/internal/analyzer"
)

// ContainerName prefers an explicit failing container, declining conflicts,
// then falls back to the container image evidence attached by the analyzer.
func ContainerName(f analyzer.Finding) string {
	failing := ""
	for _, evidence := range f.Evidence {
		if strings.EqualFold(evidence.Label, "Failing container") {
			name := strings.TrimSpace(evidence.Value)
			if name == "" || (failing != "" && failing != name) {
				return ""
			}
			failing = name
		}
	}
	if failing != "" {
		return failing
	}
	if name := strings.TrimSpace(EvidenceValue(f, "Probe container")); name != "" {
		return name
	}
	const prefix = "container image "
	for _, evidence := range f.Evidence {
		if strings.HasPrefix(strings.ToLower(evidence.Label), prefix) {
			return strings.TrimSpace(evidence.Label[len(prefix):])
		}
	}
	return ""
}

// EvidenceValue returns the value of the first evidence whose label starts
// with labelPrefix, or "".
func EvidenceValue(f analyzer.Finding, labelPrefix string) string {
	for _, evidence := range f.Evidence {
		if strings.HasPrefix(evidence.Label, labelPrefix) {
			return evidence.Value
		}
	}
	return ""
}
