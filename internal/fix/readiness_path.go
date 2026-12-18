package fix

import (
	"strings"

	"github.com/fixora/kubectl-fixora/internal/kube"
	"gopkg.in/yaml.v3"
	"k8s.io/apimachinery/pkg/util/validation"
)

// ReadinessPath identifies an evidenced HTTP handler. Shadow verification is
// still required before delivery.
type ReadinessPath struct {
	Container string
	Path      string
}

func WithReadinessPathPatch(p Plan, target ReadinessPath) Plan {
	if p.Strategy != "probe" || p.Status != "ProbeFailure" || p.Recovered ||
		len(validation.IsDNS1123Label(target.Container)) != 0 || !ValidProbePath(target.Path) {
		return p
	}
	for _, reason := range p.BlockedReasons {
		if strings.Contains(reason, "GitOps") {
			return p
		}
	}
	kind, name, ok := strings.Cut(p.Resource, "/")
	if !ok || kube.WorkloadVersion(kind) == "" {
		return p
	}
	obj, err := kube.WorkloadPatch(kind, name, p.Namespace, map[string]any{
		"containers": []any{map[string]any{"name": target.Container, "readinessProbe": map[string]any{"httpGet": map[string]any{"path": target.Path}}}},
	})
	if err != nil {
		return p
	}
	data, err := yaml.Marshal(obj)
	if err != nil {
		return p
	}
	p.PatchTemplate = string(data)
	p.Patches = []Patch{{Type: "strategic-merge", Target: p.Resource, Description: "Correct the readiness HTTP path to the observed application handler.", Preview: p.PatchTemplate}}
	p.CanApply, p.Safe, p.Confidence, p.Risk = true, true, 90, "low"
	p.Guardrails = appendUnique(p.Guardrails, "shadow-required")
	p.Guardrails = appendUnique(p.Guardrails, "inferred-readiness-handler")
	p.Warnings = appendUnique(p.Warnings, "The handler is identified from the workload command. Verify it in shadow before delivery.")
	p.refreshApplyEligibility(false)
	return p
}
