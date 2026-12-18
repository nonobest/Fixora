package mcp

import (
	"context"
	"strings"
	"testing"

	"github.com/fixora/kubectl-fixora/internal/analyzer"
	"github.com/fixora/kubectl-fixora/internal/fix"
)

func TestReadinessPortPreviewRequiresObservedMismatch(t *testing.T) {
	f := analyzer.Finding{ResourceKind: "Deployment", ResourceName: "catalog-readiness", Namespace: "fixora-demo", Status: "ProbeFailure", Evidence: []analyzer.Evidence{
		{Label: "Probe container", Value: "catalog-api"}, {Label: "Probe kind", Value: "readiness"},
		{Label: "Probe handler", Value: "httpGet"}, {Label: "Container ports", Value: "8080"},
		{Label: "Readiness probe port", Value: "8081"}, {Label: "Readiness probe port mismatch", Value: "connection refused on 8081"},
	}}
	if err := validateProbePortFinding(f, "8080", "catalog-api", ""); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ port, container, strategy string }{{"8081", "catalog-api", ""}, {"8080", "other", ""}, {"8080", "catalog-api", "image"}} {
		if err := validateProbePortFinding(f, tc.port, tc.container, tc.strategy); err == nil {
			t.Errorf("accepted mismatched inputs: %+v", tc)
		}
	}
	plan := buildMCPPlan(context.Background(), &fakeReader{}, f, fix.ConcreteOptions{Container: "catalog-api", ProbePort: "8080"})
	if !plan.ApplyEligible || !hasGuardrail(plan, "shadow-required") || !strings.Contains(plan.PatchYAML(), "readinessProbe:") || !strings.Contains(plan.PatchYAML(), "port: 8080") || strings.Contains(plan.PatchYAML(), "livenessProbe:") {
		t.Fatalf("expected shadow-gated readiness-only patch: %+v", plan)
	}
	for i := range f.Evidence {
		if f.Evidence[i].Label == "Readiness probe port mismatch" {
			f.Evidence[i].Label = "Unrelated evidence"
		}
	}
	if err := validateProbePortFinding(f, "8080", "catalog-api", ""); err == nil {
		t.Fatal("accepted a port without an observed mismatch")
	}
}
