package mcp

import (
	"context"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/fixora/kubectl-fixora/internal/analyzer"
	"github.com/fixora/kubectl-fixora/internal/fix"
)

func TestPreviewRevisedCandidateBindsAndValidatesReviewedPatch(t *testing.T) {
	reader := &fakeReader{resource: map[string]any{
		"apiVersion": "apps/v1", "kind": "Deployment",
		"metadata": map[string]any{"name": "api", "namespace": "prod", "uid": "uid-1", "resourceVersion": "7"},
		"spec":     map[string]any{"template": map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"name": "api", "image": "ghcr.io/acme/api:v1"}}}}},
	}}
	server := Server{plannedRepairs: newRepairPlanRegistry()}
	finding := analyzer.Finding{Namespace: "prod", ResourceKind: "Deployment", ResourceName: "api", Status: "ImagePullBackOff"}
	sourcePatch := `apiVersion: apps/v1
kind: Deployment
metadata: {name: api, namespace: prod}
spec:
  template:
    spec:
      containers:
      - name: api
        image: ghcr.io/acme/api:v1
`
	sourcePlan := fix.WithValidatedAIPatch(fix.BuildPlan(finding), sourcePatch, 95)
	sourcePlan.Strategy = "image"
	sourcePlan.Guardrails = append(sourcePlan.Guardrails, "source-repair-context")
	sourceDigest := reviewedRepairDigest(sourcePatch, nil)
	sourceHash := hex.EncodeToString(sourceDigest[:])
	server.plannedRepairs.add(repairPlanRecord{Resource: "deployment/api", Namespace: "prod", UID: "uid-1", ResourceVersion: "7", PatchSHA256: sourceHash, Finding: finding, Plan: sourcePlan})
	candidate := `apiVersion: apps/v1
kind: Deployment
metadata: {name: api, namespace: prod}
spec:
  template:
    spec:
      containers:
      - name: api
        image: ghcr.io/acme/api:v2
`
	plan, err := server.previewRevisedCandidate(context.Background(), reader, finding, "deployment/api", candidate, "uid-1", "7", sourceHash, nil)
	if err != nil {
		t.Fatalf("valid shadow-revised candidate rejected: %v", err)
	}
	if !plan.ApplyEligible || plan.Strategy != "image" || !strings.Contains(plan.PatchYAML(), "ghcr.io/acme/api:v2") || !hasGuardrail(plan, "source-repair-context") {
		t.Fatalf("candidate did not become a fresh reviewable plan: %#v", plan)
	}
	if _, err := server.previewRevisedCandidate(context.Background(), reader, finding, "deployment/api", candidate, "stale", "7", sourceHash, nil); err == nil {
		t.Fatal("stale target UID accepted")
	}
}
