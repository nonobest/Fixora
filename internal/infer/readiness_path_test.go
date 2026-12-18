package infer

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/fixora/kubectl-fixora/internal/analyzer"
	"github.com/fixora/kubectl-fixora/internal/fix"
	"github.com/fixora/kubectl-fixora/internal/kube"
	"github.com/fixora/kubectl-fixora/internal/shadow"
)

type readinessFixture struct{ dependencyReader }

func (r readinessFixture) GetPod(ctx context.Context, ns, name string) (kube.Pod, error) {
	var pod kube.Pod
	obj, err := r.GetResource(ctx, ns, "pod/"+name)
	if err != nil {
		return pod, err
	}
	raw, err := json.Marshal(obj)
	if err == nil {
		err = json.Unmarshal(raw, &pod)
	}
	return pod, err
}

func readinessFixtureForTest(t *testing.T) (readinessFixture, analyzer.Finding) {
	t.Helper()
	base, _ := depFixture(t)
	container := map[string]any{
		"name": "api", "image": "python:3.9-slim",
		"command":        []any{"python3", "-u", "-c", "class Handler:\n def do_GET(self):\n  self.send_response(200 if self.path == '/health' else 404)"},
		"readinessProbe": map[string]any{"httpGet": map[string]any{"path": "/not-ready", "port": float64(9090)}},
	}
	base.objects["pod/client-pod"]["spec"] = map[string]any{"containers": []any{container}}
	base.objects["deployment/client"]["spec"] = map[string]any{"template": map[string]any{"spec": map[string]any{"containers": []any{container}}}}
	f := analyzer.Finding{Namespace: "demo", ResourceKind: "Deployment", ResourceName: "client", ResourceUID: "d", PodName: "client-pod", Status: "ProbeFailure", Evidence: []analyzer.Evidence{
		{Label: "Probe container", Value: "api"}, {Label: "Probe kind", Value: "readiness"},
		{Label: "Probe handler", Value: "httpGet"}, {Label: "Event Unhealthy", Value: "Readiness probe failed: HTTP probe failed with statuscode: 404"},
	}}
	return readinessFixture{base}, f
}

func TestReadinessPathInferenceRequiresOwnedMatchingHandler(t *testing.T) {
	r, f := readinessFixtureForTest(t)
	plan, ok := Concrete(context.Background(), r, f, fix.BuildPlan(f))
	if !ok || !plan.ApplyEligible || !strings.Contains(plan.PatchYAML(), "/health") || !strings.Contains(plan.PatchYAML(), "readinessProbe") {
		t.Fatalf("expected concrete readiness patch, got %+v", plan)
	}
	if err := shadow.ValidateCandidatePatch(plan.PatchYAML(), "probe", "Deployment/client", "demo"); err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"no-event", "wrong-owner", "changed-command", "no-handler", "other-probe", "other-uid"} {
		t.Run(scenario, func(t *testing.T) {
			r, f := readinessFixtureForTest(t)
			pod := r.objects["pod/client-pod"]
			switch scenario {
			case "no-event":
				f.Evidence = f.Evidence[:3]
			case "wrong-owner":
				r.objects["replicaset/client-rs"]["metadata"].(map[string]any)["ownerReferences"].([]any)[0].(map[string]any)["name"] = "other"
			case "changed-command":
				r.objects["deployment/client"]["spec"] = map[string]any{"template": map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"name": "api", "image": "other"}}}}}
			case "no-handler":
				c := pod["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)
				c["command"] = []any{"python3", "-u", "-c", "print('/health')"}
			case "other-probe":
				f.Evidence[1].Value = "liveness"
			case "other-uid":
				f.ResourceUID = "different"
			}
			if _, ok, _ := (readinessPathInferrer{}).Infer(context.Background(), r, f, fix.BuildPlan(f)); ok {
				t.Fatal("accepted unproven readiness handler")
			}
		})
	}
}
