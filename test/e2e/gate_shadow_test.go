//go:build e2e

package e2e

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/fixora/kubectl-fixora/internal/analyzer"
	"github.com/fixora/kubectl-fixora/internal/fix"
	"github.com/fixora/kubectl-fixora/internal/shadow"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// TestShadowCleansUpOnFailure is the load-bearing case. A failed shadow run
// that leaks its isolated namespace is the most damaging outcome this tool can produce.
func TestShadowCleansUpOnFailure(t *testing.T) {
	ns := newNamespace(t)
	applyDeployWithMeta(t, ns, "shadow-target", nil, nil)
	waitForImagePullFailure(t, ns, "shadow-target")

	before := specOf(t, ns, "deployment/shadow-target")
	c := typedClient(t)

	// This patch pins an image that will never pull, so the clone never
	// becomes ready and Run takes the failure path. The test explicitly permits
	// continuation when the cluster cannot prove NetworkPolicy enforcement so
	// it still exercises candidate cleanup under a degraded CNI control.
	patch := "spec:\n  template:\n    spec:\n      containers:\n      - name: api\n        image: ghcr.io/fixora/still-does-not-exist:e2e\n"

	finding := analyzer.Finding{
		Namespace:    ns,
		ResourceKind: "Deployment",
		ResourceName: "shadow-target",
		Status:       "ImagePullBackOff",
	}
	plan := fix.BuildPlan(finding)

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()

	res, err := shadow.Run(ctx, c, shadow.Request{
		Namespace:                    ns,
		Resource:                     "deployment/shadow-target",
		Patch:                        patch,
		Finding:                      finding,
		Plan:                         plan,
		Timeout:                      60 * time.Second, // the 10m default would dominate the suite
		Retries:                      0,
		Redact:                       true,
		ContinueWithoutNetworkPolicy: true,
	})

	// The intended never-ready path returns a nil error. A non-nil error means
	// sandbox creation or cleanup genuinely failed — which must fail the test
	// loudly rather than let the requireGone checks below pass trivially
	// against resources that were never created (run.go assigns CloneName and
	// NetworkPolicyName before CreateNetworkPolicy / CreatePod).
	if err != nil {
		t.Fatalf("shadow.Run errored; creation or cleanup failed rather than taking the never-ready path: %v", err)
	}
	if res.Verified {
		t.Fatal("a never-ready clone must not verify")
	}

	if len(res.Attempts) == 0 {
		t.Fatalf("isolation gate did not pass and create a candidate: status=%s isolation=%#v", res.Status, res.Isolation)
	}
	wantNamespace := "deleted namespace/" + res.IsolationNamespace
	if res.IsolationNamespace == "" || !slices.Contains(res.Cleanup, wantNamespace) {
		t.Fatalf("Cleanup does not record deleting the run namespace (want %q); Cleanup=%v", wantNamespace, res.Cleanup)
	}
	if _, _, code := run(t, "kubectl", "--context", kubeContext, "get", "namespace/"+res.IsolationNamespace); code == 0 {
		t.Fatalf("isolated namespace %s still exists after cleanup", res.IsolationNamespace)
	}
	requireUnchanged(t, ns, "deployment/shadow-target", before)
}

// TestShadowLeavesProductionUntouched asserts the sandbox never touches the
// real workload, whatever the verification outcome.
func TestShadowLeavesProductionUntouched(t *testing.T) {
	ns := newNamespace(t)
	applyDeployWithMeta(t, ns, "shadow-prod", nil, nil)
	waitForImagePullFailure(t, ns, "shadow-prod")

	before := specOf(t, ns, "deployment/shadow-prod")
	c := typedClient(t)

	finding := analyzer.Finding{
		Namespace:    ns,
		ResourceKind: "Deployment",
		ResourceName: "shadow-prod",
		Status:       "ImagePullBackOff",
	}

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()

	res, err := shadow.Run(ctx, c, shadow.Request{
		Namespace: ns,
		Resource:  "deployment/shadow-prod",
		Patch:     "spec:\n  template:\n    spec:\n      containers:\n      - name: api\n        image: registry.k8s.io/pause:3.9\n",
		Finding:   finding,
		Plan:      fix.BuildPlan(finding),
		Timeout:   60 * time.Second,
		Redact:    true,
	})
	if err != nil {
		t.Fatalf("shadow.Run errored: %v", err)
	}
	// Without this the test would pass on a no-op run that never built a clone,
	// proving nothing about whether production was left alone.
	if res.CloneName == "" {
		t.Fatal("shadow.Run produced no clone; the untouched-production assertion proves nothing")
	}

	requireUnchanged(t, ns, "deployment/shadow-prod", before)
}

// TestShadowSameNamespaceResolvesEnvFromConfigMap exercises a live API server
// and kubelet with a whole-ConfigMap envFrom input.
func TestShadowSameNamespaceResolvesEnvFromConfigMap(t *testing.T) {
	t.Parallel()
	ns := newNamespace(t)
	applyDeployWithMeta(t, ns, "shadow-configmap", nil, nil)
	c := typedClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	_, err := c.Clientset.CoreV1().ConfigMaps(ns).Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "app-config", Namespace: ns}, Data: map[string]string{"MODE": "demo"}}, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	patchTemplate := []byte(`{"spec":{"template":{"spec":{"containers":[{"name":"api","envFrom":[{"configMapRef":{"name":"app-config"}}]}]}}}}`)
	if _, err = c.Clientset.AppsV1().Deployments(ns).Patch(ctx, "shadow-configmap", types.StrategicMergePatchType, patchTemplate, metav1.PatchOptions{}); err != nil {
		t.Fatal(err)
	}
	waitForImagePullFailure(t, ns, "shadow-configmap")
	finding := analyzer.Finding{Namespace: ns, ResourceKind: "Deployment", ResourceName: "shadow-configmap", Status: "ImagePullBackOff"}
	patch := "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: shadow-configmap\n  namespace: " + ns + "\nspec:\n  template:\n    spec:\n      containers:\n      - name: api\n        image: registry.k8s.io/pause:3.9\n"
	res, err := shadow.Run(ctx, c, shadow.Request{Namespace: ns, Resource: "deployment/shadow-configmap", Patch: patch, Finding: finding, Plan: fix.BuildPlan(finding), SameNamespace: true, Egress: "inherit", Timeout: 3 * time.Minute, Redact: true})
	if err != nil {
		t.Fatalf("shadow verification errored: %v", err)
	}
	if !res.Verified || res.Evidence == nil || len(res.Evidence.ConfigMaps) != 1 || res.Evidence.ConfigMaps[0].SourceStatus != "object-present" {
		t.Fatalf("live envFrom candidate did not verify with ConfigMap evidence: status=%s verified=%t failure=%q module=%#v attempts=%#v evidence=%#v blockers=%#v", res.Status, res.Verified, res.FailureSummary, res.EvidenceModule, res.Attempts, res.Evidence, res.Blockers)
	}
}
