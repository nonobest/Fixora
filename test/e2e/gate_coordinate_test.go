//go:build e2e

package e2e

import (
	"strings"
	"testing"
)

// TestCoordinateShadowGateBlocksUnhealthyCandidates ensures a candidate that
// cannot pass shadow verification is never applied by the coordinated path.
// Rollback behavior is exercised by coordinate package tests after the
// workflow was changed to require successful verification before production.
func TestCoordinateShadowGateBlocksUnhealthyCandidates(t *testing.T) {
	t.Parallel()
	ns := newNamespace(t)

	applyDeployWithMeta(t, ns, "coord-a", nil, nil)
	applyDeployWithMeta(t, ns, "coord-b", nil, nil)
	waitForImagePullFailure(t, ns, "coord-a")
	waitForImagePullFailure(t, ns, "coord-b")
	beforeA := specOf(t, ns, "deployment/coord-a")
	beforeB := specOf(t, ns, "deployment/coord-b")

	// The image is concrete and apply-eligible, but cannot be pulled. Shadow
	// verification must stop the coordinated workflow before production apply.
	stdout, stderr, code := fixora(t, "coordinate",
		"deployment/coord-a", "deployment/coord-b",
		"-n", ns, "--no-ai",
		"--rollout-timeout", "30s",
		"--shadow-timeout", "90s",
		"--container", "api", "--image", "registry.k8s.io/pause:no-such-tag-e2e")

	if code == 0 {
		t.Fatalf("a candidate that cannot be verified must not be applied; stdout=%s stderr=%s", stdout, stderr)
	}

	requireUnchanged(t, ns, "deployment/coord-a", beforeA)
	requireUnchanged(t, ns, "deployment/coord-b", beforeB)
	if !strings.Contains(stderr, "shadow") && !strings.Contains(stderr, "verification") {
		t.Fatalf("expected a verification blocker; stdout=%s stderr=%s", stdout, stderr)
	}
}

// TestCoordinatePreflightAbortMutatesNothing pins the fail-closed half: if any
// step is ineligible, the whole set must abort before touching the cluster.
// Without this, a passing rollback test alone could not distinguish "rolled
// back correctly" from "never applied anything in the first place".
func TestCoordinatePreflightAbortMutatesNothing(t *testing.T) {
	t.Parallel()
	ns := newNamespace(t)

	applyDeployWithMeta(t, ns, "pre-a", nil, nil)
	// pre-b carries a Helm marker, so it is source-managed and preflight must
	// refuse the entire set on its behalf.
	applyDeployWithMeta(t, ns, "pre-b", map[string]string{"app.kubernetes.io/managed-by": "Helm"}, nil)
	waitForImagePullFailure(t, ns, "pre-a")
	waitForImagePullFailure(t, ns, "pre-b")

	beforeA := specOf(t, ns, "deployment/pre-a")
	beforeB := specOf(t, ns, "deployment/pre-b")

	stdout, stderr, code := fixora(t, "coordinate",
		"deployment/pre-a", "deployment/pre-b",
		"-n", ns, "--no-ai",
		"--container", "api", "--image", "registry.k8s.io/pause:3.9")

	if code != 2 {
		t.Fatalf("preflight abort should exit 2, got %d; stdout=%s stderr=%s", code, stdout, stderr)
	}
	requireUnchanged(t, ns, "deployment/pre-a", beforeA)
	requireUnchanged(t, ns, "deployment/pre-b", beforeB)
}
