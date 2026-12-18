package repo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/fixora/kubectl-fixora/internal/analyzer"
	"github.com/fixora/kubectl-fixora/internal/fix"
	"github.com/fixora/kubectl-fixora/internal/repairpolicy"
	"gopkg.in/yaml.v3"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestHelmBaselineNormalizationIgnoresDefaultedPodFields(t *testing.T) {
	rendered := map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "spec": map[string]any{
		"template": map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"name": "api", "image": "python:3.12-slim", "ports": []any{map[string]any{"containerPort": float64(8080), "name": "http"}}}}}},
	}}
	live := map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "spec": map[string]any{
		"template": map[string]any{"spec": map[string]any{"securityContext": map[string]any{}, "containers": []any{map[string]any{"name": "api", "image": "python:3.12-slim", "ports": []any{map[string]any{"containerPort": float64(8080), "name": "http", "protocol": "TCP"}}}}}},
	}}
	if got, want := normalizedHelmPodSpec(live), normalizedHelmPodSpec(rendered); !reflect.DeepEqual(got, want) {
		t.Fatalf("defaulted empty pod securityContext must not count as source drift\n got: %#v\nwant: %#v", got, want)
	}
}

func TestHelmSourceSupportsEveryReviewedWorkloadRepairFamily(t *testing.T) {
	for _, strategy := range []string{"image", "fix-architecture", "resources", "env", "probe", "filesystem", "restore-command", "dynamic", "service-routing"} {
		if !helmSourceRepairStrategy(strategy) {
			t.Errorf("reviewed repair family %q is not available through Helm source workflow", strategy)
		}
	}
	for _, strategy := range []string{"security-strengthen", "arbitrary-yaml", ""} {
		if helmSourceRepairStrategy(strategy) {
			t.Errorf("unsupported repair family %q entered Helm source workflow", strategy)
		}
	}
}

type helmEffectFixture struct {
	live                             map[string]any
	collateral, unstable, serverFail bool
	calls                            int
	serverPending                    bool
	admissionRewrite                 bool
	admissionSelector                bool
	baselineReplicas                 bool
}

type helmServiceEffectFixture struct{ *helmEffectFixture }

func (d *helmServiceEffectFixture) Renderer() HelmRenderer { return d }

func (d *helmServiceEffectFixture) Render(_ context.Context, _ HelmRenderContext, _ *HelmInputs, edited []byte) ([]byte, error) {
	d.calls++
	out := helmServiceTarget
	if len(edited) > 0 {
		var values map[string]any
		if err := yaml.Unmarshal(edited, &values); err != nil {
			return nil, err
		}
		if selector, ok := values["selector"].(map[string]any); ok {
			out = strings.Replace(out, "selector: {app: old}", fmt.Sprintf("selector: {app: %v}", selector["app"]), 1)
		}
		if backend, ok := values["backend"]; ok {
			out = strings.Replace(out, "targetPort: 8080", fmt.Sprintf("targetPort: %v", backend), 1)
		}
	}
	return []byte(out), nil
}

func TestHelmEffectCertifiesExactServiceRoutingSource(t *testing.T) {
	c := helmSourceFixture(t)
	if err := os.WriteFile(filepath.Join(c.RepoPath, c.EditValuesPath), []byte("selector: {app: old}\nbackend: 8080\n"), 0640); err != nil {
		t.Fatal(err)
	}
	var live map[string]any
	if err := yaml.Unmarshal([]byte(helmServiceTarget), &live); err != nil {
		t.Fatal(err)
	}
	meta := live["metadata"].(map[string]any)
	meta["uid"] = "service-uid"
	meta["annotations"] = map[string]any{"meta.helm.sh/release-name": "chosen", "meta.helm.sh/release-namespace": "app"}
	base := &helmEffectFixture{live: live}
	d := &helmServiceEffectFixture{helmEffectFixture: base}
	req := HelmSourceRequest{
		Context:  c,
		Finding:  analyzer.Finding{ResourceKind: "Service", ResourceName: "api", Namespace: "app", ResourceUID: "service-uid", GitOps: analyzer.GitOpsHints{ManagedBy: "Helm", HelmRelease: "chosen"}},
		Plan:     fix.Plan{Resource: "Service/api", Namespace: "app", Strategy: "service-routing", Confidence: 100, TargetUID: "service-uid", PatchTemplate: helmServicePatch, BlockedReasons: []string{fix.SourceOwnershipReviewReason}},
		Mappings: []HelmMapping{{"/spec/selector", "/selector"}, {"/spec/ports/0/targetPort", "/backend"}},
	}
	plan, err := PrepareHelmSource(context.Background(), req, d)
	if err != nil || plan.Status != "source-validated" || plan.Proof == nil {
		t.Fatalf("plan=%+v err=%v", plan, err)
	}
	if err := plan.Proof.CheckFresh(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(plan.ChangedKeys, ","); got != "/backend,/selector" {
		t.Fatalf("changed values keys=%q", got)
	}
}

func TestHelmEffectRejectsAdmissionServiceSelectorMutation(t *testing.T) {
	c := helmSourceFixture(t)
	if err := os.WriteFile(filepath.Join(c.RepoPath, c.EditValuesPath), []byte("selector: {app: old}\nbackend: 8080\n"), 0640); err != nil {
		t.Fatal(err)
	}
	var live map[string]any
	if err := yaml.Unmarshal([]byte(helmServiceTarget), &live); err != nil {
		t.Fatal(err)
	}
	meta := live["metadata"].(map[string]any)
	meta["uid"] = "service-uid"
	meta["annotations"] = map[string]any{"meta.helm.sh/release-name": "chosen", "meta.helm.sh/release-namespace": "app"}
	base := &helmEffectFixture{live: live, admissionSelector: true}
	d := &helmServiceEffectFixture{helmEffectFixture: base}
	req := HelmSourceRequest{
		Context:  c,
		Finding:  analyzer.Finding{ResourceKind: "Service", ResourceName: "api", Namespace: "app", ResourceUID: "service-uid", GitOps: analyzer.GitOpsHints{ManagedBy: "Helm", HelmRelease: "chosen"}},
		Plan:     fix.Plan{Resource: "Service/api", Namespace: "app", Strategy: "service-routing", Confidence: 100, TargetUID: "service-uid", PatchTemplate: helmServicePatch, BlockedReasons: []string{fix.SourceOwnershipReviewReason}},
		Mappings: []HelmMapping{{"/spec/selector", "/selector"}, {"/spec/ports/0/targetPort", "/backend"}},
	}
	if _, err := PrepareHelmSource(context.Background(), req, d); err == nil {
		t.Fatal("admission-added selector label accepted")
	}
}

func (d *helmEffectFixture) Renderer() HelmRenderer { return d }
func (d *helmEffectFixture) ReadTarget(context.Context, ResourceKey) (map[string]any, error) {
	return copyHelmObject(d.live), nil
}
func (d *helmEffectFixture) Scope(_ context.Context, k ResourceKey) (bool, error) {
	return testHelmScope(k)
}
func (d *helmEffectFixture) Render(_ context.Context, _ HelmRenderContext, _ *HelmInputs, edited []byte) ([]byte, error) {
	d.calls++
	out := helmImageTarget
	if d.baselineReplicas {
		out = strings.Replace(out, "spec:\n", "spec:\n  replicas: 1\n", 1)
	}
	if edited != nil {
		var values map[string]any
		_ = yaml.Unmarshal(edited, &values)
		if values["setting"] == "new" {
			out = strings.Replace(out, "image: old", "image: new", 1)
		}
		if d.collateral {
			out += "---\napiVersion: v1\nkind: Service\nmetadata: {name: collateral}\nspec: {ports: [{port: 1234}]}\n"
		}
	}
	if d.unstable && d.calls%2 == 0 {
		out = strings.Replace(out, "image: old", "image: changing", 1)
	}
	return []byte(out), nil
}
func (d *helmEffectFixture) Lint(context.Context, HelmRenderContext, *HelmInputs, []byte) error {
	return nil
}

type dynamicHelmEffectFixture struct{ *helmEffectFixture }

func (d *dynamicHelmEffectFixture) Renderer() HelmRenderer { return d }

func (d *dynamicHelmEffectFixture) Render(_ context.Context, _ HelmRenderContext, _ *HelmInputs, edited []byte) ([]byte, error) {
	out := `apiVersion: apps/v1
kind: Deployment
metadata: {name: worker, namespace: app}
spec:
  template:
    spec:
      containers:
      - name: app
        image: ghcr.io/acme/api:v1
        resources:
          requests: {memory: 32Mi}
`
	if len(edited) > 0 {
		var values map[string]any
		_ = yaml.Unmarshal(edited, &values)
		if values["imageSetting"] == "ghcr.io/acme/api:v2" {
			out = strings.Replace(out, "image: ghcr.io/acme/api:v1", "image: ghcr.io/acme/api:v2", 1)
		}
		if values["memorySetting"] == "64Mi" {
			out = strings.Replace(out, "memory: 32Mi", "memory: 64Mi", 1)
		}
	}
	return []byte(out), nil
}

func TestHelmEffectAcceptsCombinedDynamicWorkloadRepair(t *testing.T) {
	ctx := helmSourceFixture(t)
	ctx.ValuesFiles = []string{"common.yaml", "production.yaml"}
	if err := os.WriteFile(filepath.Join(ctx.RepoPath, ctx.EditValuesPath), []byte("imageSetting: ghcr.io/acme/api:v1\nmemorySetting: 32Mi\n"), 0640); err != nil {
		t.Fatal(err)
	}
	base := `apiVersion: apps/v1
kind: Deployment
metadata: {name: worker, namespace: app}
spec:
  template:
    spec:
      containers:
      - name: app
        image: ghcr.io/acme/api:v1
        resources:
          requests: {memory: 32Mi}
`
	patch := `apiVersion: apps/v1
kind: Deployment
metadata: {name: worker, namespace: app}
spec:
  template:
    spec:
      containers:
      - name: app
        image: ghcr.io/acme/api:v2
        resources:
          requests: {memory: 64Mi}
`
	var live map[string]any
	if err := yaml.Unmarshal([]byte(base), &live); err != nil {
		t.Fatal(err)
	}
	live["metadata"].(map[string]any)["uid"] = "owner"
	req := HelmSourceRequest{Context: ctx, Finding: analyzer.Finding{ResourceKind: "Deployment", ResourceName: "worker", Namespace: "app", ResourceUID: "owner"}, Plan: fix.Plan{Resource: "Deployment/worker", Namespace: "app", Strategy: "dynamic", ApplyEligible: true, CanApply: true, TargetUID: "owner", PatchTemplate: patch}}
	d := &dynamicHelmEffectFixture{helmEffectFixture: &helmEffectFixture{live: live}}
	in, err := CaptureHelmInputs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	inv, err := stableHelmRender(context.Background(), d, in, nil, testHelmScope)
	if err != nil {
		t.Fatal(err)
	}
	rendered, err := inv.Target(ResourceKey{"apps/v1", "Deployment", "app", "worker"})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(semanticHelm(normalizedHelmPodSpec(live), ""), semanticHelm(normalizedHelmPodSpec(rendered), "")) {
		t.Fatalf("test baseline mismatch\nlive=%#v\nrendered=%#v", normalizedHelmPodSpec(live), normalizedHelmPodSpec(rendered))
	}
	plan, err := PrepareHelmSource(context.Background(), req, d)
	if err != nil || plan.Status != "source-validated" || plan.Proof == nil {
		t.Fatalf("combined dynamic Helm source candidate was rejected: plan=%+v err=%v", plan, err)
	}
	if got := strings.Join(plan.ChangedKeys, ","); got != "/imageSetting,/memorySetting" {
		t.Fatalf("changed keys=%q", got)
	}
}
func (d *helmEffectFixture) ServerValidate(_ context.Context, p string) (HelmValidation, error) {
	if d.serverFail {
		return HelmValidation{}, errors.New("synthetic denial")
	}
	if d.serverPending {
		return HelmValidation{Status: "pending"}, nil
	}
	var obj map[string]any
	_ = yaml.Unmarshal([]byte(p), &obj)
	if d.admissionRewrite {
		obj["spec"].(map[string]any)["replicas"] = 99
	}
	if d.admissionSelector {
		obj["spec"].(map[string]any)["selector"].(map[string]any)["injected"] = "true"
	}
	return HelmValidation{Status: "passed", Admitted: obj}, nil
}
func (d *helmEffectFixture) ShadowVerify(context.Context, fix.Plan, string) (*repairpolicy.Receipt, error) {
	return nil, errors.New("not requested")
}
func helmEffectRequest(t *testing.T) (HelmSourceRequest, *helmEffectFixture) {
	c := helmSourceFixture(t)
	var live map[string]any
	_ = yaml.Unmarshal([]byte(helmImageTarget), &live)
	live["metadata"].(map[string]any)["uid"] = "owner"
	return HelmSourceRequest{Context: c, Finding: analyzer.Finding{ResourceKind: "Deployment", ResourceName: "worker", Namespace: "app", ResourceUID: "owner"}, Plan: fix.Plan{Resource: "Deployment/worker", Namespace: "app", Strategy: "image", ApplyEligible: true, CanApply: true, TargetUID: "owner", PatchTemplate: helmImagePatch}}, &helmEffectFixture{live: live}
}
func TestHelmEffectExactTargetAndUnchangedInventory(t *testing.T) {
	req, d := helmEffectRequest(t)
	plan, err := PrepareHelmSource(context.Background(), req, d)
	if err != nil || plan.Proof == nil || plan.Status != "source-validated" || plan.ServerValidation != "passed" {
		t.Fatal(plan, err)
	}
	if err = plan.Proof.CheckFresh(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"collateral", "unstable", "server"} {
		t.Run(bad, func(t *testing.T) {
			req, d := helmEffectRequest(t)
			switch bad {
			case "collateral":
				d.collateral = true
			case "unstable":
				d.unstable = true
			case "server":
				d.serverFail = true
			}
			plan, err := PrepareHelmSource(context.Background(), req, d)
			if err == nil && plan.Proof != nil {
				t.Fatal("unsafe effect certified", plan)
			}
		})
	}
}
func TestHelmEffectFreshnessAndReplay(t *testing.T) {
	req, d := helmEffectRequest(t)
	plan, err := PrepareHelmSource(context.Background(), req, d)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(plan)
	var saved HelmSourcePlan
	_ = json.Unmarshal(data, &saved)
	if saved.Proof != nil {
		t.Fatal("proof serialized")
	}
	if strings.Contains(string(data), "other: untouched") {
		t.Fatal("unrelated values exposed")
	}
	d.live["metadata"].(map[string]any)["uid"] = "replacement"
	if plan.Proof.CheckFresh(context.Background(), d) == nil {
		t.Fatal("replacement accepted")
	}
}
func TestHelmEffectPendingAndRuntimeNotForged(t *testing.T) {
	req, d := helmEffectRequest(t)
	d.serverPending = true
	plan, err := PrepareHelmSource(context.Background(), req, d)
	if err != nil || plan.ServerValidation != "pending" || plan.RuntimeVerification == "shadow-verified" {
		t.Fatal(plan, err)
	}
	req.VerifyRuntime = true
	if plan, err := PrepareHelmSource(context.Background(), req, d); err == nil && plan.Proof != nil {
		t.Fatal("missing runtime receipt accepted")
	}
}

func TestHelmEffectUniqueMappingIgnoresRedundantUnusedKeys(t *testing.T) {
	req, d := helmEffectRequest(t)
	os.WriteFile(filepath.Join(req.Context.RepoPath, req.Context.EditValuesPath), []byte("setting: old\nunrelated: old\n"), 0640)
	plan, err := PrepareHelmSource(context.Background(), req, d)
	if err != nil || plan.Proof == nil {
		t.Fatal(plan, err)
	}
}
func TestHelmEffectCannotCreateAnotherContainer(t *testing.T) {
	req, d := helmEffectRequest(t)
	req.Plan.PatchTemplate = strings.Replace(helmImagePatch, "name: app", "name: other", 1)
	_, err := PrepareHelmSource(context.Background(), req, d)
	if err == nil {
		t.Fatal("unknown container candidate accepted")
	}
}

func TestHelmEffectRefusesAdmissionRewritesOutsidePodSpec(t *testing.T) {
	req, d := helmEffectRequest(t)
	d.admissionRewrite = true
	// Make the baseline contain an explicit replica count, not merely a server default.
	d.live["spec"].(map[string]any)["replicas"] = 1
	d.baselineReplicas = true
	plan, err := PrepareHelmSource(context.Background(), req, d)
	if err == nil || plan.Proof != nil {
		t.Fatal("admission rewritten replica count certified")
	}
}

func TestHelmEffectPreservesNonSourcePolicyBlockers(t *testing.T) {
	for _, bad := range []string{"recovered", "capacity", "ownership", "not-source"} {
		t.Run(bad, func(t *testing.T) {
			req, d := helmEffectRequest(t)
			switch bad {
			case "recovered":
				req.Plan.Recovered = true
			case "capacity":
				req.Plan.BlockedReasons = []string{"DaemonSet fleet capacity requires review"}
			case "ownership":
				req.Plan.Guardrails = []string{"ownership-unverified"}
			case "not-source":
				req.Plan.ApplyEligible = false
				req.Plan.CanApply = false
			}
			plan, err := PrepareHelmSource(context.Background(), req, d)
			if err == nil || plan.Proof != nil {
				t.Fatal("blocked candidate certified")
			}
		})
	}
}
