package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fixora/kubectl-fixora/internal/ai"
	"github.com/fixora/kubectl-fixora/internal/analyzer"
	"github.com/fixora/kubectl-fixora/internal/fix"
	"github.com/fixora/kubectl-fixora/internal/kube"
	"github.com/fixora/kubectl-fixora/internal/shadow"
)

func TestMCPRepairPreviewExportVerifyApply(t *testing.T) {
	t.Setenv("FIXORA_AI_PROVIDER", "test-unconfigured")
	dir := t.TempDir()
	logPath := filepath.Join(dir, "calls")
	t.Setenv("FIXORA_TEST_CALLS", logPath)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	script := `#!/bin/sh
printf '%s\n' "$*" >> "$FIXORA_TEST_CALLS"
case "$1" in
  diff) printf '%s\n' 'reviewed diff';;
  apply) if [ "${FIXORA_TEST_FAIL_DRYRUN:-}" = yes ]; then
    case "$*" in *--dry-run=server*) echo 'admission rejected' >&2; exit 1;; esac
  fi;;
  rollout) echo 'deployment successfully rolled out';;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "kubectl"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	reader := &fakeReader{resource: map[string]any{"metadata": map[string]any{"uid": "uid-api", "resourceVersion": "7"}}}
	finding := analyzer.Finding{Namespace: "prod", ResourceKind: "Deployment", ResourceName: "api", Status: "ImagePullBackOff"}
	s := Server{Kubectl: kube.NewKubectl(""), Reader: reader, AnalyzerOpt: analyzer.Options{AllNS: true}, EnableApply: true, EnableShadow: true,
		plannedRepairs: newRepairPlanRegistry(), verifiedPatches: newVerificationRegistry(),
		analyzeResource: func(context.Context, string) (analyzer.Finding, error) { return finding, nil },
		newTypedClient:  func() (*kube.TypedClient, error) { return &kube.TypedClient{}, nil },
		RepairAI:        repairLoopAI{},
		runShadow: func(_ context.Context, _ *kube.TypedClient, req shadow.Request) (shadow.Result, error) {
			if req.Retries != 1 || req.AI == nil {
				t.Fatalf("bounded AI repair attempt was not passed to shadow: retries=%d ai=%T", req.Retries, req.AI)
			}
			if !strings.Contains(req.Patch, "ghcr.io/acme/api:v2") {
				t.Fatalf("wrong candidate: %s", req.Patch)
			}
			return shadow.Result{Verified: true, Status: shadow.VerificationVerified, Resource: req.Resource, Namespace: req.Namespace, Cleanup: []string{"deleted candidate"}}, nil
		},
	}
	session := connectServerTestClient(t, "2026-07-28", s)
	base := map[string]any{"resource": "deployment/api", "namespace": "prod", "container": "api", "image": "ghcr.io/acme/api:v2"}
	preview := callTestTool(t, session, "preview-fix", base)
	if preview.IsError {
		t.Fatalf("preview: %s", resultText(preview))
	}
	data, ok := preview.StructuredContent.(map[string]any)
	if !ok {
		t.Fatalf("preview content: %#v", preview.StructuredContent)
	}
	patch, _ := data["patch"].(string)
	hash, _ := data["patchSHA256"].(string)
	if !strings.Contains(patch, "ghcr.io/acme/api:v2") || hash == "" || data["diff"] != "reviewed diff" {
		t.Fatalf("preview: %#v", data)
	}
	bound := map[string]any{"resource": "deployment/api", "namespace": "prod", "expectedTargetUID": "uid-api", "expectedResourceVersion": "7", "expectedPatchSHA256": hash}
	copyArgs := func(in map[string]any) map[string]any {
		out := map[string]any{}
		for k, v := range in {
			out[k] = v
		}
		return out
	}
	export := copyArgs(bound)
	export["outputPath"] = filepath.Join(dir, "fix.yaml")
	if r := callTestTool(t, session, "export-fix-yaml", export); !r.IsError {
		t.Fatal("export without approval succeeded")
	}
	export["confirm"] = true
	if r := callTestTool(t, session, "export-fix-yaml", export); r.IsError {
		t.Fatalf("export: %s", resultText(r))
	}
	bytes, err := os.ReadFile(export["outputPath"].(string))
	if err != nil || string(bytes) != patch {
		t.Fatalf("export mismatch: %v", err)
	}
	info, err := os.Stat(export["outputPath"].(string))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("export permissions: %v %v", info, err)
	}
	if r := callTestTool(t, session, "export-fix-yaml", export); !r.IsError {
		t.Fatal("export overwrote existing file")
	}
	apply := copyArgs(bound)
	apply["confirm"] = true
	if r := callTestTool(t, session, "apply-fix", apply); !r.IsError || !strings.Contains(resultText(r), "shadow-verify") {
		t.Fatalf("unverified apply: %s", resultText(r))
	}
	verify := copyArgs(bound)
	verify["confirm"] = true
	verify["maxRepairAttempts"] = 2
	res := callTestTool(t, session, "shadow-verify", verify)
	if res.IsError {
		t.Fatalf("shadow: %s", resultText(res))
	}
	summary := res.StructuredContent.(map[string]any)
	id, _ := summary["verificationID"].(string)
	if id == "" {
		t.Fatalf("missing receipt: %#v", summary)
	}
	apply["verificationID"] = id
	res = callTestTool(t, session, "apply-fix", apply)
	if res.IsError || res.StructuredContent.(map[string]any)["applied"] != true {
		t.Fatalf("apply: %s", resultText(res))
	}
	if r := callTestTool(t, session, "apply-fix", apply); !r.IsError {
		t.Fatal("receipt was reusable")
	}
	calls, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(calls)), "\n")
	if len(lines) != 4 || !strings.HasPrefix(lines[0], "diff ") || !strings.Contains(lines[1], "--dry-run=server") || !strings.HasPrefix(lines[2], "apply ") || strings.Contains(lines[2], "--dry-run") || !strings.HasPrefix(lines[3], "rollout status") {
		t.Fatalf("unexpected kubectl calls: %s", calls)
	}
}

func TestMCPFilesystemRepairPreviewShadowApplyFlow(t *testing.T) {
	t.Setenv("FIXORA_AI_PROVIDER", "test-unconfigured")
	dir := t.TempDir()
	logPath := filepath.Join(dir, "calls")
	t.Setenv("FIXORA_TEST_CALLS", logPath)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	script := `#!/bin/sh
printf '%s\n' "$*" >> "$FIXORA_TEST_CALLS"
case "$1" in
  diff) printf '%s\n' 'reviewed diff';;
  apply) if [ "${FIXORA_TEST_FAIL_DRYRUN:-}" = yes ]; then
    case "$*" in *--dry-run=server*) echo 'admission rejected' >&2; exit 1;; esac
  fi;;
  rollout) echo 'deployment successfully rolled out';;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "kubectl"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	reader := &fakeReader{resource: map[string]any{
		"apiVersion": "apps/v1", "kind": "Deployment",
		"metadata": map[string]any{"name": "report-cache", "namespace": "fixora-demo", "uid": "uid-cache", "resourceVersion": "9"},
		"spec":     map[string]any{"template": map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"name": "report-api"}}}}},
	}}
	finding := analyzer.Finding{Namespace: "fixora-demo", ResourceKind: "Deployment", ResourceName: "report-cache", Status: "PermissionDenied"}
	s := Server{Kubectl: kube.NewKubectl(""), Reader: reader, AnalyzerOpt: analyzer.Options{AllNS: true}, EnableApply: true, EnableShadow: true,
		plannedRepairs: newRepairPlanRegistry(), verifiedPatches: newVerificationRegistry(),
		analyzeResource: func(context.Context, string) (analyzer.Finding, error) { return finding, nil },
		newTypedClient:  func() (*kube.TypedClient, error) { return &kube.TypedClient{}, nil },
		runShadow: func(_ context.Context, _ *kube.TypedClient, req shadow.Request) (shadow.Result, error) {
			if req.Plan.Strategy != "filesystem" || !strings.Contains(req.Patch, "mountPath: /var/cache") || !hasGuardrail(req.Plan, "proven-ephemeral-cache-write") {
				t.Fatalf("wrong filesystem candidate: strategy=%s patch=%s guardrails=%v", req.Plan.Strategy, req.Patch, req.Plan.Guardrails)
			}
			return shadow.Result{Verified: true, Status: shadow.VerificationVerified, Resource: req.Resource, Namespace: req.Namespace, WorkloadHealth: &shadow.WorkloadHealth{Status: "healthy", Phase: "Running", Ready: true}}, nil
		},
	}
	session := connectServerTestClient(t, "2026-07-28", s)
	args := map[string]any{"resource": "deployment/report-cache", "namespace": "fixora-demo", "container": "report-api", "strategy": "filesystem", "cacheDirectory": "/var/cache", "cacheGroup": 1000, "confirmTransientCache": true, "confirmCacheWritable": true}
	preview := callTestTool(t, session, "preview-fix", args)
	if preview.IsError {
		t.Fatalf("preview: %s", resultText(preview))
	}
	data, ok := preview.StructuredContent.(map[string]any)
	if !ok {
		t.Fatalf("preview content: %#v", preview.StructuredContent)
	}
	patch, _ := data["patch"].(string)
	hash, _ := data["patchSHA256"].(string)
	if !strings.Contains(patch, "emptyDir: {}") || hash == "" {
		t.Fatalf("preview: %#v", data)
	}
	bound := map[string]any{"resource": args["resource"], "namespace": args["namespace"], "confirm": true, "expectedTargetUID": "uid-cache", "expectedResourceVersion": "9", "expectedPatchSHA256": hash}
	for key, value := range args {
		if key != "resource" && key != "namespace" {
			bound[key] = value
		}
	}
	verify := callTestTool(t, session, "shadow-verify", bound)
	if verify.IsError {
		t.Fatalf("shadow: %s", resultText(verify))
	}
	summary := verify.StructuredContent.(map[string]any)
	if summary["verified"] != true || summary["verificationID"] == "" {
		t.Fatalf("shadow summary: %#v", summary)
	}
	health, _ := summary["workloadHealth"].(map[string]any)
	if health["status"] != "healthy" || health["ready"] != true {
		t.Fatalf("workload health missing from shadow result: %#v", summary)
	}
	apply := map[string]any{"resource": args["resource"], "namespace": args["namespace"], "expectedTargetUID": "uid-cache", "expectedResourceVersion": "9", "expectedPatchSHA256": hash, "verificationID": summary["verificationID"], "confirm": true}
	if result := callTestTool(t, session, "apply-fix", apply); result.IsError {
		t.Fatalf("apply: %s", resultText(result))
	}
}

func TestMCPRepairRejectsStaleExportAndDryRunFailure(t *testing.T) {
	t.Setenv("FIXORA_AI_PROVIDER", "test-unconfigured")
	reader, bound := shadowPreviewForTest(t)
	finding := analyzer.Finding{Namespace: "prod", ResourceKind: "Deployment", ResourceName: "api", Status: "ImagePullBackOff"}
	plan := buildMCPPlan(context.Background(), reader, finding, fix.ConcreteOptions{Container: "api", Image: "ghcr.io/acme/api:v2"})
	reg := newRepairPlanRegistry()
	reg.add(repairPlanRecord{Resource: "deployment/api", Namespace: "prod", UID: "uid-api", ResourceVersion: "rv-7", PatchSHA256: bound["expectedPatchSHA256"].(string), Plan: plan})
	s := Server{Reader: reader, AnalyzerOpt: analyzer.Options{AllNS: true}, plannedRepairs: reg, verifiedPatches: newVerificationRegistry(), EnableApply: true,
		analyzeResource: func(context.Context, string) (analyzer.Finding, error) { return finding, nil }}
	reader.resource["metadata"].(map[string]any)["resourceVersion"] = "new"
	_, err := s.exportFix(context.Background(), exportFixInput{Resource: "deployment/api", Namespace: "prod", ExpectedTargetUID: "uid-api", ExpectedResourceVersion: "rv-7", ExpectedPatchSHA256: bound["expectedPatchSHA256"].(string), OutputPath: filepath.Join(t.TempDir(), "fix.yaml"), Confirm: true})
	if err == nil || !strings.Contains(err.Error(), "target changed") {
		t.Fatalf("stale export: %v", err)
	}
	reader.resource["metadata"].(map[string]any)["resourceVersion"] = "rv-7"
	dir := t.TempDir()
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FIXORA_TEST_CALLS", filepath.Join(dir, "calls"))
	t.Setenv("FIXORA_TEST_FAIL_DRYRUN", "yes")
	if err := os.WriteFile(filepath.Join(dir, "kubectl"), []byte("#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$FIXORA_TEST_CALLS\"\necho 'admission rejected' >&2\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	s.verifiedPatches.add(verificationReceipt{ID: "receipt", Resource: "deployment/api", Namespace: "prod", UID: "uid-api", ResourceVersion: "rv-7", PatchSHA256: bound["expectedPatchSHA256"].(string), Expires: time.Now().Add(time.Minute)})
	bound["confirm"] = true
	bound["verificationID"] = "receipt"
	_, err = s.applyFix(context.Background(), bound)
	if err == nil || !strings.Contains(err.Error(), "dry-run rejected") {
		t.Fatalf("dry-run: %v", err)
	}
	calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
	if strings.Count(string(calls), "apply ") != 1 || !strings.Contains(string(calls), "--dry-run=server") {
		t.Fatalf("unexpected writes: %s", calls)
	}
}

func TestExportReviewOnlyPatchDoesNotAuthorizeApply(t *testing.T) {
	reader := &fakeReader{resource: map[string]any{
		"apiVersion": "apps/v1", "kind": "Deployment",
		"metadata": map[string]any{"name": "api", "namespace": "prod", "uid": "uid-api", "resourceVersion": "7"},
	}}
	patch := "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\n  namespace: prod\nspec:\n  replicas: 2\n"
	finding := analyzer.Finding{Namespace: "prod", ResourceKind: "Deployment", ResourceName: "api", Status: "ReplicasMismatch"}
	plan := fix.WithReviewOnlyAIPatch(fix.BuildPlan(finding), patch, "Source review required")
	digest := sha256.Sum256([]byte(plan.PatchYAML()))
	hash := hex.EncodeToString(digest[:])
	reg := newRepairPlanRegistry()
	reg.add(repairPlanRecord{Resource: "Deployment/api", Namespace: "prod", UID: "uid-api", ResourceVersion: "7", PatchSHA256: hash, Plan: plan})
	s := Server{Reader: reader, AnalyzerOpt: analyzer.Options{AllNS: true}, plannedRepairs: reg, EnableApply: true,
		analyzeResource: func(context.Context, string) (analyzer.Finding, error) { return finding, nil }}
	path := filepath.Join(t.TempDir(), "review.yaml")
	result, err := s.exportFix(context.Background(), exportFixInput{Resource: "Deployment/api", Namespace: "prod", ExpectedTargetUID: "uid-api", ExpectedResourceVersion: "7", ExpectedPatchSHA256: hash, OutputPath: path, Confirm: true})
	if err != nil || result["reviewOnly"] != true {
		t.Fatalf("review export: %#v, %v", result, err)
	}
	data, err := os.ReadFile(path)
	if err != nil || strings.TrimSpace(string(data)) != strings.TrimSpace(patch) {
		t.Fatalf("exported patch: %s, %v", data, err)
	}
	_, err = s.applyFix(context.Background(), map[string]any{"resource": "Deployment/api", "namespace": "prod", "confirm": true, "expectedTargetUID": "uid-api", "expectedResourceVersion": "7", "expectedPatchSHA256": hash})
	if err == nil || !strings.Contains(err.Error(), "not apply-eligible") {
		t.Fatalf("review-only apply: %v", err)
	}
}

type repairLoopAI struct{}

func (repairLoopAI) Explain(context.Context, analyzer.Finding) (*analyzer.AIResult, error) {
	return &analyzer.AIResult{Summary: "review failure evidence"}, nil
}

var _ ai.Provider = repairLoopAI{}
