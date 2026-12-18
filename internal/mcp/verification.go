package mcp

import (
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/fixora/kubectl-fixora/internal/analyzer"
	"github.com/fixora/kubectl-fixora/internal/fix"
	"github.com/fixora/kubectl-fixora/internal/kube"
	"github.com/fixora/kubectl-fixora/internal/ops"
	"github.com/fixora/kubectl-fixora/internal/repairpolicy"
	"github.com/fixora/kubectl-fixora/internal/shadow"
)

const verificationTTL = 10 * time.Minute

type verificationReceipt struct {
	ID, Resource, Namespace, UID, ResourceVersion, PatchSHA256 string
	Expires                                                    time.Time
}

type verificationRegistry struct {
	mu    sync.Mutex
	items map[string]verificationReceipt
}

func newVerificationRegistry() *verificationRegistry {
	return &verificationRegistry{items: make(map[string]verificationReceipt)}
}

func (r *verificationRegistry) add(v verificationReceipt) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	for id, item := range r.items {
		if now.After(item.Expires) {
			delete(r.items, id)
		}
	}
	r.items[v.ID] = v
}

func (r *verificationRegistry) consume(id string, want verificationReceipt) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	v, ok := r.items[id]
	delete(r.items, id)
	return ok && time.Now().Before(v.Expires) && v.Resource == want.Resource && v.Namespace == want.Namespace && v.UID == want.UID && v.ResourceVersion == want.ResourceVersion && v.PatchSHA256 == want.PatchSHA256
}

type verifyInput struct {
	Resource       string `json:"resource" jsonschema:"Kubernetes kind/name to verify"`
	Namespace      string `json:"namespace,omitempty" jsonschema:"Namespace within the configured server scope"`
	TimeoutSeconds int    `json:"timeoutSeconds,omitempty" jsonschema:"Maximum rollout wait, 600 seconds"`
}

type applyInput struct {
	ConnectionCheck         *fix.ConnectionCheck `json:"connectionCheck,omitempty" jsonschema:"Same reviewed service verification contract from preview-fix"`
	CacheDirectory          string               `json:"cacheDirectory,omitempty"`
	CacheGroup              int64                `json:"cacheGroup,omitempty"`
	ConfirmTransientCache   bool                 `json:"confirmTransientCache,omitempty"`
	ConfirmCacheWritable    bool                 `json:"confirmCacheWritable,omitempty"`
	Resource                string               `json:"resource" jsonschema:"Kubernetes kind/name to apply the previously previewed repair to"`
	Namespace               string               `json:"namespace,omitempty"`
	Confirm                 bool                 `json:"confirm" jsonschema:"Must be true after the operator approves the exact patch"`
	ExpectedTargetUID       string               `json:"expectedTargetUID"`
	ExpectedResourceVersion string               `json:"expectedResourceVersion"`
	ExpectedPatchSHA256     string               `json:"expectedPatchSHA256"`
	VerificationID          string               `json:"verificationID,omitempty" jsonschema:"One-time ID returned by successful shadow verification; required for apply"`
	Container               string               `json:"container,omitempty"`
	Image                   string               `json:"image,omitempty"`
	MemoryRequest           string               `json:"memoryRequest,omitempty"`
	MemoryLimit             string               `json:"memoryLimit,omitempty"`
	CPURequest              string               `json:"cpuRequest,omitempty"`
	EnvName                 string               `json:"envName,omitempty"`
	ConfigMap               string               `json:"configMap,omitempty"`
	ConfigKey               string               `json:"configKey,omitempty"`
	ConnectionHost          string               `json:"connectionHost,omitempty" jsonschema:"Operator-approved in-namespace database Service DNS name from the reviewed preview"`
	ConnectionPort          string               `json:"connectionPort,omitempty" jsonschema:"TCP Service port from the reviewed preview"`
	ProbePath               string               `json:"probePath,omitempty" jsonschema:"Same reviewed readiness HTTP path used by preview-fix and shadow-verify"`
	ProbePort               string               `json:"probePort,omitempty" jsonschema:"Numeric target port from the reviewed readiness or liveness probe preview"`
	StartupBaselineYAML     string               `json:"startupBaselineYAML,omitempty" jsonschema:"Same operator-supplied healthy workload YAML baseline used by preview-fix; do not alter after preview"`
	Strategy                string               `json:"strategy,omitempty"`
	ForceRisky              bool                 `json:"forceRisky,omitempty" jsonschema:"Explicitly request a repair Fixora classifies as risky; does not bypass preview, confirmation, identity checks, or required shadow verification"`
	TimeoutSeconds          int                  `json:"timeoutSeconds,omitempty"`
}

func (s Server) verifyRepair(ctx context.Context, args map[string]any) (any, error) {
	resource := stringArg(args, "resource")
	if err := allowResourceRef(resource); err != nil {
		return nil, err
	}
	reader := s.reader()
	a, err := s.analyzerForArgs(args, reader)
	if err != nil {
		return nil, err
	}
	finding, err := a.AnalyzeResource(ctx, resource)
	if err != nil {
		return nil, err
	}
	plan := fix.BuildPlan(finding)
	seconds := intArg(args, "timeoutSeconds")
	if seconds < 0 || seconds > 600 {
		return nil, fmt.Errorf("timeoutSeconds must be between 0 and 600")
	}
	if seconds == 0 {
		seconds = 300
	}
	outcome := ops.VerifyRollout(ctx, s.Kubectl, finding, plan, time.Duration(seconds)*time.Second)
	current, analyzeErr := a.AnalyzeResource(ctx, resource)
	return map[string]any{"rollout": outcome, "currentFinding": current, "analysisError": errorString(analyzeErr)}, nil
}

func (s Server) applyFix(ctx context.Context, args map[string]any) (any, error) {
	if !s.EnableApply {
		return nil, fmt.Errorf("MCP apply is disabled; restart the server with --mcp-apply to expose this capability")
	}
	input := applyInput{
		Resource: stringArg(args, "resource"), Namespace: stringArg(args, "namespace"), Confirm: boolArg(args, "confirm"),
		ExpectedTargetUID: stringArg(args, "expectedTargetUID"), ExpectedResourceVersion: stringArg(args, "expectedResourceVersion"), ExpectedPatchSHA256: stringArg(args, "expectedPatchSHA256"), VerificationID: stringArg(args, "verificationID"),
		Container: stringArg(args, "container"), CacheDirectory: stringArg(args, "cacheDirectory"), CacheGroup: int64(intArg(args, "cacheGroup")), ConfirmTransientCache: boolArg(args, "confirmTransientCache"), ConfirmCacheWritable: boolArg(args, "confirmCacheWritable"), Image: stringArg(args, "image"), MemoryRequest: stringArg(args, "memoryRequest"), MemoryLimit: stringArg(args, "memoryLimit"), CPURequest: stringArg(args, "cpuRequest"), EnvName: stringArg(args, "envName"), ConfigMap: stringArg(args, "configMap"), ConfigKey: stringArg(args, "configKey"), ConnectionHost: stringArg(args, "connectionHost"), ConnectionPort: stringArg(args, "connectionPort"), ProbePath: stringArg(args, "probePath"), ProbePort: stringArg(args, "probePort"), StartupBaselineYAML: stringArg(args, "startupBaselineYAML"), Strategy: stringArg(args, "strategy"), ForceRisky: boolArg(args, "forceRisky"), TimeoutSeconds: intArg(args, "timeoutSeconds"),
	}
	if err := allowResourceRef(input.Resource); err != nil {
		return nil, err
	}
	if !input.Confirm {
		return nil, fmt.Errorf("apply requires confirm=true after the exact preview has been reviewed")
	}
	if input.ExpectedTargetUID == "" || input.ExpectedResourceVersion == "" || len(input.ExpectedPatchSHA256) != 64 {
		return nil, fmt.Errorf("expectedTargetUID, expectedResourceVersion and expectedPatchSHA256 from preview-fix are required")
	}
	if input.TimeoutSeconds < 0 || input.TimeoutSeconds > 600 {
		return nil, fmt.Errorf("timeoutSeconds must be between 0 and 600")
	}
	a, err := s.repairAnalyzerForArgs(args, s.reader())
	if err != nil {
		return nil, err
	}
	var finding analyzer.Finding
	if s.analyzeResource != nil {
		finding, err = s.analyzeResource(ctx, input.Resource)
	} else {
		finding, err = a.AnalyzeResource(ctx, input.Resource)
	}
	if err != nil {
		return nil, err
	}
	if sourceManagedFinding(finding) {
		return nil, fmt.Errorf("managed workload requires source-level delivery; use the Helm or GitOps workflow")
	}
	var plan fix.Plan
	if cached, ok := s.plannedRepairs.get(input.Resource, finding.Namespace, input.ExpectedTargetUID, input.ExpectedResourceVersion, input.ExpectedPatchSHA256); ok {
		plan = cached.Plan
		if input.ConnectionCheck != nil && !sameConnectionCheck(input.ConnectionCheck, plan.ConnectionCheck) {
			return nil, fmt.Errorf("connectionCheck changed since preview")
		}
		plan.Diagnosis = &finding
	} else {
		plan = withMCPAIRepair(ctx, s.reader(), finding, buildMCPPlan(ctx, s.reader(), finding, fix.ConcreteOptions{Container: input.Container, CacheDirectory: input.CacheDirectory, CacheGroup: input.CacheGroup, ConfirmTransientCache: input.ConfirmTransientCache, ConfirmCacheWritable: input.ConfirmCacheWritable, Image: input.Image, MemoryRequest: input.MemoryRequest, MemoryLimit: input.MemoryLimit, CPURequest: input.CPURequest, EnvName: input.EnvName, ConfigMap: input.ConfigMap, ConfigKey: input.ConfigKey, ConnectionHost: input.ConnectionHost, ConnectionPort: input.ConnectionPort, ConnectionCheck: input.ConnectionCheck, ProbePath: input.ProbePath, ProbePort: input.ProbePort, StartupBaselineYAML: input.StartupBaselineYAML, Strategy: input.Strategy, ForceRisky: input.ForceRisky}))
	}
	shadowedReadinessPath := reviewedReadinessCandidate(plan)
	if !plan.ApplyEligible && !shadowedReadinessPath {
		return nil, fmt.Errorf("repair is not apply-eligible: %s", strings.Join(plan.BlockedReasons, "; "))
	}
	patch := plan.PatchYAML()
	if patch == "" || strings.Contains(patch, "TODO_") {
		return nil, fmt.Errorf("repair patch is incomplete")
	}
	if err := shadow.ValidateCandidatePatch(patch, mcpPlanValidationStrategy(plan), plan.Resource, finding.Namespace); err != nil {
		return nil, fmt.Errorf("candidate patch rejected: %w", err)
	}
	digest := reviewedRepairDigest(patch, plan.ConnectionCheck)
	patchHash := hex.EncodeToString(digest[:])
	if patchHash != strings.ToLower(input.ExpectedPatchSHA256) {
		return nil, fmt.Errorf("patch changed since preview; run preview-fix again and review the new diff")
	}
	obj, err := s.reader().GetResource(ctx, finding.Namespace, input.Resource)
	if err != nil {
		return nil, err
	}
	meta, _ := obj["metadata"].(map[string]any)
	uid, rv := fmt.Sprint(meta["uid"]), fmt.Sprint(meta["resourceVersion"])
	if uid != input.ExpectedTargetUID || rv != input.ExpectedResourceVersion {
		return nil, fmt.Errorf("target changed since preview; run preview-fix again and review the new diff")
	}
	if plan.PolicyProof != nil {
		if err := repairpolicy.Revalidate(ctx, s.reader(), plan.PolicyProof, patch); err != nil {
			return nil, fmt.Errorf("repair evidence changed since preview: %w", err)
		}
	}
	{
		want := verificationReceipt{Resource: input.Resource, Namespace: finding.Namespace, UID: uid, ResourceVersion: rv, PatchSHA256: patchHash}
		if s.verifiedPatches == nil || !s.verifiedPatches.consume(input.VerificationID, want) {
			return nil, fmt.Errorf("apply requires a successful shadow-verify receipt for the exact target and patch")
		}
	}
	file, cleanup, err := writePatchFile(patch)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	guarded, cleanupGuarded, err := kube.GuardedApplyFile(file, uid, rv)
	if err != nil {
		return nil, err
	}
	defer cleanupGuarded()
	if err := s.Kubectl.DryRunApply(ctx, guarded); err != nil {
		return nil, fmt.Errorf("server dry-run rejected repair: %w", err)
	}
	if err := s.Kubectl.Apply(ctx, guarded); err != nil {
		return nil, fmt.Errorf("guarded apply failed: %w", err)
	}
	seconds := input.TimeoutSeconds
	if seconds == 0 {
		seconds = 300
	}
	outcome := ops.VerifyRollout(ctx, s.Kubectl, finding, plan, time.Duration(seconds)*time.Second)
	return map[string]any{"applied": true, "resource": input.Resource, "namespace": finding.Namespace, "patchSHA256": patchHash, "rollout": outcome, "rollback": ops.BuildRollback(finding, plan, true)}, nil
}

func hasGuardrail(p fix.Plan, value string) bool {
	for _, item := range p.Guardrails {
		if item == value {
			return true
		}
	}
	return false
}

func writePatchFile(patch string) (string, func(), error) {
	f, err := os.CreateTemp("", "fixora-mcp-patch-*.yaml")
	if err != nil {
		return "", func() {}, err
	}
	cleanup := func() { _ = os.Remove(f.Name()) }
	if _, err = f.WriteString(patch); err != nil {
		_ = f.Close()
		cleanup()
		return "", func() {}, err
	}
	if err = f.Close(); err != nil {
		cleanup()
		return "", func() {}, err
	}
	return f.Name(), cleanup, nil
}
