package mcp

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/fixora/kubectl-fixora/internal/ai"
	"github.com/fixora/kubectl-fixora/internal/analyzer"
	"github.com/fixora/kubectl-fixora/internal/config"
	"github.com/fixora/kubectl-fixora/internal/fix"
	"github.com/fixora/kubectl-fixora/internal/infer"
	"github.com/fixora/kubectl-fixora/internal/kube"
	"github.com/fixora/kubectl-fixora/internal/redact"
	"github.com/fixora/kubectl-fixora/internal/shadow"
)

type shadowInput struct {
	MaxRepairAttempts            int                  `json:"maxRepairAttempts,omitempty" jsonschema:"Maximum shadow attempts including the first candidate, from 1 to 5. Defaults to 3 when an AI provider is configured."`
	ConnectionCheck              *fix.ConnectionCheck `json:"connectionCheck,omitempty" jsonschema:"Same reviewed service verification contract from preview-fix"`
	CacheDirectory               string               `json:"cacheDirectory,omitempty"`
	CacheGroup                   int64                `json:"cacheGroup,omitempty"`
	ConfirmTransientCache        bool                 `json:"confirmTransientCache,omitempty"`
	ConfirmCacheWritable         bool                 `json:"confirmCacheWritable,omitempty"`
	Resource                     string               `json:"resource" jsonschema:"Kubernetes kind/name to verify"`
	Namespace                    string               `json:"namespace,omitempty" jsonschema:"Namespace within the configured server scope"`
	Confirm                      bool                 `json:"confirm" jsonschema:"Must be true after operator approval to create temporary shadow resources"`
	Mode                         string               `json:"mode,omitempty" jsonschema:"isolated (default) or same-namespace; same-namespace requires separate confirmation"`
	ConfirmSameNS                bool                 `json:"confirmSameNamespace,omitempty" jsonschema:"Must be true only after operator approval to run a temporary Pod in the source namespace"`
	ContinueWithoutNetworkPolicy bool                 `json:"continueWithoutNetworkPolicy,omitempty" jsonschema:"Continue candidate checks even when isolated NetworkPolicy enforcement cannot be proven; candidate may have unrestricted network access"`
	ExpectedUID                  string               `json:"expectedTargetUID" jsonschema:"Target UID returned by the reviewed preview-fix result"`
	ExpectedRV                   string               `json:"expectedResourceVersion" jsonschema:"Target resourceVersion returned by the reviewed preview-fix result"`
	ExpectedSHA256               string               `json:"expectedPatchSHA256" jsonschema:"Patch SHA-256 returned by the reviewed preview-fix result"`
	Container                    string               `json:"container,omitempty"`
	Image                        string               `json:"image,omitempty"`
	MemoryRequest                string               `json:"memoryRequest,omitempty"`
	MemoryLimit                  string               `json:"memoryLimit,omitempty"`
	CPURequest                   string               `json:"cpuRequest,omitempty"`
	EnvName                      string               `json:"envName,omitempty"`
	ConfigMap                    string               `json:"configMap,omitempty"`
	ConfigKey                    string               `json:"configKey,omitempty"`
	ConnectionHost               string               `json:"connectionHost,omitempty" jsonschema:"Operator-approved same-namespace database Service DNS name from the reviewed preview"`
	ConnectionPort               string               `json:"connectionPort,omitempty" jsonschema:"TCP Service port from the reviewed preview"`
	ProbePath                    string               `json:"probePath,omitempty" jsonschema:"Verified HTTP path for a readiness probe candidate, for example /health"`
	ProbePort                    string               `json:"probePort,omitempty" jsonschema:"Numeric target port for an observed readiness or liveness probe port mismatch, 1-65535"`
	StartupBaselineYAML          string               `json:"startupBaselineYAML,omitempty" jsonschema:"Operator-supplied healthy workload YAML baseline used by the reviewed preview; do not invent it"`
	Strategy                     string               `json:"strategy,omitempty"`
	ForceRisky                   bool                 `json:"forceRisky,omitempty" jsonschema:"Explicitly request a repair Fixora classifies as risky; does not bypass operator confirmation or shadow verification"`
	TimeoutSeconds               int                  `json:"timeoutSeconds,omitempty" jsonschema:"Verification timeout in seconds, maximum 600"`
}

type shadowSummary struct {
	Blockers                []shadow.CapabilityBlocker   `json:"blockers,omitempty"`
	Candidate               *shadowCandidateDiagnostics  `json:"candidate,omitempty"`
	RepairIterations        []shadowCandidateDiagnostics `json:"repairIterations,omitempty"`
	CandidatePatch          string                       `json:"candidatePatch,omitempty"`
	CandidatePatchStatus    string                       `json:"candidatePatchStatus,omitempty"`
	ExpectedTargetUID       string                       `json:"expectedTargetUID,omitempty"`
	ExpectedResourceVersion string                       `json:"expectedResourceVersion,omitempty"`
	SourcePreviewSHA256     string                       `json:"sourcePreviewSHA256,omitempty"`
	Verified                bool                         `json:"verified"`
	Status                  shadow.VerificationStatus    `json:"status"`
	WorkloadHealth          *shadow.WorkloadHealth       `json:"workloadHealth,omitempty"`
	Mode                    string                       `json:"mode"`
	Isolation               *shadow.IsolationReport      `json:"isolation,omitempty"`
	NextStep                string                       `json:"nextStep,omitempty"`
	VerificationID          string                       `json:"verificationID,omitempty"`
	Parity                  int                          `json:"parity"`
	Resource                string                       `json:"resource"`
	Namespace               string                       `json:"namespace"`
	FailureClass            string                       `json:"failureClass,omitempty"`
	FailureSummary          string                       `json:"failureSummary,omitempty"`
	Cleanup                 []string                     `json:"cleanup,omitempty"`
	Warnings                []string                     `json:"warnings,omitempty"`
	EvidenceModule          *shadow.EvidenceModuleResult `json:"evidenceModule,omitempty"`
}

type shadowCandidateDiagnostics struct {
	Number          int      `json:"number"`
	Phase           string   `json:"phase,omitempty"`
	WaitingState    string   `json:"waitingState,omitempty"`
	Ready           bool     `json:"ready"`
	Revised         bool     `json:"revised,omitempty"`
	Inconclusive    bool     `json:"inconclusive,omitempty"`
	Restarts        int      `json:"restarts"`
	Summary         string   `json:"summary,omitempty"`
	RevisionSummary string   `json:"revisionSummary,omitempty"`
	Events          []string `json:"events,omitempty"`
}

func candidateDiagnostics(result shadow.Result) *shadowCandidateDiagnostics {
	if len(result.Attempts) == 0 {
		return nil
	}
	attempt := result.Attempts[len(result.Attempts)-1]
	diagnostics := &shadowCandidateDiagnostics{
		Phase: attempt.Phase, WaitingState: attempt.ExitReason, Ready: attempt.Ready,
		Restarts: attempt.Restarts, Summary: redact.KubernetesText(attempt.Message), RevisionSummary: redact.KubernetesText(attempt.RevisionSummary),
	}
	for _, event := range attempt.Events {
		if len(diagnostics.Events) >= 8 {
			break
		}
		event = redact.KubernetesText(event)
		if len(event) > 512 {
			event = event[:512]
		}
		diagnostics.Events = append(diagnostics.Events, event)
	}
	return diagnostics
}

func repairIterationDiagnostics(result shadow.Result) []shadowCandidateDiagnostics {
	if len(result.Attempts) == 0 {
		return nil
	}
	items := make([]shadowCandidateDiagnostics, 0, len(result.Attempts))
	for _, attempt := range result.Attempts {
		item := candidateDiagnostics(shadow.Result{Attempts: []shadow.Attempt{attempt}})
		if item != nil {
			item.Number = attempt.Number
			item.Revised = attempt.Revised
			item.Inconclusive = attempt.Inconclusive
			items = append(items, *item)
		}
	}
	return items
}

func bindShadowResultToPreview(result *shadow.Result, reviewedPatch string) {
	if result == nil || result.VerifiedPatch == "" || result.VerifiedPatch == reviewedPatch {
		return
	}
	result.CandidatePatchChanged = true
	if !result.Verified {
		return
	}
	result.RevisedCandidatePassed = true
	result.Verified = false
	result.Status = shadow.VerificationInconclusive
	result.FailureSummary = "AI-revised candidate passed shadow verification, but the patch differs from the reviewed preview and needs a fresh preview before apply."
	result.Warnings = append(result.Warnings, result.FailureSummary)
}

func (s Server) callShadow(ctx context.Context, input shadowInput) (shadowSummary, error) {
	result, err := s.executeShadow(ctx, input, false)
	mode := strings.ToLower(strings.TrimSpace(input.Mode))
	if mode == "" {
		mode = "isolated"
	}
	summary := shadowSummary{Resource: input.Resource, Namespace: input.Namespace, Mode: mode}
	if result.Resource != "" {
		summary.Resource = result.Resource
	}
	if result.Namespace != "" {
		summary.Namespace = result.Namespace
	}
	summary.Verified = result.Verified
	summary.Candidate = candidateDiagnostics(result)
	summary.RepairIterations = repairIterationDiagnostics(result)
	if result.CandidatePatchChanged {
		summary.CandidatePatch = result.VerifiedPatch
		summary.CandidatePatchStatus = "unverified"
		summary.ExpectedTargetUID = input.ExpectedUID
		summary.ExpectedResourceVersion = input.ExpectedRV
		summary.SourcePreviewSHA256 = input.ExpectedSHA256
		if result.RevisedCandidatePassed {
			summary.CandidatePatchStatus = "shadow-passed-awaiting-preview"
		}
	}
	summary.Blockers = result.Blockers
	summary.Status = result.Status
	summary.WorkloadHealth = result.WorkloadHealth
	summary.EvidenceModule = result.EvidenceModule
	summary.Parity = result.Parity
	summary.FailureClass = result.FailureClass
	summary.FailureSummary = result.FailureSummary
	if result.Isolation != nil {
		isolation := *result.Isolation
		summary.Isolation = &isolation
	}
	if input.ContinueWithoutNetworkPolicy && result.Isolation != nil && result.Isolation.Status == string(shadow.VerificationInconclusive) {
		summary.NextStep = "Candidate checks passed, but NetworkPolicy enforcement was not proven. Review the isolation warning before treating this as production-equivalent verification."
	}
	if summary.NextStep == "" {
		summary.NextStep = shadowRecoveryNextStep(result, mode)
	}
	if result.CandidatePatchChanged {
		summary.NextStep = "Review candidatePatch with preview-fix using expectedTargetUID, expectedResourceVersion, and sourcePreviewSHA256 from this result. Then run shadow-verify on that new preview before apply-fix."
	}
	summary.Cleanup = result.Cleanup
	summary.Warnings = result.Warnings
	if summary.Verified && err == nil && s.verifiedPatches != nil {
		var idBytes [16]byte
		if _, randErr := rand.Read(idBytes[:]); randErr == nil {
			id := hex.EncodeToString(idBytes[:])
			s.verifiedPatches.add(verificationReceipt{ID: id, Resource: input.Resource, Namespace: summary.Namespace, UID: input.ExpectedUID, ResourceVersion: input.ExpectedRV, PatchSHA256: strings.ToLower(input.ExpectedSHA256), Expires: time.Now().Add(verificationTTL)})
			summary.VerificationID = id
		}
	}
	return summary, err
}

func shadowRecoveryNextStep(result shadow.Result, mode string) string {
	if result.Verified || !strings.EqualFold(strings.TrimSpace(mode), "isolated") || result.Isolation == nil {
		return ""
	}
	detail := strings.ToLower(result.Isolation.Summary)
	if !strings.Contains(detail, "networkpolicy") && !strings.Contains(detail, "egress") {
		return ""
	}
	return "Isolated verification could not prove NetworkPolicy enforcement. Retry with continueWithoutNetworkPolicy=true to run candidate checks with a warning that network isolation is unproven, or inspect the EKS CNI NetworkPolicy agent."
}

func (s Server) executeShadow(ctx context.Context, input shadowInput, retainVerified bool) (shadow.Result, error) {
	if input.MaxRepairAttempts < 0 || input.MaxRepairAttempts > 5 {
		return shadow.Result{}, fmt.Errorf("maxRepairAttempts must be between 1 and 5")
	}
	if !s.EnableShadow {
		return shadow.Result{}, fmt.Errorf("MCP shadow verification is disabled at server startup")
	}
	if !input.Confirm {
		return shadow.Result{}, fmt.Errorf("shadow verification requires confirm=true after operator approval")
	}
	mode := strings.ToLower(strings.TrimSpace(input.Mode))
	if mode == "" {
		mode = "isolated"
	}
	if mode != "isolated" && mode != "same-namespace" {
		return shadow.Result{}, fmt.Errorf("mode must be isolated or same-namespace")
	}
	if mode == "same-namespace" && !input.ConfirmSameNS {
		return shadow.Result{}, fmt.Errorf("same-namespace verification requires confirmSameNamespace=true after operator approval")
	}
	if mode == "same-namespace" && retainVerified {
		return shadow.Result{}, fmt.Errorf("same-namespace shadow Pods cannot be retained or opened; verification always cleans them up")
	}
	if err := allowResourceRef(input.Resource); err != nil {
		return shadow.Result{}, err
	}
	if input.ExpectedUID == "" || input.ExpectedRV == "" || len(input.ExpectedSHA256) != 64 {
		return shadow.Result{}, fmt.Errorf("expectedTargetUID, expectedResourceVersion and expectedPatchSHA256 from the reviewed preview-fix result are required")
	}
	if _, err := hex.DecodeString(input.ExpectedSHA256); err != nil {
		return shadow.Result{}, fmt.Errorf("expectedPatchSHA256 must be a 64-character hexadecimal SHA-256 value")
	}
	if input.TimeoutSeconds < 0 || input.TimeoutSeconds > 600 {
		return shadow.Result{}, fmt.Errorf("timeoutSeconds must be between 0 and 600")
	}
	if input.ProbePath != "" && !fix.ValidProbePath(input.ProbePath) {
		return shadow.Result{}, fmt.Errorf("probePath must be an absolute HTTP path of at most 2048 characters with no control characters")
	}
	if input.ProbePort != "" && !fix.ValidProbePort(input.ProbePort) {
		return shadow.Result{}, fmt.Errorf("probePort must be a numeric port from 1 to 65535")
	}
	if input.ProbePath != "" && input.ProbePort != "" {
		return shadow.Result{}, fmt.Errorf("probePath and probePort cannot be combined in one probe repair")
	}
	var finding analyzer.Finding
	var err error
	if s.analyzeResource != nil {
		finding, err = s.analyzeResource(ctx, input.Resource)
	} else {
		a, scopeErr := s.repairAnalyzerForArgs(map[string]any{"namespace": input.Namespace, "resource": input.Resource}, s.reader())
		if scopeErr != nil {
			return shadow.Result{}, scopeErr
		}
		finding, err = a.AnalyzeResource(ctx, input.Resource)
	}
	if err != nil {
		return shadow.Result{}, err
	}
	if sourceManagedFinding(finding) {
		return shadow.Result{}, fmt.Errorf("managed workload requires source-level verification; use the Helm or GitOps workflow")
	}
	container := input.Container
	if input.ProbePath != "" {
		if !strings.Contains(finding.Status, "ProbeFailure") {
			return shadow.Result{}, fmt.Errorf("probePath can only verify a ProbeFailure finding")
		}
		if input.Strategy != "" && input.Strategy != "probe" {
			return shadow.Result{}, fmt.Errorf("probePath cannot be combined with a non-probe strategy")
		}
		if container == "" {
			container = infer.ContainerName(finding)
		}
		if !validContainerName(container) {
			return shadow.Result{}, fmt.Errorf("a valid container name is required for readiness probe verification")
		}
	}
	if input.ProbePort != "" {
		if err := validateProbePortFinding(finding, input.ProbePort, container, input.Strategy); err != nil {
			return shadow.Result{}, err
		}
		if container == "" {
			container = infer.ContainerName(finding)
		}
		if !validContainerName(container) {
			return shadow.Result{}, fmt.Errorf("a valid container name is required for liveness probe verification")
		}
	}
	var plan fix.Plan
	if cached, ok := s.plannedRepairs.get(input.Resource, finding.Namespace, input.ExpectedUID, input.ExpectedRV, input.ExpectedSHA256); ok {
		plan = cached.Plan
		if input.ConnectionCheck != nil && !sameConnectionCheck(input.ConnectionCheck, plan.ConnectionCheck) {
			return shadow.Result{}, fmt.Errorf("connectionCheck changed since preview")
		}
		plan.Diagnosis = &finding
	} else {
		plan = withMCPAIRepair(ctx, s.reader(), finding, buildMCPPlan(ctx, s.reader(), finding, fix.ConcreteOptions{Container: container, CacheDirectory: input.CacheDirectory, CacheGroup: input.CacheGroup, ConfirmTransientCache: input.ConfirmTransientCache, ConfirmCacheWritable: input.ConfirmCacheWritable, Image: input.Image, MemoryRequest: input.MemoryRequest, MemoryLimit: input.MemoryLimit, CPURequest: input.CPURequest, EnvName: input.EnvName, ConfigMap: input.ConfigMap, ConfigKey: input.ConfigKey, ConnectionHost: input.ConnectionHost, ConnectionPort: input.ConnectionPort, ConnectionCheck: input.ConnectionCheck, ProbePath: input.ProbePath, ProbePort: input.ProbePort, StartupBaselineYAML: input.StartupBaselineYAML, Strategy: input.Strategy, ForceRisky: input.ForceRisky}))
	}
	pathCandidate := reviewedReadinessCandidate(plan)
	portCandidate := input.ProbePort != "" && plan.Strategy == "probe" && hasGuardrail(plan, "shadow-required") && !plan.Recovered && !hasGuardrail(plan, "controller-review-only") && !hasGuardrail(plan, "ownership-unverified") && plan.PatchYAML() != "" && !strings.Contains(plan.PatchYAML(), "TODO_")
	if !plan.ApplyEligible && !pathCandidate && !portCandidate {
		return shadow.Result{}, fmt.Errorf("shadow verification requires an apply-eligible concrete patch")
	}
	if requiresSameNamespace(plan) && mode != "same-namespace" {
		return shadow.Result{}, fmt.Errorf("database verification requires approved mode=same-namespace and confirmSameNamespace=true")
	}
	patch := plan.PatchYAML()
	digest := reviewedRepairDigest(patch, plan.ConnectionCheck)
	if hex.EncodeToString(digest[:]) != strings.ToLower(input.ExpectedSHA256) {
		return shadow.Result{}, fmt.Errorf("repair patch changed since preview; run preview-fix again and review the new diff")
	}
	obj, err := s.reader().GetResource(ctx, finding.Namespace, input.Resource)
	if err != nil {
		return shadow.Result{}, err
	}
	meta, _ := obj["metadata"].(map[string]any)
	if fmt.Sprint(meta["uid"]) != input.ExpectedUID || fmt.Sprint(meta["resourceVersion"]) != input.ExpectedRV {
		return shadow.Result{}, fmt.Errorf("target changed since preview; run preview-fix again and review the new diff")
	}
	if err := shadow.ValidateCandidatePatch(patch, mcpPlanValidationStrategy(plan), plan.Resource, finding.Namespace); err != nil {
		return shadow.Result{}, fmt.Errorf("candidate patch rejected: %w", err)
	}
	clientFactory := s.newTypedClient
	if clientFactory == nil {
		clientFactory = func() (*kube.TypedClient, error) {
			return kube.NewRequiredTypedClient(s.Kubectl.Context, "MCP shadow verification")
		}
	}
	client, err := clientFactory()
	if err != nil {
		return shadow.Result{}, err
	}
	runner := s.runShadow
	if runner == nil {
		runner = shadow.Run
	}
	timeout := time.Duration(input.TimeoutSeconds) * time.Second
	if timeout == 0 {
		timeout = 10 * time.Minute
	}
	egress := "deny"
	if mode == "same-namespace" {
		egress = "inherit"
	}
	repairAI, repairAIErr := s.shadowRepairProvider()
	maxAttempts := input.MaxRepairAttempts
	if maxAttempts == 0 {
		maxAttempts = 1
		if repairAI != nil {
			maxAttempts = 3
		}
	}
	if maxAttempts == 0 {
		maxAttempts = 1
	}
	req := shadow.Request{Namespace: finding.Namespace, Resource: plan.Resource, Patch: patch, Finding: finding, Plan: plan, Timeout: timeout, Retries: maxAttempts - 1, AI: repairAI, Keep: retainVerified, KeepOnVerified: retainVerified, Egress: egress, Delivery: shadow.DeliveryPatch, Redact: true, SameNamespace: mode == "same-namespace", ContinueWithoutNetworkPolicy: input.ContinueWithoutNetworkPolicy}
	runBudget := (timeout + 2*time.Minute) * time.Duration(maxAttempts)
	runCtx, cancel := context.WithTimeout(ctx, runBudget)
	defer cancel()
	result, err := runner(runCtx, client, req)
	if repairAI == nil && repairAIErr != nil && !result.Verified {
		result.Warnings = append(result.Warnings, "AI repair loop is unavailable; the reviewed candidate was tested once.")
	} else if input.MaxRepairAttempts > 1 && repairAI == nil {
		result.Warnings = append(result.Warnings, "AI repair loop is unavailable; configure or inject an AI provider to enable candidate revision.")
	}
	bindShadowResultToPreview(&result, patch)
	if err != nil || !result.Verified {
		return result, err
	}
	current, err := s.reader().GetResource(ctx, finding.Namespace, input.Resource)
	if err != nil {
		result.Verified = false
		result.Status = shadow.VerificationInconclusive
		result.FailureSummary = "target could not be rechecked after shadow verification; preview is stale"
		return result, err
	}
	currentMeta, _ := current["metadata"].(map[string]any)
	if fmt.Sprint(currentMeta["uid"]) != input.ExpectedUID || fmt.Sprint(currentMeta["resourceVersion"]) != input.ExpectedRV {
		result.Verified = false
		result.Status = shadow.VerificationInconclusive
		result.FailureSummary = "target changed during shadow verification; run preview-fix again before applying"
	}
	return result, nil
}

func (s Server) shadowRepairProvider() (ai.Provider, error) {
	if s.RepairAI != nil {
		return s.RepairAI, nil
	}
	if !configuredAI() {
		cfg, err := config.Load()
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(cfg.AIAPIKey) == "" && cfg.AIProvider == config.Default().AIProvider {
			return nil, nil
		}
	}
	client, err := ai.NewFromEnv()
	if err != nil {
		return nil, err
	}
	return client, nil
}

func requiresSameNamespace(plan fix.Plan) bool {
	return hasGuardrail(plan, "operator-selected-connection-target") ||
		hasGuardrail(plan, "inferred-connection-from-approved-configmap") ||
		hasGuardrail(plan, "operator-approved-connection-source")
}

// A reviewed path is eligible for a shadow test even while the planner
// correctly withholds apply eligibility until that test succeeds.
func reviewedReadinessCandidate(plan fix.Plan) bool {
	return !plan.Recovered && !hasGuardrail(plan, "controller-review-only") && !hasGuardrail(plan, "ownership-unverified") &&
		plan.Strategy == "probe" && hasGuardrail(plan, "reviewed-readiness-path") &&
		hasGuardrail(plan, "shadow-required") && plan.PatchYAML() != "" &&
		!strings.Contains(plan.PatchYAML(), "TODO_")
}
