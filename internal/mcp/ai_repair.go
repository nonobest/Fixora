package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/fixora/kubectl-fixora/internal/ai"
	"github.com/fixora/kubectl-fixora/internal/analyzer"
	"github.com/fixora/kubectl-fixora/internal/fix"
	"github.com/fixora/kubectl-fixora/internal/kube"
	"github.com/fixora/kubectl-fixora/internal/shadow"
	"gopkg.in/yaml.v3"
	utilyaml "sigs.k8s.io/yaml"
)

// withMCPAIRepair asks the configured provider for a candidate after collecting
// deterministic evidence. AI can propose a patch, but field policy, live target
// identity, shadow verification, and operator confirmation remain authoritative.
func withMCPAIRepair(ctx context.Context, reader kube.Reader, finding analyzer.Finding, fallback fix.Plan) fix.Plan {
	return withMCPAIRepairMode(ctx, reader, finding, fallback, false)
}

func withMCPAIRepairMode(ctx context.Context, reader kube.Reader, finding analyzer.Finding, fallback fix.Plan, helmSource bool) fix.Plan {
	if finding.Recovered || fallback.Recovered || finding.Status == "Healthy" || finding.Status == "OwnedPodsHealthy" || fallback.Strategy == "restore-command" || fallback.PolicyAuthority != nil {
		return fallback
	}
	client, err := ai.NewFromEnv()
	if err != nil {
		if configuredAI() {
			fallback.Warnings = append(fallback.Warnings, "AI repair unavailable: "+ai.FailureSummary(err)+"; showing the deterministic plan.")
		}
		return fallback
	}
	redacted := analyzer.RedactFindingForAI(finding)
	aiCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	result, err := client.Explain(aiCtx, redacted)
	if err != nil {
		fallback.Warnings = append(fallback.Warnings, "AI repair unavailable: "+ai.FailureSummary(err)+"; showing the deterministic plan.")
		return fallback
	}
	finding.AI = result
	fallback.Diagnosis = &finding
	// Preserve a concrete evidence-derived plan and its verification
	// provenance. AI still supplies the diagnosis for the review.
	if fallback.ApplyEligible || hasGuardrail(fallback, "inferred-readiness-handler") || reviewedReadinessCandidate(fallback) {
		return fallback
	}
	patch := strings.TrimSpace(result.PatchYAML)
	if patch == "" {
		fallback.Warnings = append(fallback.Warnings, "AI provided diagnosis but no concrete patch; showing the deterministic repair plan.")
		return fallback
	}
	if strings.Contains(patch, "TODO_") {
		fallback.Warnings = append(fallback.Warnings, "AI patch rejected because it contains unresolved placeholders.")
		return fallback
	}
	if !safeRepairManifest(patch) {
		fallback.Warnings = append(fallback.Warnings, "AI patch rejected because it may contain sensitive values or invalid YAML.")
		return fallback
	}
	live, err := reader.GetResource(ctx, finding.Namespace, strings.ToLower(finding.ResourceKind)+"/"+finding.ResourceName)
	if err != nil {
		fallback.Warnings = append(fallback.Warnings, "AI patch rejected because the live target could not be re-read.")
		return fallback
	}
	patch, obj, err := bindMCPPatchIdentity(live, patch)
	if err != nil {
		fallback.Warnings = append(fallback.Warnings, "AI patch rejected: "+err.Error())
		return fallback
	}
	strategy := mcpAIPatchStrategy(obj)
	if strategy == "" {
		if err := validateMCPReviewPatch(patch); err == nil {
			return fix.WithReviewOnlyAIPatch(fallback, patch, "AI proposal uses fields outside the automatic shadow/apply policy; review it as a source change.")
		}
		fallback.Warnings = append(fallback.Warnings, "AI patch rejected because its changed fields are outside Fixora's supported repair policy.")
		return fallback
	}
	if err := shadow.ValidateCandidatePatch(patch, strategy, fallback.Resource, fallback.Namespace); err != nil {
		fallback.Warnings = append(fallback.Warnings, "AI patch rejected by Fixora's candidate policy: "+err.Error())
		return fallback
	}
	if err := validateMCPAIPatchAgainstLive(ctx, reader, live, obj, strategy); err != nil {
		fallback.Warnings = append(fallback.Warnings, "AI patch rejected by live workload checks: "+err.Error())
		return fallback
	}
	confidence := result.Confidence
	if confidence < 0 || confidence > 100 {
		fallback.Warnings = append(fallback.Warnings, "AI patch rejected because its confidence was invalid.")
		return fallback
	}
	candidate := fallback
	candidate.Strategy = strategy
	candidate.Guardrails = append([]string(nil), fallback.Guardrails...)
	candidate.Warnings = append([]string(nil), fallback.Warnings...)
	candidate = fix.WithValidatedAIPatch(candidate, patch, confidence)
	candidate.Confidence = confidence
	candidate.Recovered = finding.Recovered || fallback.Recovered
	candidate.Guardrails = appendUnique(candidate.Guardrails, "shadow-required")
	candidate.Steps = []string{"Review the AI diagnosis against the collected workload evidence.", "Verify this exact candidate in shadow before delivery."}
	candidate.ApplyEligible = candidate.CanApply && confidence >= 90 && confidence <= 100 && !candidate.Recovered
	if !candidate.ApplyEligible {
		candidate.BlockedReasons = appendUnique(candidate.BlockedReasons, "AI confidence is below the automatic verification threshold; review the proposal before delivery.")
	}
	candidate = fix.WithTargetPolicy(candidate)
	if sourceManagedFinding(finding) && !helmSource {
		return fix.WithReviewOnlyAIPatch(candidate, patch, fix.SourceOwnershipReviewReason)
	}
	return candidate
}

// previewRevisedCandidate binds a shadow-loop candidate to the same live target
// before it receives a fresh preview record. Passing the candidate never applies
// it and never carries forward the previous shadow verification receipt.
func (s Server) previewRevisedCandidate(ctx context.Context, reader kube.Reader, finding analyzer.Finding, resource, rawPatch, expectedUID, expectedRV, sourcePreviewSHA256 string, connectionCheck *fix.ConnectionCheck) (fix.Plan, error) {
	if expectedUID == "" || expectedRV == "" || len(sourcePreviewSHA256) != 64 {
		return fix.Plan{}, fmt.Errorf("candidatePatch requires expectedTargetUID, expectedResourceVersion, and sourcePreviewSHA256 from shadow-verify")
	}
	live, err := reader.GetResource(ctx, finding.Namespace, resource)
	if err != nil {
		return fix.Plan{}, err
	}
	metadata, _ := live["metadata"].(map[string]any)
	if fmt.Sprint(metadata["uid"]) != expectedUID || fmt.Sprint(metadata["resourceVersion"]) != expectedRV {
		return fix.Plan{}, fmt.Errorf("target changed after shadow verification; investigate and run preview-fix again")
	}
	if s.plannedRepairs == nil {
		return fix.Plan{}, fmt.Errorf("source preview context expired; run preview-fix again")
	}
	sourceRecord, ok := s.plannedRepairs.get(resource, finding.Namespace, expectedUID, expectedRV, sourcePreviewSHA256)
	if !ok {
		return fix.Plan{}, fmt.Errorf("source preview context expired or changed; run preview-fix again")
	}
	if sourceRecord.Plan.PolicyProof != nil {
		return fix.Plan{}, fmt.Errorf("dedicated policy repairs cannot be revised by the AI loop")
	}
	patch, object, err := bindMCPPatchIdentity(live, rawPatch)
	if err != nil {
		return fix.Plan{}, fmt.Errorf("revised candidate rejected: %w", err)
	}
	if !safeRepairManifest(patch) {
		return fix.Plan{}, fmt.Errorf("revised candidate may contain sensitive values or invalid YAML")
	}
	if err := shadow.ValidateCandidatePatch(patch, "dynamic", finding.ResourceKind+"/"+finding.ResourceName, finding.Namespace); err != nil {
		return fix.Plan{}, fmt.Errorf("revised candidate rejected by Fixora's repair policy: %w", err)
	}
	if err := validateMCPAIPatchAgainstLive(ctx, reader, live, object, "dynamic"); err != nil {
		return fix.Plan{}, fmt.Errorf("revised candidate rejected by live workload checks: %w", err)
	}
	if connectionCheck != nil && !sameConnectionCheck(connectionCheck, sourceRecord.Plan.ConnectionCheck) {
		return fix.Plan{}, fmt.Errorf("connectionCheck differs from the source preview")
	}
	if sourceRecord.Plan.ConnectionCheck != nil {
		if err := validateConnectionCheck(sourceRecord.Plan.ConnectionCheck); err != nil {
			return fix.Plan{}, err
		}
	}
	plan := sourceRecord.Plan
	plan.Diagnosis = &finding
	plan.PatchTemplate = patch
	plan.Guardrails = appendUnique(plan.Guardrails, "ai-revised-candidate")
	if len(plan.Patches) == 0 {
		plan.Patches = append(plan.Patches, fix.Patch{Type: "strategic-merge", Target: plan.Resource, Description: "AI-revised candidate from bounded shadow improvement loop.", Preview: patch})
	} else {
		plan.Patches[0].Preview = patch
	}
	plan.Warnings = appendUnique(plan.Warnings, "AI revised this candidate after a failed shadow attempt. Review the new diff and verify this exact patch again.")
	if sourceManagedFinding(finding) {
		plan = sourceReviewPlan(plan)
	}
	return plan, nil
}

func configuredAI() bool {
	return strings.TrimSpace(firstEnv("FIXORA_AI_PROVIDER", "FIXORA_AI_API_KEY", "FIXORA_AI_MODEL")) != ""
}

func mcpPlanValidationStrategy(plan fix.Plan) string {
	if hasGuardrail(plan, "ai-revised-candidate") {
		return "dynamic"
	}
	return plan.Strategy
}

func bindMCPPatchIdentity(live map[string]any, raw string) (string, map[string]any, error) {
	data, err := utilyaml.YAMLToJSON([]byte(raw))
	if err != nil {
		return "", nil, fmt.Errorf("proposal is not valid YAML")
	}
	var obj map[string]any
	if err := json.Unmarshal(data, &obj); err != nil || obj == nil {
		return "", nil, fmt.Errorf("proposal must be one YAML object")
	}
	meta, _ := live["metadata"].(map[string]any)
	name, _ := meta["name"].(string)
	namespace, _ := meta["namespace"].(string)
	kind, _ := live["kind"].(string)
	apiVersion, _ := live["apiVersion"].(string)
	if name == "" || namespace == "" || kind == "" || apiVersion == "" {
		return "", nil, fmt.Errorf("live target identity is incomplete")
	}
	for key, expected := range map[string]any{"apiVersion": apiVersion, "kind": kind} {
		if existing, ok := obj[key]; ok && existing != expected {
			return "", nil, fmt.Errorf("proposal %s differs from the live resource", key)
		}
		obj[key] = expected
	}
	patchMeta, _ := obj["metadata"].(map[string]any)
	if patchMeta == nil {
		patchMeta = map[string]any{}
		obj["metadata"] = patchMeta
	}
	for key, expected := range map[string]any{"name": name, "namespace": namespace} {
		if existing, ok := patchMeta[key]; ok && existing != expected {
			return "", nil, fmt.Errorf("proposal metadata.%s differs from the live resource", key)
		}
		patchMeta[key] = expected
	}
	if len(patchMeta) != 2 {
		return "", nil, fmt.Errorf("proposal metadata may contain only name and namespace")
	}
	bound, err := yaml.Marshal(obj)
	if err != nil {
		return "", nil, fmt.Errorf("proposal could not be normalized")
	}
	return string(bound), obj, nil
}

func mcpAIPatchStrategy(obj map[string]any) string {
	spec, ok := kube.WorkloadPodSpec(obj)
	if !ok || len(spec) == 0 {
		return ""
	}
	families := map[string]bool{}
	for key, value := range spec {
		switch key {
		case "containers", "initContainers":
			items, _ := value.([]any)
			if len(items) == 0 {
				return ""
			}
			for _, raw := range items {
				container, ok := raw.(map[string]any)
				if !ok || len(container) < 2 {
					return ""
				}
				for field := range container {
					switch field {
					case "name":
					case "image":
						families["image"] = true
					case "resources":
						families["resources"] = true
					case "env":
						families["env"] = true
					case "readinessProbe", "livenessProbe", "startupProbe":
						families["probe"] = true
					case "volumeMounts":
						families["filesystem"] = true
					case "envFrom", "command", "args", "workingDir":
						families["dynamic"] = true
					default:
						return ""
					}
				}
			}
		case "volumes", "securityContext":
			families["filesystem"] = true
		default:
			return ""
		}
	}
	if len(families) > 1 {
		return "dynamic"
	}
	for family := range families {
		return family
	}
	return ""
}

func validateMCPAIPatchAgainstLive(ctx context.Context, reader kube.Reader, live, patch map[string]any, strategy string) error {
	liveSpec, ok := kube.WorkloadPodSpec(live)
	if !ok {
		return fmt.Errorf("live target is not a supported workload")
	}
	proposedSpec, ok := kube.WorkloadPodSpec(patch)
	if !ok {
		return fmt.Errorf("proposal is not a supported workload")
	}
	for _, section := range []string{"containers", "initContainers"} {
		known := map[string]bool{}
		for _, raw := range anySlice(liveSpec[section]) {
			container, ok := raw.(map[string]any)
			if !ok {
				return fmt.Errorf("live container specification is malformed")
			}
			name, _ := container["name"].(string)
			if name == "" || known[name] {
				return fmt.Errorf("live container identity is missing or ambiguous")
			}
			known[name] = true
		}
		seen := map[string]bool{}
		for _, raw := range anySlice(proposedSpec[section]) {
			container, ok := raw.(map[string]any)
			if !ok {
				return fmt.Errorf("proposal container specification is malformed")
			}
			name, _ := container["name"].(string)
			if !known[name] || seen[name] {
				return fmt.Errorf("proposal names an unknown or duplicate container")
			}
			seen[name] = true
		}
	}
	if strategy == "filesystem" || strategy == "dynamic" && shadow.HasFilesystemCandidateFields(proposedSpec) {
		if err := validateMCPFilesystemPatch(liveSpec, proposedSpec); err != nil {
			return err
		}
	}
	if strategy != "env" && strategy != "dynamic" {
		return nil
	}
	for _, section := range []string{"containers", "initContainers"} {
		for _, raw := range anySlice(proposedSpec[section]) {
			container, _ := raw.(map[string]any)
			for _, envRaw := range anySlice(container["env"]) {
				env, _ := envRaw.(map[string]any)
				source, _ := env["valueFrom"].(map[string]any)
				if source["secretKeyRef"] != nil {
					return fmt.Errorf("Secret references require operator-managed values and are not generated by AI")
				}
				ref, _ := source["configMapKeyRef"].(map[string]any)
				if len(ref) == 0 {
					continue
				}
				name, _ := ref["name"].(string)
				key, _ := ref["key"].(string)
				meta, _ := live["metadata"].(map[string]any)
				namespace, _ := meta["namespace"].(string)
				if namespace == "" || name == "" || key == "" {
					return fmt.Errorf("ConfigMap reference is incomplete")
				}
				obj, err := reader.GetResource(ctx, namespace, "configmap/"+name)
				if err != nil {
					return fmt.Errorf("referenced ConfigMap %s is unavailable", name)
				}
				data, _ := obj["data"].(map[string]any)
				if _, exists := data[key]; !exists {
					return fmt.Errorf("referenced ConfigMap %s lacks key %s", name, key)
				}
			}
		}
	}
	return nil
}

func validateMCPFilesystemPatch(liveSpec, proposedSpec map[string]any) error {
	knownVolumes := map[string]bool{}
	for _, raw := range anySlice(liveSpec["volumes"]) {
		volume, ok := raw.(map[string]any)
		if !ok {
			return fmt.Errorf("live volume specification is malformed")
		}
		name, _ := volume["name"].(string)
		if name == "" {
			return fmt.Errorf("live volume identity is missing")
		}
		knownVolumes[name] = true
	}
	for _, raw := range anySlice(proposedSpec["volumes"]) {
		volume, ok := raw.(map[string]any)
		if !ok {
			return fmt.Errorf("proposal volume specification is malformed")
		}
		name, _ := volume["name"].(string)
		if name == "" || knownVolumes[name] {
			return fmt.Errorf("filesystem proposal uses a missing or already existing volume name")
		}
	}
	if proposedContext, ok := proposedSpec["securityContext"].(map[string]any); ok {
		if liveContext, ok := liveSpec["securityContext"].(map[string]any); ok && liveContext["fsGroup"] != nil && fmt.Sprint(liveContext["fsGroup"]) != fmt.Sprint(proposedContext["fsGroup"]) {
			return fmt.Errorf("filesystem proposal changes the existing fsGroup")
		}
	}
	return nil
}

func validateMCPReviewPatch(raw string) error {
	var obj map[string]any
	if err := yaml.Unmarshal([]byte(raw), &obj); err != nil || obj == nil {
		return fmt.Errorf("invalid review patch")
	}
	if strings.Contains(raw, "kind: Secret") || strings.Contains(raw, "secretKeyRef:") || strings.Contains(raw, "secretRef:") {
		return fmt.Errorf("Secret resources and references are not allowed in AI patches")
	}
	return nil
}

func sourceManagedFinding(f analyzer.Finding) bool {
	return strings.TrimSpace(f.GitOps.TargetAdvice) != "" || strings.TrimSpace(f.GitOps.HelmRelease) != "" || strings.TrimSpace(f.GitOps.HelmChart) != "" || strings.EqualFold(strings.TrimSpace(f.GitOps.ManagedBy), "helm") || strings.TrimSpace(f.GitOps.ArgoHint) != "" || strings.TrimSpace(f.GitOps.FluxHint) != ""
}

func anySlice(value any) []any {
	items, _ := value.([]any)
	return items
}

func appendUnique(items []string, value string) []string {
	for _, item := range items {
		if item == value {
			return items
		}
	}
	return append(items, value)
}

func firstEnv(names ...string) string {
	for _, name := range names {
		if value := strings.TrimSpace(os.Getenv(name)); value != "" {
			return value
		}
	}
	return ""
}
