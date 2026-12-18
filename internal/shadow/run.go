package shadow

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/fixora/kubectl-fixora/internal/analyzer"
	"github.com/fixora/kubectl-fixora/internal/kube"
	"github.com/fixora/kubectl-fixora/internal/repairpolicy"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
)

func Run(ctx context.Context, c *kube.TypedClient, req Request) (Result, error) {
	repairLoopDisabledForPolicy := false
	if c == nil || c.Clientset == nil {
		return Result{}, fmt.Errorf("shadow verification requires typed Kubernetes client access")
	}
	if req.Namespace == "" {
		req.Namespace = req.Finding.Namespace
	}
	if req.SameNamespace && (req.Keep || req.KeepOnVerified) {
		return Result{}, fmt.Errorf("same-namespace shadow Pods cannot be retained; cleanup is mandatory")
	}
	if req.Resource == "" {
		req.Resource = req.Finding.ResourceKind + "/" + req.Finding.ResourceName
	}
	if err := requirePolicyForFields(req); err != nil {
		return Result{}, err
	}
	if repairpolicy.Dedicated(req.Plan.Strategy) {
		if req.Plan.PolicyProof == nil || req.Plan.PolicyProof.Family() != req.Plan.Strategy {
			return Result{}, fmt.Errorf("matching policy proof is required before shadow execution")
		}
		if req.Plan.Strategy == "restore-command" {
			if err := ValidateCandidatePatch(req.Patch, req.Plan.Strategy, req.Resource, req.Namespace); err != nil {
				return Result{}, err
			}
		}
		if err := repairpolicy.Revalidate(ctx, c, req.Plan.PolicyProof, req.Patch); err != nil {
			return Result{}, err
		}
		repairLoopDisabledForPolicy = req.Retries > 0 || req.AI != nil
		req.Retries = 0
	}
	if req.Timeout <= 0 {
		req.Timeout = 10 * time.Minute
	}
	if req.Retries < 0 {
		req.Retries = 0
	}
	if req.Egress == "" {
		req.Egress = "deny"
	}
	if req.SameNamespace {
		if !strings.EqualFold(req.Egress, "inherit") {
			return Result{}, fmt.Errorf("same-namespace verification requires inherited source namespace egress")
		}
	} else if !strings.EqualFold(req.Egress, "deny") {
		return Result{}, fmt.Errorf("isolated shadow verification only supports deny egress; dependency access is not enabled")
	}
	result := Result{
		Resource:      req.Resource,
		Namespace:     req.Namespace,
		Delivery:      string(req.Delivery),
		VerifiedPatch: req.Patch,
		Status:        VerificationBlocked,
	}
	if repairLoopDisabledForPolicy {
		result.Warnings = appendUnique(result.Warnings, "AI patch revisions are disabled for this dedicated repair policy because its proof must remain bound to the reviewed candidate.")
	}
	if !req.SameNamespace && strings.TrimSpace(req.ProbeImage) == "" {
		req.ProbeImage = configuredProbeImage()
	}
	if req.SameNamespace && dependencySameNamespaceMode(req.Plan) {
		if err := verifyDependencyNamespacePolicyParity(ctx, c, req.Namespace); err != nil {
			result.Status = VerificationBlocked
			result.FailureSummary = err.Error()
			result.Isolation = &IsolationReport{Status: string(VerificationBlocked), Summary: err.Error()}
			result.Warnings = appendUnique(result.Warnings, err.Error())
			return result, nil
		}
	}
	if !req.SameNamespace {
		if strings.TrimSpace(req.ProbeImage) == "" {
			req.ProbeImage = configuredProbeImage()
		}
		if err := validateProbeImage(req.ProbeImage); err != nil {
			result.Isolation = &IsolationReport{Status: string(VerificationBlocked), Summary: err.Error()}
			result.Warnings = appendUnique(result.Warnings, err.Error())
			return result, nil
		}
	}
	var lastPlan clonePlan
	reviewedPatch := req.Patch
	for attempt := 1; attempt <= req.Retries+1; attempt++ {
		session := uuid.NewString()
		shadowNSName := shadowNamespaceName(session)
		var shadowNS *corev1.Namespace
		var err error
		if req.SameNamespace {
			shadowNS, err = c.GetNamespace(ctx, req.Namespace)
			if err != nil {
				return result, fmt.Errorf("read source namespace for same-namespace shadow: %w", err)
			}
		} else {
			shadowNS, err = c.CreateNamespace(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
				Name:        shadowNSName,
				Labels:      map[string]string{labelSandbox: "true", labelSession: session},
				Annotations: map[string]string{"fixora.io/source-namespace": req.Namespace},
			}})
			if err != nil {
				result.IsolationNamespace = shadowNSName
				recovered, getErr := c.GetNamespace(ctx, shadowNSName)
				if getErr == nil && recovered.Name == shadowNSName && recovered.Labels[labelSandbox] == "true" && recovered.Labels[labelSession] == session {
					if recovered.UID == "" {
						cleanupWarning(&result, fmt.Sprintf("cleanup failed to confirm ownership for namespace/%s: API returned no UID after ambiguous create", shadowNSName))
						return result, fmt.Errorf("create isolated shadow namespace response was ambiguous; cannot safely clean up without a UID")
					}
					cleanup(ctx, c, clonePlan{Namespace: recovered}, &result)
					if len(result.cleanupFailures()) > 0 {
						return result, fmt.Errorf("create isolated shadow namespace failed and cleanup failed: %s", result.cleanupFailures()[0])
					}
				} else if getErr != nil && !apierrors.IsNotFound(getErr) {
					cleanupWarning(&result, fmt.Sprintf("cleanup failed to inspect namespace/%s after ambiguous create: %v", shadowNSName, getErr))
				}
				return result, fmt.Errorf("create isolated shadow namespace: %w", err)
			}
			result.IsolationNamespace = shadowNS.Name
			result.IsolationUID = string(shadowNS.UID)
		}
		plan, err := buildClonePlan(ctx, c, req, session, shadowNS.Name)
		if err != nil {
			if !req.SameNamespace {
				cleanup(ctx, c, clonePlan{Namespace: shadowNS}, &result)
			}
			return result, err
		}
		if req.SameNamespace {
			plan.Namespace = nil
			plan.Policy = nil
		} else {
			plan.Namespace = shadowNS
		}
		lastPlan = plan
		result.Evidence = collectFailureEvidence(ctx, c, req.Namespace, plan.Original, nil)
		accountPullSecrets, accountErr := sourceServiceAccountPullSecrets(ctx, c, req.Namespace, plan.Original)
		if accountErr != nil {
			result.Status = VerificationBlocked
			result.Isolation = &IsolationReport{Status: string(VerificationBlocked), Summary: "source service-account image-pull dependencies could not be inspected"}
			result.Warnings = appendUnique(result.Warnings, accountErr.Error())
			cleanup(ctx, c, plan, &result)
			if len(result.cleanupFailures()) > 0 {
				return result, fmt.Errorf("shadow cleanup failed: %s", result.cleanupFailures()[0])
			}
			return result, nil
		}
		limitations := []string{}
		if !req.SameNamespace {
			limitations = sandboxDependencyLimitations(plan.Clone)
		}
		for _, secretName := range accountPullSecrets {
			status := "omitted-by-isolation"
			if req.SameNamespace {
				status = "available-in-source-namespace"
			}
			result.Evidence.Secrets = append(result.Evidence.Secrets, SecretReferenceEvidence{Name: secretName, Key: "*", Status: status})
		}
		if len(accountPullSecrets) > 0 && !req.SameNamespace {
			limitations = appendUnique(limitations, "source ServiceAccount image-pull secret references are not copied into the isolated namespace")
		}
		if len(limitations) > 0 {
			result.Blockers = capabilityBlockers(limitations)
			result.Status = VerificationInconclusive
			result.Isolation = &IsolationReport{Status: string(VerificationInconclusive), Summary: strings.Join(limitations, "; ")}
			result.Warnings = appendUnique(result.Warnings, limitations...)
			assessUnattemptedCandidate(&result, req, strings.Join(limitations, "; "))
			cleanup(ctx, c, plan, &result)
			if len(result.cleanupFailures()) > 0 {
				result.Status = VerificationBlocked
				return result, fmt.Errorf("shadow cleanup failed: %s", result.cleanupFailures()[0])
			}
			return result, nil
		}
		if req.Plan.PolicyProof != nil {
			if err := repairpolicy.Revalidate(ctx, c, req.Plan.PolicyProof, req.Patch); err != nil {
				cleanup(ctx, c, plan, &result)
				return result, err
			}
		}
		if req.Plan.Strategy == "security-strengthen" {
			if _, err := c.Clientset.CoreV1().Pods(plan.Clone.Namespace).Create(ctx, plan.Clone, metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}}); err != nil {
				cleanup(ctx, c, plan, &result)
				return result, fmt.Errorf("security shadow admission dry-run: %w", err)
			}
		}
		result.Warnings = appendUnique(result.Warnings, plan.Warnings...)
		result.CloneName = plan.Clone.Name
		if req.SameNamespace {
			services, serviceErr := matchingServices(ctx, c, req.Namespace, plan.Clone.Labels)
			if serviceErr != nil {
				cleanup(ctx, c, plan, &result)
				return result, fmt.Errorf("cannot prove same-namespace shadow is excluded from Services: %w", serviceErr)
			}
			if len(services) > 0 {
				result.Status = VerificationBlocked
				result.FailureSummary = "same-namespace mode would add the shadow Pod to Service endpoints: " + strings.Join(services, ", ")
				result.Warnings = appendUnique(result.Warnings, result.FailureSummary)
				cleanup(ctx, c, plan, &result)
				return result, nil
			}
			owners, ownerErr := matchingPodControllers(ctx, c, req.Namespace, plan.Clone.Labels)
			if ownerErr != nil {
				cleanup(ctx, c, plan, &result)
				return result, fmt.Errorf("cannot prove same-namespace shadow will not be adopted by a workload controller: %w", ownerErr)
			}
			if len(owners) > 0 {
				result.Status = VerificationBlocked
				result.FailureSummary = "same-namespace mode would match existing workload controller selectors: " + strings.Join(owners, ", ")
				result.Warnings = appendUnique(result.Warnings, result.FailureSummary)
				cleanup(ctx, c, plan, &result)
				return result, nil
			}
			dryRunPod, dryRunErr := c.Clientset.CoreV1().Pods(req.Namespace).Create(ctx, plan.Clone, metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}})
			if dryRunErr != nil {
				cleanup(ctx, c, plan, &result)
				return result, fmt.Errorf("same-namespace shadow admission dry-run: %w", dryRunErr)
			}
			services, serviceErr = matchingServices(ctx, c, req.Namespace, dryRunPod.Labels)
			if serviceErr != nil || len(services) > 0 {
				cleanup(ctx, c, plan, &result)
				if serviceErr != nil {
					return result, fmt.Errorf("cannot check Service selectors after admission: %w", serviceErr)
				}
				return result, fmt.Errorf("admission would expose the shadow Pod to Service endpoints: %s", strings.Join(services, ", "))
			}
			owners, ownerErr = matchingPodControllers(ctx, c, req.Namespace, dryRunPod.Labels)
			if ownerErr != nil || len(owners) > 0 {
				cleanup(ctx, c, plan, &result)
				if ownerErr != nil {
					return result, fmt.Errorf("cannot check controller selectors after admission: %w", ownerErr)
				}
				return result, fmt.Errorf("admission would make the shadow Pod match controller selectors: %s", strings.Join(owners, ", "))
			}
			result.Isolation = &IsolationReport{Status: string(VerificationVerified), Summary: "same-namespace mode selected; existing namespace and cluster policies apply to the clone, but independent deny-policy enforcement was not tested", Checks: []string{"source labels preserved for standard NetworkPolicy selection", "matching Service selectors were checked before Pod creation"}}
		} else {
			result.NetworkPolicyName = plan.Policy.Name
			proofCtx := ctx
			proofCancel := func() {}
			if req.ContinueWithoutNetworkPolicy {
				// The explicit continue option should remain usable when policy
				// enforcement cannot be demonstrated promptly. Keep the control
				// attempt bounded, then report the limitation and continue with the
				// operator-approved isolation caveat.
				proofCtx, proofCancel = context.WithTimeout(ctx, 45*time.Second)
			}
			isolation, isolationErr := proveNetworkPolicy(proofCtx, c, plan.Namespace, plan.Policy, session, req.ProbeImage)
			proofCancel()
			result.Isolation = &isolation
			if isolationErr != nil {
				if req.ContinueWithoutNetworkPolicy {
					result.Warnings = appendUnique(result.Warnings, "operator approved continuing without proven NetworkPolicy enforcement; candidate may have unrestricted network access")
					result.Isolation.Summary = isolationErr.Error()
					result.Isolation.Status = string(VerificationInconclusive)
				} else {
					result.Status = VerificationInconclusive
					if failure, ok := isolationErr.(gateFailure); ok {
						result.Status = failure.status
					}
					result.Isolation.Status = string(result.Status)
					result.Isolation.Summary = isolationErr.Error()
					result.Warnings = appendUnique(result.Warnings, isolationErr.Error())
					cleanup(ctx, c, plan, &result)
					if len(result.cleanupFailures()) > 0 {
						result.Status = VerificationBlocked
						return result, fmt.Errorf("shadow cleanup failed: %s", result.cleanupFailures()[0])
					}
					return result, nil
				}
			}
			if !req.ContinueWithoutNetworkPolicy {
				if err := ensureSandboxNetworkPolicy(ctx, c, plan.Policy); err != nil {
					result.Status = VerificationBlocked
					result.Isolation.Status = string(VerificationBlocked)
					result.Isolation.Summary = err.Error()
					result.Warnings = appendUnique(result.Warnings, err.Error())
					cleanup(ctx, c, plan, &result)
					if len(result.cleanupFailures()) > 0 {
						return result, fmt.Errorf("shadow cleanup failed: %s", result.cleanupFailures()[0])
					}
					return result, nil
				}
			}
		}
		configMaps := ConfigMapPreparation{}
		var configMapErr error
		if req.SameNamespace {
			configMaps.Evidence = configMapReferenceEvidence(ctx, c, req.Namespace, plan.Clone)
			for i := range configMaps.Evidence {
				configMaps.Evidence[i].SandboxStatus = configMaps.Evidence[i].SourceStatus
			}
		} else {
			configMaps, configMapErr = prepareShadowConfigMaps(ctx, c, req.Namespace, plan.Clone.Namespace, plan.Clone)
		}
		if result.Evidence != nil {
			result.Evidence.ConfigMaps = configMaps.Evidence
		}
		if configMapErr != nil || len(configMaps.Limitations) > 0 {
			result.Blockers = capabilityBlockers(configMaps.Limitations)
			result.Status = VerificationInconclusive
			summary := strings.Join(configMaps.Limitations, "; ")
			if configMapErr != nil {
				summary = "ConfigMap key dependencies could not be prepared in the isolated namespace"
			}
			if summary == "" {
				summary = "ConfigMap key dependencies could not be verified"
			}
			assessUnattemptedCandidate(&result, req, summary)
			result.Isolation = &IsolationReport{Status: string(VerificationInconclusive), Summary: summary}
			result.Warnings = appendUnique(result.Warnings, summary)
			cleanup(ctx, c, plan, &result)
			if len(result.cleanupFailures()) > 0 {
				result.Status = VerificationBlocked
				return result, fmt.Errorf("shadow cleanup failed: %s", result.cleanupFailures()[0])
			}
			return result, nil
		}
		createdPod, err := c.CreatePod(ctx, plan.Clone)
		if err != nil {
			cleanup(ctx, c, plan, &result)
			return result, fmt.Errorf("create shadow pod: %w", err)
		}
		*plan.Clone = *createdPod.DeepCopy()
		result.CloneUID = string(createdPod.UID)
		if req.SameNamespace {
			services, serviceErr := matchingServices(ctx, c, req.Namespace, createdPod.Labels)
			if serviceErr != nil || len(services) > 0 {
				cleanup(ctx, c, plan, &result)
				if serviceErr != nil {
					return result, fmt.Errorf("cannot verify Service selectors after Pod admission: %w", serviceErr)
				}
				result.Status = VerificationBlocked
				result.FailureSummary = "admitted shadow Pod matches Service selectors: " + strings.Join(services, ", ")
				result.Warnings = appendUnique(result.Warnings, result.FailureSummary)
				return result, nil
			}
			owners, ownerErr := matchingPodControllers(ctx, c, req.Namespace, createdPod.Labels)
			if ownerErr != nil || len(owners) > 0 {
				cleanup(ctx, c, plan, &result)
				if ownerErr != nil {
					return result, fmt.Errorf("cannot verify workload controller selectors after Pod admission: %w", ownerErr)
				}
				result.Status = VerificationBlocked
				result.FailureSummary = "admitted shadow Pod matches workload controller selectors: " + strings.Join(owners, ", ")
				result.Warnings = appendUnique(result.Warnings, result.FailureSummary)
				return result, nil
			}
		}
		verification := verifyCloneWithSourceProgress(ctx, c, plan.Clone.Namespace, plan.Clone.Name, req.Timeout, attempt, resourceAllowsCompletion(req.Resource), plan.Original, result.Evidence, req.Progress)
		result.WorkloadHealth = workloadHealthForAttempt(verification)
		withholdCandidateDiagnostics(&verification, configMaps.Copied, &result)
		gateOOMMemoryAssessment(req.Finding, &verification)
		stabilityPassed := verification.Ready
		candidate := plan.Clone
		if verification.Ready {
			live, readErr := c.GetTypedPod(ctx, plan.Clone.Namespace, plan.Clone.Name)
			if readErr != nil || live.UID == "" || live.UID != plan.Clone.UID || live.Labels[labelSession] != session || !podReady(live) && !resourceAllowsCompletion(req.Resource) {
				verification.Ready = false
				verification.Inconclusive = true
				verification.Message = "could not confirm the stable candidate identity and readiness"
			} else {
				// Check the admitted, running Pod rather than the pre-admission
				// template. Admission webhooks may have changed its spec.
				reapplied := live.DeepCopy()
				if err := applyPatchToPod(reapplied, req.Patch); err != nil || !sameJSON(live.Spec, reapplied.Spec) {
					verification.Ready = false
					verification.Inconclusive = true
					verification.Message = "admitted candidate does not retain the reviewed patch"
				} else {
					candidate = live
				}
			}
		}
		module := assessRepairEvidence(ctx, c, req, candidate, verification)
		applyEvidenceModuleGate(&verification, module)
		verification.EvidenceModule = &module
		if req.Progress != nil {
			finalPhase := ProgressFailed
			if verification.Inconclusive {
				finalPhase = ProgressInconclusive
			} else if verification.Ready {
				finalPhase = ProgressVerified
			}
			window := soakWindow(resourceAllowsCompletion(req.Resource))
			event := progressEventForAttempt(attempt, finalPhase, 0, window, window, verification, verification.Evidence, &module)
			event.StabilityPassed = stabilityPassed
			req.Progress(event)
		}
		result.Evidence = verification.Evidence
		result.Attempts = append(result.Attempts, verification)
		result.EvidenceModule = &module
		result.Parity = parityScore(plan.Original, plan.UnpatchedClone)
		parity := assessOperationalParity(verification.Evidence, module, findingHasUnverifiedDependency(req.Finding), false)
		result.OperationalParity = parity.Score
		result.ParityAssessment = &parity
		result.Verified = verification.Ready
		result.Status = statusForAttempt(verification)
		if result.Verified && req.Plan.PolicyProof != nil {
			pod, err := c.GetPod(ctx, plan.Clone.Namespace, plan.Clone.Name)
			if err == nil {
				if req.Plan.Strategy == "restore-command" {
					result.PolicyReceipt, err = repairpolicy.VerifyStartup(ctx, c, req.Plan.PolicyProof, &pod, req.Patch)
				} else if req.Plan.Strategy == "restore-placement" {
					result.PolicyReceipt, err = repairpolicy.VerifyPlacement(ctx, c, req.Plan.PolicyProof, &pod, req.Patch)
				} else if req.Plan.Strategy == "security-strengthen" {
					result.PolicyReceipt, err = repairpolicy.VerifySecurity(ctx, c, req.Plan.PolicyProof, &pod, req.Patch)
				} else {
					result.PolicyReceipt, err = repairpolicy.VerifyCommon(ctx, c, req.Plan.PolicyProof, &pod, req.Patch)
				}
			}
			if err != nil {
				result.Verified = false
				result.Status = VerificationFailed
				result.Warnings = appendUnique(result.Warnings, "policy verification failed: "+err.Error())
				break
			}
			summary := result.PolicyReceipt.Summary()
			result.PolicySummary = &summary
		}
		if result.Verified {
			result.Caveats = appendUnique(result.Caveats, partialPassCaveats(plan.Original, plan.NamespaceMetadata)...)
			break
		}
		if req.AI != nil || attempt <= req.Retries {
			// Every failed observation gets the same bounded AI diagnosis path,
			// including inconclusive startup and infrastructure outcomes. The
			// candidate can change only when AI returns a concrete patch accepted
			// by the dynamic repair validator. Missing evidence therefore stops
			// safely without converting an inconclusive result into a pass.
			revised, ok, revisionSummary, reviseErr := revisePatchWithDiagnosis(ctx, req.AI, req.Patch, req.Plan.Strategy, verification, req.Redact)
			result.Attempts[len(result.Attempts)-1].Revised = ok
			result.Attempts[len(result.Attempts)-1].RevisionSummary = revisionSummary
			if ok {
				result.VerifiedPatch = revised
				if revised != reviewedPatch {
					result.CandidatePatchChanged = true
				}
				if attempt > req.Retries {
					result.Warnings = appendUnique(result.Warnings, "AI proposed another candidate at the configured attempt limit; this candidate was not shadow-tested.")
					break
				}
				req.Patch = revised
			} else {
				if reviseErr != nil {
					result.Warnings = appendUnique(result.Warnings, reviseErr.Error())
				}
				result.Warnings = appendUnique(result.Warnings, "no deterministic safe candidate revision was available")
				break
			}
			cleanup(ctx, c, plan, &result)
		} else if result.Status == VerificationInconclusive {
			break
		}
	}
	if result.Verified && req.Patch != reviewedPatch {
		result.CandidatePatchChanged = true
		result.RevisedCandidatePassed = true
		result.Verified = false
		result.Status = VerificationInconclusive
		result.FailureSummary = "AI-revised candidate passed shadow verification, but the patch differs from the reviewed preview and needs a fresh preview before apply."
		result.Warnings = appendUnique(result.Warnings, result.FailureSummary)
	}
	retain := req.Keep && (!req.KeepOnVerified || result.Verified)
	if !retain && lastPlan.Clone != nil {
		cleanup(ctx, c, lastPlan, &result)
	}
	if !result.Verified && !result.RevisedCandidatePassed {
		diagnosis := DiagnoseFailureForPatch(result, req.Finding, req.Plan, result.VerifiedPatch)
		result.FailureClass = diagnosis.Class
		result.FailureSummary = diagnosis.Summary
	}
	if !retain && len(result.cleanupFailures()) > 0 {
		result.Verified = false
		result.Status = VerificationBlocked
		return result, fmt.Errorf("shadow cleanup failed: %s", result.cleanupFailures()[0])
	}
	return result, nil
}

func workloadHealthForAttempt(attempt Attempt) *WorkloadHealth {
	status := "unhealthy"
	if attempt.Inconclusive {
		status = "inconclusive"
	} else if attempt.Ready && attempt.Restarts == 0 {
		status = "healthy"
	}
	return &WorkloadHealth{Status: status, Phase: attempt.Phase, Ready: attempt.Ready, Restarts: attempt.Restarts, Summary: attempt.Message}
}

func verifyDependencyNamespacePolicyParity(ctx context.Context, c *kube.TypedClient, namespace string) error {
	if c == nil || c.Clientset == nil || c.Discovery == nil {
		return fmt.Errorf("same-namespace dependency verification requires complete NetworkPolicy API discovery")
	}
	_, resources, err := c.Discovery.ServerGroupsAndResources()
	if err != nil {
		return fmt.Errorf("cannot inventory cluster network policies before dependency verification: %w", err)
	}
	active, err := activeUnsupportedNetworkPolicies(ctx, c, resources, namespace)
	if err != nil {
		return fmt.Errorf("cannot prove dependency shadow network policy parity: %w", err)
	}
	if len(active) > 0 {
		return fmt.Errorf("dependency shadow is blocked by active nonstandard or cluster-wide NetworkPolicies: %s", strings.Join(active, ", "))
	}
	policies, err := c.Clientset.NetworkingV1().NetworkPolicies(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("cannot inspect source namespace NetworkPolicies: %w", err)
	}
	if len(policies.Items) > 0 {
		return fmt.Errorf("dependency shadow is blocked because namespace %s has NetworkPolicies; Fixora cannot prove equivalent selector coverage for the unique shadow labels", namespace)
	}
	return nil
}

func assessUnattemptedCandidate(result *Result, req Request, reason string) {
	if result == nil {
		return
	}
	module := assessFindingEvidenceModule(req.Finding, result.Evidence, Attempt{})
	if module.Module != "" {
		module.Status = EvidenceModuleInconclusive
		module.Summary = "candidate was not created: " + reason
	}
	result.EvidenceModule = &module
	parity := assessOperationalParity(result.Evidence, module, findingHasUnverifiedDependency(req.Finding), false)
	result.OperationalParity = parity.Score
	result.ParityAssessment = &parity
}

func matchingServices(ctx context.Context, c *kube.TypedClient, namespace string, podLabels map[string]string) ([]string, error) {
	if c == nil || c.Clientset == nil || namespace == "" {
		return nil, fmt.Errorf("Kubernetes client and namespace are required")
	}
	services, err := c.Clientset.CoreV1().Services(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	var matches []string
	for _, service := range services.Items {
		selector := service.Spec.Selector
		if selector == nil {
			continue
		}
		matchesAll := true
		for key, value := range selector {
			if podLabels[key] != value {
				matchesAll = false
				break
			}
		}
		if matchesAll {
			matches = append(matches, service.Name)
		}
	}
	sort.Strings(matches)
	return matches, nil
}

func matchingPodControllers(ctx context.Context, c *kube.TypedClient, namespace string, podLabels map[string]string) ([]string, error) {
	if c == nil || c.Clientset == nil || namespace == "" {
		return nil, fmt.Errorf("Kubernetes client and namespace are required")
	}
	var matches []string
	replicaSets, err := c.Clientset.AppsV1().ReplicaSets(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	for _, item := range replicaSets.Items {
		selector, err := metav1.LabelSelectorAsSelector(item.Spec.Selector)
		if err != nil {
			return nil, fmt.Errorf("invalid ReplicaSet/%s selector: %w", item.Name, err)
		}
		if selector.Matches(labels.Set(podLabels)) {
			matches = append(matches, "ReplicaSet/"+item.Name)
		}
	}
	statefulSets, err := c.Clientset.AppsV1().StatefulSets(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	for _, item := range statefulSets.Items {
		selector, err := metav1.LabelSelectorAsSelector(item.Spec.Selector)
		if err != nil {
			return nil, fmt.Errorf("invalid StatefulSet/%s selector: %w", item.Name, err)
		}
		if selector.Matches(labels.Set(podLabels)) {
			matches = append(matches, "StatefulSet/"+item.Name)
		}
	}
	daemonSets, err := c.Clientset.AppsV1().DaemonSets(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	for _, item := range daemonSets.Items {
		selector, err := metav1.LabelSelectorAsSelector(item.Spec.Selector)
		if err != nil {
			return nil, fmt.Errorf("invalid DaemonSet/%s selector: %w", item.Name, err)
		}
		if selector.Matches(labels.Set(podLabels)) {
			matches = append(matches, "DaemonSet/"+item.Name)
		}
	}
	jobs, err := c.Clientset.BatchV1().Jobs(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	for _, item := range jobs.Items {
		selector, err := metav1.LabelSelectorAsSelector(item.Spec.Selector)
		if err != nil {
			return nil, fmt.Errorf("invalid Job/%s selector: %w", item.Name, err)
		}
		if selector.Matches(labels.Set(podLabels)) {
			matches = append(matches, "Job/"+item.Name)
		}
	}
	replicationControllers, err := c.Clientset.CoreV1().ReplicationControllers(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	for _, item := range replicationControllers.Items {
		selector := labels.Set(item.Spec.Selector).AsSelector()
		if selector.Matches(labels.Set(podLabels)) {
			matches = append(matches, "ReplicationController/"+item.Name)
		}
	}
	pdbs, err := c.Clientset.PolicyV1().PodDisruptionBudgets(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	for _, item := range pdbs.Items {
		selector, err := metav1.LabelSelectorAsSelector(item.Spec.Selector)
		if err != nil {
			return nil, fmt.Errorf("invalid PodDisruptionBudget/%s selector: %w", item.Name, err)
		}
		if selector.Matches(labels.Set(podLabels)) {
			matches = append(matches, "PodDisruptionBudget/"+item.Name)
		}
	}
	hpas, err := c.Clientset.AutoscalingV2().HorizontalPodAutoscalers(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		if !apierrors.IsNotFound(err) && !apierrors.IsMethodNotSupported(err) {
			return nil, err
		}
		legacy, legacyErr := c.Clientset.AutoscalingV1().HorizontalPodAutoscalers(namespace).List(ctx, metav1.ListOptions{})
		if legacyErr != nil {
			return nil, fmt.Errorf("cannot inspect HPA selectors through autoscaling/v2 or v1: %w", legacyErr)
		}
		for _, hpa := range legacy.Items {
			selector, found, selectorErr := scaleTargetSelector(ctx, c, namespace, hpa.Spec.ScaleTargetRef.Kind, hpa.Spec.ScaleTargetRef.Name)
			if selectorErr != nil {
				return nil, fmt.Errorf("cannot inspect HPA/%s scale-target selector: %w", hpa.Name, selectorErr)
			}
			if !found {
				return nil, fmt.Errorf("HPA/%s targets an unsupported scalable resource; cannot rule out metric impact", hpa.Name)
			}
			if selector != nil && selector.Matches(labels.Set(podLabels)) {
				matches = append(matches, "HorizontalPodAutoscaler/"+hpa.Name)
			}
		}
	} else {
		for _, hpa := range hpas.Items {
			selector, found, selectorErr := scaleTargetSelector(ctx, c, namespace, hpa.Spec.ScaleTargetRef.Kind, hpa.Spec.ScaleTargetRef.Name)
			if selectorErr != nil {
				return nil, fmt.Errorf("cannot inspect HPA/%s scale-target selector: %w", hpa.Name, selectorErr)
			}
			if !found {
				return nil, fmt.Errorf("HPA/%s targets an unsupported scalable resource; cannot rule out metric impact", hpa.Name)
			}
			if selector != nil && selector.Matches(labels.Set(podLabels)) {
				matches = append(matches, "HorizontalPodAutoscaler/"+hpa.Name)
			}
		}
	}
	sort.Strings(matches)
	return matches, nil
}

func scaleTargetSelector(ctx context.Context, c *kube.TypedClient, namespace, kind, name string) (labels.Selector, bool, error) {
	if name == "" {
		return nil, false, fmt.Errorf("scale target name is empty")
	}
	switch strings.ToLower(kind) {
	case "deployment":
		item, err := c.Clientset.AppsV1().Deployments(namespace).Get(ctx, name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return nil, true, nil
		}
		if err != nil {
			return nil, false, err
		}
		selector, err := metav1.LabelSelectorAsSelector(item.Spec.Selector)
		return selector, true, err
	case "statefulset":
		item, err := c.Clientset.AppsV1().StatefulSets(namespace).Get(ctx, name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return nil, true, nil
		}
		if err != nil {
			return nil, false, err
		}
		selector, err := metav1.LabelSelectorAsSelector(item.Spec.Selector)
		return selector, true, err
	case "replicaset":
		item, err := c.Clientset.AppsV1().ReplicaSets(namespace).Get(ctx, name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return nil, true, nil
		}
		if err != nil {
			return nil, false, err
		}
		selector, err := metav1.LabelSelectorAsSelector(item.Spec.Selector)
		return selector, true, err
	case "daemonset":
		item, err := c.Clientset.AppsV1().DaemonSets(namespace).Get(ctx, name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return nil, true, nil
		}
		if err != nil {
			return nil, false, err
		}
		selector, err := metav1.LabelSelectorAsSelector(item.Spec.Selector)
		return selector, true, err
	case "replicationcontroller":
		item, err := c.Clientset.CoreV1().ReplicationControllers(namespace).Get(ctx, name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return nil, true, nil
		}
		if err != nil {
			return nil, false, err
		}
		return labels.Set(item.Spec.Selector).AsSelector(), true, nil
	default:
		return nil, false, nil
	}
}

func withholdCandidateDiagnostics(attempt *Attempt, configMapsCopied bool, result *Result) {
	if attempt == nil || !configMapsCopied {
		return
	}
	attempt.Logs = nil
	attempt.Events = nil
	if attempt.Evidence != nil {
		attempt.Evidence.ProbeFailureEvents = nil
	}
	if result != nil {
		result.Warnings = appendUnique(result.Warnings, "candidate diagnostics were withheld because referenced ConfigMap values are present in the isolated environment")
	}
}

// gateOOMMemoryAssessment applies the OOM-specific memory evidence gate after
// the ordinary readiness soak. Other finding types retain their existing verdict.
func gateOOMMemoryAssessment(finding analyzer.Finding, attempt *Attempt) *MemoryAssessment {
	if attempt == nil || !strings.Contains(strings.ToLower(finding.Status), "oomkilled") {
		return nil
	}
	failingContainer := ""
	count := 0
	for _, evidence := range finding.Evidence {
		if evidence.Label == "Failing container" {
			count++
			failingContainer = strings.TrimSpace(evidence.Value)
		}
	}
	if count != 1 {
		failingContainer = ""
	}
	assessment := assessOOMMemory(attempt.Evidence, failingContainer)
	if attempt.Evidence != nil {
		attempt.Evidence.MemoryAssessment = &assessment
	}
	switch assessment.Status {
	case "passed":
		return &assessment
	case "failed":
		attempt.Ready = false
		attempt.Inconclusive = false
		attempt.Message = "OOM memory evidence failed: " + assessment.Summary
	case "inconclusive":
		attempt.Ready = false
		attempt.Inconclusive = true
		attempt.Message = "OOM memory evidence inconclusive: " + assessment.Summary
	}
	return &assessment
}

func resourceAllowsCompletion(resource string) bool {
	kind, _ := splitResource(resource)
	switch strings.ToLower(kind) {
	case "job", "jobs", "cronjob", "cronjobs", "cj":
		return true
	default:
		return false
	}
}

func cleanup(ctx context.Context, c *kube.TypedClient, plan clonePlan, result *Result) {
	cleanupCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if plan.Namespace != nil {
		ns, err := c.GetNamespace(cleanupCtx, plan.Namespace.Name)
		if apierrors.IsNotFound(err) {
			result.Cleanup = appendUnique(result.Cleanup, "deleted namespace/"+plan.Namespace.Name)
			return
		}
		if err != nil {
			cleanupWarning(result, fmt.Sprintf("cleanup failed for namespace/%s: %v", plan.Namespace.Name, err))
			return
		}
		if !isShadowObject(ns.Labels) || ns.UID == "" || ns.UID != plan.Namespace.UID {
			cleanupWarning(result, fmt.Sprintf("cleanup failed to confirm ownership for namespace/%s: label or UID did not match", plan.Namespace.Name))
			return
		}
		if err := c.DeleteNamespaceUID(cleanupCtx, ns.Name, types.UID(ns.UID)); err != nil && !apierrors.IsNotFound(err) {
			cleanupWarning(result, fmt.Sprintf("cleanup failed for namespace/%s: %v", ns.Name, err))
			return
		}
		for {
			_, err := c.GetNamespace(cleanupCtx, ns.Name)
			if apierrors.IsNotFound(err) {
				result.Cleanup = appendUnique(result.Cleanup, "deleted namespace/"+ns.Name)
				return
			}
			if err != nil {
				cleanupWarning(result, fmt.Sprintf("cleanup failed for namespace/%s while waiting: %v", ns.Name, err))
				return
			}
			select {
			case <-cleanupCtx.Done():
				cleanupWarning(result, fmt.Sprintf("cleanup failed for namespace/%s: deletion did not complete", ns.Name))
				return
			case <-time.After(250 * time.Millisecond):
			}
		}
	}
	if plan.Clone != nil {
		if plan.Clone.UID == "" && !isShadowObject(plan.Clone.Labels) {
			result.Warnings = appendUnique(result.Warnings, fmt.Sprintf("cleanup skipped for pod/%s in namespace %s: missing fixora shadow labels", plan.Clone.Name, plan.Clone.Namespace))
		} else if err := deleteOwnedPod(cleanupCtx, c, plan.Clone); err == nil {
			result.Cleanup = appendUnique(result.Cleanup, "deleted pod/"+plan.Clone.Name)
		} else {
			msg := fmt.Sprintf("cleanup failed for pod/%s in namespace %s: %v", plan.Clone.Name, plan.Clone.Namespace, err)
			result.Warnings = appendUnique(result.Warnings, msg)
			fmt.Fprintf(os.Stderr, "ERROR: %s\n", msg)
		}
	}
	if plan.Policy != nil {
		if !isShadowObject(plan.Policy.Labels) {
			result.Warnings = appendUnique(result.Warnings, fmt.Sprintf("cleanup skipped for networkpolicy/%s in namespace %s: missing fixora shadow labels", plan.Policy.Name, plan.Policy.Namespace))
		} else if err := c.DeleteNetworkPolicy(cleanupCtx, plan.Policy.Namespace, plan.Policy.Name); err == nil {
			result.Cleanup = appendUnique(result.Cleanup, "deleted networkpolicy/"+plan.Policy.Name)
		} else {
			msg := fmt.Sprintf("cleanup failed for networkpolicy/%s in namespace %s: %v", plan.Policy.Name, plan.Policy.Namespace, err)
			result.Warnings = appendUnique(result.Warnings, msg)
			fmt.Fprintf(os.Stderr, "ERROR: %s\n", msg)
		}
	}
}

func cleanupWarning(result *Result, message string) {
	result.Warnings = appendUnique(result.Warnings, message)
	fmt.Fprintf(os.Stderr, "ERROR: %s\n", message)
}

func shadowNamespaceName(session string) string {
	compact := strings.ReplaceAll(session, "-", "")
	if len(compact) > 16 {
		compact = compact[:16]
	}
	return "fixora-shadow-" + compact
}

func (r Result) cleanupFailures() []string {
	var failures []string
	for _, warning := range r.Warnings {
		if strings.HasPrefix(warning, "cleanup failed") || strings.HasPrefix(warning, "cleanup skipped") {
			failures = append(failures, warning)
		}
	}
	return failures
}

func isShadowObject(labels map[string]string) bool {
	return labels[labelSandbox] == "true" && strings.TrimSpace(labels[labelSession]) != ""
}

func appendUnique(values []string, next ...string) []string {
	for _, value := range next {
		seen := false
		for _, existing := range values {
			if existing == value {
				seen = true
				break
			}
		}
		if !seen {
			values = append(values, value)
		}
	}
	return values
}
