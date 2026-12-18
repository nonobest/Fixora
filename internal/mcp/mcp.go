package mcp

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/fixora/kubectl-fixora/internal/ai"
	"github.com/fixora/kubectl-fixora/internal/analyzer"
	"github.com/fixora/kubectl-fixora/internal/config"
	"github.com/fixora/kubectl-fixora/internal/fix"
	"github.com/fixora/kubectl-fixora/internal/infer"
	"github.com/fixora/kubectl-fixora/internal/kube"
	"github.com/fixora/kubectl-fixora/internal/ops"
	"github.com/fixora/kubectl-fixora/internal/repairpolicy"
	"github.com/fixora/kubectl-fixora/internal/shadow"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// Server exposes only scoped, redacted diagnostics over local MCP stdio.
type Server struct {
	Kubectl         kube.Kubectl
	AnalyzerOpt     analyzer.Options
	Reader          kube.Reader // optional test/alternate reader; defaults to Kubectl
	EnableShadow    bool
	EnableSandbox   bool
	EnableApply     bool
	PullRequestRepo string
	SourceRepo      string
	RepairAI        ai.Provider
	sandboxes       *sandboxRegistry
	prPreviews      *mcpPRPreviewRegistry
	verifiedPatches *verificationRegistry
	plannedRepairs  *repairPlanRegistry
	helmPlans       *helmPlanRegistry
	analyzeResource func(context.Context, string) (analyzer.Finding, error)                         // optional test seam
	newTypedClient  func() (*kube.TypedClient, error)                                               // optional test seam
	runShadow       func(context.Context, *kube.TypedClient, shadow.Request) (shadow.Result, error) // optional test seam
}

func (s Server) reader() kube.Reader {
	if s.Reader != nil {
		return s.Reader
	}
	return s.Kubectl
}

func (s Server) ServeStdio(ctx context.Context, in io.Reader, out io.Writer) (serveErr error) {
	if s.PullRequestRepo != "" && s.prPreviews == nil {
		s.prPreviews = newMCPPRPreviewRegistry()
	}
	if s.verifiedPatches == nil {
		s.verifiedPatches = newVerificationRegistry()
	}
	if s.plannedRepairs == nil {
		s.plannedRepairs = newRepairPlanRegistry()
	}
	if s.helmPlans == nil {
		s.helmPlans = newHelmPlanRegistry()
	}
	if s.EnableSandbox && s.sandboxes == nil {
		s.sandboxes = newSandboxRegistry(s.typedClientForSandbox)
	}
	if s.EnableSandbox {
		defer func() {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			if err := s.sandboxes.closeAll(cleanupCtx); err != nil && serveErr == nil {
				serveErr = err
			}
		}()
	}
	serveErr = s.newSDKServer().Run(ctx, &sdk.IOTransport{Reader: io.NopCloser(in), Writer: nopWriteCloser{out}, MaxLineLength: 10 * 1024 * 1024})
	if errors.Is(serveErr, context.Canceled) && ctx.Err() != nil {
		return nil
	}
	return serveErr
}

func (s Server) typedClientForSandbox() (*kube.TypedClient, error) {
	if s.newTypedClient != nil {
		return s.newTypedClient()
	}
	return kube.NewRequiredTypedClient(s.Kubectl.Context, "MCP sandbox cleanup")
}

func (s Server) callTool(ctx context.Context, name string, args map[string]any) (any, error) {
	reader := s.reader()
	a := analyzer.New(reader, s.AnalyzerOpt)
	switch name {
	case "analyze":
		resource := stringArg(args, "resource")
		if resource == "" {
			return nil, fmt.Errorf("resource is required")
		}
		sa, err := s.analyzerForArgs(args, reader)
		if err != nil {
			return nil, err
		}
		return sa.AnalyzeResource(ctx, resource)
	case "investigate":
		resource := stringArg(args, "resource")
		if err := allowResourceRef(resource); err != nil {
			return nil, err
		}
		sa, err := s.repairAnalyzerForArgs(args, reader)
		if err != nil {
			return nil, err
		}
		finding, err := sa.AnalyzeResource(ctx, resource)
		if err != nil {
			return nil, err
		}
		plan := withMCPAIRepair(ctx, reader, finding, fix.BuildPlan(finding))
		if plan.Diagnosis != nil {
			finding = *plan.Diagnosis
		}
		changes, changeErr := ops.DetectChanges(ctx, s.Kubectl, finding.Namespace, resource)
		dependency := dependencySummary(ctx, reader, s.Kubectl, finding.Namespace, resource)
		result := map[string]any{"finding": finding, "plan": plan, "runbook": ops.BuildRunbook(finding, plan), "changes": changes, "changeError": errorString(changeErr), "dependencyContext": dependency}
		if finding.GitOps.HelmChart != "" && finding.GitOps.HelmRelease != "" {
			result["helmReference"] = "Use compare-public-helm to compare this workload with its published chart. Public chart defaults may differ from release values."
		}
		return result, nil
	case "compare-public-helm":
		return s.ComparePublicHelm(ctx, PublicHelmInput{Resource: stringArg(args, "resource"), Namespace: stringArg(args, "namespace"), Chart: stringArg(args, "chart"), Version: stringArg(args, "version"), Release: stringArg(args, "release"), Repository: stringArg(args, "repository"), DefaultsOnly: boolArg(args, "defaultsOnly"), SkipAI: boolArg(args, "skipAI")})
	case "dependency-context":
		resource := stringArg(args, "resource")
		if err := allowResourceRef(resource); err != nil {
			return nil, err
		}
		ns, err := s.resourceNamespace(args)
		if err != nil {
			return nil, err
		}
		if ns == "" && !clusterScopedResource(resource) {
			return nil, fmt.Errorf("namespace is required for this resource")
		}
		return dependencySummary(ctx, reader, s.Kubectl, ns, resource), nil
	case "change-context":
		resource := stringArg(args, "resource")
		if err := allowResourceRef(resource); err != nil {
			return nil, err
		}
		ns, err := s.resourceNamespace(args)
		if err != nil {
			return nil, err
		}
		if ns == "" && !clusterScopedResource(resource) {
			return nil, fmt.Errorf("namespace is required for this resource")
		}
		return ops.DetectChanges(ctx, s.Kubectl, ns, resource)
	case "mcp-doctor":
		status, err := s.Kubectl.Status(ctx)
		if err != nil {
			return nil, err
		}
		doctor, err := s.Kubectl.DoctorReport(ctx, s.AnalyzerOpt.Namespace, s.AnalyzerOpt.AllNS)
		if err != nil {
			return nil, err
		}
		return map[string]any{"status": status, "scope": map[string]any{"namespace": s.AnalyzerOpt.Namespace, "allNamespaces": s.AnalyzerOpt.AllNS}, "doctor": doctor, "capabilities": map[string]bool{"apply": s.EnableApply, "shadow": s.EnableShadow, "sandbox": s.EnableSandbox, "pullRequest": s.PullRequestRepo != "", "helmSource": s.SourceRepo != "", "publicHelmCompare": true}}, nil
	case "incidents":
		return a.ScanReport(ctx).Envelope(), nil
	case "health":
		return ops.BuildHealth(ctx, s.Kubectl, a.ScanReport(ctx), s.AnalyzerOpt.Namespace), nil
	case "runbook":
		resource := stringArg(args, "resource")
		if err := allowResourceRef(resource); err != nil {
			return nil, err
		}
		sa, err := s.analyzerForArgs(args, reader)
		if err != nil {
			return nil, err
		}
		finding, err := sa.AnalyzeResource(ctx, resource)
		if err != nil {
			return nil, err
		}
		return ops.BuildRunbook(finding, fix.BuildPlan(finding)), nil
	case "plan-fix", "preview-fix", "validate-fix":
		probePath := stringArg(args, "probePath")
		probePort := stringArg(args, "probePort")
		if probePath != "" && !fix.ValidProbePath(probePath) {
			return nil, fmt.Errorf("probePath must be an absolute HTTP path of at most 2048 characters with no control characters")
		}
		if probePort != "" && !fix.ValidProbePort(probePort) {
			return nil, fmt.Errorf("probePort must be a numeric port from 1 to 65535")
		}
		if probePath != "" && probePort != "" {
			return nil, fmt.Errorf("probePath and probePort cannot be combined in one probe repair")
		}
		if probePath != "" && stringArg(args, "strategy") != "" && stringArg(args, "strategy") != "probe" {
			return nil, fmt.Errorf("probePath cannot be combined with a non-probe strategy")
		}
		resource := stringArg(args, "resource")
		if err := allowResourceRef(resource); err != nil {
			return nil, err
		}
		sa, err := s.repairAnalyzerForArgs(args, reader)
		if err != nil {
			return nil, err
		}
		var finding analyzer.Finding
		if s.analyzeResource != nil {
			finding, err = s.analyzeResource(ctx, resource)
		} else {
			finding, err = sa.AnalyzeResource(ctx, resource)
		}
		if err != nil {
			return nil, err
		}
		if probePath != "" && !strings.Contains(finding.Status, "ProbeFailure") {
			return nil, fmt.Errorf("probePath is only supported for a ProbeFailure finding")
		}
		if probePort != "" {
			if err := validateProbePortFinding(finding, probePort, stringArg(args, "container"), stringArg(args, "strategy")); err != nil {
				return nil, err
			}
		}
		container := stringArg(args, "container")
		if container == "" && (probePath != "" || probePort != "") {
			container = infer.ContainerName(finding)
		}
		if (probePath != "" || probePort != "") && !validContainerName(container) {
			return nil, fmt.Errorf("a valid container name is required for a concrete probe preview; pass container or provide analyzer evidence that identifies it")
		}
		candidatePatch := stringArg(args, "candidatePatch")
		var plan fix.Plan
		if candidatePatch != "" {
			if name != "preview-fix" {
				return nil, fmt.Errorf("candidatePatch is accepted only by preview-fix")
			}
			plan, err = s.previewRevisedCandidate(ctx, reader, finding, resource, candidatePatch, stringArg(args, "expectedTargetUID"), stringArg(args, "expectedResourceVersion"), stringArg(args, "sourcePreviewSHA256"), connectionCheckFromArgs(args))
			if err != nil {
				return nil, err
			}
		} else {
			plan = buildMCPPlan(ctx, reader, finding, fix.ConcreteOptions{
				Container: container, CacheDirectory: stringArg(args, "cacheDirectory"), CacheGroup: int64(intArg(args, "cacheGroup")), ConfirmTransientCache: boolArg(args, "confirmTransientCache"), ConfirmCacheWritable: boolArg(args, "confirmCacheWritable"), Image: stringArg(args, "image"), MemoryRequest: stringArg(args, "memoryRequest"), MemoryLimit: stringArg(args, "memoryLimit"), CPURequest: stringArg(args, "cpuRequest"), EnvName: stringArg(args, "envName"), ConfigMap: stringArg(args, "configMap"), ConfigKey: stringArg(args, "configKey"), ConnectionHost: stringArg(args, "connectionHost"), ConnectionPort: stringArg(args, "connectionPort"), ConnectionCheck: connectionCheckFromArgs(args), ProbePath: probePath, ProbePort: probePort, StartupBaselineYAML: stringArg(args, "startupBaselineYAML"), Strategy: stringArg(args, "strategy"), ForceRisky: boolArg(args, "forceRisky"),
			})
			plan = withMCPAIRepair(ctx, reader, finding, plan)
		}
		if sourceManagedFinding(finding) {
			plan = sourceReviewPlan(plan)
		}
		if name == "preview-fix" || name == "validate-fix" {
			plan = requireConcretePreview(plan)
		}
		if name == "preview-fix" {
			obj, getErr := reader.GetResource(ctx, finding.Namespace, resource)
			if getErr != nil {
				return nil, getErr
			}
			meta, _ := obj["metadata"].(map[string]any)
			patch := plan.PatchYAML()
			if patch != "" && !strings.HasPrefix(strings.TrimSpace(patch), "#") && !safeRepairManifest(patch) {
				return nil, fmt.Errorf("preview patch may contain sensitive values; review the source without exposing those values")
			}
			digest := reviewedRepairDigest(patch, plan.ConnectionCheck)
			uid, _ := meta["uid"].(string)
			rv, _ := meta["resourceVersion"].(string)
			actualDiff, diffErr := s.readOnlyDiff(ctx, patch, uid, rv)
			if patch != "" && !strings.Contains(patch, "TODO_") && !strings.HasPrefix(strings.TrimSpace(patch), "#") && s.plannedRepairs != nil {
				s.plannedRepairs.add(repairPlanRecord{Resource: resource, Namespace: finding.Namespace, UID: fmt.Sprint(meta["uid"]), ResourceVersion: fmt.Sprint(meta["resourceVersion"]), PatchSHA256: hex.EncodeToString(digest[:]), Finding: finding, Plan: plan})
			}
			mode := "isolated"
			if requiresSameNamespace(plan) {
				mode = "same-namespace"
			}
			return map[string]any{"plan": plan, "diff": actualDiff, "diffError": errorString(diffErr), "review": plan.DiffView(), "patch": patch, "targetUID": meta["uid"], "resourceVersion": meta["resourceVersion"], "patchSHA256": hex.EncodeToString(digest[:]), "recommendedShadowMode": mode, "nextSteps": []string{"Review the patch and server-side diff.", "Optionally export the reviewed YAML.", "Approve shadow-verify, then apply-fix with the successful verification ID."}}, nil
		}
		if name == "validate-fix" {
			return map[string]any{"applyEligible": plan.ApplyEligible, "blockedReasons": plan.BlockedReasons, "verification": plan.Verification}, nil
		}
		return plan, nil
	case "list-namespaces":
		return s.callTool(ctx, "list-resources", map[string]any{
			"type":   "namespaces",
			"limit":  args["limit"],
			"offset": args["offset"],
		})
	case "list-resources":
		resource := firstNonEmpty(stringArg(args, "type"), "pods")
		if err := allowResourceType(resource); err != nil {
			return nil, err
		}
		if isNamespaceResource(resource) {
			if !s.AnalyzerOpt.AllNS || s.AnalyzerOpt.Namespace != "" {
				return nil, fmt.Errorf("listing namespaces requires an all-namespace MCP server scope; restart without -n")
			}
			if stringArg(args, "namespace") != "" {
				return nil, fmt.Errorf("namespace inventory is cluster-wide; omit the namespace argument")
			}
		}
		ns, err := s.resourceNamespace(args)
		if err != nil {
			return nil, err
		}
		all := s.AnalyzerOpt.AllNS && ns == ""
		if isNamespaceResource(resource) {
			all = true
		}
		items, err := reader.GetResourceItems(ctx, ns, all, resource)
		if err != nil {
			return nil, err
		}
		page, next, err := pageItems(items, intArg(args, "offset"), intArg(args, "limit"))
		if err != nil {
			return nil, err
		}
		return map[string]any{"items": page, "nextOffset": next}, nil
	case "get-resource":
		resource := stringArg(args, "resource")
		if err := allowReadableResourceRef(resource); err != nil {
			return nil, err
		}
		ns, err := s.resourceNamespace(args)
		if err != nil {
			return nil, err
		}
		if ns == "" {
			return nil, fmt.Errorf("namespace is required for a resource lookup")
		}
		obj, err := reader.GetResource(ctx, ns, resource)
		if err != nil {
			return nil, err
		}
		if strings.EqualFold(strings.SplitN(resource, "/", 2)[0], "configmap") {
			return configMapReadSummary(obj), nil
		}
		return obj, nil
	case "get-logs":
		pod := stringArg(args, "pod")
		if pod == "" {
			return nil, fmt.Errorf("pod is required")
		}
		namespace := firstNonEmpty(stringArg(args, "namespace"), s.AnalyzerOpt.Namespace)
		if !s.AnalyzerOpt.AllNS && namespace != s.AnalyzerOpt.Namespace {
			return nil, fmt.Errorf("namespace is outside server scope")
		}
		if namespace == "" {
			return nil, fmt.Errorf("namespace is required for Pod logs")
		}
		logs, err := reader.Logs(ctx, namespace, pod, boolArg(args, "previous"))
		if err != nil {
			return nil, err
		}
		return map[string]string{"logs": logs}, nil
	case "list-events":
		namespace, err := s.resourceNamespace(args)
		if err != nil {
			return nil, err
		}
		events, err := reader.GetEvents(ctx, namespace, "")
		if err != nil {
			return nil, err
		}
		page, next, err := pageItems(events, intArg(args, "offset"), intArg(args, "limit"))
		if err != nil {
			return nil, err
		}
		return map[string]any{"items": page, "nextOffset": next}, nil
	case "list-filters":
		return analyzer.ListAnalyzers(nil), nil
	case "config":
		cfg, err := config.Load()
		if err != nil {
			return nil, err
		}
		return mcpPublicConfig(cfg), nil
	case "verify-repair", "watch-rollout":
		return s.verifyRepair(ctx, args)
	case "apply-fix":
		return s.applyFix(ctx, args)
	case "preview-helm-fix":
		return s.previewHelmFix(ctx, args)
	case "verify-helm-fix":
		return s.verifyHelmFix(ctx, helmVerifyInput{PreviewID: stringArg(args, "previewID"), Confirm: boolArg(args, "confirm"), Mode: stringArg(args, "mode"), ConfirmSameNamespace: boolArg(args, "confirmSameNamespace")})
	case "write-helm-fix":
		return s.writeHelmFix(ctx, helmWriteInput{PreviewID: stringArg(args, "previewID"), Confirm: boolArg(args, "confirm")})
	default:
		return nil, fmt.Errorf("unknown MCP tool %q", name)
	}
}

func sourceReviewPlan(plan fix.Plan) fix.Plan {
	plan.CanApply, plan.ApplyEligible, plan.Safe = false, false, false
	plan.Risk = "review-only"
	plan.BlockedReasons = appendUnique(plan.BlockedReasons, fix.SourceOwnershipReviewReason)
	return plan
}

func buildMCPPlan(ctx context.Context, reader kube.Reader, finding analyzer.Finding, opts fix.ConcreteOptions) fix.Plan {
	base := fix.BuildPlan(finding)
	if strings.EqualFold(opts.Strategy, "filesystem") {
		if opts.CacheDirectory == "" || opts.CacheGroup <= 0 || !opts.ConfirmTransientCache || !opts.ConfirmCacheWritable {
			base.CanApply, base.ApplyEligible, base.Safe = false, false, false
			base.Risk = "review-only"
			base.PatchTemplate = "# No patch generated: filesystem repair requires an approved transient cache path and confirmed writable group.\n"
			base.BlockedReasons = appendUnique(base.BlockedReasons, "filesystem repair requires cacheDirectory, a positive cacheGroup, confirmTransientCache=true, and confirmCacheWritable=true")
			return base
		}
		if !validContainerName(opts.Container) {
			base.CanApply, base.ApplyEligible, base.Safe = false, false, false
			base.Risk = "review-only"
			base.PatchTemplate = "# No patch generated: filesystem repair requires the diagnosed container name.\n"
			base.BlockedReasons = appendUnique(base.BlockedReasons, "filesystem repair requires a valid diagnosed container name")
			return base
		}
		if !strings.Contains(finding.Status, "PermissionDenied") {
			base.CanApply, base.ApplyEligible, base.Safe = false, false, false
			base.Risk = "review-only"
			base.PatchTemplate = "# No patch generated: filesystem repair requires a diagnosed PermissionDenied finding.\n"
			base.BlockedReasons = appendUnique(base.BlockedReasons, "filesystem repair requires a diagnosed PermissionDenied finding")
			return base
		}
		if !workloadHasContainer(ctx, reader, finding, opts.Container) {
			base.CanApply, base.ApplyEligible, base.Safe = false, false, false
			base.Risk = "review-only"
			base.PatchTemplate = "# No patch generated: the diagnosed container could not be confirmed in the live workload.\n"
			base.BlockedReasons = appendUnique(base.BlockedReasons, "filesystem repair requires a container name present in the live workload")
			return base
		}
		plan := fix.WithEphemeralCachePatch(base, fix.EphemeralCache{Container: opts.Container, Directory: opts.CacheDirectory, Group: opts.CacheGroup})
		if plan.Strategy != "filesystem" {
			plan.CanApply, plan.ApplyEligible, plan.Safe = false, false, false
			plan.Risk = "review-only"
			plan.PatchTemplate = "# No patch generated: this finding does not support an ephemeral cache repair.\n"
			plan.BlockedReasons = appendUnique(plan.BlockedReasons, "filesystem repair is supported only for eligible PermissionDenied findings on namespaced workloads")
		}
		return plan
	}
	if opts.CacheDirectory != "" || opts.CacheGroup != 0 || opts.ConfirmTransientCache || opts.ConfirmCacheWritable {
		base.CanApply, base.ApplyEligible, base.Safe = false, false, false
		base.Risk = "review-only"
		base.PatchTemplate = "# No patch generated: cache repair inputs require strategy=filesystem.\n"
		base.BlockedReasons = appendUnique(base.BlockedReasons, "cache repair inputs require strategy=filesystem")
		return base
	}
	if opts.Strategy != "" && !strings.EqualFold(opts.Strategy, base.Strategy) {
		base.CanApply, base.ApplyEligible, base.Safe = false, false, false
		base.Risk = "review-only"
		base.PatchTemplate = "# No patch generated: requested strategy does not match the diagnosed repair strategy.\n"
		base.BlockedReasons = append(base.BlockedReasons, fmt.Sprintf("Requested strategy %q does not match diagnosed strategy %q.", opts.Strategy, base.Strategy))
		return base
	}
	if opts.StartupBaselineYAML != "" {
		return buildMCPStartupPlan(ctx, reader, finding, base, opts.StartupBaselineYAML)
	}
	plan := fix.Concretize(base, opts)
	plan.ConnectionCheck = opts.ConnectionCheck
	if opts.ConnectionCheck != nil && (opts.ConnectionHost == "" || opts.ConnectionPort == "") {
		plan.CanApply, plan.ApplyEligible, plan.Safe = false, false, false
		plan.Risk = "review-only"
		plan.PatchTemplate = "# No patch generated: connectionCheck requires a reviewed connectionHost and connectionPort.\n"
		plan.BlockedReasons = append(plan.BlockedReasons, "connectionCheck requires a reviewed connectionHost and connectionPort")
		return plan
	}
	if opts.ConnectionCheck != nil {
		if err := validateConnectionCheck(opts.ConnectionCheck); err != nil {
			plan.CanApply, plan.ApplyEligible, plan.Safe = false, false, false
			plan.Risk = "review-only"
			plan.PatchTemplate = "# No patch generated: invalid service verification contract.\n"
			plan.BlockedReasons = append(plan.BlockedReasons, err.Error())
			return plan
		}
	}
	if opts.ConnectionHost != "" || opts.ConnectionPort != "" {
		container := opts.Container
		if container == "" {
			container = infer.ContainerName(finding)
		}
		block := func(reason string) fix.Plan {
			plan.CanApply, plan.ApplyEligible, plan.Safe = false, false, false
			plan.Risk = "review-only"
			plan.PatchTemplate = "# No patch generated: " + reason + "\n"
			plan.Patches = nil
			plan.BlockedReasons = append(plan.BlockedReasons, reason)
			return plan
		}
		if opts.ConnectionHost == "" || opts.ConnectionPort == "" || !validContainerName(container) {
			return block("connectionHost, connectionPort, and the exact application container are required for a database connection preview")
		}
		if err := infer.ValidateConnectionTarget(ctx, reader, finding.Namespace, opts.ConnectionHost, opts.ConnectionPort); err != nil {
			return block("selected database Service endpoint could not be validated: " + err.Error())
		}
		if err := validateConnectionWorkload(ctx, reader, finding, container); err != nil {
			return block("database connection fields could not be validated on the target workload: " + err.Error())
		}
		plan = fix.WithConnectionValuesPatch(plan, container, opts.ConnectionHost, opts.ConnectionPort)
		return plan
	}
	if plan.ApplyEligible || opts.ProbePath != "" || (opts.ProbePort != "" && !fix.ValidProbePort(opts.ProbePort)) {
		return plan
	}
	if inferred, ok := infer.ConcreteWithForceRisky(ctx, reader, finding, plan, opts.ForceRisky); ok {
		return inferred
	}
	return plan
}

func workloadHasContainer(ctx context.Context, reader kube.Reader, finding analyzer.Finding, name string) bool {
	if reader == nil || name == "" {
		return false
	}
	obj, err := reader.GetResource(ctx, finding.Namespace, strings.ToLower(finding.ResourceKind)+"/"+finding.ResourceName)
	if err != nil || obj == nil {
		return false
	}
	spec, _ := obj["spec"].(map[string]any)
	if template, ok := spec["template"].(map[string]any); ok {
		spec, _ = template["spec"].(map[string]any)
	}
	containers, _ := spec["containers"].([]any)
	for _, raw := range containers {
		container, _ := raw.(map[string]any)
		if container["name"] == name {
			return true
		}
	}
	return false
}

func validateConnectionCheck(c *fix.ConnectionCheck) error {
	if c == nil {
		return nil
	}
	switch strings.ToLower(strings.TrimSpace(c.Protocol)) {
	case "tcp":
		if c.Path != "" || c.ExpectedStatus != 0 || (c.Request == "") != (c.ExpectedResponse == "") {
			return fmt.Errorf("TCP checks do not use path or expectedStatus, and request and expectedResponse must be supplied together")
		}
	case "tls":
		if strings.TrimSpace(c.ServerName) == "" {
			return fmt.Errorf("TLS checks require serverName for certificate validation")
		}
	case "udp":
		if c.Request == "" || c.ExpectedResponse == "" {
			return fmt.Errorf("UDP checks require request and expectedResponse")
		}
	case "http":
		if !fix.ValidProbePath(c.Path) || c.ExpectedStatus < 200 || c.ExpectedStatus > 399 {
			return fmt.Errorf("HTTP checks require an absolute path and expectedStatus from 200 to 399")
		}
	case "grpc":
		if strings.TrimSpace(c.Service) == "" {
			return fmt.Errorf("gRPC checks require a health service name")
		}
	case "postgres", "mysql":
		query := strings.TrimSpace(strings.ToLower(c.Query))
		if len(query) == 0 || len(query) > 2048 || !(strings.HasPrefix(query, "select ") || strings.HasPrefix(query, "show ") || strings.HasPrefix(query, "explain ")) || strings.Contains(query, ";") || strings.TrimSpace(c.ExpectedResponse) == "" {
			return fmt.Errorf("database checks require one read-only SELECT, SHOW, or EXPLAIN query and an expected response")
		}
	default:
		return fmt.Errorf("unsupported connection protocol %q", c.Protocol)
	}
	if len(c.Request) > 4096 || len(c.ExpectedResponse) > 4096 {
		return fmt.Errorf("protocol request and expected response are limited to 4096 bytes")
	}
	if strings.ContainsAny(c.Request+c.ExpectedResponse, "\x00\r\n") {
		return fmt.Errorf("protocol request and expected response cannot contain NUL or line breaks")
	}
	return nil
}

func connectionCheckFromArgs(args map[string]any) *fix.ConnectionCheck {
	value, ok := args["connectionCheck"]
	if !ok || value == nil {
		return nil
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return nil
	}
	var check fix.ConnectionCheck
	if json.Unmarshal(raw, &check) != nil {
		return nil
	}
	return &check
}

func buildMCPStartupPlan(ctx context.Context, reader kube.Reader, finding analyzer.Finding, plan fix.Plan, raw string) fix.Plan {
	block := func(reason string) fix.Plan {
		plan.CanApply, plan.ApplyEligible, plan.Safe = false, false, false
		plan.Risk = "review-only"
		plan.PatchTemplate = "# No patch generated: " + reason + "\n"
		plan.Patches = nil
		plan.BlockedReasons = append(plan.BlockedReasons, reason)
		return plan
	}
	if finding.Status != "CrashLoopBackOff" || plan.Strategy != "runtime" || kube.WorkloadVersion(finding.ResourceKind) == "" {
		return block("startup baseline is supported only for a crashing workload runtime repair")
	}
	if reader == nil || finding.PodName == "" || finding.PodUID == "" || finding.ResourceUID == "" {
		return block("startup restoration requires current workload and failing Pod identity")
	}
	for _, reason := range plan.BlockedReasons {
		if strings.Contains(reason, "GitOps") {
			return block("startup restoration for GitOps-managed workloads requires source-level delivery")
		}
	}
	authority, err := repairpolicy.ParseBaseline([]byte(raw))
	if err != nil {
		return block("operator-supplied startup baseline is invalid: " + err.Error())
	}
	snapshot, err := repairpolicy.Collect(ctx, reader, repairpolicy.Target{Kind: finding.ResourceKind, Name: finding.ResourceName, Namespace: finding.Namespace, UID: finding.ResourceUID, PodName: finding.PodName, PodUID: finding.PodUID})
	if err != nil {
		return block("startup workload snapshot could not be validated: " + err.Error())
	}
	patch, proof, err := repairpolicy.Startup(snapshot, authority, "")
	if err != nil {
		return block("startup baseline does not authorize this repair: " + err.Error())
	}
	plan.PatchTemplate = patch
	plan.Strategy = "restore-command"
	plan.Confidence = 95
	plan.Safe = true
	plan.Risk = "low"
	plan.CanApply = !plan.Recovered && !finding.Recovered
	plan.ApplyEligible = plan.CanApply
	plan.BlockedReasons = nil
	if !plan.CanApply {
		plan.BlockedReasons = []string{"Workload is already recovered; startup restoration requires review."}
	}
	plan.TargetUID = snapshot.Target.UID
	plan.TargetPodUID = snapshot.Target.PodUID
	plan.PolicyProof = proof
	plan.PolicyAuthority = authority
	summary := proof.Summary()
	plan.PolicySummary = &summary
	plan.Patches = []fix.Patch{{Type: "strategic-merge", Target: plan.Resource, Description: "Restore startup command and args from the operator-supplied matching baseline.", Preview: patch}}
	plan.Guardrails = append(plan.Guardrails, "operator-startup-baseline", "shadow-required")
	plan.Warnings = append(plan.Warnings, "Verify the operator-supplied startup baseline in shadow before production delivery.")
	plan = fix.WithTargetPolicy(plan)
	return plan
}

func hasFindingEvidence(finding analyzer.Finding, label string) bool {
	for _, item := range finding.Evidence {
		if item.Label == label {
			return true
		}
	}
	return false
}

func singleDeclaredProbePort(finding analyzer.Finding) string {
	for _, item := range finding.Evidence {
		if item.Label != "Container ports" {
			continue
		}
		ports := strings.Split(strings.TrimSpace(item.Value), ",")
		if len(ports) != 1 || !fix.ValidProbePort(strings.TrimSpace(ports[0])) {
			return ""
		}
		return strings.TrimSpace(ports[0])
	}
	return ""
}

func validateConnectionWorkload(ctx context.Context, reader kube.Reader, finding analyzer.Finding, container string) error {
	resource := strings.ToLower(finding.ResourceKind) + "/" + finding.ResourceName
	obj, err := reader.GetResource(ctx, finding.Namespace, resource)
	if err != nil {
		return fmt.Errorf("read target workload")
	}
	spec, ok := kube.WorkloadPodSpec(obj)
	if !ok {
		return fmt.Errorf("target does not have a supported Pod template")
	}
	containers, _ := spec["containers"].([]any)
	matchedContainer := 0
	var envs []any
	for _, raw := range containers {
		candidate, _ := raw.(map[string]any)
		if candidate["name"] == container {
			matchedContainer++
			envs, _ = candidate["env"].([]any)
		}
	}
	if matchedContainer != 1 {
		return fmt.Errorf("container identity is missing or ambiguous")
	}
	seen := map[string]bool{}
	for _, raw := range envs {
		entry, _ := raw.(map[string]any)
		name, _ := entry["name"].(string)
		if name != "DB_HOST" && name != "DB_PORT" {
			continue
		}
		if seen[name] {
			return fmt.Errorf("%s is declared more than once", name)
		}
		seen[name] = true
		value, _ := entry["value"].(string)
		if value == "" || entry["valueFrom"] != nil {
			return fmt.Errorf("%s must be a non-secret literal environment value", name)
		}
	}
	if !seen["DB_HOST"] || !seen["DB_PORT"] {
		return fmt.Errorf("DB_HOST and DB_PORT must already exist on the selected container")
	}
	return nil
}

func (s Server) readOnlyDiff(ctx context.Context, patch, uid, rv string) (string, error) {
	if patch == "" || strings.Contains(patch, "TODO_") || strings.HasPrefix(strings.TrimSpace(patch), "#") {
		return "", fmt.Errorf("no concrete patch is available to diff")
	}
	file, cleanup, err := writePatchFile(patch)
	if err != nil {
		return "", err
	}
	defer cleanup()
	// Match the exact guarded file used by dry-run and apply so server-side
	// field ownership is calculated with the same field manager.
	guarded, cleanupGuarded, err := kube.GuardedApplyFile(file, uid, rv)
	if err != nil {
		return "", err
	}
	defer cleanupGuarded()
	return s.Kubectl.Diff(ctx, guarded)
}

func requireConcretePreview(plan fix.Plan) fix.Plan {
	patch := strings.TrimSpace(plan.PatchYAML())
	if patch != "" && !strings.Contains(patch, "TODO_") && !strings.HasPrefix(patch, "#") {
		return plan
	}
	reason := "Fixora could not produce an actionable patch from the available evidence and inputs."
	if strings.Contains(patch, "TODO_") {
		reason += " Required values remain unresolved; Fixora withheld the template rather than presenting placeholders as a diff."
	} else if patch == "" || strings.HasPrefix(patch, "#") {
		reason += " The diagnosis does not support a safe, specific change yet."
	}
	plan.PatchTemplate = "# No actionable patch generated. " + reason + "\n"
	plan.Safe, plan.CanApply, plan.ApplyEligible = false, false, false
	plan.Risk = "review-only"
	plan.Commands = nil
	plan.BlockedReasons = append(plan.BlockedReasons, reason)
	for i := range plan.Patches {
		plan.Patches[i].Description = "No actionable patch generated from the available evidence."
		plan.Patches[i].Preview = plan.PatchTemplate
	}
	return plan
}

func stringArg(args map[string]any, key string) string {
	v, _ := args[key].(string)
	return strings.TrimSpace(v)
}

func (s Server) resourceNamespace(args map[string]any) (string, error) {
	requested := stringArg(args, "namespace")
	if s.AnalyzerOpt.AllNS {
		return requested, nil
	}
	if requested != "" && requested != s.AnalyzerOpt.Namespace {
		return "", fmt.Errorf("namespace is outside server scope")
	}
	return s.AnalyzerOpt.Namespace, nil
}

func isNamespaceResource(resource string) bool {
	resource = strings.ToLower(strings.TrimSpace(resource))
	return resource == "namespace" || resource == "namespaces"
}

func (s Server) analyzerForArgs(args map[string]any, reader kube.Reader) (analyzer.Analyzer, error) {
	opts, err := s.analyzerOptionsForArgs(args)
	if err != nil {
		return analyzer.Analyzer{}, err
	}
	return analyzer.New(reader, opts), nil
}

func (s Server) analyzerOptionsForArgs(args map[string]any) (analyzer.Options, error) {
	ns, err := s.resourceNamespace(args)
	if err != nil {
		return analyzer.Options{}, err
	}
	if ns == "" && !clusterScopedResource(stringArg(args, "resource")) {
		return analyzer.Options{}, fmt.Errorf("namespace is required for a resource lookup")
	}
	opts := s.AnalyzerOpt
	opts.Namespace, opts.AllNS = ns, false
	return opts, nil
}

// repairAnalyzerForArgs collects bounded, redacted logs for deterministic
// repair inference. The same helper is used again for shadow and apply so each
// stage reconstructs the identical evidence-bound patch.
func (s Server) repairAnalyzerForArgs(args map[string]any, reader kube.Reader) (analyzer.Analyzer, error) {
	opts, err := s.repairAnalyzerOptionsForArgs(args)
	if err != nil {
		return analyzer.Analyzer{}, err
	}
	return analyzer.New(reader, opts), nil
}

func (s Server) repairAnalyzerOptionsForArgs(args map[string]any) (analyzer.Options, error) {
	opts, err := s.analyzerOptionsForArgs(args)
	if err != nil {
		return analyzer.Options{}, err
	}
	opts.IncludeLogs, opts.Redact = true, true
	return opts, nil
}

func clusterScopedResource(resource string) bool {
	kind := strings.ToLower(strings.SplitN(resource, "/", 2)[0])
	return kind == "node" || kind == "nodes" || kind == "storageclass" || kind == "storageclasses"
}

func errorString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
func boolArg(args map[string]any, key string) bool { v, _ := args[key].(bool); return v }
func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func intArg(args map[string]any, key string) int { value, _ := args[key].(float64); return int(value) }

func pageItems[T any](items []T, offset, limit int) ([]T, int, error) {
	if offset < 0 || limit < 0 || limit > 100 {
		return nil, 0, fmt.Errorf("offset must be nonnegative and limit must be between 0 and 100")
	}
	if limit == 0 {
		limit = 50
	}
	if offset >= len(items) {
		return []T{}, 0, nil
	}
	end := offset + limit
	if end > len(items) {
		end = len(items)
	}
	next := 0
	if end < len(items) {
		next = end
	}
	return items[offset:end], next, nil
}
