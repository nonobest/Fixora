package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/fixora/kubectl-fixora/internal/config"
	"github.com/fixora/kubectl-fixora/internal/fix"
	"github.com/fixora/kubectl-fixora/internal/redact"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

type noInput struct{}
type resourceInput struct {
	Resource  string `json:"resource" jsonschema:"Kubernetes kind/name to inspect"`
	Namespace string `json:"namespace,omitempty" jsonschema:"Namespace within the server's configured scope"`
}
type listInput struct {
	Type      string `json:"type,omitempty" jsonschema:"Approved Kubernetes resource type to list; defaults to pods. Use namespaces for the cluster namespace inventory; this requires an all-namespace server scope."`
	Namespace string `json:"namespace,omitempty" jsonschema:"Limit the list to this namespace within server scope"`
	Limit     int    `json:"limit,omitempty" jsonschema:"Page size, maximum 100"`
	Offset    int    `json:"offset,omitempty" jsonschema:"Zero-based offset for the next page"`
}
type namespaceListInput struct {
	Limit  int `json:"limit,omitempty" jsonschema:"Page size, maximum 100"`
	Offset int `json:"offset,omitempty" jsonschema:"Zero-based offset for the next page"`
}
type eventsInput struct {
	Namespace string `json:"namespace,omitempty"`
	Limit     int    `json:"limit,omitempty"`
	Offset    int    `json:"offset,omitempty"`
}
type logsInput struct {
	Pod       string `json:"pod" jsonschema:"Pod name"`
	Namespace string `json:"namespace,omitempty" jsonschema:"Pod namespace within server scope"`
	Previous  bool   `json:"previous,omitempty" jsonschema:"Read previous container logs"`
}
type fixInput struct {
	CandidatePatch          string               `json:"candidatePatch,omitempty" jsonschema:"Concrete patch returned by shadow-verify after an AI revision. Preview-fix validates and diffs it against the current target before it can be verified or applied."`
	ExpectedTargetUID       string               `json:"expectedTargetUID,omitempty" jsonschema:"Target UID returned with a revised shadow candidate; required with candidatePatch."`
	ExpectedResourceVersion string               `json:"expectedResourceVersion,omitempty" jsonschema:"Target resourceVersion returned with a revised shadow candidate; required with candidatePatch."`
	SourcePreviewSHA256     string               `json:"sourcePreviewSHA256,omitempty" jsonschema:"Original preview patch hash returned with candidatePatch; binds preserved verification requirements to the original reviewed repair."`
	ConnectionCheck         *fix.ConnectionCheck `json:"connectionCheck,omitempty" jsonschema:"Bounded service verification contract such as TCP, HTTP, TLS, gRPC, UDP, or a database query"`
	CacheDirectory          string               `json:"cacheDirectory,omitempty" jsonschema:"Absolute transient cache path, limited to /var/cache or /tmp; requires explicit transient-data and writable-permissions confirmations"`
	CacheGroup              int64                `json:"cacheGroup,omitempty" jsonschema:"Confirmed fsGroup for the cache mount, based on the container's actual user and permissions"`
	ConfirmTransientCache   bool                 `json:"confirmTransientCache,omitempty" jsonschema:"Confirm the selected path contains only disposable cache data"`
	ConfirmCacheWritable    bool                 `json:"confirmCacheWritable,omitempty" jsonschema:"Confirm the supplied fsGroup makes the mount writable by the container's actual user"`
	Resource                string               `json:"resource" jsonschema:"Kubernetes kind/name to diagnose"`
	Namespace               string               `json:"namespace,omitempty" jsonschema:"Namespace within the server's configured scope"`
	Container               string               `json:"container,omitempty"`
	Image                   string               `json:"image,omitempty"`
	MemoryRequest           string               `json:"memoryRequest,omitempty"`
	MemoryLimit             string               `json:"memoryLimit,omitempty"`
	CPURequest              string               `json:"cpuRequest,omitempty"`
	EnvName                 string               `json:"envName,omitempty" jsonschema:"Environment variable name for a reviewed ConfigMap reference repair"`
	ConfigMap               string               `json:"configMap,omitempty" jsonschema:"Existing ConfigMap name for a reviewed environment reference repair"`
	ConfigKey               string               `json:"configKey,omitempty" jsonschema:"Existing ConfigMap key for a reviewed environment reference repair"`
	ConnectionHost          string               `json:"connectionHost,omitempty" jsonschema:"Operator-selected in-namespace database Service DNS name, verified by Fixora to have ready TCP endpoints; user confirmation is required before shadow verification"`
	ConnectionPort          string               `json:"connectionPort,omitempty" jsonschema:"TCP Service port confirmed by the operator; Fixora verifies the Service and ready endpoints before producing a patch"`
	ProbePath               string               `json:"probePath,omitempty" jsonschema:"Verified HTTP path for a readiness probe preview, for example /health. Preview only; Fixora does not assume the path is served."`
	ProbePort               string               `json:"probePort,omitempty" jsonschema:"Numeric target port for an observed readiness or liveness probe port mismatch, 1-65535; must match the only declared container port and be shadow verified"`
	StartupBaselineYAML     string               `json:"startupBaselineYAML,omitempty" jsonschema:"Operator-supplied healthy workload YAML baseline for a CrashLoopBackOff command/args restore; one document, same workload identity and container images, no Secret references; maximum 1 MiB"`
	Strategy                string               `json:"strategy,omitempty"`
	ForceRisky              bool                 `json:"forceRisky,omitempty" jsonschema:"Explicitly request a repair Fixora classifies as risky; does not bypass preview, confirmation, identity checks, or required shadow verification"`
}

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

func (s Server) newSDKServer() *sdk.Server {
	if s.verifiedPatches == nil {
		s.verifiedPatches = newVerificationRegistry()
	}
	if s.plannedRepairs == nil {
		s.plannedRepairs = newRepairPlanRegistry()
	}
	if s.helmPlans == nil {
		s.helmPlans = newHelmPlanRegistry()
	}
	if s.PullRequestRepo != "" && s.prPreviews == nil {
		s.prPreviews = newMCPPRPreviewRegistry()
	}
	if s.EnableSandbox && s.sandboxes == nil {
		s.sandboxes = newSandboxRegistry(s.typedClientForSandbox)
	}
	server := sdk.NewServer(&sdk.Implementation{Name: "fixora-cli", Version: "v1alpha1"}, &sdk.ServerOptions{Capabilities: &sdk.ServerCapabilities{}, PageSize: 100})
	addTool[resourceInput](server, s, "analyze", "Diagnose a Kubernetes resource and its related evidence.")
	addTool[resourceInput](server, s, "investigate", "Build an investigation bundle with deterministic evidence, an AI-assisted diagnosis and repair candidate when a provider is configured, a runbook, recent changes, and dependency context. AI receives redacted finding evidence; no changes are applied.")
	addTool[resourceInput](server, s, "dependency-context", "Inspect service and workload relationships for a resource.")
	addTool[resourceInput](server, s, "change-context", "Summarize resource versions, rollout revisions, images, and related events.")
	addTool[noInput](server, s, "mcp-doctor", "Check Kubernetes connectivity, permissions, configured scope, and enabled Fixora MCP capabilities.")
	addTool[noInput](server, s, "incidents", "Scan the configured Kubernetes scope for incidents.")
	addTool[noInput](server, s, "health", "Summarize cluster health in the configured scope.")
	addTool[resourceInput](server, s, "runbook", "Create an incident runbook for a resource.")
	addTool[fixInput](server, s, "plan-fix", "Build a repair plan using Fixora's shared CLI planner and evidence inferrers, then ask the configured AI provider for a candidate when useful. AI sees redacted evidence. Fixora validates supported patch families before they can reach shadow or apply; unsupported candidates remain review-only. Does not change the cluster. For a CrashLoopBackOff command/args restore, request an operator-approved healthy workload YAML baseline and pass startupBaselineYAML. For a PermissionDenied cache failure, filesystem strategy can propose an emptyDir mount when you supply cacheDirectory and cacheGroup and confirm both transient data and write permissions.")
	addTool[fixInput](server, s, "preview-fix", "Preview repair YAML and a server-side diff using Fixora's shared planner plus a validated AI candidate when available. Fixora infers values from live evidence where safe and blocks ambiguous or unsupported repairs. AI sees redacted evidence. Review the patch, identity, hash and recommendedShadowMode; use export-fix-yaml to save a new local file after approval. To review a candidatePatch returned by shadow-verify, pass that patch with expectedTargetUID, expectedResourceVersion, and sourcePreviewSHA256. Fixora restores the original repair verification context, binds the candidate to the current live target, and creates a fresh preview. For a database connection repair, identify the intended Service from evidence and get operator confirmation before passing connectionHost, connectionPort, and container. For a PermissionDenied cache failure, request strategy=filesystem and supply cacheDirectory, cacheGroup, confirmTransientCache=true, confirmCacheWritable=true, and the diagnosed container only after checking the actual user and permissions. For a CrashLoopBackOff command/args restore, request a healthy matching workload YAML baseline from the operator and pass startupBaselineYAML. For Helm/GitOps-managed targets, use the source workflow to preserve source of truth.")
	addTool[fixInput](server, s, "validate-fix", "Check whether a concrete repair is eligible for apply, including any required risk override and verification gates.")
	if s.EnableApply {
		addExportFixTool(server, s)
	}
	sdk.AddTool[PublicHelmInput, any](server, &sdk.Tool{Name: "compare-public-helm", Description: "Compare a failing Helm workload with the exact published chart version. Uses the workload chart label and release identity, a public Flux source when available, or Artifact Hub discovery. Supply repository to select a publisher if ambiguous. Uses installed release values when accessible and compares chart defaults separately. Reports failure-related differences and a reviewable patch. This is read-only and never applies changes. The configured AI provider can summarize redacted comparison evidence.", Annotations: &sdk.ToolAnnotations{ReadOnlyHint: true}}, func(ctx context.Context, req *sdk.CallToolRequest, input PublicHelmInput) (*sdk.CallToolResult, any, error) {
		ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
		defer cancel()
		value, err := s.ComparePublicHelm(ctx, input)
		if err != nil {
			return nil, nil, fmt.Errorf("%s", redact.Text(err.Error()))
		}
		safe, text, err := safeResult(value)
		if err != nil {
			return nil, nil, err
		}
		return &sdk.CallToolResult{Content: []sdk.Content{&sdk.TextContent{Text: text}}, StructuredContent: safe}, nil, nil
	})
	if s.SourceRepo != "" {
		addHelmSourceTools(server, s)
	}
	addTool[verifyInput](server, s, "verify-repair", "Check rollout status and re-analyze the workload after an operator repair.")
	addTool[verifyInput](server, s, "watch-rollout", "Wait for a supported workload rollout and report readiness evidence.")
	addTool[listInput](server, s, "list-resources", "List approved Kubernetes resources in the configured scope. Set type=namespaces to list the cluster namespace inventory; this is available only when the server is configured for all namespaces.")
	addTool[namespaceListInput](server, s, "list-namespaces", "List all Kubernetes namespaces and their metadata. Available by default when Fixora MCP runs with its default all-namespace scope; respects an explicitly configured namespace scope.")
	addTool[resourceInput](server, s, "get-resource", "Read an approved Kubernetes resource in the configured scope. ConfigMap reads return metadata and key names only. Values are never returned.")
	addTool[logsInput](server, s, "get-logs", "Read bounded, redacted Pod logs in the configured scope.")
	addTool[eventsInput](server, s, "list-events", "List redacted Kubernetes Events in the configured scope.")
	addTool[noInput](server, s, "list-filters", "List available Fixora analyzers.")
	addTool[noInput](server, s, "config", "Show non-secret Fixora configuration.")
	if s.EnableShadow {
		addShadowTool(server, s)
	}
	if s.EnableApply {
		addApplyTool(server, s)
	}
	if s.EnableSandbox {
		addOpenSandboxTool(server, s)
		addCloseSandboxTool(server, s)
	}
	if s.PullRequestRepo != "" {
		addCreatePRTool(server, s)
	}
	for _, item := range []struct{ name, description string }{
		{"troubleshoot-pod", "Guide Pod incident triage."}, {"troubleshoot-deployment", "Guide Deployment rollout triage."},
		{"troubleshoot-cluster", "Guide cluster incident triage."}, {"incident-runbook", "Create a production incident runbook."},
	} {
		name := item.name
		server.AddPrompt(&sdk.Prompt{Name: name, Description: item.description, Arguments: []*sdk.PromptArgument{{Name: "resource", Description: "Kubernetes resource to investigate"}}}, func(ctx context.Context, req *sdk.GetPromptRequest) (*sdk.GetPromptResult, error) {
			args := req.Params.Arguments
			target := firstNonEmpty(args["resource"], args["pod"], args["deployment"], "<target>")
			text := "Start with investigate for a combined diagnosis, proposed plan, recent change context, and dependencies. Read logs/events or resource details only as needed. Preview and validate any repair, explain the impact, and request operator approval before shadow verification or apply. For a database connection repair, identify the intended in-namespace Service, ask the operator to confirm it, and pass connectionHost, connectionPort, and container to preview-fix. For CrashLoopBackOff, do not invent startup commands; ask for an operator-approved healthy workload YAML baseline and pass startupBaselineYAML. Show the exact diff before proceeding. Pass the same concrete repair values from the reviewed preview to shadow-verify and apply-fix; include probePath/container for readiness path repairs and probePort/container for readiness or liveness port repairs. For a dependency repair that must reach a namespaced Service, explain that isolated mode may not exercise the dependency and ask before selecting same-namespace mode. If the operator authorized apply after successful shadow verification, call apply-fix for that exact preview; otherwise ask before applying. After an approved repair, use verify-repair. Prefer GitOps/source delivery when the workload is managed by GitOps."
			text += " Target: " + target
			return &sdk.GetPromptResult{Description: name, Messages: []*sdk.PromptMessage{{Role: sdk.Role("user"), Content: &sdk.TextContent{Text: text}}}}, nil
		})
	}
	server.AddResource(&sdk.Resource{URI: "fixora://config", Name: "Fixora Config", MIMEType: "application/json"}, func(ctx context.Context, req *sdk.ReadResourceRequest) (*sdk.ReadResourceResult, error) {
		cfg, err := config.Load()
		if err != nil {
			return nil, err
		}
		_, text, err := safeResult(mcpPublicConfig(cfg))
		if err != nil {
			return nil, err
		}
		return &sdk.ReadResourceResult{Contents: []*sdk.ResourceContents{{URI: "fixora://config", MIMEType: "application/json", Text: string(text)}}}, nil
	})
	server.AddResource(&sdk.Resource{URI: "fixora://cluster/info", Name: "Cluster Info", MIMEType: "application/json"}, func(ctx context.Context, req *sdk.ReadResourceRequest) (*sdk.ReadResourceResult, error) {
		info, err := s.Kubectl.Status(ctx)
		if err != nil {
			return nil, err
		}
		_, text, err := safeResult(info)
		if err != nil {
			return nil, err
		}
		return &sdk.ReadResourceResult{Contents: []*sdk.ResourceContents{{URI: "fixora://cluster/info", MIMEType: "application/json", Text: string(text)}}}, nil
	})
	return server
}

func addApplyTool(server *sdk.Server, s Server) {
	sdk.AddTool[applyInput, any](server, &sdk.Tool{Name: "apply-fix", Description: "Apply an exact previously previewed repair after explicit operator confirmation. Requires the target UID, resourceVersion, patch hash and one-time receipt from successful shadow-verify. Fixora runs a server-side dry-run and checks the rollout. Managed workloads require source delivery. Repeat reviewed inputs if the preview is no longer cached.", Annotations: &sdk.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: boolPointer(true)}}, func(ctx context.Context, req *sdk.CallToolRequest, input applyInput) (*sdk.CallToolResult, any, error) {
		data, err := json.Marshal(input)
		if err != nil {
			return nil, nil, err
		}
		args := map[string]any{}
		if err := json.Unmarshal(data, &args); err != nil {
			return nil, nil, err
		}
		ctx, cancel := context.WithTimeout(ctx, 12*time.Minute)
		defer cancel()
		value, err := s.callTool(ctx, "apply-fix", args)
		if err != nil {
			return nil, nil, fmt.Errorf("%s", redact.Text(err.Error()))
		}
		safe, text, err := safeRepairResult(value)
		if err != nil {
			return nil, nil, err
		}
		return &sdk.CallToolResult{Content: []sdk.Content{&sdk.TextContent{Text: text}}, StructuredContent: safe}, nil, nil
	})
}

func addTool[In any](server *sdk.Server, s Server, name, description string) {
	sdk.AddTool[In, any](server, &sdk.Tool{Name: name, Description: description, Annotations: &sdk.ToolAnnotations{ReadOnlyHint: true}}, func(ctx context.Context, req *sdk.CallToolRequest, input In) (*sdk.CallToolResult, any, error) {
		timeout := 3 * time.Minute
		switch name {
		case "get-resource", "list-resources", "list-namespaces", "get-logs", "list-events", "config", "list-filters":
			timeout = 30 * time.Second
		case "verify-repair", "watch-rollout":
			timeout = 12 * time.Minute
		}
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		data, err := json.Marshal(input)
		if err != nil {
			return nil, nil, err
		}
		args := map[string]any{}
		if err := json.Unmarshal(data, &args); err != nil {
			return nil, nil, err
		}
		value, err := s.callTool(ctx, name, args)
		if err != nil {
			return nil, nil, fmt.Errorf("%s", redact.Text(err.Error()))
		}
		var safe any
		var text string
		if name == "preview-fix" || name == "preview-helm-fix" {
			safe, text, err = safeRepairResult(value)
		} else {
			safe, text, err = safeResult(value)
		}
		if err != nil {
			return nil, nil, err
		}
		return &sdk.CallToolResult{Content: []sdk.Content{&sdk.TextContent{Text: text}}, StructuredContent: safe}, nil, nil
	})
}

func addShadowTool(server *sdk.Server, s Server) {
	sdk.AddTool[shadowInput, any](server, &sdk.Tool{Name: "shadow-verify", Description: "Verify the exact reviewed preview-fix patch. Pass expectedTargetUID, expectedResourceVersion, and expectedPatchSHA256 from that preview; Fixora rejects stale targets or patches. After failed attempts, Fixora can run a bounded AI diagnosis and candidate-revision loop across supported repair strategies. Set maxRepairAttempts from 1 to 5, defaulting to 3 when an AI provider is configured. Each revised candidate is validated and shadow-tested. If the loop changes the patch, the result includes candidatePatch and target identity. Run preview-fix with candidatePatch, expectedTargetUID, expectedResourceVersion, and sourcePreviewSHA256 to review the final patch before a new shadow verification and apply. For readiness or liveness port repairs, pass the same probePort and container used by preview-fix. Default mode is isolated. If NetworkPolicy enforcement cannot be proven, set continueWithoutNetworkPolicy=true only when you accept that the candidate may have unrestricted network access; Fixora will continue and retain an explicit isolation warning. If the repair depends on a same-namespace Service or NetworkPolicy egress, explain that isolated verification may not exercise the dependency and ask the operator whether to use mode=same-namespace; only do so after approval via confirmSameNamespace=true. Same-namespace mode can reuse the source namespace's Secrets, ConfigMaps, and network access. For a service-dependent repair, Fixora uses unique Pod labels to avoid controller adoption and proceeds only after proving there are no standard, nonstandard, or cluster-wide NetworkPolicies that would make the test misleading. Other same-namespace repairs reuse source labels. All modes check Service, workload-controller, HPA, and PodDisruptionBudget selectors and may still cause application side effects. If NetworkPolicy enforcement cannot be proven and continuation was not approved, keep the patch unverified and report the isolation details. If continuation was approved, review the isolation warning alongside candidate health and the repair-specific check. For a candidate safe to run in the source namespace, ask the operator for separate same-namespace approval and retry only with confirmSameNamespace=true. Same-namespace verification does not establish isolation and can expose the candidate to namespace resources and network side effects. If selector safety blocks the Pod or verification is inconclusive for another reason, stop and do not apply. Repeat the same reviewed concrete inputs, including probePath, probePort, or startupBaselineYAML where used by preview-fix.", Annotations: &sdk.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: boolPointer(false)}}, func(ctx context.Context, req *sdk.CallToolRequest, input shadowInput) (*sdk.CallToolResult, any, error) {
		value, err := s.callShadow(ctx, input)
		if err != nil {
			if value.FailureSummary == "" {
				value.FailureSummary = redact.Text(err.Error())
			}
		}
		failed := err != nil
		safe, text, err := safeRepairResult(value)
		if err != nil {
			return nil, nil, err
		}
		return &sdk.CallToolResult{Content: []sdk.Content{&sdk.TextContent{Text: text}}, StructuredContent: safe, IsError: failed}, nil, nil
	})
}

func addOpenSandboxTool(server *sdk.Server, s Server) {
	sdk.AddTool[shadowInput, any](server, &sdk.Tool{Name: "open-sandbox", Description: "Verify a concrete fix and retain the isolated Pod only after all verification gates pass; requires server opt-in and confirm=true. Returns a bounded inspection handle and kubectl exec arguments; does not execute commands or change the production resource.", Annotations: &sdk.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: boolPointer(false)}}, func(ctx context.Context, req *sdk.CallToolRequest, input shadowInput) (*sdk.CallToolResult, any, error) {
		value, callErr := s.callOpenSandbox(ctx, input)
		if callErr != nil && value.FailureSummary == "" {
			value.FailureSummary = redact.Text(callErr.Error())
		}
		safe, text, err := safeResult(value)
		if err != nil {
			return nil, nil, err
		}
		return &sdk.CallToolResult{Content: []sdk.Content{&sdk.TextContent{Text: text}}, StructuredContent: safe, IsError: callErr != nil}, nil, nil
	})
}

func addCloseSandboxTool(server *sdk.Server, s Server) {
	sdk.AddTool[closeSandboxInput, any](server, &sdk.Tool{Name: "close-sandbox", Description: "Delete only the exact Fixora sandbox identified by an open-sandbox handle; requires confirm=true. The namespace UID and Fixora ownership metadata are rechecked before deletion.", Annotations: &sdk.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: boolPointer(true)}}, func(ctx context.Context, req *sdk.CallToolRequest, input closeSandboxInput) (*sdk.CallToolResult, any, error) {
		value, callErr := s.callCloseSandbox(ctx, input)
		if callErr != nil {
			return nil, nil, fmt.Errorf("%s", redact.Text(callErr.Error()))
		}
		safe, text, err := safeResult(value)
		if err != nil {
			return nil, nil, err
		}
		return &sdk.CallToolResult{Content: []sdk.Content{&sdk.TextContent{Text: text}}, StructuredContent: safe}, nil, nil
	})
}

func addCreatePRTool(server *sdk.Server, s Server) {
	sdk.AddTool[createPRInput, any](server, &sdk.Tool{Name: "create-pr", Description: "Preview or open a pull/merge request from the configured clean branch. Preview with confirm=false; after reviewing branch, base, verification note, and commits, confirm within 10 minutes with previewId, expectedBranch, expectedHeadCommit, and expectedBaseCommit echoed from that preview. This pushes the reviewed commit to the explicit remote and opens a review request; it never edits or commits source files or changes Kubernetes resources.", Annotations: &sdk.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: boolPointer(true)}}, func(ctx context.Context, req *sdk.CallToolRequest, input createPRInput) (*sdk.CallToolResult, any, error) {
		ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
		defer cancel()
		value, callErr := s.callCreatePR(ctx, input)
		if callErr != nil && value.FailureSummary == "" {
			value.FailureSummary = redact.Text(callErr.Error())
		}
		safe, text, err := safeCreatePRResult(value)
		if err != nil {
			return nil, nil, err
		}
		return &sdk.CallToolResult{Content: []sdk.Content{&sdk.TextContent{Text: text}}, StructuredContent: safe, IsError: callErr != nil}, nil, nil
	})
}

func boolPointer(value bool) *bool { return &value }
