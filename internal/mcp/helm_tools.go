package mcp

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/fixora/kubectl-fixora/internal/analyzer"
	"github.com/fixora/kubectl-fixora/internal/fix"
	"github.com/fixora/kubectl-fixora/internal/infer"
	"github.com/fixora/kubectl-fixora/internal/kube"
	"github.com/fixora/kubectl-fixora/internal/repairpolicy"
	"github.com/fixora/kubectl-fixora/internal/repo"
	"github.com/fixora/kubectl-fixora/internal/shadow"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"gopkg.in/yaml.v3"
)

type helmSourceInput struct {
	Resource            string   `json:"resource" jsonschema:"Helm-managed Kubernetes kind/name to repair"`
	Namespace           string   `json:"namespace,omitempty"`
	Container           string   `json:"container,omitempty"`
	ProbePath           string   `json:"probePath,omitempty"`
	ProbePort           string   `json:"probePort,omitempty"`
	Image               string   `json:"image,omitempty"`
	MemoryRequest       string   `json:"memoryRequest,omitempty"`
	MemoryLimit         string   `json:"memoryLimit,omitempty"`
	CPURequest          string   `json:"cpuRequest,omitempty"`
	EnvName             string   `json:"envName,omitempty"`
	ConfigMap           string   `json:"configMap,omitempty"`
	ConfigKey           string   `json:"configKey,omitempty"`
	ConnectionHost      string   `json:"connectionHost,omitempty"`
	ConnectionPort      string   `json:"connectionPort,omitempty"`
	StartupBaselineYAML string   `json:"startupBaselineYAML,omitempty" jsonschema:"Operator-supplied healthy workload YAML baseline for a CrashLoopBackOff command/args restore; one document, same workload identity and container images, no Secret references; maximum 1 MiB"`
	Strategy            string   `json:"strategy,omitempty"`
	ForceRisky          bool     `json:"forceRisky,omitempty"`
	Release             string   `json:"release,omitempty" jsonschema:"Helm release; inferred from workload ownership when possible"`
	ChartPath           string   `json:"chartPath,omitempty" jsonschema:"Chart directory relative to the configured source repository; inferred when possible"`
	RenderMode          string   `json:"renderMode,omitempty" jsonschema:"install or upgrade; defaults to upgrade for an installed release"`
	KubeVersion         string   `json:"kubeVersion,omitempty" jsonschema:"Kubernetes version used by Helm capability conditionals"`
	APIVersions         []string `json:"apiVersions,omitempty" jsonschema:"Kubernetes API capabilities used by Helm conditionals; repeat the full group/version values"`
	ValuesFiles         []string `json:"valuesFiles,omitempty" jsonschema:"Ordered repository-relative values layers, lowest to highest precedence"`
	EditValuesPath      string   `json:"editValuesPath,omitempty" jsonschema:"Repository-relative values file to edit; defaults only when unambiguous"`
	Mappings            []string `json:"mappings,omitempty" jsonschema:"Optional rendered JSON pointer=values JSON pointer mappings"`
}

type helmVerifyInput struct {
	PreviewID            string `json:"previewID" jsonschema:"Short-lived ID returned by preview-helm-fix"`
	Confirm              bool   `json:"confirm" jsonschema:"Must be true after approving creation of temporary shadow resources"`
	Mode                 string `json:"mode,omitempty" jsonschema:"isolated (default) or same-namespace"`
	ConfirmSameNamespace bool   `json:"confirmSameNamespace,omitempty" jsonschema:"Required only for approved same-namespace verification"`
}

type helmWriteInput struct {
	PreviewID string `json:"previewID" jsonschema:"ID returned by preview-helm-fix and verify-helm-fix"`
	Confirm   bool   `json:"confirm" jsonschema:"Must be true after reviewing the exact values diff and successful shadow verification"`
}

type helmPlanRecord struct {
	ID      string
	Request repo.HelmSourceRequest
	Plan    repo.HelmSourcePlan
	Finding analyzer.Finding
	Expires int64
}

type helmPlanRegistry struct {
	mu    sync.Mutex
	items map[string]helmPlanRecord
}

func newHelmPlanRegistry() *helmPlanRegistry {
	return &helmPlanRegistry{items: map[string]helmPlanRecord{}}
}
func (r *helmPlanRegistry) put(v helmPlanRecord) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, old := range r.items {
		if old.Expires < time.Now().Unix() {
			delete(r.items, id)
		}
	}
	r.items[v.ID] = v
}
func (r *helmPlanRegistry) take(id string, remove bool) (helmPlanRecord, bool) {
	if r == nil {
		return helmPlanRecord{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	v, ok := r.items[id]
	if !ok {
		return helmPlanRecord{}, false
	}
	if v.Expires < time.Now().Unix() {
		delete(r.items, id)
		return helmPlanRecord{}, false
	}
	if remove {
		delete(r.items, id)
	}
	return v, true
}

func addHelmSourceTools(server *sdk.Server, s Server) {
	addTool[helmSourceInput](server, s, "preview-helm-fix", "Prepare a Helm source repair for a supported shadow-verifiable workload fix. Render the configured chart, infer minimal values edits across the selected layers, validate that only the intended workload changes, and show the exact source diff. For command/args restoration, pass an operator-approved healthy startupBaselineYAML. If values are ambiguous, pass ordered valuesFiles, editValuesPath, or explicit mappings. No files or cluster resources are changed.")
	sdk.AddTool[helmVerifyInput, any](server, &sdk.Tool{Name: "verify-helm-fix", Description: "Run shadow verification for the exact certified Helm candidate from preview-helm-fix. Requires confirm=true before creating temporary resources. Default is isolated; same-namespace mode additionally requires confirmSameNamespace=true.", Annotations: &sdk.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: boolPointer(false)}}, func(ctx context.Context, req *sdk.CallToolRequest, input helmVerifyInput) (*sdk.CallToolResult, any, error) {
		ctx, cancel := context.WithTimeout(ctx, 12*time.Minute)
		defer cancel()
		v, err := s.verifyHelmFix(ctx, input)
		if err != nil {
			return nil, nil, err
		}
		safe, text, err := safeRepairResult(v)
		if err != nil {
			return nil, nil, err
		}
		return &sdk.CallToolResult{Content: []sdk.Content{&sdk.TextContent{Text: text}}, StructuredContent: safe}, nil, nil
	})
	sdk.AddTool[helmWriteInput, any](server, &sdk.Tool{Name: "write-helm-fix", Description: "Write the exact previously previewed Helm values change to the configured local source repository. Requires successful shadow verification and confirm=true. This changes source files only; Helm/GitOps reconciliation is a separate deployment action.", Annotations: &sdk.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: boolPointer(true)}}, func(ctx context.Context, req *sdk.CallToolRequest, input helmWriteInput) (*sdk.CallToolResult, any, error) {
		ctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		v, err := s.writeHelmFix(ctx, input)
		if err != nil {
			return nil, nil, err
		}
		safe, text, err := safeRepairResult(v)
		if err != nil {
			return nil, nil, err
		}
		return &sdk.CallToolResult{Content: []sdk.Content{&sdk.TextContent{Text: text}}, StructuredContent: safe}, nil, nil
	})
}

func (s Server) previewHelmFix(ctx context.Context, args map[string]any) (any, error) {
	if strings.TrimSpace(s.SourceRepo) == "" {
		return nil, errors.New("Helm source repair requires --mcp-source-repo at MCP server startup")
	}
	resource := stringArg(args, "resource")
	if err := allowResourceRef(resource); err != nil {
		return nil, err
	}
	var finding analyzer.Finding
	var err error
	if s.analyzeResource != nil {
		finding, err = s.analyzeResource(ctx, resource)
	} else {
		sa, scopeErr := s.repairAnalyzerForArgs(args, s.reader())
		if scopeErr != nil {
			return nil, scopeErr
		}
		finding, err = sa.AnalyzeResource(ctx, resource)
	}
	if err != nil {
		return nil, err
	}
	probePath, probePort := stringArg(args, "probePath"), stringArg(args, "probePort")
	if probePath != "" && !fix.ValidProbePath(probePath) {
		return nil, errors.New("probePath must be an absolute HTTP path of at most 2048 characters with no control characters")
	}
	if probePort != "" && !fix.ValidProbePort(probePort) {
		return nil, errors.New("probePort must be a numeric port from 1 to 65535")
	}
	if probePath != "" && probePort != "" {
		return nil, errors.New("probePath and probePort cannot be combined in one probe repair")
	}
	if probePath != "" && !strings.Contains(finding.Status, "ProbeFailure") {
		return nil, errors.New("probePath is only supported for a ProbeFailure finding")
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
		return nil, errors.New("a valid container name is required for a concrete probe repair")
	}
	plan := buildMCPPlan(ctx, s.reader(), finding, fix.ConcreteOptions{Container: container, ProbePath: probePath, ProbePort: probePort, Image: stringArg(args, "image"), MemoryRequest: stringArg(args, "memoryRequest"), MemoryLimit: stringArg(args, "memoryLimit"), CPURequest: stringArg(args, "cpuRequest"), EnvName: stringArg(args, "envName"), ConfigMap: stringArg(args, "configMap"), ConfigKey: stringArg(args, "configKey"), ConnectionHost: stringArg(args, "connectionHost"), ConnectionPort: stringArg(args, "connectionPort"), StartupBaselineYAML: stringArg(args, "startupBaselineYAML"), Strategy: stringArg(args, "strategy"), ForceRisky: boolArg(args, "forceRisky")})
	plan = withMCPAIRepairForHelm(ctx, s.reader(), finding, plan)
	if !plan.ApplyEligible && fix.SourceReviewAllowed(plan) {
		patch := plan.PatchYAML()
		if patch != "" && !strings.Contains(patch, "TODO_") && shadow.ValidateCandidatePatch(patch, plan.Strategy, plan.Resource, plan.Namespace) == nil {
			plan.BlockedReasons = nil
			plan.CanApply = true
			plan.ApplyEligible = true
			plan.Safe = true
			plan.Risk = "low"
		}
	}
	if !plan.ApplyEligible || !plan.CanApply || plan.Confidence < 90 || plan.Recovered {
		return nil, fmt.Errorf("Helm candidate is not eligible for source verification: %s", strings.Join(plan.BlockedReasons, "; "))
	}
	req, err := s.helmRequest(args, finding, plan)
	if err != nil {
		return nil, err
	}
	deps := mcpHelmDeps{server: s, finding: finding}
	helmPlan, err := repo.PrepareHelmSource(ctx, req, deps)
	if err != nil {
		return map[string]any{"status": helmPlan.Status, "serverValidation": helmPlan.ServerValidation, "warnings": helmPlan.Warnings, "error": err.Error()}, nil
	}
	if helmPlan.Status != "source-validated" {
		return map[string]any{"status": helmPlan.Status, "serverValidation": helmPlan.ServerValidation, "runtimeVerification": helmPlan.RuntimeVerification, "changedKeys": helmPlan.ChangedKeys, "preview": helmPlan.Preview, "warnings": helmPlan.Warnings}, nil
	}
	id, err := newHelmPreviewID()
	if err != nil {
		return nil, err
	}
	if s.helmPlans == nil {
		s.helmPlans = newHelmPlanRegistry()
	}
	s.helmPlans.put(helmPlanRecord{ID: id, Request: req, Plan: helmPlan, Finding: finding, Expires: time.Now().Unix() + 15*60})
	return map[string]any{"status": helmPlan.Status, "previewID": id, "resource": finding.ResourceKind + "/" + finding.ResourceName, "namespace": finding.Namespace, "release": req.Context.Release, "chart": req.Context.ChartPath, "valuesFile": helmPlan.Path, "changedKeys": helmPlan.ChangedKeys, "valuesDiff": helmPlan.Preview, "workloadPatch": req.Plan.PatchYAML(), "serverValidation": helmPlan.ServerValidation, "runtimeVerification": "not-run; call verify-helm-fix after explicit approval", "note": "No source or cluster changes were made."}, nil
}

func (s Server) verifyHelmFix(ctx context.Context, input helmVerifyInput) (any, error) {
	if !s.EnableShadow {
		return nil, errors.New("MCP shadow verification is disabled; restart the server with --mcp-shadow")
	}
	if !input.Confirm {
		return nil, errors.New("verify-helm-fix requires confirm=true after approval to create temporary shadow resources")
	}
	if input.Mode != "" && input.Mode != "isolated" && input.Mode != "same-namespace" {
		return nil, errors.New("mode must be isolated or same-namespace")
	}
	if input.Mode == "same-namespace" && !input.ConfirmSameNamespace {
		return nil, errors.New("same-namespace verification requires confirmSameNamespace=true")
	}
	record, ok := s.helmPlans.take(input.PreviewID, false)
	if !ok {
		return nil, errors.New("Helm preview expired; preview the source fix again")
	}
	req := record.Request
	req.VerifyRuntime = true
	deps := mcpHelmDeps{server: s, finding: record.Finding, mode: input.Mode, confirmSameNamespace: input.ConfirmSameNamespace}
	plan, err := repo.PrepareHelmSource(ctx, req, deps)
	if err != nil {
		return map[string]any{"status": "inconclusive", "error": err.Error(), "productionChanged": false}, nil
	}
	if plan.Status != "source-validated" || plan.RuntimeVerification != "shadow-verified" {
		return map[string]any{"status": "inconclusive", "sourceStatus": plan.Status, "runtimeVerification": plan.RuntimeVerification, "productionChanged": false}, nil
	}
	if plan.Preview != record.Plan.Preview || strings.Join(plan.ChangedKeys, "\x00") != strings.Join(record.Plan.ChangedKeys, "\x00") {
		return nil, errors.New("Helm values candidate changed since preview; create and review a fresh preview")
	}
	record.Plan = plan
	s.helmPlans.put(record)
	return map[string]any{"status": "passed", "previewID": record.ID, "resource": record.Finding.ResourceKind + "/" + record.Finding.ResourceName, "namespace": record.Finding.Namespace, "runtimeVerification": plan.RuntimeVerification, "serverValidation": plan.ServerValidation, "valuesDiff": plan.Preview, "productionChanged": false, "cleanup": "shadow verifier completed cleanup"}, nil
}

func (s Server) writeHelmFix(ctx context.Context, input helmWriteInput) (any, error) {
	if !s.EnableApply {
		return nil, errors.New("MCP source writes are disabled; restart the server with --mcp-apply")
	}
	if !input.Confirm {
		return nil, errors.New("write-helm-fix requires confirm=true after reviewing the values diff and successful shadow verification")
	}
	record, ok := s.helmPlans.take(input.PreviewID, true)
	if !ok {
		return nil, errors.New("Helm preview expired or was already used; preview again")
	}
	if record.Plan.RuntimeVerification != "shadow-verified" {
		return nil, errors.New("Helm source write is blocked until the exact candidate passes verify-helm-fix")
	}
	result, err := repo.WriteValidatedHelmSource(ctx, record.Plan, mcpHelmDeps{server: s, finding: record.Finding}, false)
	if err != nil {
		return nil, err
	}
	return map[string]any{"status": result.SourceStatus, "path": result.Path, "valuesDiff": result.Preview, "serverValidation": result.ServerValidation, "runtimeVerification": result.RuntimeVerification, "actions": result.Actions, "clusterChanged": false, "next": "Commit the source change and let Helm/GitOps reconcile it, or deploy through your existing Helm release workflow."}, nil
}

func (s Server) helmRequest(args map[string]any, f analyzer.Finding, p fix.Plan) (repo.HelmSourceRequest, error) {
	root, err := filepath.Abs(s.SourceRepo)
	if err != nil {
		return repo.HelmSourceRequest{}, errors.New("configured Helm source repository is unreadable")
	}
	chart := stringArg(args, "chartPath")
	release := stringArg(args, "release")
	loc, locErr := repo.IdentifyHelmSource(root, f)
	if chart == "" && locErr == nil && loc.ChartPath != "" {
		chart, _ = filepath.Rel(root, loc.ChartPath)
	}
	if release == "" {
		release = f.GitOps.HelmRelease
		if release == "" && locErr == nil {
			release = loc.Release
		}
	}
	if chart == "" || release == "" {
		return repo.HelmSourceRequest{}, errors.New("could not identify Helm chart/release; pass chartPath and release")
	}
	values := stringSliceArg(args, "valuesFiles")
	if len(values) == 0 && locErr == nil {
		if len(loc.ValuesFiles) == 1 {
			values = []string{relativeHelmPath(root, loc.ValuesFiles[0])}
		} else if len(loc.ValuesFiles) > 1 {
			return repo.HelmSourceRequest{}, errors.New("Helm values layers are ambiguous; pass valuesFiles in their exact Helm precedence order")
		}
	}
	if len(values) == 0 {
		values = []string{filepath.Join(chart, "values.yaml")}
	}
	edit := stringArg(args, "editValuesPath")
	if edit == "" {
		edit = values[len(values)-1]
	}
	mode := stringArg(args, "renderMode")
	if mode == "" {
		mode = "upgrade"
	}
	ctx := repo.HelmRenderContext{RepoPath: root, ChartPath: chart, Release: release, Namespace: f.Namespace, EditValuesPath: edit, ValuesFiles: values, RenderMode: mode, KubeVersion: stringArg(args, "kubeVersion"), APIVersions: stringSliceArg(args, "apiVersions")}
	mappings := []repo.HelmMapping{}
	for _, entry := range stringSliceArg(args, "mappings") {
		pair := strings.Split(entry, "=")
		if len(pair) != 2 || !strings.HasPrefix(pair[0], "/") || !strings.HasPrefix(pair[1], "/") {
			return repo.HelmSourceRequest{}, errors.New("mappings must use rendered JSON pointer=values JSON pointer")
		}
		mappings = append(mappings, repo.HelmMapping{FieldPointer: pair[0], ValuesPointer: pair[1]})
	}
	return repo.HelmSourceRequest{Context: ctx, Finding: f, Plan: p, Mappings: mappings}, nil
}

func relativeHelmPath(root, path string) string {
	if filepath.IsAbs(path) {
		if rel, err := filepath.Rel(root, path); err == nil {
			return rel
		}
	}
	return path
}
func newHelmPreviewID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
func stringSliceArg(args map[string]any, key string) []string {
	var raw []any
	switch value := args[key].(type) {
	case []any:
		raw = value
	case []string:
		for _, s := range value {
			raw = append(raw, s)
		}
	}
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

type mcpHelmDeps struct {
	server               Server
	finding              analyzer.Finding
	mode                 string
	confirmSameNamespace bool
}

func (d mcpHelmDeps) Renderer() repo.HelmRenderer { return repo.NewHelmRenderer() }
func (d mcpHelmDeps) ReadTarget(ctx context.Context, key repo.ResourceKey) (map[string]any, error) {
	return d.server.reader().GetResource(ctx, key.Namespace, key.Kind+"/"+key.Name)
}
func (d mcpHelmDeps) Scope(ctx context.Context, key repo.ResourceKey) (bool, error) {
	path := "/apis/" + key.APIVersion
	if !strings.Contains(key.APIVersion, "/") {
		path = "/api/" + key.APIVersion
	}
	raw, err := d.server.reader().Run(ctx, "get", "--raw", path)
	if err != nil {
		return false, errors.New("API resource scope discovery unavailable")
	}
	var list struct {
		Resources []struct {
			Kind, Name string
			Namespaced bool
		} `json:"resources"`
	}
	if json.Unmarshal(raw, &list) != nil {
		return false, errors.New("invalid API resource discovery")
	}
	for _, r := range list.Resources {
		if r.Kind == key.Kind && !strings.Contains(r.Name, "/") {
			return r.Namespaced, nil
		}
	}
	return false, errors.New("rendered kind scope is unknown")
}
func (d mcpHelmDeps) ServerValidate(ctx context.Context, patch string) (repo.HelmValidation, error) {
	var obj map[string]any
	if err := json.Unmarshal([]byte(patch), &obj); err != nil {
		if err := yaml.Unmarshal([]byte(patch), &obj); err != nil {
			return repo.HelmValidation{}, errors.New("invalid candidate yaml")
		}
	}
	meta, _ := obj["metadata"].(map[string]any)
	if meta == nil {
		return repo.HelmValidation{}, errors.New("candidate metadata required")
	}
	ns, _ := meta["namespace"].(string)
	name, _ := meta["name"].(string)
	kind, _ := obj["kind"].(string)
	if ns == "" || name == "" || kind == "" {
		return repo.HelmValidation{}, errors.New("candidate identity is incomplete")
	}
	live, err := d.server.reader().GetResource(ctx, ns, kind+"/"+name)
	if err != nil {
		return repo.HelmValidation{}, errors.New("admission target unreadable")
	}
	lm, _ := live["metadata"].(map[string]any)
	uid, _ := lm["uid"].(string)
	rv, _ := lm["resourceVersion"].(string)
	if uid == "" || rv == "" {
		return repo.HelmValidation{}, errors.New("admission requires target UID and resource version")
	}
	meta["uid"], meta["resourceVersion"] = uid, rv
	raw, err := json.Marshal(obj)
	if err != nil {
		return repo.HelmValidation{}, err
	}
	f, err := os.CreateTemp("", "fixora-mcp-helm-admission-*.json")
	if err != nil {
		return repo.HelmValidation{}, err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(raw); err != nil {
		f.Close()
		return repo.HelmValidation{}, err
	}
	if err = f.Close(); err != nil {
		return repo.HelmValidation{}, err
	}
	admitted, err := d.server.Kubectl.Run(ctx, "apply", "--server-side", "--force-conflicts", "--field-manager=fixora-mcp-source-validation", "--dry-run=server", "-f", f.Name(), "-o", "json")
	if err != nil {
		return repo.HelmValidation{}, errors.New("server dry-run rejected or unavailable; source remains unchanged")
	}
	var result map[string]any
	if json.Unmarshal(admitted, &result) != nil {
		return repo.HelmValidation{}, errors.New("invalid admitted target")
	}
	rm, _ := result["metadata"].(map[string]any)
	if rm["uid"] != uid {
		return repo.HelmValidation{}, errors.New("admitted target identity changed")
	}
	return repo.HelmValidation{Status: "passed", Admitted: result}, nil
}
func (d mcpHelmDeps) ShadowVerify(ctx context.Context, p fix.Plan, patch string) (*repairpolicy.Receipt, error) {
	mode := d.mode
	if mode == "" {
		mode = "isolated"
	}
	egress := "deny"
	if mode == "same-namespace" {
		if !d.confirmSameNamespace {
			return nil, errors.New("same-namespace verification was not approved")
		}
		egress = "inherit"
	}
	obj, err := d.server.reader().GetResource(ctx, p.Namespace, p.Resource)
	if err != nil {
		return nil, err
	}
	meta, _ := obj["metadata"].(map[string]any)
	uid, _ := meta["uid"].(string)
	rv, _ := meta["resourceVersion"].(string)
	if uid == "" || rv == "" {
		return nil, errors.New("shadow verification requires target UID and resource version")
	}
	client, err := d.server.typedClientForSandbox()
	if err != nil {
		return nil, err
	}
	runner := d.server.runShadow
	if runner == nil {
		runner = shadow.Run
	}
	result, err := runner(ctx, client, shadow.Request{Namespace: p.Namespace, Resource: p.Resource, Patch: patch, Finding: d.finding, Plan: p, Timeout: 10 * time.Minute, Egress: egress, Delivery: shadow.DeliveryPatch, Redact: true, SameNamespace: mode == "same-namespace"})
	if err != nil || !result.Verified || result.PolicyReceipt == nil {
		return nil, errors.New("Helm source candidate did not pass shadow verification")
	}
	fresh, err := d.server.reader().GetResource(ctx, p.Namespace, p.Resource)
	if err != nil {
		return nil, err
	}
	fm, _ := fresh["metadata"].(map[string]any)
	if fm["uid"] != uid || fm["resourceVersion"] != rv {
		return nil, errors.New("live target changed during Helm candidate verification")
	}
	return result.PolicyReceipt, nil
}

func withMCPAIRepairForHelm(ctx context.Context, reader kube.Reader, finding analyzer.Finding, fallback fix.Plan) fix.Plan {
	return withMCPAIRepairMode(ctx, reader, finding, fallback, true)
}
