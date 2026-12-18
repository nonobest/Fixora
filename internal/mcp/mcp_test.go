package mcp

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/fixora/kubectl-fixora/internal/analyzer"
	"github.com/fixora/kubectl-fixora/internal/config"
	"github.com/fixora/kubectl-fixora/internal/fix"
	"github.com/fixora/kubectl-fixora/internal/kube"
	"github.com/fixora/kubectl-fixora/internal/shadow"
	"io"
	"strings"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

func connectTestClient(t *testing.T, version string) *sdk.ClientSession {
	return connectServerTestClient(t, version, Server{})
}

func TestShadowRecoveryNextStepOffersGuardedEKSFallback(t *testing.T) {
	result := shadow.Result{Status: shadow.VerificationBlocked, Isolation: &shadow.IsolationReport{
		Status:  string(shadow.VerificationBlocked),
		Summary: "sandbox egress deny control was inconclusive: TCP connectivity still works after default-deny policy",
	}}
	got := shadowRecoveryNextStep(result, "isolated")
	if !strings.Contains(got, "EKS CNI NetworkPolicy agent") || !strings.Contains(got, "continueWithoutNetworkPolicy=true") || !strings.Contains(got, "network isolation is unproven") {
		t.Fatalf("missing safe recovery guidance: %q", got)
	}
	if got := shadowRecoveryNextStep(result, "same-namespace"); got != "" {
		t.Fatalf("same-namespace failure should not recommend the same fallback: %q", got)
	}
	result.Isolation.Summary = "candidate Pod did not become Ready"
	if got := shadowRecoveryNextStep(result, "isolated"); got != "" {
		t.Fatalf("unrelated failure should not get NetworkPolicy-specific guidance: %q", got)
	}
}

func TestFilesystemPreviewRequiresExplicitCacheAndPermissionReview(t *testing.T) {
	finding := analyzer.Finding{ResourceKind: "Deployment", ResourceName: "report-cache", Namespace: "fixora-demo", Status: "PermissionDenied"}
	reader := &fakeReader{resource: map[string]any{"spec": map[string]any{"template": map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"name": "report-api"}}}}}}}
	missing := buildMCPPlan(context.Background(), reader, finding, fix.ConcreteOptions{Strategy: "filesystem", Container: "report-api", CacheDirectory: "/var/cache", CacheGroup: 1000, ConfirmTransientCache: true})
	if missing.ApplyEligible || !strings.Contains(missing.PatchYAML(), "No patch generated") {
		t.Fatalf("missing writable confirmation produced a patch: %+v", missing)
	}
	valid := buildMCPPlan(context.Background(), reader, finding, fix.ConcreteOptions{Strategy: "filesystem", Container: "report-api", CacheDirectory: "/var/cache", CacheGroup: 1000, ConfirmTransientCache: true, ConfirmCacheWritable: true})
	if !valid.ApplyEligible || valid.Strategy != "filesystem" || !strings.Contains(valid.PatchYAML(), "mountPath: /var/cache") {
		t.Fatalf("confirmed cache repair did not produce a concrete patch: %+v", valid)
	}
	if err := shadow.ValidateCandidatePatch(valid.PatchYAML(), valid.Strategy, valid.Resource, valid.Namespace); err != nil {
		t.Fatalf("shadow rejected generated filesystem repair: %v", err)
	}
}

func TestHelmReadinessPortCandidateCanEnterSourcePreview(t *testing.T) {
	finding := analyzer.Finding{ResourceKind: "Deployment", ResourceName: "demo-catalog-catalog", Namespace: "fixora-demo", Status: "ProbeFailure", GitOps: analyzer.GitOpsHints{ManagedBy: "Helm", HelmRelease: "demo-catalog", TargetAdvice: "Update the Helm source."}, Evidence: []analyzer.Evidence{
		{Label: "Probe container", Value: "catalog-api"},
		{Label: "Probe kind", Value: "readiness"},
		{Label: "Probe handler", Value: "httpGet"},
		{Label: "Container ports", Value: "8080"},
		{Label: "Readiness probe port", Value: "8081"},
		{Label: "Readiness probe port mismatch", Value: "connection refused on 8081"},
	}}
	plan := buildMCPPlan(context.Background(), &fakeReader{}, finding, fix.ConcreteOptions{Container: "catalog-api", ProbePort: "8080"})
	if plan.Confidence < 90 || !hasGuardrail(plan, "shadow-required") || !hasGuardrail(plan, "reviewed-readiness-port") {
		t.Fatalf("expected a concrete shadow-gated Helm candidate, got %+v", plan)
	}
	if !plan.ApplyEligible && !fix.SourceReviewAllowed(plan) {
		t.Fatalf("expected Helm preview eligibility, got blocked reasons %v", plan.BlockedReasons)
	}
}

func connectServerTestClient(t *testing.T, version string, configured Server) *sdk.ClientSession {
	t.Helper()
	serverTransport, clientTransport := sdk.NewInMemoryTransports()
	server := configured.newSDKServer()
	serverSession, err := server.Connect(context.Background(), serverTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = serverSession.Close() })
	client := sdk.NewClient(&sdk.Implementation{Name: "fixora-test", Version: "1.0"}, nil)
	session, err := client.Connect(context.Background(), clientTransport, &sdk.ClientSessionOptions{ProtocolVersion: version})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

func TestSDKProtocolToolsAndResources(t *testing.T) {
	for _, version := range []string{"2025-11-25", "2026-07-28"} {
		t.Run(version, func(t *testing.T) {
			session := connectTestClient(t, version)
			if got := session.InitializeResult().ProtocolVersion; got != version {
				t.Fatalf("negotiated %q, want %q", got, version)
			}
			listed, err := session.ListTools(context.Background(), nil)
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, tool := range listed.Tools {
				if tool.Name == "analyze" {
					found = true
					if tool.InputSchema == nil || tool.Annotations == nil || !tool.Annotations.ReadOnlyHint {
						t.Fatalf("incomplete tool metadata: %#v", tool)
					}
				}
			}
			if !found {
				t.Fatal("analyze tool missing")
			}
			call, err := session.CallTool(context.Background(), &sdk.CallToolParams{Name: "config", Arguments: map[string]any{}})
			if err != nil || call == nil || call.IsError || len(call.Content) == 0 || call.StructuredContent == nil {
				t.Fatalf("call=%#v err=%v", call, err)
			}
			resources, err := session.ListResources(context.Background(), nil)
			if err != nil || len(resources.Resources) == 0 {
				t.Fatalf("resources=%#v err=%v", resources, err)
			}
			resource, err := session.ReadResource(context.Background(), &sdk.ReadResourceParams{URI: "fixora://config"})
			if err != nil || len(resource.Contents) != 1 {
				t.Fatalf("resource=%#v err=%v", resource, err)
			}
			prompts, err := session.ListPrompts(context.Background(), nil)
			if err != nil || len(prompts.Prompts) == 0 {
				t.Fatalf("prompts=%#v err=%v", prompts, err)
			}
			prompt, err := session.GetPrompt(context.Background(), &sdk.GetPromptParams{Name: "troubleshoot-pod", Arguments: map[string]string{"pod": "api"}})
			if err != nil || len(prompt.Messages) == 0 {
				t.Fatalf("prompt=%#v err=%v", prompt, err)
			}
		})
	}
}

func TestHelmSourceToolsRequireConfiguredRepository(t *testing.T) {
	t.Run("configured", func(t *testing.T) {
		session := connectServerTestClient(t, "2026-07-28", Server{SourceRepo: t.TempDir(), EnableShadow: true})
		listed, err := session.ListTools(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]bool{"preview-helm-fix": false, "verify-helm-fix": false, "write-helm-fix": false}
		for _, tool := range listed.Tools {
			if _, ok := want[tool.Name]; ok {
				want[tool.Name] = true
			}
		}
		for name, found := range want {
			if !found {
				t.Errorf("Helm MCP tool %q was not registered", name)
			}
		}
	})
	t.Run("unconfigured", func(t *testing.T) {
		session := connectServerTestClient(t, "2026-07-28", Server{})
		listed, err := session.ListTools(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, tool := range listed.Tools {
			if strings.Contains(tool.Name, "helm-fix") {
				t.Errorf("Helm source tool %q exposed without repository configuration", tool.Name)
			}
		}
	})
}

func TestPublicHelmCompareIsAvailableWithoutSourceRepository(t *testing.T) {
	session := connectServerTestClient(t, "2026-07-28", Server{})
	listed, err := session.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range listed.Tools {
		if tool.Name == "compare-public-helm" {
			if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint {
				t.Fatal("public chart comparison must be read-only")
			}
			return
		}
	}
	t.Fatal("public chart comparison tool missing")
}

func TestPublicHelmNamespaceResolution(t *testing.T) {
	item := func(name, namespace string) map[string]any {
		return map[string]any{"metadata": map[string]any{"name": name, "namespace": namespace}}
	}
	reader := &fakeReader{items: []map[string]any{item("api", "payments"), item("other", "other")}}
	ns, err := publicHelmNamespace(context.Background(), reader, "deployment/api")
	if err != nil || ns != "payments" {
		t.Fatalf("namespace=%q err=%v", ns, err)
	}
	reader.items = append(reader.items, item("api", "staging"))
	if _, err := publicHelmNamespace(context.Background(), reader, "deployment/api"); err == nil {
		t.Fatal("ambiguous namespace must be reported")
	}
	if _, err := publicHelmNamespace(context.Background(), reader, "deployment/missing"); err == nil {
		t.Fatal("missing workload must be reported")
	}
}

type fakeReader struct {
	resource map[string]any
	items    []map[string]any
	events   []kube.Event
	logs     string
	err      error
	calls    int
}

func (f *fakeReader) GetPods(context.Context, string, bool) (kube.PodList, error) {
	return kube.PodList{}, f.err
}
func (f *fakeReader) GetPod(context.Context, string, string) (kube.Pod, error) {
	return kube.Pod{}, f.err
}
func (f *fakeReader) GetResource(context.Context, string, string) (map[string]any, error) {
	f.calls++
	return f.resource, f.err
}
func (f *fakeReader) GetResourceItems(context.Context, string, bool, string) ([]map[string]any, error) {
	f.calls++
	return f.items, f.err
}
func (f *fakeReader) GetEvents(context.Context, string, string) ([]kube.Event, error) {
	f.calls++
	return f.events, f.err
}
func (f *fakeReader) GetNodes(context.Context) ([]kube.Node, error) { return nil, f.err }

func TestMCPAIRepairRecognizesNestedControllerPodSpec(t *testing.T) {
	patch := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: custom-readiness
  namespace: fixora-ai-tests
spec:
  template:
    spec:
      containers:
      - name: http-api
        readinessProbe:
          httpGet:
            path: /health
            port: 9090
`
	_, obj, err := bindMCPPatchIdentity(map[string]any{
		"apiVersion": "apps/v1", "kind": "Deployment",
		"metadata": map[string]any{"name": "custom-readiness", "namespace": "fixora-ai-tests"},
	}, patch)
	if err != nil {
		t.Fatal(err)
	}
	if got := mcpAIPatchStrategy(obj); got != "probe" {
		t.Fatalf("strategy = %q, want probe", got)
	}
	if err := shadow.ValidateCandidatePatch(patch, "probe", "Deployment/custom-readiness", "fixora-ai-tests"); err != nil {
		t.Fatalf("valid Deployment probe patch rejected: %v", err)
	}
	live := map[string]any{
		"apiVersion": "apps/v1", "kind": "Deployment",
		"metadata": map[string]any{"name": "custom-readiness", "namespace": "fixora-ai-tests"},
		"spec": map[string]any{"template": map[string]any{"spec": map[string]any{
			"containers": []any{map[string]any{"name": "http-api", "readinessProbe": map[string]any{"httpGet": map[string]any{"path": "/not-ready", "port": 9090}}}},
		}}},
	}
	if err := validateMCPAIPatchAgainstLive(context.Background(), &fakeReader{resource: live}, live, obj, "probe"); err != nil {
		t.Fatalf("valid nested workload patch failed live validation: %v", err)
	}
}

func TestMCPAIRepairSupportsCombinedSafeWorkloadChanges(t *testing.T) {
	patch := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: prod
spec:
  template:
    spec:
      containers:
      - name: api
        image: ghcr.io/acme/api:v2
        resources:
          requests:
            cpu: 100m
        readinessProbe:
          httpGet:
            path: /health
            port: 8080
`
	_, obj, err := bindMCPPatchIdentity(map[string]any{
		"apiVersion": "apps/v1", "kind": "Deployment",
		"metadata": map[string]any{"name": "api", "namespace": "prod"},
	}, patch)
	if err != nil {
		t.Fatal(err)
	}
	if got := mcpAIPatchStrategy(obj); got != "dynamic" {
		t.Fatalf("strategy = %q, want dynamic for combined safe changes", got)
	}
	if err := shadow.ValidateCandidatePatch(patch, "dynamic", "Deployment/api", "prod"); err != nil {
		t.Fatalf("combined safe candidate rejected: %v", err)
	}
	plan := fix.WithValidatedAIPatch(fix.Plan{Resource: "Deployment/api", Namespace: "prod", Strategy: "dynamic"}, patch, 95)
	if !plan.ApplyEligible || !plan.CanApply {
		t.Fatalf("validated dynamic candidate did not enter the guarded shadow/apply workflow: %+v", plan)
	}
}
func (f *fakeReader) Logs(context.Context, string, string, bool) (string, error) {
	f.calls++
	return f.logs, f.err
}
func (f *fakeReader) Run(context.Context, ...string) ([]byte, error) { return nil, f.err }

func callTestTool(t *testing.T, session *sdk.ClientSession, name string, args map[string]any) *sdk.CallToolResult {
	t.Helper()
	result, err := session.CallTool(context.Background(), &sdk.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	return result
}
func resultText(result *sdk.CallToolResult) string {
	if len(result.Content) == 0 {
		return ""
	}
	text, ok := result.Content[0].(*sdk.TextContent)
	if !ok {
		return ""
	}
	return text.Text
}

func TestMCPRawReadsAreScopedAndRedacted(t *testing.T) {
	reader := &fakeReader{resource: map[string]any{"kind": "Pod", "metadata": map[string]any{"name": "api", "namespace": "prod"}, "spec": map[string]any{"containers": []any{map[string]any{"name": "api", "env": []any{map[string]any{"name": "PASSWORD", "value": "hunter2"}}}}}}, logs: "password=hunter2", events: []kube.Event{{Metadata: kube.ObjectMeta{Namespace: "prod"}, Message: "password=hunter2"}}}
	session := connectServerTestClient(t, "2025-11-25", Server{Reader: reader, AnalyzerOpt: analyzer.Options{Namespace: "prod", Redact: true}})
	for _, resource := range []string{"secret/db", "widgets.example.com/x"} {
		res := callTestTool(t, session, "get-resource", map[string]any{"resource": resource})
		if !res.IsError {
			t.Fatalf("%s should be denied: %s", resource, resultText(res))
		}
	}
	if reader.calls != 0 {
		t.Fatalf("denied resources hit reader %d times", reader.calls)
	}
	deniedList := callTestTool(t, session, "list-resources", map[string]any{"type": "secrets"})
	if !deniedList.IsError || reader.calls != 0 {
		t.Fatalf("Secret list bypassed guard: %#v calls=%d", deniedList, reader.calls)
	}
	res := callTestTool(t, session, "get-resource", map[string]any{"resource": "pod/api"})
	if res.IsError || strings.Contains(resultText(res), "hunter2") {
		t.Fatalf("resource not redacted: %s", resultText(res))
	}
	res = callTestTool(t, session, "get-logs", map[string]any{"pod": "api", "namespace": "other"})
	if !res.IsError {
		t.Fatal("cross-namespace logs allowed")
	}
	res = callTestTool(t, session, "get-logs", map[string]any{"pod": "api"})
	if res.IsError || strings.Contains(resultText(res), "hunter2") {
		t.Fatalf("logs not redacted: %s", resultText(res))
	}
	res = callTestTool(t, session, "list-events", map[string]any{})
	if res.IsError || strings.Contains(resultText(res), "hunter2") {
		t.Fatalf("events not redacted: %s", resultText(res))
	}
	reader.err = errors.New("forbidden")
	res = callTestTool(t, session, "get-logs", map[string]any{"pod": "api"})
	if !res.IsError || !strings.Contains(resultText(res), "forbidden") {
		t.Fatalf("read error hidden: %#v", res)
	}
}

type configMapReadReader struct {
	*fakeReader
	configMap map[string]any
}

func (r *configMapReadReader) GetResource(_ context.Context, _ string, resource string) (map[string]any, error) {
	r.calls++
	if resource == "configmap/app" {
		return r.configMap, nil
	}
	return nil, fmt.Errorf("unexpected resource %s", resource)
}

func TestMCPConfigMapReadReturnsKeysWithoutValues(t *testing.T) {
	reader := &configMapReadReader{fakeReader: &fakeReader{}, configMap: map[string]any{
		"apiVersion": "v1", "kind": "ConfigMap",
		"metadata":   map[string]any{"name": "app", "namespace": "prod", "resourceVersion": "8", "annotations": map[string]any{"private": "hidden annotation"}},
		"data":       map[string]any{"LOG_LEVEL": "info", "PASSWORD": "hunter2"},
		"binaryData": map[string]any{"trust-bundle": "encoded-secret"}, "immutable": false,
	}}
	session := connectServerTestClient(t, "2025-11-25", Server{Reader: reader, AnalyzerOpt: analyzer.Options{Namespace: "prod", Redact: true}})
	result := callTestTool(t, session, "get-resource", map[string]any{"resource": "configmap/app"})
	if result.IsError {
		t.Fatalf("ConfigMap summary read failed: %s", resultText(result))
	}
	text := resultText(result)
	for _, secret := range []string{"info", "hunter2", "encoded-secret", "hidden annotation"} {
		if strings.Contains(text, secret) {
			t.Fatalf("ConfigMap read exposed %q: %s", secret, text)
		}
	}
	if !strings.Contains(text, "LOG_LEVEL") || !strings.Contains(text, "PASSWORD") || !strings.Contains(text, "trust-bundle") {
		t.Fatalf("ConfigMap key names missing: %s", text)
	}
	listed := callTestTool(t, session, "list-resources", map[string]any{"type": "configmaps"})
	if !listed.IsError || reader.calls != 1 {
		t.Fatalf("ConfigMap listing must remain unavailable: %#v calls=%d", listed, reader.calls)
	}
}

func TestMCPShadowRequiresConfirmationAndEligiblePlan(t *testing.T) {
	typedCalls := 0
	runnerCalls := 0
	server := Server{
		EnableShadow: true,
		analyzeResource: func(context.Context, string) (analyzer.Finding, error) {
			return analyzer.Finding{Namespace: "prod", ResourceKind: "Deployment", ResourceName: "api", Status: "CrashLoopBackOff"}, nil
		},
		newTypedClient: func() (*kube.TypedClient, error) { typedCalls++; return &kube.TypedClient{}, nil },
		runShadow: func(context.Context, *kube.TypedClient, shadow.Request) (shadow.Result, error) {
			runnerCalls++
			return shadow.Result{}, nil
		},
	}
	session := connectServerTestClient(t, "2025-11-25", server)
	args := map[string]any{"resource": "deployment/api", "confirm": false, "container": "api", "image": "ghcr.io/acme/api:v2", "expectedTargetUID": "uid-api", "expectedResourceVersion": "rv-7", "expectedPatchSHA256": strings.Repeat("a", 64)}
	result := callTestTool(t, session, "shadow-verify", args)
	if !result.IsError {
		t.Fatal("missing confirmation accepted")
	}
	args["confirm"] = true
	result = callTestTool(t, session, "shadow-verify", args)
	if !result.IsError {
		t.Fatal("review-only plan accepted")
	}
	if typedCalls != 0 || runnerCalls != 0 {
		t.Fatalf("side effects before gate: typed=%d runner=%d", typedCalls, runnerCalls)
	}
}

func TestMCPShadowValidationErrorKeepsRequestedTargetInSummary(t *testing.T) {
	server := Server{EnableShadow: true}
	session := connectServerTestClient(t, "2025-11-25", server)
	result := callTestTool(t, session, "shadow-verify", map[string]any{
		"resource": "custom-readiness", "namespace": "fixora-ai-tests", "confirm": true,
		"expectedTargetUID": "uid", "expectedResourceVersion": "rv", "expectedPatchSHA256": strings.Repeat("a", 64),
	})
	text := resultText(result)
	if !result.IsError || !strings.Contains(text, "custom-readiness") || !strings.Contains(text, "fixora-ai-tests") || !strings.Contains(text, "resource must be kind/name") {
		t.Fatalf("validation error should identify the requested target and namespace: %#v text=%q", result, text)
	}
}

func TestMCPShadowRejectsChangedPreviewBeforeCreatingResources(t *testing.T) {
	reader, preview := shadowPreviewForTest(t)
	preview["expectedPatchSHA256"] = strings.Repeat("0", 64)
	preview["confirm"] = true
	preview["container"] = "api"
	preview["image"] = "ghcr.io/acme/api:v2"
	typedCalls, runnerCalls := 0, 0
	server := Server{
		EnableShadow: true,
		Reader:       reader,
		analyzeResource: func(context.Context, string) (analyzer.Finding, error) {
			return analyzer.Finding{Namespace: "prod", ResourceKind: "Deployment", ResourceName: "api", Status: "ImagePullBackOff"}, nil
		},
		newTypedClient: func() (*kube.TypedClient, error) { typedCalls++; return &kube.TypedClient{}, nil },
		runShadow: func(context.Context, *kube.TypedClient, shadow.Request) (shadow.Result, error) {
			runnerCalls++
			return shadow.Result{}, nil
		},
	}
	session := connectServerTestClient(t, "2025-11-25", server)
	result := callTestTool(t, session, "shadow-verify", preview)
	if !result.IsError || !strings.Contains(resultText(result), "repair patch changed since preview") || typedCalls != 0 || runnerCalls != 0 {
		t.Fatalf("changed patch must be rejected before Kubernetes work: result=%#v typed=%d runner=%d", result, typedCalls, runnerCalls)
	}
}

func TestMCPShadowRejectsStaleTargetBeforeCreatingResources(t *testing.T) {
	reader, preview := shadowPreviewForTest(t)
	preview["expectedResourceVersion"] = "rv-stale"
	preview["confirm"] = true
	preview["container"] = "api"
	preview["image"] = "ghcr.io/acme/api:v2"
	typedCalls, runnerCalls := 0, 0
	server := Server{
		EnableShadow: true,
		Reader:       reader,
		analyzeResource: func(context.Context, string) (analyzer.Finding, error) {
			return analyzer.Finding{Namespace: "prod", ResourceKind: "Deployment", ResourceName: "api", Status: "ImagePullBackOff"}, nil
		},
		newTypedClient: func() (*kube.TypedClient, error) { typedCalls++; return &kube.TypedClient{}, nil },
		runShadow: func(context.Context, *kube.TypedClient, shadow.Request) (shadow.Result, error) {
			runnerCalls++
			return shadow.Result{}, nil
		},
	}
	session := connectServerTestClient(t, "2025-11-25", server)
	result := callTestTool(t, session, "shadow-verify", preview)
	if !result.IsError || !strings.Contains(resultText(result), "target changed since preview") || typedCalls != 0 || runnerCalls != 0 {
		t.Fatalf("stale target must be rejected before Kubernetes shadow resources: result=%#v typed=%d runner=%d", result, typedCalls, runnerCalls)
	}
}

func TestMCPShadowSameNamespaceRequiresSeparateConfirmation(t *testing.T) {
	server := Server{EnableShadow: true}
	session := connectServerTestClient(t, "2025-11-25", server)
	result := callTestTool(t, session, "shadow-verify", map[string]any{
		"resource": "deployment/api", "namespace": "prod", "confirm": true, "mode": "same-namespace",
		"expectedTargetUID": "uid", "expectedResourceVersion": "rv", "expectedPatchSHA256": strings.Repeat("a", 64),
	})
	if !result.IsError || !strings.Contains(resultText(result), "confirmSameNamespace=true") {
		t.Fatalf("same-namespace mode must require separate approval: %#v text=%q", result, resultText(result))
	}
}

func TestMCPShadowRunsIsolatedAndReturnsMinimalSummary(t *testing.T) {
	typedCalls := 0
	runnerCalls := 0
	reader, preview := shadowPreviewForTest(t)
	server := Server{
		EnableShadow: true,
		Reader:       reader,
		analyzeResource: func(context.Context, string) (analyzer.Finding, error) {
			return analyzer.Finding{Namespace: "prod", ResourceKind: "Deployment", ResourceName: "api", Status: "ImagePullBackOff"}, nil
		},
		newTypedClient: func() (*kube.TypedClient, error) { typedCalls++; return &kube.TypedClient{}, nil },
		runShadow: func(_ context.Context, _ *kube.TypedClient, req shadow.Request) (shadow.Result, error) {
			runnerCalls++
			if req.Keep || req.Retries != 0 || req.AI != nil || req.Delivery != shadow.DeliveryPatch || req.Namespace != "prod" || req.Egress != "deny" {
				t.Fatalf("unsafe request: %#v", req)
			}
			return shadow.Result{Verified: true, Parity: 95, Resource: req.Resource, Namespace: req.Namespace, VerifiedPatch: "password=hunter2", Attempts: []shadow.Attempt{{Logs: []string{"password=hunter2"}}}, Cleanup: []string{"deleted pod/fixora-shadow"}}, nil
		},
	}
	session := connectServerTestClient(t, "2025-11-25", server)
	for key, value := range map[string]any{"confirm": true, "container": "api", "image": "ghcr.io/acme/api:v2"} {
		preview[key] = value
	}
	result := callTestTool(t, session, "shadow-verify", preview)
	if result.IsError || typedCalls != 1 || runnerCalls != 1 {
		t.Fatalf("result=%#v text=%q typed=%d runner=%d", result, resultText(result), typedCalls, runnerCalls)
	}
	text := resultText(result)
	if strings.Contains(text, "hunter2") || strings.Contains(text, "verifiedPatch") || strings.Contains(text, "logs") || !strings.Contains(text, "verified") {
		t.Fatalf("unsafe summary: %s", text)
	}
}

func TestMCPShadowFailurePreservesCleanupSummary(t *testing.T) {
	reader, preview := shadowPreviewForTest(t)
	server := Server{
		EnableShadow: true,
		Reader:       reader,
		analyzeResource: func(context.Context, string) (analyzer.Finding, error) {
			return analyzer.Finding{Namespace: "prod", ResourceKind: "Deployment", ResourceName: "api", Status: "ImagePullBackOff"}, nil
		},
		newTypedClient: func() (*kube.TypedClient, error) { return &kube.TypedClient{}, nil },
		runShadow: func(_ context.Context, _ *kube.TypedClient, req shadow.Request) (shadow.Result, error) {
			return shadow.Result{Verified: true, Resource: req.Resource, Namespace: req.Namespace, Cleanup: []string{"failed to delete networkpolicy/fixora-shadow"}}, errors.New("shadow cleanup failed")
		},
	}
	session := connectServerTestClient(t, "2025-11-25", server)
	for key, value := range map[string]any{"confirm": true, "container": "api", "image": "ghcr.io/acme/api:v2"} {
		preview[key] = value
	}
	result := callTestTool(t, session, "shadow-verify", preview)
	if !result.IsError || !strings.Contains(resultText(result), "failed to delete networkpolicy/fixora-shadow") {
		t.Fatalf("cleanup failure absent from MCP error: %#v text=%q", result, resultText(result))
	}
}

func shadowPreviewForTest(t *testing.T) (*fakeReader, map[string]any) {
	t.Helper()
	finding := analyzer.Finding{Namespace: "prod", ResourceKind: "Deployment", ResourceName: "api", Status: "ImagePullBackOff"}
	reader := &fakeReader{resource: map[string]any{"metadata": map[string]any{"uid": "uid-api", "resourceVersion": "rv-7"}}}
	plan := buildMCPPlan(context.Background(), reader, finding, fix.ConcreteOptions{Container: "api", Image: "ghcr.io/acme/api:v2"})
	digest := sha256.Sum256([]byte(plan.PatchYAML()))
	return reader, map[string]any{
		"resource": "deployment/api", "namespace": "prod", "expectedTargetUID": "uid-api",
		"expectedResourceVersion": "rv-7", "expectedPatchSHA256": hex.EncodeToString(digest[:]),
	}
}

func TestMCPShadowToolHiddenByDefault(t *testing.T) {
	session := connectTestClient(t, "2025-11-25")
	listed, err := session.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range listed.Tools {
		if tool.Name == "shadow-verify" {
			t.Fatal("shadow tool exposed without server opt-in")
		}
	}
}

func TestMCPShadowToolGuidesReviewedReadinessPort(t *testing.T) {
	session := connectServerTestClient(t, "2025-11-25", Server{EnableShadow: true})
	listed, err := session.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range listed.Tools {
		if tool.Name != "shadow-verify" {
			continue
		}
		if !strings.Contains(tool.Description, "readiness or liveness port repairs") || !strings.Contains(tool.Description, "probePort") {
			t.Fatalf("shadow tool guidance omits reviewed readiness-port repairs: %q", tool.Description)
		}
		return
	}
	t.Fatal("shadow-verify tool was not exposed")
}

func TestMCPConfigOmitsProviderURLAndLimitsResults(t *testing.T) {
	cfg := config.Default()
	cfg.AIBaseURL = "https://user:password@example.invalid/?key=private"
	out := mcpPublicConfig(cfg)
	if _, ok := out["aiBaseURL"]; ok {
		t.Fatalf("provider URL exposed: %#v", out)
	}
	_, _, err := safeResult(map[string]string{"payload": strings.Repeat("x", maxMCPResultBytes)})
	if err == nil {
		t.Fatal("oversized MCP result accepted")
	}
}

func TestMCPPlanPreviewsShadowGatedLivenessPortPatch(t *testing.T) {
	finding := analyzer.Finding{
		ResourceKind: "Deployment", ResourceName: "runtime-liveness", Namespace: "fixora-ai-tests", Status: "CrashLoopBackOff",
		Evidence: []analyzer.Evidence{
			{Label: "Container image http-app", Value: "python:3.12-slim"},
			{Label: "Probe kind", Value: "liveness"},
			{Label: "Probe handler", Value: "httpGet"},
			{Label: "Container ports", Value: "9090"},
			{Label: "Liveness probe port", Value: "9091"},
			{Label: "Liveness probe port mismatch", Value: "observed mismatch"},
		},
	}
	plan := buildMCPPlan(context.Background(), &fakeReader{}, finding, fix.ConcreteOptions{Container: "http-app", ProbePort: "9090"})
	if !plan.ApplyEligible || !hasGuardrail(plan, "shadow-required") || !strings.Contains(plan.PatchYAML(), "livenessProbe:") || !strings.Contains(plan.PatchYAML(), "port: 9090") {
		t.Fatalf("unexpected liveness MCP patch plan: %#v", plan)
	}
	if got := singleDeclaredProbePort(finding); got != "9090" {
		t.Fatalf("single declared probe port = %q, want 9090", got)
	}
}

func TestMCPReadinessPathPreviewWaitsForShadowBeforeApply(t *testing.T) {
	finding := analyzer.Finding{
		ResourceKind: "Deployment", ResourceName: "custom-readiness", Namespace: "fixora-ai-tests", Status: "ProbeFailure",
		Evidence: []analyzer.Evidence{
			{Label: "Container image http-api", Value: "python:3.9-slim"},
			{Label: "Probe kind", Value: "readiness"},
			{Label: "Container ports", Value: "9090"},
			{Label: "Readiness probe port", Value: "9090"},
		},
	}
	plan := buildMCPPlan(context.Background(), &fakeReader{}, finding, fix.ConcreteOptions{Container: "http-api", ProbePath: "/health"})
	if plan.ApplyEligible || !hasGuardrail(plan, "shadow-required") || !(strings.Contains(plan.PatchYAML(), "path: /health") || strings.Contains(plan.PatchYAML(), `path: "/health"`)) {
		t.Fatalf("path preview must be concrete, shadow-gated, and not directly apply-eligible: %#v", plan)
	}
}

func TestMCPStartupRestoreRequiresSuppliedMatchingBaseline(t *testing.T) {
	finding := analyzer.Finding{ResourceKind: "Deployment", ResourceName: "crashloop-demo", Namespace: "fixora-demo", Status: "CrashLoopBackOff", ResourceUID: "uid", PodName: "crashloop-demo-pod", PodUID: "pod-uid"}
	without := buildMCPPlan(context.Background(), &fakeReader{}, finding, fix.ConcreteOptions{})
	if without.ApplyEligible || !strings.Contains(strings.Join(without.BlockedReasons, " "), "workload-specific root-cause proof") {
		t.Fatalf("startup patch must not be invented: %#v", without)
	}
	invalid := buildMCPPlan(context.Background(), &fakeReader{}, finding, fix.ConcreteOptions{StartupBaselineYAML: "kind: Deployment\n"})
	if invalid.ApplyEligible || !strings.Contains(strings.Join(invalid.BlockedReasons, " "), "baseline is invalid") || strings.Contains(invalid.PatchYAML(), "TODO_") {
		t.Fatalf("invalid startup baseline should produce a clear blocked result: %#v", invalid)
	}
}

func TestMCPPlanMergesPartialOptionsWithEvidenceInference(t *testing.T) {
	finding := analyzer.Finding{
		ResourceKind: "Deployment", ResourceName: "runtime-liveness", Namespace: "fixora-ai-tests", Status: "CrashLoopBackOff",
		Evidence: []analyzer.Evidence{
			{Label: "Container image http-app", Value: "python:3.12-slim"},
			{Label: "Probe kind", Value: "liveness"},
			{Label: "Probe handler", Value: "httpGet"},
			{Label: "Container ports", Value: "9090"},
			{Label: "Liveness probe port", Value: "9091"},
			{Label: "Liveness probe port mismatch", Value: "observed mismatch"},
		},
	}
	// MCP clients may identify the container but leave the port to Fixora's
	// evidence inferrer. A partial explicit input must not disable inference.
	plan := buildMCPPlan(context.Background(), &fakeReader{}, finding, fix.ConcreteOptions{Container: "http-app"})
	if !plan.ApplyEligible || !strings.Contains(plan.PatchYAML(), "livenessProbe:") || !strings.Contains(plan.PatchYAML(), "port: 9090") {
		t.Fatalf("partial MCP options did not merge with evidence inference: %#v", plan)
	}
}

func TestMCPRepairAnalysisAlwaysUsesRedactedLogsWithinScope(t *testing.T) {
	server := Server{AnalyzerOpt: analyzer.Options{Namespace: "", AllNS: true, Redact: false, IncludeLogs: false}}
	opts, err := server.analyzerOptionsForArgs(map[string]any{"resource": "Deployment/demo-dependency-fix", "namespace": "default"})
	if err != nil {
		t.Fatal(err)
	}
	if opts.Namespace != "default" || opts.AllNS || opts.IncludeLogs || opts.Redact {
		t.Fatalf("unexpected base options: %#v", opts)
	}
	repair, err := server.repairAnalyzerOptionsForArgs(map[string]any{"resource": "Deployment/demo-dependency-fix", "namespace": "default"})
	if err != nil {
		t.Fatal(err)
	}
	if !repair.IncludeLogs || !repair.Redact || repair.Namespace != "default" || repair.AllNS {
		t.Fatalf("repair evidence must include redacted logs within explicit scope: %#v", repair)
	}
}

func TestMCPForceRiskySurvivesEvidenceInference(t *testing.T) {
	finding := analyzer.Finding{
		ResourceKind: "Deployment", ResourceName: "runtime-liveness", Namespace: "fixora-ai-tests", Status: "CrashLoopBackOff", Recovered: true,
		Evidence: []analyzer.Evidence{
			{Label: "Container image http-app", Value: "python:3.12-slim"},
			{Label: "Probe kind", Value: "liveness"},
			{Label: "Container ports", Value: "9090"},
			{Label: "Liveness probe port", Value: "9091"},
			{Label: "Liveness probe port mismatch", Value: "observed mismatch"},
		},
	}
	plan := buildMCPPlan(context.Background(), &fakeReader{}, finding, fix.ConcreteOptions{Container: "http-app", ForceRisky: true})
	if !plan.ApplyEligible || !plan.Recovered {
		t.Fatalf("explicit risky override was lost during inference: %#v", plan)
	}
}

type connectionTargetReader struct {
	*fakeReader
	resources map[string]map[string]any
	items     []map[string]any
}

func (r *connectionTargetReader) GetResource(_ context.Context, _, resource string) (map[string]any, error) {
	if obj, ok := r.resources[resource]; ok {
		return obj, nil
	}
	return nil, fmt.Errorf("resource %s not found", resource)
}

func (r *connectionTargetReader) GetResourceItems(context.Context, string, bool, string) ([]map[string]any, error) {
	return r.items, nil
}

func TestMCPBuildsExplicitDatabaseConnectionPatchFromReadyService(t *testing.T) {
	reader := &connectionTargetReader{
		fakeReader: &fakeReader{},
		resources: map[string]map[string]any{"service/postgres-svc": {
			"metadata": map[string]any{"name": "postgres-svc", "namespace": "default"},
			"spec":     map[string]any{"ports": []any{map[string]any{"name": "postgres", "protocol": "TCP", "port": 5432, "targetPort": 5432}}},
		}, "deployment/demo-dependency-fix": {
			"apiVersion": "apps/v1", "kind": "Deployment",
			"metadata": map[string]any{"name": "demo-dependency-fix", "namespace": "default"},
			"spec":     map[string]any{"template": map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"name": "backend", "env": []any{map[string]any{"name": "DB_HOST", "value": "wrong-host"}, map[string]any{"name": "DB_PORT", "value": "1234"}}}}}}},
		}},
		items: []map[string]any{{
			"metadata":  map[string]any{"namespace": "default", "labels": map[string]any{"kubernetes.io/service-name": "postgres-svc"}},
			"ports":     []any{map[string]any{"name": "postgres", "protocol": "TCP", "port": 5432}},
			"endpoints": []any{map[string]any{"addresses": []any{"10.0.0.9"}, "conditions": map[string]any{"ready": true}}},
		}},
	}
	finding := analyzer.Finding{ResourceKind: "Deployment", ResourceName: "demo-dependency-fix", Namespace: "default", Status: "CrashLoopBackOff"}
	plan := buildMCPPlan(context.Background(), reader, finding, fix.ConcreteOptions{Container: "backend", ConnectionHost: "postgres-svc", ConnectionPort: "5432"})
	patch := plan.PatchYAML()
	if !plan.ApplyEligible || !hasGuardrail(plan, "shadow-required") || !strings.Contains(patch, "name: DB_HOST") || !strings.Contains(patch, "value: postgres-svc") || !strings.Contains(patch, "name: DB_PORT") || !strings.Contains(patch, "value: \"5432\"") {
		t.Fatalf("expected exact verified Service connection patch, got plan=%#v patch=%q", plan, patch)
	}
}

func TestConnectionCheckContractsAreValidatedAndBoundToPreview(t *testing.T) {
	valid := []*fix.ConnectionCheck{
		{Protocol: "tcp"},
		{Protocol: "tcp", Request: "PING", ExpectedResponse: "PONG"},
		{Protocol: "http", Path: "/health", ExpectedStatus: 200},
		{Protocol: "tls", ServerName: "db.example.test"},
		{Protocol: "grpc", Service: "grpc.health.v1.Health"},
		{Protocol: "udp", Request: "ping", ExpectedResponse: "pong"},
		{Protocol: "postgres", Query: "SELECT 1", ExpectedResponse: "1"},
		{Protocol: "mysql", Query: "SHOW STATUS", ExpectedResponse: "ok"},
	}
	for _, contract := range valid {
		if err := validateConnectionCheck(contract); err != nil {
			t.Errorf("%s rejected: %v", contract.Protocol, err)
		}
	}
	for _, contract := range []*fix.ConnectionCheck{
		{Protocol: "http", Path: "/health"},
		{Protocol: "tls"},
		{Protocol: "udp", Request: "ping"},
		{Protocol: "postgres", Query: "DROP TABLE users"},
		{Protocol: "custom-shell", Request: "anything"},
	} {
		if err := validateConnectionCheck(contract); err == nil {
			t.Errorf("unsafe or incomplete %s contract accepted", contract.Protocol)
		}
	}
	patch := "apiVersion: v1\\nkind: Pod\\n"
	base := reviewedRepairDigest(patch, nil)
	checked := reviewedRepairDigest(patch, valid[1])
	if base == checked {
		t.Fatal("verification contract was not bound to preview digest")
	}
}

func TestMCPDoesNotPreviewDatabaseConnectionWithoutReadyService(t *testing.T) {
	reader := &connectionTargetReader{fakeReader: &fakeReader{}, resources: map[string]map[string]any{}}
	finding := analyzer.Finding{ResourceKind: "Deployment", ResourceName: "demo-dependency-fix", Namespace: "default", Status: "CrashLoopBackOff"}
	plan := buildMCPPlan(context.Background(), reader, finding, fix.ConcreteOptions{Container: "backend", ConnectionHost: "postgres-svc", ConnectionPort: "5432"})
	if plan.ApplyEligible || len(plan.Patches) != 0 || !strings.Contains(strings.Join(plan.BlockedReasons, " "), "could not be validated") {
		t.Fatalf("unverified database target should block patch generation: %#v", plan)
	}
}

func TestMCPSafeResultRedactsSecretObject(t *testing.T) {
	_, text, err := safeResult(map[string]any{"kind": "Secret", "data": map[string]any{"password": "dGVzdA=="}})
	if err != nil || strings.Contains(text, "dGVzdA==") || !strings.Contains(text, "REDACTED") {
		t.Fatalf("safe result=%q err=%v", text, err)
	}
}

func TestServeStdioDoesNotReplyToNotification(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	inputReader, inputWriter := io.Pipe()
	outputReader, outputWriter := io.Pipe()
	defer inputWriter.Close()
	defer outputReader.Close()
	done := make(chan error, 1)
	go func() { done <- Server{}.ServeStdio(ctx, inputReader, outputWriter) }()
	encoder := json.NewEncoder(inputWriter)
	reader := bufio.NewReader(outputReader)
	if err := encoder.Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{"protocolVersion": "2025-11-25", "capabilities": map[string]any{}, "clientInfo": map[string]string{"name": "test", "version": "1"}}}); err != nil {
		t.Fatal(err)
	}
	line, err := reader.ReadBytes('\n')
	if err != nil || !strings.Contains(string(line), `"id":1`) {
		t.Fatalf("initialize response=%s err=%v", line, err)
	}
	if err := encoder.Encode(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}); err != nil {
		t.Fatal(err)
	}
	if err := encoder.Encode(map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"}); err != nil {
		t.Fatal(err)
	}
	line, err = reader.ReadBytes('\n')
	if err != nil || !strings.Contains(string(line), `"id":2`) {
		t.Fatalf("notification produced a response: %s err=%v", line, err)
	}
	cancel()
	_ = inputWriter.Close()
	_ = outputReader.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("normal shutdown returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("stdio server did not stop")
	}
}

func TestMCPResourceListPaginates(t *testing.T) {
	items := make([]map[string]any, 120)
	for i := range items {
		items[i] = map[string]any{"metadata": map[string]any{"name": fmt.Sprintf("pod-%03d", i)}}
	}
	reader := &fakeReader{items: items}
	session := connectServerTestClient(t, "2025-11-25", Server{Reader: reader, AnalyzerOpt: analyzer.Options{Namespace: "prod"}})
	first := callTestTool(t, session, "list-resources", map[string]any{"type": "pods"})
	var page struct {
		Items      []map[string]any `json:"items"`
		NextOffset int              `json:"nextOffset"`
	}
	if err := json.Unmarshal([]byte(resultText(first)), &page); err != nil || len(page.Items) != 50 || page.NextOffset != 50 {
		t.Fatalf("first page=%#v err=%v", page, err)
	}
	second := callTestTool(t, session, "list-resources", map[string]any{"type": "pods", "offset": 50, "limit": 100})
	if err := json.Unmarshal([]byte(resultText(second)), &page); err != nil || len(page.Items) != 70 || page.NextOffset != 0 {
		t.Fatalf("second page=%#v err=%v", page, err)
	}
}
