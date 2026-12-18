package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/fixora/kubectl-fixora/internal/analyzer"
	"github.com/fixora/kubectl-fixora/internal/kube"
	"github.com/fixora/kubectl-fixora/internal/repairpolicy"
	"github.com/fixora/kubectl-fixora/internal/shadow"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
)

type helmWorkflowReader struct {
	*fakeReader
	pod kube.Pod
}

func (r *helmWorkflowReader) GetPod(context.Context, string, string) (kube.Pod, error) {
	return r.pod, nil
}

func (r *helmWorkflowReader) Run(context.Context, ...string) ([]byte, error) {
	return []byte(`{"resources":[{"kind":"Deployment","name":"deployments","namespaced":true},{"kind":"Service","name":"services","namespaced":true}]}`), nil
}

func TestDemoHelmSourcePreviewShadowAndWrite(t *testing.T) {
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("Helm CLI is required for the demo chart workflow test")
	}
	root := t.TempDir()
	source := filepath.Join("..", "..", "fixora-demo", "helm-scenario")
	if err := copyDirectory(source, filepath.Join(root, "helm-scenario")); err != nil {
		t.Fatal(err)
	}
	chart := filepath.Join(root, "helm-scenario")
	values := filepath.Join(chart, "values-broken.yaml")
	rendered, err := exec.Command(helm, "template", "demo-catalog", chart, "--namespace", "fixora-demo", "-f", values).Output()
	if err != nil {
		t.Fatalf("render demo chart: %v", err)
	}
	live := decodeRenderedDeployment(t, rendered)
	meta := live["metadata"].(map[string]any)
	meta["namespace"] = "fixora-demo"
	meta["uid"], meta["resourceVersion"] = "catalog-uid", "17"
	annotations := map[string]any{"meta.helm.sh/release-name": "demo-catalog", "meta.helm.sh/release-namespace": "fixora-demo"}
	meta["annotations"] = annotations
	brokenValues, err := os.ReadFile(values)
	if err != nil {
		t.Fatal(err)
	}
	candidateValues := filepath.Join(root, "candidate-values.yaml")
	if err := os.WriteFile(candidateValues, bytes.ReplaceAll(brokenValues, []byte("port: 8081"), []byte("port: 8080")), 0600); err != nil {
		t.Fatal(err)
	}
	candidateRender, err := exec.Command(helm, "template", "demo-catalog", chart, "--namespace", "fixora-demo", "-f", candidateValues).Output()
	if err != nil {
		t.Fatalf("render candidate chart: %v", err)
	}
	admitted := decodeRenderedDeployment(t, candidateRender)
	admittedMeta := admitted["metadata"].(map[string]any)
	admittedMeta["namespace"] = "fixora-demo"
	admittedMeta["uid"], admittedMeta["resourceVersion"] = "catalog-uid", "17"
	admittedMeta["annotations"] = annotations
	admittedJSON, err := json.Marshal(admitted)
	if err != nil {
		t.Fatal(err)
	}
	admittedPath := filepath.Join(root, "admitted.json")
	if err := os.WriteFile(admittedPath, admittedJSON, 0600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(root, "bin")
	if err := os.MkdirAll(bin, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "kubectl"), []byte("#!/bin/sh\ncase \"$*\" in *--dry-run=server*) cat \"$FIXORA_HELM_ADMITTED\";; *) exit 0;; esac\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FIXORA_HELM_ADMITTED", admittedPath)
	t.Setenv("FIXORA_AI_PROVIDER", "test-unconfigured")
	reader := &helmWorkflowReader{fakeReader: &fakeReader{resource: live}}
	finding := analyzer.Finding{ResourceKind: "Deployment", ResourceName: "demo-catalog-catalog", Namespace: "fixora-demo", ResourceUID: "catalog-uid", Status: "ProbeFailure", GitOps: analyzer.GitOpsHints{ManagedBy: "Helm", HelmRelease: "demo-catalog", TargetAdvice: "Update the Helm source."}, Evidence: []analyzer.Evidence{
		{Label: "Probe container", Value: "catalog-api"}, {Label: "Probe kind", Value: "readiness"}, {Label: "Probe handler", Value: "httpGet"},
		{Label: "Container ports", Value: "8080"}, {Label: "Readiness probe port", Value: "8081"}, {Label: "Readiness probe port mismatch", Value: "connection refused on 8081"},
	}}
	server := Server{Reader: reader, Kubectl: kube.NewKubectl(""), SourceRepo: root, EnableShadow: true, EnableApply: true, helmPlans: newHelmPlanRegistry(),
		analyzeResource: func(context.Context, string) (analyzer.Finding, error) { return finding, nil },
		newTypedClient:  func() (*kube.TypedClient, error) { return &kube.TypedClient{}, nil },
		runShadow: func(ctx context.Context, _ *kube.TypedClient, req shadow.Request) (shadow.Result, error) {
			if !strings.Contains(req.Patch, "port: 8080") || req.Plan.PolicyProof == nil {
				t.Fatalf("unexpected Helm shadow candidate: %+v", req.Plan)
			}
			pod := helmCandidatePod(t, reader, "8080")
			reader.pod = pod
			receipt, verifyErr := repairpolicy.VerifyCommon(ctx, reader, req.Plan.PolicyProof, &pod, req.Patch)
			if verifyErr != nil {
				t.Fatalf("verify synthetic Helm candidate: %v", verifyErr)
			}
			return shadow.Result{Verified: true, Status: shadow.VerificationVerified, Resource: req.Resource, Namespace: req.Namespace, PolicyReceipt: receipt}, nil
		},
	}
	args := map[string]any{"resource": "deployment/demo-catalog-catalog", "namespace": "fixora-demo", "container": "catalog-api", "probePort": "8080", "release": "demo-catalog", "chartPath": "helm-scenario", "valuesFiles": []any{"helm-scenario/values-broken.yaml"}, "editValuesPath": "helm-scenario/values-broken.yaml"}
	previewAny, err := server.previewHelmFix(context.Background(), args)
	if err != nil {
		t.Fatalf("preview Helm fix: %v", err)
	}
	preview := previewAny.(map[string]any)
	if preview["status"] != "source-validated" || !strings.Contains(preview["valuesDiff"].(string), "/readiness/port") {
		t.Fatalf("unexpected Helm preview: %#v", preview)
	}
	id := preview["previewID"].(string)
	verifiedAny, err := server.verifyHelmFix(context.Background(), helmVerifyInput{PreviewID: id, Confirm: true})
	if err != nil {
		t.Fatalf("verify Helm fix: %v", err)
	}
	verified := verifiedAny.(map[string]any)
	if verified["status"] != "passed" || verified["runtimeVerification"] != "shadow-verified" {
		t.Fatalf("unexpected Helm verification: %#v", verified)
	}
	writtenAny, err := server.writeHelmFix(context.Background(), helmWriteInput{PreviewID: id, Confirm: true})
	if err != nil {
		t.Fatalf("write Helm fix: %v", err)
	}
	written := writtenAny.(map[string]any)
	if written["clusterChanged"] != false {
		t.Fatalf("Helm source write should not mutate cluster: %#v", written)
	}
	updated, err := os.ReadFile(values)
	if err != nil || !strings.Contains(string(updated), "port: 8080") {
		t.Fatalf("values file did not receive reviewed fix: %s, %v", updated, err)
	}
}

func decodeRenderedDeployment(t *testing.T, rendered []byte) map[string]any {
	t.Helper()
	decoder := utilyaml.NewYAMLOrJSONDecoder(strings.NewReader(string(rendered)), 4096)
	for {
		var obj map[string]any
		if err := decoder.Decode(&obj); err != nil {
			t.Fatal(err)
		}
		if obj["kind"] == "Deployment" {
			return obj
		}
	}
}

func copyDirectory(source, destination string) error {
	return filepath.WalkDir(source, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		target := filepath.Join(destination, rel)
		if entry.IsDir() {
			return os.MkdirAll(target, 0700)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0600)
	})
}

func setReadinessPort(obj map[string]any, port string) {
	spec := obj["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	container := spec["containers"].([]any)[0].(map[string]any)
	probe := container["readinessProbe"].(map[string]any)
	value, _ := strconv.Atoi(port)
	probe["httpGet"].(map[string]any)["port"] = value
}

func helmCandidatePod(t *testing.T, reader *helmWorkflowReader, port string) kube.Pod {
	t.Helper()
	data, err := json.Marshal(reader.resource)
	if err != nil {
		t.Fatal(err)
	}
	var deployment map[string]any
	if err := json.Unmarshal(data, &deployment); err != nil {
		t.Fatal(err)
	}
	setReadinessPort(deployment, port)
	specMap := deployment["spec"].(map[string]any)["template"].(map[string]any)["spec"]
	specData, err := json.Marshal(specMap)
	if err != nil {
		t.Fatal(err)
	}
	var spec kube.PodSpec
	if err := json.Unmarshal(specData, &spec); err != nil {
		t.Fatal(err)
	}
	pod := kube.Pod{Metadata: kube.ObjectMeta{Name: "helm-shadow-candidate", Namespace: "fixora-demo", UID: "shadow-uid", Labels: map[string]string{"fixora.io/sandbox": "true", "fixora.io/session": "helm-test"}}, Spec: spec}
	for i := range pod.Spec.Containers {
		pod.Status.ContainerStatuses = append(pod.Status.ContainerStatuses, kube.ContainerStatus{Name: pod.Spec.Containers[i].Name, Ready: true})
	}
	pod.Status.Phase = "Running"
	pod.Status.Conditions = []kube.Condition{{Type: "Ready", Status: "True"}}
	return pod
}
