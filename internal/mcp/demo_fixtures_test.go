package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fixora/kubectl-fixora/internal/analyzer"
	"github.com/fixora/kubectl-fixora/internal/fix"
	"github.com/fixora/kubectl-fixora/internal/kube"
	"github.com/fixora/kubectl-fixora/internal/shadow"
	"k8s.io/apimachinery/pkg/util/yaml"
)

// The lab is a separate optional checkout. These tests exercise the real
// manifests when it is present, with simulated kubelet and EndpointSlice data.
type demoFixtureReader struct {
	kube.Reader
	objects map[string]map[string]any
	pod     kube.Pod
	events  []kube.Event
	logs    string
}

func (r *demoFixtureReader) GetPods(context.Context, string, bool) (kube.PodList, error) {
	return kube.PodList{Items: []kube.Pod{r.pod}}, nil
}
func (r *demoFixtureReader) GetPod(context.Context, string, string) (kube.Pod, error) {
	return r.pod, nil
}
func (r *demoFixtureReader) GetResource(_ context.Context, _ string, ref string) (map[string]any, error) {
	if v, ok := r.objects[strings.ToLower(ref)]; ok {
		return v, nil
	}
	return nil, fmt.Errorf("fixture resource not found: %s", ref)
}
func (r *demoFixtureReader) GetResourceItems(_ context.Context, ns string, _ bool, kind string) ([]map[string]any, error) {
	switch kind {
	case "configmaps":
		return []map[string]any{r.objects["configmap/invoice-api-config"], r.objects["configmap/orders-db-connection"]}, nil
	case "endpointslices.discovery.k8s.io":
		return []map[string]any{{
			"metadata":  map[string]any{"namespace": ns, "labels": map[string]any{"kubernetes.io/service-name": "postgres-svc"}},
			"ports":     []any{map[string]any{"name": "postgres", "protocol": "TCP", "port": float64(5432)}},
			"endpoints": []any{map[string]any{"addresses": []any{"10.0.0.1"}, "conditions": map[string]any{"ready": true}}},
		}}, nil
	}
	return nil, nil
}
func (r *demoFixtureReader) GetEvents(context.Context, string, string) ([]kube.Event, error) {
	return r.events, nil
}
func (r *demoFixtureReader) GetNodes(context.Context) ([]kube.Node, error) { return nil, nil }
func (r *demoFixtureReader) Logs(context.Context, string, string, bool) (string, error) {
	return r.logs, nil
}
func (r *demoFixtureReader) Run(context.Context, ...string) ([]byte, error) { return nil, nil }

func demoFixtureObjects(t *testing.T, dir string) map[string]map[string]any {
	t.Helper()
	objects := map[string]map[string]any{}
	files, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if filepath.Base(file) == "kustomization.yaml" || filepath.Base(file) == "mom.yaml" {
			continue
		}
		f, err := os.Open(file)
		if err != nil {
			t.Fatal(err)
		}
		decoder := yaml.NewYAMLOrJSONDecoder(f, 4096)
		for {
			var obj map[string]any
			if err := decoder.Decode(&obj); err != nil {
				if err.Error() != "EOF" {
					t.Fatalf("%s: %v", file, err)
				}
				break
			}
			if obj == nil {
				continue
			}
			kind, _ := obj["kind"].(string)
			meta, _ := obj["metadata"].(map[string]any)
			name, _ := meta["name"].(string)
			objects[strings.ToLower(kind)+"/"+name] = obj
		}
		_ = f.Close()
	}
	return objects
}

func TestDemoMCPRepairPlans(t *testing.T) {
	dir := filepath.Join("..", "..", "fixora-demo")
	if _, err := os.Stat(filepath.Join(dir, "kustomization.yaml")); os.IsNotExist(err) {
		t.Skip("optional fixora-demo checkout is absent")
	}
	objects := demoFixtureObjects(t, dir)
	cases := []struct {
		name, status, strategy, log, patch string
	}{
		{"catalog-readiness", "ProbeFailure", "probe", "", "8080"},
		{"worker-liveness", "CrashLoopBackOff", "probe", "", "9090"},
		{"invoice-config", "CreateContainerConfigError", "env", "", "invoice-api-config"},
		{"report-memory", "OOMKilled", "resources", "", "96Mi"},
		{"report-cache", "PermissionDenied", "filesystem", "touch /var/cache/report.tmp: Permission denied", "fixora-cache"},
		{"orders-dependency", "DatabaseUnreachable", "env", "nc: bad address wrong-host; could not connect to server", "orders-db-connection"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			const ns = "fixora-demo"
			// Copy the real template, then add the identities and runtime state
			// that the API server and kubelet would supply.
			key := "deployment/" + tc.name
			encoded, err := json.Marshal(objects[key])
			if err != nil || string(encoded) == "null" {
				t.Fatalf("missing %s", key)
			}
			var deployment map[string]any
			if err := json.Unmarshal(encoded, &deployment); err != nil {
				t.Fatal(err)
			}
			meta := deployment["metadata"].(map[string]any)
			meta["uid"] = "deployment-" + tc.name
			meta["resourceVersion"] = "1"
			spec := deployment["spec"].(map[string]any)["template"].(map[string]any)["spec"]
			podName, rsName := tc.name+"-pod", tc.name+"-rs"
			controller := func(kind, name, uid string) map[string]any {
				return map[string]any{"apiVersion": "apps/v1", "kind": kind, "name": name, "uid": uid, "controller": true}
			}
			rs := map[string]any{"apiVersion": "apps/v1", "kind": "ReplicaSet", "metadata": map[string]any{
				"name": rsName, "namespace": ns, "uid": rsName, "ownerReferences": []any{controller("Deployment", tc.name, "deployment-"+tc.name)},
			}}
			container := spec.(map[string]any)["containers"].([]any)[0].(map[string]any)
			name := container["name"].(string)
			state := map[string]any{"running": map[string]any{}}
			last := map[string]any{}
			phase, restarts := "Running", 0
			switch tc.name {
			case "worker-liveness", "report-cache", "orders-dependency":
				state = map[string]any{"waiting": map[string]any{"reason": "CrashLoopBackOff"}}
				last = map[string]any{"terminated": map[string]any{"reason": "Error", "exitCode": 1}}
				restarts = 3
			case "invoice-config":
				phase = "Pending"
				state = map[string]any{"waiting": map[string]any{"reason": "CreateContainerConfigError"}}
			case "report-memory":
				phase = "Running"
				state = map[string]any{"waiting": map[string]any{"reason": "CrashLoopBackOff"}}
				last = map[string]any{"terminated": map[string]any{"reason": "OOMKilled", "exitCode": 137}}
				restarts = 3
			}
			podObj := map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{
				"name": podName, "namespace": ns, "uid": podName, "creationTimestamp": time.Now().Add(-time.Hour).UTC().Format(time.RFC3339),
				"ownerReferences": []any{controller("ReplicaSet", rsName, rsName)},
			}, "spec": spec, "status": map[string]any{"phase": phase, "containerStatuses": []any{
				map[string]any{"name": name, "ready": false, "restartCount": restarts, "state": state, "lastState": last},
			}}}
			data, err := json.Marshal(podObj)
			if err != nil {
				t.Fatal(err)
			}
			var pod kube.Pod
			if err := json.Unmarshal(data, &pod); err != nil {
				t.Fatal(err)
			}
			r := &demoFixtureReader{objects: map[string]map[string]any{}, pod: pod, logs: tc.log}
			for k, v := range objects {
				r.objects[k] = v
			}
			r.objects[key], r.objects["replicaset/"+rsName], r.objects["pod/"+podName] = deployment, rs, podObj
			if tc.name == "catalog-readiness" {
				r.events = append(r.events, kube.Event{Reason: "Unhealthy", Message: `Readiness probe failed: Get "http://10.0.0.1:8081/": dial tcp 10.0.0.1:8081: connect: connection refused`, InvolvedObject: kube.ObjectReference{Kind: "Pod", Namespace: ns, Name: podName, UID: podName}})
			}
			if tc.name == "worker-liveness" {
				for _, message := range []string{"Liveness probe failed: Get http://10.0.0.1:9091/: connection refused", "Container worker failed liveness probe, will be restarted"} {
					r.events = append(r.events, kube.Event{Reason: "Unhealthy", Message: message, InvolvedObject: kube.ObjectReference{Kind: "Pod", Namespace: ns, Name: podName, UID: podName}})
				}
			}
			a := analyzer.New(r, analyzer.Options{Namespace: ns, IncludeLogs: true, Redact: true})
			finding, err := a.AnalyzeResource(context.Background(), key)
			if err != nil {
				t.Fatal(err)
			}
			if finding.Status != tc.status {
				t.Fatalf("status=%s want %s, finding=%+v", finding.Status, tc.status, finding)
			}
			options := fix.ConcreteOptions{}
			if tc.name == "report-cache" {
				options = fix.ConcreteOptions{Strategy: "filesystem", Container: "report-api", CacheDirectory: "/var/cache", CacheGroup: 1000, ConfirmTransientCache: true, ConfirmCacheWritable: true}
			}
			plan := buildMCPPlan(context.Background(), r, finding, options)
			if !plan.ApplyEligible || plan.Strategy != tc.strategy || !strings.Contains(plan.PatchYAML(), tc.patch) {
				t.Fatalf("expected eligible %s patch containing %q, got %+v", tc.strategy, tc.patch, plan)
			}
			if err := shadow.ValidateCandidatePatch(plan.PatchYAML(), plan.Strategy, plan.Resource, ns); err != nil {
				t.Fatalf("shadow candidate rejected: %v\n%s", err, plan.PatchYAML())
			}
		})
	}
}
