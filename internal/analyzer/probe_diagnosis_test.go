package analyzer

import (
	"context"
	"github.com/fixora/kubectl-fixora/internal/kube"
	"strings"
	"testing"
	"time"
)

func TestDeterministicProbeDiagnosisNamesEndpointAndObservedFailure(t *testing.T) {
	pod := kube.Pod{Metadata: kube.ObjectMeta{Name: "api", Namespace: "demo", CreationTimestamp: time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)}, Spec: kube.PodSpec{Containers: []kube.Container{{Name: "web", ReadinessProbe: map[string]any{"httpGet": map[string]any{"path": "/not-ready", "port": 9090}}}}}, Status: kube.PodStatus{Phase: "Running", ContainerStatuses: []kube.ContainerStatus{{Name: "web", Ready: false, State: map[string]kube.StatusState{"running": {}}}}}}
	events := []kube.Event{{Reason: "Unhealthy", Message: "Readiness probe failed: HTTP probe failed with statuscode: 404"}}
	f, ok := New(fakeReader{}, Options{}).findingForPod(context.Background(), nil, pod, events)
	if !ok || f.AI != nil {
		t.Fatal("expected deterministic diagnosis")
	}
	for _, want := range []string{"web", "/not-ready", "9090", "404"} {
		if !strings.Contains(f.Summary, want) {
			t.Fatalf("diagnosis omits proven detail %q: %s", want, f.Summary)
		}
	}
}

func TestDeterministicProbeDiagnosisDoesNotAttributeAmbiguousFailure(t *testing.T) {
	pod := kube.Pod{Spec: kube.PodSpec{Containers: []kube.Container{{Name: "a", ReadinessProbe: map[string]any{"httpGet": map[string]any{"path": "/a", "port": 80}}}, {Name: "b", ReadinessProbe: map[string]any{"httpGet": map[string]any{"path": "/b", "port": 90}}}}}, Status: kube.PodStatus{ContainerStatuses: []kube.ContainerStatus{{Name: "a", Ready: false}, {Name: "b", Ready: false}}}}
	if got := probeFailureDiagnosis(pod, "ProbeFailure", []kube.Event{{Message: "Readiness probe failed: HTTP probe failed with statuscode: 404"}}); got != "" {
		t.Fatalf("ambiguous event assigned to a container: %s", got)
	}
}

func TestProbeDiagnosisDoesNotUseCurrentReadinessToAttributeHistoricalEvents(t *testing.T) {
	pod := kube.Pod{Spec: kube.PodSpec{Containers: []kube.Container{{Name: "a", ReadinessProbe: map[string]any{"httpGet": map[string]any{"path": "/a", "port": 80}}}, {Name: "b", ReadinessProbe: map[string]any{"httpGet": map[string]any{"path": "/b", "port": 90}}}}}, Status: kube.PodStatus{ContainerStatuses: []kube.ContainerStatus{{Name: "a", Ready: true}, {Name: "b", Ready: false}}}}
	got := probeFailureDiagnosis(pod, "ProbeFailure", []kube.Event{{Message: "Readiness probe failed: HTTP probe failed with statuscode: 404"}})
	if got != "" {
		t.Fatalf("historical anonymous event attributed using current readiness: %s", got)
	}
}

func TestLivenessProbePortMismatchEvidenceRequiresSpecificFailureAndSinglePort(t *testing.T) {
	pod := kube.Pod{
		Spec:   kube.PodSpec{Containers: []kube.Container{{Name: "http-app", Ports: []kube.ContainerPort{{ContainerPort: 9090}}, LivenessProbe: map[string]any{"httpGet": map[string]any{"path": "/health", "port": 9091}}}}},
		Status: kube.PodStatus{ContainerStatuses: []kube.ContainerStatus{{Name: "http-app", Ready: false, State: map[string]kube.StatusState{"waiting": {Reason: "CrashLoopBackOff"}}}}},
	}
	events := []kube.Event{
		{Reason: "Unhealthy", Message: "Liveness probe failed: Get http://10.0.0.2:9091/health: dial tcp 10.0.0.2:9091: connect: connection refused"},
		{Reason: "Killing", Message: "Container http-app failed liveness probe, will be restarted"},
	}
	evidence := livenessProbePortEvidence(pod, events)
	if len(evidence) == 0 {
		t.Fatal("expected a concrete liveness port mismatch from matching events")
	}
	values := map[string]string{}
	for _, item := range evidence {
		values[item.Label] = item.Value
	}
	if values["Probe kind"] != "liveness" || values["Probe handler"] != "httpGet" || values["Container ports"] != "9090" || values["Liveness probe port"] != "9091" {
		t.Fatalf("unexpected liveness evidence: %#v", values)
	}
	if got := livenessProbePortEvidence(pod, events[:1]); len(got) != 0 {
		t.Fatalf("probe failure without matching container restart event must not enable patching: %#v", got)
	}
	pod.Spec.Containers[0].Ports = append(pod.Spec.Containers[0].Ports, kube.ContainerPort{ContainerPort: 8080})
	if got := livenessProbePortEvidence(pod, events); len(got) != 0 {
		t.Fatalf("multiple declared ports must not produce an inferred repair: %#v", got)
	}
}

func TestReadinessPortMismatchRequiresMatchingRefusedConnection(t *testing.T) {
	pod := kube.Pod{Spec: kube.PodSpec{Containers: []kube.Container{{Name: "catalog-api", Ports: []kube.ContainerPort{{ContainerPort: 8080}}, ReadinessProbe: map[string]any{"httpGet": map[string]any{"path": "/", "port": 8081}}}}},
		Status: kube.PodStatus{ContainerStatuses: []kube.ContainerStatus{{Name: "catalog-api", Ready: false}}}}
	events := []kube.Event{{Reason: "Unhealthy", Message: `Readiness probe failed: Get "http://10.0.0.1:8081/": dial tcp 10.0.0.1:8081: connect: connection refused`}}
	if got := readinessProbePortMismatchEvidence(pod, events); len(got) != 1 || got[0].Label != "Readiness probe port mismatch" {
		t.Fatalf("expected mismatch evidence, got %#v", got)
	}
	for _, message := range []string{"Readiness probe failed: HTTP probe failed with statuscode: 404", "Readiness probe failed: dial tcp 10.0.0.1:8082: connection refused", "Liveness probe failed: dial tcp 10.0.0.1:8081: connection refused"} {
		if got := readinessProbePortMismatchEvidence(pod, []kube.Event{{Message: message}}); len(got) != 0 {
			t.Errorf("accepted unrelated event %q: %#v", message, got)
		}
	}
	pod.Spec.Containers[0].Ports = append(pod.Spec.Containers[0].Ports, kube.ContainerPort{ContainerPort: 9090})
	if got := readinessProbePortMismatchEvidence(pod, events); len(got) != 0 {
		t.Fatalf("ambiguous declared ports accepted: %#v", got)
	}
}
