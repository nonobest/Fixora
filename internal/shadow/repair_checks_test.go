package shadow

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/fixora/kubectl-fixora/internal/analyzer"
	"github.com/fixora/kubectl-fixora/internal/fix"
	"github.com/fixora/kubectl-fixora/internal/kube"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes/fake"
)

func TestFilesystemRepairChecksActualCandidate(t *testing.T) {
	pod := &corev1.Pod{Spec: corev1.PodSpec{
		Volumes:    []corev1.Volume{{Name: "fixora-cache", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}}},
		Containers: []corev1.Container{{Name: "app", VolumeMounts: []corev1.VolumeMount{{Name: "fixora-cache", MountPath: "/var/cache"}}}},
	}}
	req := Request{Patch: cachePatch, Plan: fix.Plan{Strategy: "filesystem", Guardrails: []string{"proven-ephemeral-cache-write"}}}
	attempt := Attempt{Ready: true, Evidence: &FailureEvidence{}}
	for _, tc := range []struct {
		name   string
		pass   bool
		err    error
		status EvidenceModuleStatus
	}{
		{"pass", true, nil, EvidenceModulePassed},
		{"fail", false, nil, EvidenceModuleFailed},
		{"unavailable", false, errors.New("no exec"), EvidenceModuleInconclusive},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			got := assessRepairEvidenceWith(context.Background(), req, pod, attempt, func(_ context.Context, _ *corev1.Pod, p repairProbe) (bool, error) {
				called = true
				if p.kind != "filesystem-write" || p.container != "app" || p.command[len(p.command)-1] != "/var/cache" {
					t.Fatalf("unexpected probe: %#v", p)
				}
				return tc.pass, tc.err
			})
			if !called || got.Status != tc.status {
				t.Fatalf("called=%v result=%#v", called, got)
			}
		})
	}
	pod.Spec.Volumes[0].EmptyDir = nil
	if _, err := candidateRepairProbes(cachePatch, pod, "filesystem-write", nil); err == nil {
		t.Fatal("a non-emptyDir volume must never be written to")
	}
}

func TestShadowDatabaseTargetRequiresReadyMatchingService(t *testing.T) {
	port, name, ready := int32(5432), "db", true
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "prod"}, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Env: []corev1.EnvVar{
		{Name: "DB_HOST", ValueFrom: &corev1.EnvVarSource{ConfigMapKeyRef: &corev1.ConfigMapKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "connection"}, Key: "DB_HOST"}}},
		{Name: "DB_PORT", ValueFrom: &corev1.EnvVarSource{ConfigMapKeyRef: &corev1.ConfigMapKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "connection"}, Key: "DB_PORT"}}},
	}}}}}
	svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "postgres", Namespace: "prod"}, Spec: corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: name, Port: port, TargetPort: intstr.FromInt32(port)}}}}
	slice := &discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{Name: "postgres-1", Namespace: "prod", Labels: map[string]string{"kubernetes.io/service-name": "postgres"}},
		AddressType: discoveryv1.AddressTypeIPv4, Ports: []discoveryv1.EndpointPort{{Name: &name, Port: &port}},
		Endpoints: []discoveryv1.Endpoint{{Addresses: []string{"10.0.0.2"}, Conditions: discoveryv1.EndpointConditions{Ready: &ready}}}}
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "connection", Namespace: "prod"}, Data: map[string]string{"DB_HOST": "postgres", "DB_PORT": "5432"}}
	client := &kube.TypedClient{Clientset: fake.NewSimpleClientset(svc, slice, cm)}
	host, p, err := validateShadowDatabaseTarget(context.Background(), client, pod, "app", "tcp")
	if err != nil || host != "postgres" || p != "5432" {
		t.Fatalf("target %q:%q err=%v", host, p, err)
	}
	for _, scenario := range []string{"unready", "wrong-port", "other-service", "cross-namespace", "secret-ref"} {
		t.Run(scenario, func(t *testing.T) {
			s, sl, config, candidate := svc.DeepCopy(), slice.DeepCopy(), cm.DeepCopy(), pod.DeepCopy()
			switch scenario {
			case "unready":
				no := false
				sl.Endpoints[0].Conditions.Ready = &no
			case "wrong-port":
				wrong := int32(5433)
				sl.Ports[0].Port = &wrong
			case "other-service":
				sl.Labels["kubernetes.io/service-name"] = "other"
			case "cross-namespace":
				config.Data["DB_HOST"] = "postgres.other.svc.cluster.local"
			case "secret-ref":
				candidate.Spec.Containers[0].Env[0].ValueFrom = &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{Key: "host"}}
			}
			c := &kube.TypedClient{Clientset: fake.NewSimpleClientset(s, sl, config)}
			if _, _, err := validateShadowDatabaseTarget(context.Background(), c, candidate, "app", "tcp"); err == nil {
				t.Fatal("unsafe connection target accepted")
			}
		})
	}
}

func TestDatabaseRepairRequiresSameNamespaceAndChecksRuntime(t *testing.T) {
	patch := `apiVersion: apps/v1
kind: Deployment
metadata: {name: api, namespace: prod}
spec:
  template:
    spec:
      containers:
      - name: app
        env:
        - {name: DB_HOST, value: postgres, valueFrom: null}
        - {name: DB_PORT, value: "5432", valueFrom: null}
`
	if err := ValidateCandidatePatch(patch, "env", "Deployment/api", "prod"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateCandidatePatch(strings.Replace(patch, "DB_HOST", "PASSWORD", 1), "env", "Deployment/api", "prod"); err == nil {
		t.Fatal("arbitrary literal env accepted")
	}
	pod := &corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Env: []corev1.EnvVar{{Name: "DB_HOST", Value: "postgres"}, {Name: "DB_PORT", Value: "5432"}}}}}}
	req := Request{Patch: patch, Plan: fix.Plan{Strategy: "env", Guardrails: []string{"operator-selected-connection-target"}}, Finding: analyzer.Finding{Status: "CrashLoopBackOff"}}
	attempt := Attempt{Ready: true, Evidence: &FailureEvidence{}}
	called := false
	run := func(_ context.Context, _ *corev1.Pod, probe repairProbe) (bool, error) {
		called = true
		if probe.kind != "database-tcp" || !strings.Contains(probe.command[2], "nc -z") {
			t.Fatalf("unexpected probe: %#v", probe)
		}
		return true, nil
	}
	if got := assessRepairEvidenceWith(context.Background(), req, pod, attempt, run); got.Status != EvidenceModuleInconclusive || called {
		t.Fatalf("isolated: %#v", got)
	}
	req.SameNamespace = true
	if got := assessRepairEvidenceWith(context.Background(), req, pod, attempt, run); got.Status != EvidenceModulePassed || !called {
		t.Fatalf("same namespace: %#v", got)
	}
	if attempt.Evidence.RepairCheck == nil || attempt.Evidence.RepairCheck.Status != "passed" {
		t.Fatal("missing value-free evidence")
	}
}

func TestTCPConnectionCheckCanExchangeApplicationProtocolRequest(t *testing.T) {
	patch := `apiVersion: apps/v1
kind: Deployment
metadata: {name: api, namespace: prod}
spec:
  template:
    spec:
      containers:
      - name: app
        env:
        - {name: DB_HOST, value: db, valueFrom: null}
        - {name: DB_PORT, value: "9000", valueFrom: null}
`
	pod := &corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Env: []corev1.EnvVar{{Name: "DB_HOST", Value: "db"}, {Name: "DB_PORT", Value: "9000"}}}}}}
	check := &fix.ConnectionCheck{Protocol: "tcp", Request: "PING", ExpectedResponse: "PONG"}
	probes, err := candidateRepairProbes(patch, pod, "database-tcp", check)
	if err != nil || len(probes) != 1 || !strings.Contains(probes[0].command[2], "printf '%s'") || probes[0].command[len(probes[0].command)-2] != "PING" || probes[0].command[len(probes[0].command)-1] != "PONG" {
		t.Fatalf("TCP application exchange was not represented in the candidate probe: probes=%#v err=%v", probes, err)
	}
}
