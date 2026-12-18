package shadow

import (
	"context"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/fixora/kubectl-fixora/internal/analyzer"
	"github.com/fixora/kubectl-fixora/internal/fix"
	"github.com/fixora/kubectl-fixora/internal/kube"
)

func TestSanitizePodStripsRoutingAndControllerMetadata(t *testing.T) {
	original := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "api-123",
			Namespace:       "prod",
			UID:             "uid",
			ResourceVersion: "42",
			Labels: map[string]string{
				"app":                    "api",
				"app.kubernetes.io/name": "api",
			},
			OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "api-rs"}},
			Finalizers:      []string{"example.com/finalizer"},
		},
		Spec: corev1.PodSpec{NodeName: "node-a", NodeSelector: map[string]string{"pool": "workers"}, ServiceAccountName: "default"},
	}
	clone := sanitizePod(original, "12345678-1234-1234-1234-123456789abc", time.Minute)
	if clone.UID != "" || clone.ResourceVersion != "" || len(clone.OwnerReferences) != 0 || len(clone.Finalizers) != 0 {
		t.Fatalf("clone kept controller metadata: %#v", clone.ObjectMeta)
	}
	if clone.Labels["app"] != "" || clone.Labels["app.kubernetes.io/name"] != "" {
		t.Fatalf("clone kept service selector labels: %#v", clone.Labels)
	}
	if clone.Labels[labelSandbox] != "true" || clone.Labels[labelSession] == "" {
		t.Fatalf("clone missing sandbox labels: %#v", clone.Labels)
	}
	if clone.Spec.NodeName != "" {
		t.Fatalf("clone kept node pinning: %q", clone.Spec.NodeName)
	}
	if clone.Spec.NodeSelector["pool"] != "workers" {
		t.Fatalf("clone lost node selector: %#v", clone.Spec.NodeSelector)
	}
	if clone.Spec.ServiceAccountName != "" || clone.Spec.AutomountServiceAccountToken == nil || *clone.Spec.AutomountServiceAccountToken {
		t.Fatalf("clone retained workload credentials: %#v", clone.Spec)
	}
}

func TestValidateShadowSourceRejectsUnsafeOrStatefulInputs(t *testing.T) {
	privileged := true
	tests := []struct {
		name string
		pod  *corev1.Pod
		want string
	}{
		{name: "host path", pod: &corev1.Pod{Spec: corev1.PodSpec{Volumes: []corev1.Volume{{Name: "host", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{}}}}}}, want: "hostPath"},
		{name: "pvc", pod: &corev1.Pod{Spec: corev1.PodSpec{Volumes: []corev1.Volume{{Name: "data", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data"}}}}}}, want: "persistent volume claim"},
		{name: "privileged", pod: &corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app", SecurityContext: &corev1.SecurityContext{Privileged: &privileged}}}}}, want: "privileged"},
		{name: "host port", pod: &corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Ports: []corev1.ContainerPort{{HostPort: 8080}}}}}}, want: "host port"},
		{name: "external volume", pod: &corev1.Pod{Spec: corev1.PodSpec{Volumes: []corev1.Volume{{Name: "nfs", VolumeSource: corev1.VolumeSource{NFS: &corev1.NFSVolumeSource{Server: "nfs", Path: "/data"}}}}}}, want: "external or shared data"},
		{name: "service account", pod: &corev1.Pod{Spec: corev1.PodSpec{ServiceAccountName: "deployer"}}, want: "non-default service account"},
		{name: "secret env", pod: &corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Env: []corev1.EnvVar{{Name: "TOKEN", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{}}}}}}}}, want: "Secret environment"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateShadowSource(tt.pod)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("expected %q rejection, got %v", tt.want, err)
			}
		})
	}
}

func TestPinCloneToOriginalPlatform(t *testing.T) {
	client := &kube.TypedClient{Clientset: fake.NewSimpleClientset(&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-a", Labels: map[string]string{"kubernetes.io/arch": "arm64"}}})}
	original := &corev1.Pod{Spec: corev1.PodSpec{NodeName: "node-a"}}
	clone := &corev1.Pod{Spec: corev1.PodSpec{NodeSelector: map[string]string{"pool": "workers"}}}
	warning, err := pinCloneToOriginalPlatform(context.Background(), client, original, clone)
	if err != nil {
		t.Fatal(err)
	}
	if clone.Spec.NodeSelector["kubernetes.io/arch"] != "arm64" || !strings.Contains(warning, "arm64") {
		t.Fatalf("expected architecture pin, clone=%#v warning=%q", clone.Spec.NodeSelector, warning)
	}
}

func TestSanitizePodStripsInjectedServiceAccountTokenVolume(t *testing.T) {
	pod := &corev1.Pod{Spec: corev1.PodSpec{
		Volumes: []corev1.Volume{{
			Name:         "kube-api-access",
			VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{Sources: []corev1.VolumeProjection{{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{Path: "token"}}}}},
		}},
		Containers: []corev1.Container{{Name: "app", VolumeMounts: []corev1.VolumeMount{{Name: "kube-api-access", MountPath: "/var/run/secrets"}}}},
	}}
	clone := sanitizePod(pod, "12345678-1234-1234-1234-123456789abc", time.Minute)
	if len(clone.Spec.Volumes) != 0 || len(clone.Spec.Containers[0].VolumeMounts) != 0 {
		t.Fatalf("expected service account token volume and mounts to be stripped: %#v", clone.Spec)
	}
}

func TestBuildClonePlanUsesOwnedPodPlatformForDeploymentArchitectureFix(t *testing.T) {
	client := &kube.TypedClient{Clientset: fake.NewSimpleClientset(
		&appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "prod"},
			Spec:       appsv1.DeploymentSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "api", Image: "repo/api:v1"}}}}},
		},
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "api-abc", Namespace: "prod"}, Spec: corev1.PodSpec{NodeName: "node-arm", Containers: []corev1.Container{{Name: "api", Image: "repo/api:v1"}}}},
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-arm", Labels: map[string]string{"kubernetes.io/arch": "arm64"}}},
	)}
	req := Request{
		Namespace: "prod",
		Resource:  "Deployment/api",
		Finding:   analyzer.Finding{PodName: "api-abc"},
		Plan:      fix.Plan{Strategy: "fix-architecture"},
		Patch: `spec:
  template:
    spec:
      containers:
      - name: api
        image: repo/api:v2
`,
	}
	plan, err := buildClonePlan(context.Background(), client, req, "12345678-1234-1234-1234-123456789abc", "fixora-shadow-test")
	if err != nil {
		t.Fatal(err)
	}
	if plan.Clone.Spec.NodeSelector["kubernetes.io/arch"] != "arm64" {
		t.Fatalf("expected controller shadow clone to use failing pod architecture: %#v", plan.Clone.Spec.NodeSelector)
	}
}

func TestBuildClonePlanRoutesCandidateAndPolicyToIsolatedNamespace(t *testing.T) {
	client := &kube.TypedClient{Clientset: fake.NewSimpleClientset(&appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "prod"},
		Spec:       appsv1.DeploymentSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "api", Image: "repo/api:v1"}}}}},
	})}
	req := Request{Namespace: "prod", Resource: "Deployment/api", Patch: "spec:\n  template:\n    spec:\n      containers:\n      - name: api\n        image: repo/api:v2\n"}
	plan, err := buildClonePlan(context.Background(), client, req, "12345678-1234-1234-1234-123456789abc", "fixora-shadow-test")
	if err != nil {
		t.Fatal(err)
	}
	if plan.Clone.Namespace != "fixora-shadow-test" || plan.Policy.Namespace != "fixora-shadow-test" {
		t.Fatalf("candidate and policy must use isolated namespace; pod=%q policy=%q", plan.Clone.Namespace, plan.Policy.Namespace)
	}
	if plan.Original.Namespace != "prod" {
		t.Fatalf("source inspection lost original namespace: %q", plan.Original.Namespace)
	}
}

func TestBuildSameNamespaceClonePreservesPolicyAndDependencyReferences(t *testing.T) {
	secretRef := &corev1.SecretKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "runtime"}, Key: "token"}
	client := &kube.TypedClient{Clientset: fake.NewSimpleClientset(&appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "prod"},
		Spec: appsv1.DeploymentSpec{Template: corev1.PodTemplateSpec{
			ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "api", "team": "payments"}},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "api", Image: "repo/api:v1", Env: []corev1.EnvVar{{Name: "TOKEN", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: secretRef}}}}}},
		}},
	})}
	req := Request{Namespace: "prod", Resource: "Deployment/api", SameNamespace: true, Patch: "spec:\n  template:\n    spec:\n      containers:\n      - name: api\n        image: repo/api:v2\n"}
	plan, err := buildClonePlan(context.Background(), client, req, "12345678-1234-1234-1234-123456789abc", "prod")
	if err != nil {
		t.Fatal(err)
	}
	if plan.Clone.Namespace != "prod" || plan.Policy != nil {
		t.Fatalf("same-namespace clone must use source namespace without adding a NetworkPolicy: pod=%q policy=%#v", plan.Clone.Namespace, plan.Policy)
	}
	if plan.Clone.Labels["app"] != "api" || plan.Clone.Labels["team"] != "payments" || plan.Clone.Labels[labelSession] == "" {
		t.Fatalf("same-namespace clone must retain source selector labels and add ownership labels: %#v", plan.Clone.Labels)
	}
	if plan.Clone.Spec.Containers[0].Env[0].ValueFrom.SecretKeyRef.Name != "runtime" {
		t.Fatal("same-namespace clone must retain the source Secret reference")
	}
}

func TestBuildSameNamespaceDependencyCloneUsesNonControllerLabels(t *testing.T) {
	client := &kube.TypedClient{Clientset: fake.NewSimpleClientset(&appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "prod"},
		Spec: appsv1.DeploymentSpec{Template: corev1.PodTemplateSpec{
			ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "api", "team": "payments"}},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "api", Image: "repo/api:v1"}}},
		}},
	})}
	plan := fix.Plan{Strategy: "env", Guardrails: []string{"operator-selected-connection-target", "shadow-required"}}
	req := Request{Namespace: "prod", Resource: "Deployment/api", SameNamespace: true, Plan: plan, Patch: "spec:\n  template:\n    spec:\n      containers:\n      - name: api\n        env:\n        - name: DB_HOST\n          value: postgres-svc\n"}
	clone, err := buildClonePlan(context.Background(), client, req, "12345678-1234-1234-1234-123456789abc", "prod")
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := clone.Clone.Labels["app"]; exists || clone.Clone.Labels[labelSession] == "" || clone.Clone.Labels[labelSandbox] != "true" {
		t.Fatalf("dependency clone must not match the source workload selector: %#v", clone.Clone.Labels)
	}
}

func TestApplyWorkloadPatchProjectsTemplateSpecIntoPod(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "prod"},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{
			Name:  "api",
			Image: "old",
		}}},
	}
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
`
	if err := applyPatchToPod(pod, patch); err != nil {
		t.Fatalf("apply patch: %v", err)
	}
	if got := pod.Spec.Containers[0].Image; got != "ghcr.io/acme/api:v2" {
		t.Fatalf("image = %q", got)
	}
}

func TestApplyPatchRejectsMultiDocumentYAML(t *testing.T) {
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "prod"}}
	err := applyPatchToPod(pod, "kind: Pod\n---\nkind: Service\n")
	if err == nil {
		t.Fatal("expected multi-document patch rejection")
	}
}

func TestSandboxNetworkPolicyDeniesIngressAndEgress(t *testing.T) {
	policy := sandboxNetworkPolicy("sandbox", "shadow-netpol", "session-a")
	if len(policy.Spec.Ingress) != 0 {
		t.Fatalf("expected ingress to be blocked, got %#v", policy.Spec.Ingress)
	}
	if len(policy.Spec.Egress) != 0 {
		t.Fatalf("expected egress to be blocked, got %#v", policy.Spec.Egress)
	}
	if policy.Spec.PodSelector.MatchLabels[labelSession] != "session-a" {
		t.Fatalf("policy selector = %#v", policy.Spec.PodSelector.MatchLabels)
	}
}

func TestBuildClonePlanRejectsNewContainerFromPatch(t *testing.T) {
	client := &kube.TypedClient{Clientset: fake.NewSimpleClientset(&appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "prod"},
		Spec:       appsv1.DeploymentSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "api", Image: "ghcr.io/acme/api:v1"}}}}},
	})}
	req := Request{Namespace: "prod", Resource: "Deployment/api", Patch: `spec:
  template:
    spec:
      containers:
      - name: helper
        image: ghcr.io/acme/helper:v1
`}
	if _, err := buildClonePlan(context.Background(), client, req, "12345678-1234-1234-1234-123456789abc", "fixora-shadow-test"); err == nil {
		t.Fatal("patch-added container accepted")
	}
}

func TestApplyPatchClearsRemovedLiteralEnvValue(t *testing.T) {
	pod := &corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "busybox", Env: []corev1.EnvVar{{Name: "DB_HOST", Value: "wrong-host"}, {Name: "UNCHANGED", Value: "keep"}}}}}}
	patch := `apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      containers:
      - name: app
        env:
        - name: DB_HOST
          value: null
          valueFrom:
            configMapKeyRef: {name: connection, key: DB_HOST}
`
	if err := applyPatchToPod(pod, patch); err != nil {
		t.Fatal(err)
	}
	env := pod.Spec.Containers[0].Env
	for _, e := range env {
		if e.Name == "DB_HOST" && (e.Value != "" || e.ValueFrom == nil || e.ValueFrom.ConfigMapKeyRef == nil) {
			t.Fatalf("old literal survived merge: %+v", e)
		}
		if e.Name == "UNCHANGED" && e.Value != "keep" {
			t.Fatalf("unrelated env changed: %+v", e)
		}
	}
}
