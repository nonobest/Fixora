package shadow

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/strategicpatch"
	"k8s.io/apimachinery/pkg/util/yaml"

	"github.com/fixora/kubectl-fixora/internal/fix"
	"github.com/fixora/kubectl-fixora/internal/kube"
)

const labelSandbox = "fixora.io/sandbox"
const labelOriginal = "fixora.io/original-pod"
const labelSession = "fixora.io/session"
const annotationExpires = "fixora.io/expires-at"

type clonePlan struct {
	Original          *corev1.Pod
	UnpatchedClone    *corev1.Pod
	Clone             *corev1.Pod
	Policy            *networkingv1.NetworkPolicy
	Namespace         *corev1.Namespace
	Warnings          []string
	NamespaceMetadata namespaceMetadata
}

type namespaceMetadata struct {
	Labels      map[string]string
	Annotations map[string]string
}

func buildClonePlan(ctx context.Context, c *kube.TypedClient, req Request, session, shadowNamespace string) (clonePlan, error) {
	original, err := podTemplateForResource(ctx, c, req.Namespace, req.Resource, req.Finding.PodName)
	if err != nil {
		return clonePlan{}, err
	}
	allowedSecrets := map[string]bool{}
	if req.SameNamespace {
		allowedSecrets = referencedSecretNames(original)
	}
	if err := validateShadowSourceWithSecretDependencies(original, allowedSecrets); err != nil {
		return clonePlan{}, err
	}
	clone := sanitizePod(original, session, req.Timeout)
	clone.Name = cloneName(original.Name, session)
	clone.Namespace = shadowNamespace
	if req.SameNamespace {
		if dependencySameNamespaceMode(req.Plan) {
			// Service-dependent candidates need to reach source-namespace
			// dependencies, but copying workload labels would let their
			// controller adopt the orphan Pod. Run only after the caller has
			// proved no applicable NetworkPolicy is being bypassed.
			clone.Labels = map[string]string{}
		} else {
			clone.Labels = copyStringMap(original.Labels)
			if clone.Labels == nil {
				clone.Labels = map[string]string{}
			}
		}
		clone.Labels[labelSandbox] = "true"
		clone.Labels[labelOriginal] = safeLabelValue(original.Name)
		clone.Labels[labelSession] = session
		clone.Annotations = copyStringMap(original.Annotations)
		if clone.Annotations == nil {
			clone.Annotations = map[string]string{}
		}
		clone.Annotations[annotationExpires] = time.Now().UTC().Add(req.Timeout).Format(time.RFC3339)
		if clone.Spec.ServiceAccountName == "" {
			clone.Spec.ServiceAccountName = "default"
		}
	}
	nsMetadata := namespaceLabels(ctx, c, req.Namespace)
	warnings := cloneWarnings(req.SameNamespace)
	if req.SameNamespace && dependencySameNamespaceMode(req.Plan) {
		warnings = append(warnings, "dependency candidate uses unique labels to avoid controller or Service selection; Fixora verified no standard, nonstandard, or cluster-wide NetworkPolicies before creation")
	}
	warnings = append(warnings, cloneFidelityWarnings(original, req.Resource, nsMetadata)...)
	if strings.EqualFold(req.Plan.Strategy, "fix-architecture") {
		platformSource := original
		if platformSource.Spec.NodeName == "" && strings.TrimSpace(req.Finding.PodName) != "" {
			platformSource, err = c.GetTypedPod(ctx, req.Namespace, req.Finding.PodName)
			if err != nil {
				return clonePlan{}, fmt.Errorf("read failing controller pod for architecture verification: %w", err)
			}
		}
		platformWarning, err := pinCloneToOriginalPlatform(ctx, c, platformSource, clone)
		if err != nil {
			return clonePlan{}, err
		}
		warnings = append(warnings, platformWarning)
	}
	unpatchedClone := clone.DeepCopy()
	if err := applyPatchToPod(clone, req.Patch); err != nil {
		return clonePlan{}, err
	}
	if err := validateShadowSourceWithSecretDependencies(clone, allowedSecrets); err != nil {
		return clonePlan{}, err
	}
	if err := validateCloneContainerIdentity(unpatchedClone, clone); err != nil {
		return clonePlan{}, err
	}
	policy := sandboxNetworkPolicy(clone.Namespace, clone.Name+"-netpol", session)
	if req.SameNamespace {
		policy = nil
	}
	return clonePlan{Original: original, UnpatchedClone: unpatchedClone, Clone: clone, Policy: policy, Warnings: warnings, NamespaceMetadata: nsMetadata}, nil
}

func dependencySameNamespaceMode(plan fix.Plan) bool {
	for _, guardrail := range plan.Guardrails {
		if guardrail == "operator-selected-connection-target" || guardrail == "inferred-connection-from-approved-configmap" || guardrail == "operator-approved-connection-source" {
			return true
		}
	}
	return false
}

// namespaceLabels reads source namespace metadata for mesh-injection detection;
// a read failure is non-fatal (empty metadata -> no namespace mesh warning).
func namespaceLabels(ctx context.Context, c *kube.TypedClient, namespace string) namespaceMetadata {
	if c == nil || c.Clientset == nil || namespace == "" {
		return namespaceMetadata{}
	}
	ns, err := c.Clientset.CoreV1().Namespaces().Get(ctx, namespace, metav1.GetOptions{})
	if err != nil {
		return namespaceMetadata{}
	}
	return namespaceMetadata{Labels: ns.Labels, Annotations: ns.Annotations}
}

func podTemplateForResource(ctx context.Context, c *kube.TypedClient, namespace, resource, podHint string) (*corev1.Pod, error) {
	kind, name := splitResource(resource)
	if namespace == "" {
		namespace = "default"
	}
	switch strings.ToLower(kind) {
	case "pod", "pods":
		return c.GetTypedPod(ctx, namespace, name)
	case "deployment", "deploy", "deployments":
		obj, err := c.Clientset.AppsV1().Deployments(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		return podFromTemplate(namespace, name, "Deployment", obj.Spec.Template), nil
	case "statefulset", "statefulsets", "sts":
		obj, err := c.Clientset.AppsV1().StatefulSets(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		return podFromTemplate(namespace, name, "StatefulSet", obj.Spec.Template), nil
	case "daemonset", "daemonsets", "ds":
		obj, err := c.Clientset.AppsV1().DaemonSets(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		return podFromTemplate(namespace, name, "DaemonSet", obj.Spec.Template), nil
	case "replicaset", "replicasets", "rs":
		obj, err := c.Clientset.AppsV1().ReplicaSets(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		return podFromTemplate(namespace, name, "ReplicaSet", obj.Spec.Template), nil
	case "job", "jobs":
		obj, err := c.Clientset.BatchV1().Jobs(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		return podFromTemplate(namespace, name, "Job", obj.Spec.Template), nil
	case "cronjob", "cronjobs", "cj":
		obj, err := c.Clientset.BatchV1().CronJobs(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		return podFromTemplate(namespace, name, "CronJob", obj.Spec.JobTemplate.Spec.Template), nil
	}
	if podHint != "" {
		return c.GetTypedPod(ctx, namespace, podHint)
	}
	return nil, fmt.Errorf("shadow verification supports Pod, Deployment, StatefulSet, DaemonSet, ReplicaSet, Job, and CronJob; got %q", kind)
}

func podFromTemplate(namespace, ownerName, ownerKind string, tpl corev1.PodTemplateSpec) *corev1.Pod {
	pod := &corev1.Pod{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
		ObjectMeta: metav1.ObjectMeta{
			Name:        ownerName,
			Namespace:   namespace,
			Labels:      copyStringMap(tpl.Labels),
			Annotations: copyStringMap(tpl.Annotations),
		},
		Spec: *tpl.Spec.DeepCopy(),
	}
	if pod.Spec.RestartPolicy == "" && ownerKind != "Job" && ownerKind != "CronJob" {
		pod.Spec.RestartPolicy = corev1.RestartPolicyAlways
	}
	return pod
}

func sanitizePod(original *corev1.Pod, session string, timeout time.Duration) *corev1.Pod {
	clone := original.DeepCopy()
	expires := time.Now().UTC().Add(timeout)
	if timeout <= 0 {
		expires = time.Now().UTC().Add(10 * time.Minute)
	}
	clone.TypeMeta = metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"}
	clone.ResourceVersion = ""
	clone.UID = ""
	clone.ManagedFields = nil
	clone.Generation = 0
	clone.CreationTimestamp = metav1.Time{}
	clone.DeletionTimestamp = nil
	clone.DeletionGracePeriodSeconds = nil
	clone.OwnerReferences = nil
	clone.Finalizers = nil
	clone.Status = corev1.PodStatus{}
	clone.Labels = map[string]string{
		labelSandbox:  "true",
		labelOriginal: safeLabelValue(original.Name),
		labelSession:  session,
	}
	clone.Annotations = map[string]string{
		annotationExpires: expires.Format(time.RFC3339),
	}
	clone.GenerateName = ""
	clone.Spec.NodeName = ""
	if clone.Spec.Affinity != nil {
		clone.Spec.Affinity = &corev1.Affinity{NodeAffinity: clone.Spec.Affinity.NodeAffinity.DeepCopy()}
	}
	clone.Spec.ServiceAccountName = ""
	disableToken := false
	clone.Spec.AutomountServiceAccountToken = &disableToken
	clone.Spec.EphemeralContainers = nil
	stripServiceAccountTokenVolumes(clone)
	return clone
}

func stripServiceAccountTokenVolumes(pod *corev1.Pod) {
	if pod == nil {
		return
	}
	removed := map[string]bool{}
	volumes := pod.Spec.Volumes[:0]
	for _, volume := range pod.Spec.Volumes {
		if hasServiceAccountToken(volume) {
			removed[volume.Name] = true
			continue
		}
		volumes = append(volumes, volume)
	}
	pod.Spec.Volumes = volumes
	if len(removed) == 0 {
		return
	}
	pod.Spec.InitContainers = stripVolumeMounts(pod.Spec.InitContainers, removed)
	pod.Spec.Containers = stripVolumeMounts(pod.Spec.Containers, removed)
	pod.Spec.EphemeralContainers = stripEphemeralVolumeMounts(pod.Spec.EphemeralContainers, removed)
}

func stripVolumeMounts(containers []corev1.Container, removed map[string]bool) []corev1.Container {
	for i := range containers {
		mounts := containers[i].VolumeMounts[:0]
		for _, mount := range containers[i].VolumeMounts {
			if !removed[mount.Name] {
				mounts = append(mounts, mount)
			}
		}
		containers[i].VolumeMounts = mounts
	}
	return containers
}

func stripEphemeralVolumeMounts(containers []corev1.EphemeralContainer, removed map[string]bool) []corev1.EphemeralContainer {
	for i := range containers {
		mounts := containers[i].VolumeMounts[:0]
		for _, mount := range containers[i].VolumeMounts {
			if !removed[mount.Name] {
				mounts = append(mounts, mount)
			}
		}
		containers[i].VolumeMounts = mounts
	}
	return containers
}

func validateShadowSource(pod *corev1.Pod) error {
	return validateShadowSourceWithSecretDependencies(pod, nil)
}

func referencedSecretNames(pod *corev1.Pod) map[string]bool {
	secrets := map[string]bool{}
	if pod == nil {
		return secrets
	}
	for _, volume := range pod.Spec.Volumes {
		if volume.Secret != nil && volume.Secret.SecretName != "" {
			secrets[volume.Secret.SecretName] = true
		}
		if volume.Projected != nil {
			for _, source := range volume.Projected.Sources {
				if source.Secret != nil && source.Secret.Name != "" {
					secrets[source.Secret.Name] = true
				}
			}
		}
	}
	containers := append(append([]corev1.Container{}, pod.Spec.InitContainers...), pod.Spec.Containers...)
	for _, container := range containers {
		for _, source := range container.EnvFrom {
			if source.SecretRef != nil && source.SecretRef.Name != "" {
				secrets[source.SecretRef.Name] = true
			}
		}
		for _, env := range container.Env {
			if env.ValueFrom != nil && env.ValueFrom.SecretKeyRef != nil && env.ValueFrom.SecretKeyRef.Name != "" {
				secrets[env.ValueFrom.SecretKeyRef.Name] = true
			}
		}
	}
	return secrets
}

func validateShadowSourceWithSecretDependencies(pod *corev1.Pod, allowedSecrets map[string]bool) error {
	if pod == nil {
		return fmt.Errorf("shadow verification cannot clone an empty pod template")
	}
	if pod.Spec.HostNetwork || pod.Spec.HostPID || pod.Spec.HostIPC {
		return fmt.Errorf("shadow verification is blocked for pods using host network, PID, or IPC namespaces")
	}
	if name := strings.TrimSpace(pod.Spec.ServiceAccountName); name != "" && name != "default" {
		return fmt.Errorf("shadow verification is blocked for pod using non-default service account %q", name)
	}
	for _, volume := range pod.Spec.Volumes {
		switch {
		case volume.HostPath != nil:
			return fmt.Errorf("shadow verification is blocked for pod using hostPath volume %q", volume.Name)
		case volume.PersistentVolumeClaim != nil:
			return fmt.Errorf("shadow verification is blocked for pod using persistent volume claim %q; storage parity requires an isolated volume clone", volume.Name)
		case volume.Secret != nil && !allowedSecrets[volume.Secret.SecretName]:
			return fmt.Errorf("shadow verification is blocked for pod mounting Secret volume %q", volume.Name)
		case hasProjectedSecret(volume) && !projectedSecretsAllowed(volume, allowedSecrets):
			return fmt.Errorf("shadow verification is blocked for pod mounting an unapproved projected Secret")
		case isExternalDataVolume(volume):
			return fmt.Errorf("shadow verification is blocked for pod mounting external or shared data volume %q", volume.Name)
		}
	}
	containers := append(append([]corev1.Container{}, pod.Spec.InitContainers...), pod.Spec.Containers...)
	for _, container := range containers {
		if container.SecurityContext != nil && container.SecurityContext.Privileged != nil && *container.SecurityContext.Privileged {
			return fmt.Errorf("shadow verification is blocked for privileged container %q", container.Name)
		}
		if container.SecurityContext != nil && container.SecurityContext.WindowsOptions != nil && container.SecurityContext.WindowsOptions.HostProcess != nil && *container.SecurityContext.WindowsOptions.HostProcess {
			return fmt.Errorf("shadow verification is blocked for Windows host-process container %q", container.Name)
		}
		if hasSensitiveCapability(container.SecurityContext) {
			return fmt.Errorf("shadow verification is blocked for container %q with elevated Linux capabilities", container.Name)
		}
		for _, port := range container.Ports {
			if port.HostPort > 0 {
				return fmt.Errorf("shadow verification is blocked for container %q using host port %d", container.Name, port.HostPort)
			}
		}
		for _, source := range container.EnvFrom {
			if source.SecretRef != nil && !allowedSecrets[source.SecretRef.Name] {
				return fmt.Errorf("shadow verification is blocked for container %q importing Secret environment variables", container.Name)
			}
		}
		for _, env := range container.Env {
			if env.ValueFrom != nil && env.ValueFrom.SecretKeyRef != nil && !allowedSecrets[env.ValueFrom.SecretKeyRef.Name] {
				return fmt.Errorf("shadow verification is blocked for container %q reading Secret environment variable %q", container.Name, env.Name)
			}
		}
	}
	return nil
}

func projectedSecretsAllowed(volume corev1.Volume, allowed map[string]bool) bool {
	if volume.Projected == nil {
		return true
	}
	for _, source := range volume.Projected.Sources {
		if source.Secret != nil && !allowed[source.Secret.Name] {
			return false
		}
	}
	return true
}

func isExternalDataVolume(volume corev1.Volume) bool {
	return volume.AWSElasticBlockStore != nil || volume.AzureDisk != nil || volume.AzureFile != nil ||
		volume.CephFS != nil || volume.Cinder != nil || volume.CSI != nil || volume.Ephemeral != nil ||
		volume.FC != nil || volume.Flocker != nil || volume.Glusterfs != nil || volume.ISCSI != nil ||
		volume.NFS != nil || volume.PortworxVolume != nil || volume.Quobyte != nil || volume.RBD != nil ||
		volume.ScaleIO != nil || volume.StorageOS != nil || volume.VsphereVolume != nil
}

func hasSensitiveCapability(context *corev1.SecurityContext) bool {
	if context == nil || context.Capabilities == nil {
		return false
	}
	for _, capability := range context.Capabilities.Add {
		switch capability {
		case corev1.Capability("SYS_ADMIN"), corev1.Capability("SYS_MODULE"), corev1.Capability("SYS_PTRACE"), corev1.Capability("BPF"), corev1.Capability("DAC_READ_SEARCH"):
			return true
		}
	}
	return false
}

func hasProjectedSecret(volume corev1.Volume) bool {
	if volume.Projected == nil {
		return false
	}
	for _, source := range volume.Projected.Sources {
		if source.Secret != nil {
			return true
		}
	}
	return false
}

func hasServiceAccountToken(volume corev1.Volume) bool {
	if volume.Projected == nil {
		return false
	}
	for _, source := range volume.Projected.Sources {
		if source.ServiceAccountToken != nil {
			return true
		}
	}
	return false
}

func cloneFidelityWarnings(original *corev1.Pod, resource string, namespace namespaceMetadata) []string {
	var warnings []string
	kind, _ := splitResource(resource)
	if !strings.EqualFold(kind, "pod") && !strings.EqualFold(kind, "pods") {
		warnings = append(warnings, "shadow verification validates one isolated pod template; controller rollout, replica availability, HPA, PDB, and disruption behavior are not verified")
	}
	if original.Spec.NodeName != "" {
		warnings = append(warnings, "shadow clone does not pin to the original node; node selector and node affinity are retained for scheduling parity")
	}
	if strings.EqualFold(kind, "daemonset") || strings.EqualFold(kind, "ds") {
		warnings = append(warnings, "DaemonSet shadow verification checks one isolated pod and does not prove fleet-wide scheduling parity")
	}
	if strings.EqualFold(kind, "statefulset") || strings.EqualFold(kind, "sts") {
		warnings = append(warnings, "StatefulSet shadow verification does not prove ordinal identity, ordered rollout, or persistent storage behavior")
	}
	if sourceUsesMesh(original, namespace) {
		warnings = append(warnings, "production injects a service-mesh sidecar; the shadow runs without it — readiness/mTLS may differ")
	}
	if isJobKind(kind) {
		warnings = append(warnings, "shadow verification executes the Job/CronJob workload; a rerun may not be idempotent (it can repeat side effects such as writes, emails, or external calls)")
	}
	return warnings
}

func isJobKind(kind string) bool {
	switch strings.ToLower(kind) {
	case "job", "jobs", "cronjob", "cronjobs", "cj":
		return true
	default:
		return false
	}
}

// sourceUsesMesh reports whether production would inject a service-mesh sidecar
// (Istio or Linkerd) that the stripped shadow clone runs without.
func sourceUsesMesh(original *corev1.Pod, namespace namespaceMetadata) bool {
	if original != nil {
		annotations := original.Annotations
		if meshInjectionDisabled(annotations) {
			return false
		}
		if meshInjectionEnabled(annotations) {
			return true
		}
	}
	return meshInjectionEnabled(namespace.Labels) || meshInjectionEnabled(namespace.Annotations)
}

func meshInjectionEnabled(values map[string]string) bool {
	return strings.EqualFold(values["istio-injection"], "enabled") ||
		strings.EqualFold(values["sidecar.istio.io/inject"], "true") ||
		strings.EqualFold(values["linkerd.io/inject"], "enabled")
}

func meshInjectionDisabled(values map[string]string) bool {
	return strings.EqualFold(values["sidecar.istio.io/inject"], "false") ||
		strings.EqualFold(values["linkerd.io/inject"], "disabled")
}

// partialPassCaveats lists production surfaces a passing shadow did not actually
// exercise. It only lowers stated confidence; it never feeds the apply gate.
func partialPassCaveats(original *corev1.Pod, namespace namespaceMetadata) []string {
	var caveats []string
	if original == nil {
		return caveats
	}
	if sourceUsesMesh(original, namespace) {
		caveats = append(caveats, "production injects a service-mesh sidecar that the shadow did not run; mTLS and mesh-mediated traffic were not verified")
	}
	return caveats
}

func pinCloneToOriginalPlatform(ctx context.Context, c *kube.TypedClient, original, clone *corev1.Pod) (string, error) {
	if c == nil || c.Clientset == nil {
		return "", fmt.Errorf("architecture shadow verification requires typed Kubernetes node access")
	}
	if original.Spec.NodeName == "" {
		return "", fmt.Errorf("architecture shadow verification requires the failing pod to have an assigned node")
	}
	node, err := c.Clientset.CoreV1().Nodes().Get(ctx, original.Spec.NodeName, metav1.GetOptions{})
	if err != nil {
		return "", fmt.Errorf("read original node platform: %w", err)
	}
	arch := strings.TrimSpace(node.Labels["kubernetes.io/arch"])
	if arch == "" {
		return "", fmt.Errorf("original node %q has no kubernetes.io/arch label", original.Spec.NodeName)
	}
	if clone.Spec.NodeSelector == nil {
		clone.Spec.NodeSelector = map[string]string{}
	}
	if current := strings.TrimSpace(clone.Spec.NodeSelector["kubernetes.io/arch"]); current != "" && !strings.EqualFold(current, arch) {
		return "", fmt.Errorf("original pod node selector requests architecture %q but assigned node uses %q", current, arch)
	}
	clone.Spec.NodeSelector["kubernetes.io/arch"] = arch
	return "shadow clone pinned to the failing node architecture " + arch, nil
}

func applyPatchToPod(pod *corev1.Pod, patchYAML string) error {
	patchYAML = strings.TrimSpace(patchYAML)
	if patchYAML == "" {
		return fmt.Errorf("empty patch")
	}
	if hasMultipleYAMLDocuments(patchYAML) {
		return fmt.Errorf("multi-document YAML patches are not supported for shadow verification")
	}
	patchJSON, err := yaml.ToJSON([]byte(patchYAML))
	if err != nil {
		return fmt.Errorf("parse patch yaml: %w", err)
	}
	var obj map[string]any
	if err := json.Unmarshal(patchJSON, &obj); err != nil {
		return fmt.Errorf("decode patch yaml: %w", err)
	}
	podPatch, err := podStrategicPatch(obj)
	if err != nil {
		return err
	}
	base, err := json.Marshal(pod)
	if err != nil {
		return err
	}
	merged, err := strategicpatch.StrategicMergePatch(base, podPatch, corev1.Pod{})
	if err != nil {
		return fmt.Errorf("merge patch into shadow pod: %w", err)
	}
	// Decode into a fresh object: decoding into the source can retain omitted
	// scalar fields on reused slice entries after strategic-merge deletion.
	var revised corev1.Pod
	if err := json.Unmarshal(merged, &revised); err != nil {
		return err
	}
	*pod = revised
	return nil
}

func podStrategicPatch(obj map[string]any) ([]byte, error) {
	spec, ok := kube.WorkloadPodSpec(obj)
	if !ok {
		return nil, fmt.Errorf("patch must target a correctly nested Pod spec")
	}
	return json.Marshal(map[string]any{"spec": spec})
}

func sandboxNetworkPolicy(namespace, name, session string) *networkingv1.NetworkPolicy {
	policyTypes := []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress}
	np := &networkingv1.NetworkPolicy{
		TypeMeta: metav1.TypeMeta{APIVersion: "networking.k8s.io/v1", Kind: "NetworkPolicy"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
			Labels: map[string]string{
				labelSandbox: "true",
				labelSession: session,
			},
		},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{labelSession: session}},
			PolicyTypes: policyTypes,
			Ingress:     []networkingv1.NetworkPolicyIngressRule{},
			Egress:      []networkingv1.NetworkPolicyEgressRule{},
		},
	}
	return np
}

func cloneWarnings(sameNamespace bool) []string {
	if sameNamespace {
		return []string{
			"same-namespace mode preserves source labels so existing namespace NetworkPolicies apply; shadow verification does not prove NetworkPolicy enforcement independently",
			"same-namespace mode reuses referenced Secrets and ConfigMaps; review application side effects before approval",
			"Fixora blocks this mode when Service, workload-controller, HPA, or PodDisruptionBudget selectors would be affected",
			"service-account token automount remains disabled in the shadow Pod",
		}
	}
	warnings := []string{
		"shadow pod labels are stripped so existing Services should not route traffic to the clone",
		"shadow clone service account token access is disabled to avoid reusing workload credentials",
		"shadow egress is denied; readiness may be inconclusive when external dependencies are required",
	}
	return warnings
}

func splitResource(resource string) (string, string) {
	parts := strings.SplitN(resource, "/", 2)
	if len(parts) != 2 {
		return resource, ""
	}
	return parts[0], parts[1]
}

func cloneName(original, session string) string {
	base := strings.ToLower(original)
	base = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' {
			return r
		}
		return '-'
	}, base)
	if len(base) > 40 {
		base = base[:40]
	}
	base = strings.Trim(base, "-")
	if base == "" {
		base = "shadow"
	}
	return base + "-fixora-" + session[:8]
}

func safeLabelValue(value string) string {
	value = strings.ToLower(value)
	value = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.' || r == '_' {
			return r
		}
		return '-'
	}, value)
	if len(value) > 63 {
		value = value[:63]
	}
	return strings.Trim(value, "-_.")
}

func copyStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func hasMultipleYAMLDocuments(value string) bool {
	docs := 0
	for _, doc := range strings.Split(value, "\n---") {
		if strings.TrimSpace(doc) != "" {
			docs++
			if docs > 1 {
				return true
			}
		}
	}
	return false
}

func removeIdentity(obj map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range obj {
		if k == "apiVersion" || k == "kind" || k == "status" {
			continue
		}
		if k == "metadata" {
			meta, ok := v.(map[string]any)
			if !ok {
				continue
			}
			next := map[string]any{}
			for mk, mv := range meta {
				if mk == "name" || mk == "namespace" || mk == "labels" || mk == "annotations" || mk == "ownerReferences" || mk == "uid" || mk == "resourceVersion" || mk == "managedFields" {
					continue
				}
				next[mk] = mv
			}
			if len(next) > 0 {
				out[k] = next
			}
			continue
		}
		out[k] = v
	}
	return out
}

func nestedMap(obj map[string]any, key string) (map[string]any, bool) {
	value, ok := obj[key]
	if !ok {
		return nil, false
	}
	m, ok := value.(map[string]any)
	return m, ok
}

func validateCloneContainerIdentity(before, after *corev1.Pod) error {
	for _, section := range []struct {
		name              string
		original, current []corev1.Container
	}{
		{"containers", before.Spec.Containers, after.Spec.Containers},
		{"initContainers", before.Spec.InitContainers, after.Spec.InitContainers},
	} {
		if len(section.original) != len(section.current) {
			return fmt.Errorf("shadow patch must not add or remove %s", section.name)
		}
		names := make(map[string]bool, len(section.original))
		for _, container := range section.original {
			names[container.Name] = true
		}
		for _, container := range section.current {
			if !names[container.Name] {
				return fmt.Errorf("shadow patch must not add %s entry %q", section.name, container.Name)
			}
		}
	}
	return nil
}
