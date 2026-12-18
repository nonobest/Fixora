package shadow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/fixora/kubectl-fixora/internal/kube"
	"github.com/fixora/kubectl-fixora/internal/serviceprobe"
	"github.com/google/uuid"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
)

var pinnedImageDigest = regexp.MustCompile(`^.+@sha256:[0-9a-f]{64}$`)

// defaultProbeImage is the published, fixed-function probe image for source
// builds. Release builds embed the digest published alongside that release.
const defaultProbeImage = "ghcr.io/baka126/fixora-service-probe@sha256:ae22319b14ffbec94049e5ad39c212eacf14a63187287821b67c584c5f690dc5"

var releaseProbeImage string

func configuredProbeImage() string {
	if image := strings.TrimSpace(os.Getenv("FIXORA_SHADOW_PROBE_IMAGE")); image != "" {
		return image
	}
	if image := strings.TrimSpace(releaseProbeImage); image != "" {
		return image
	}
	return defaultProbeImage
}

func validateProbeImage(image string) error {
	image = strings.TrimSpace(image)
	if !pinnedImageDigest.MatchString(image) {
		return fmt.Errorf("a digest-pinned shadow probe image is required (set FIXORA_SHADOW_PROBE_IMAGE to image@sha256:<64 lowercase hex characters>)")
	}
	return nil
}

func sandboxDependencyLimitations(pod *corev1.Pod) []string {
	if pod == nil {
		return []string{"source Pod template is unavailable"}
	}
	limitations := []string{}
	if len(pod.Spec.ImagePullSecrets) > 0 {
		limitations = append(limitations, "image pull secret references are not copied into the isolated namespace")
	}
	_, configLimitations := shadowConfigMapReferences(pod)
	limitations = appendUnique(limitations, configLimitations...)
	return limitations
}

func inspectSourceServiceAccount(ctx context.Context, c *kube.TypedClient, namespace string, pod *corev1.Pod) (bool, error) {
	secrets, err := sourceServiceAccountPullSecrets(ctx, c, namespace, pod)
	return len(secrets) != 0, err
}

func sourceServiceAccountPullSecrets(ctx context.Context, c *kube.TypedClient, namespace string, pod *corev1.Pod) ([]string, error) {
	if c == nil || c.Clientset == nil {
		return nil, fmt.Errorf("typed Kubernetes client is unavailable for service-account inspection")
	}
	name := "default"
	if pod != nil && strings.TrimSpace(pod.Spec.ServiceAccountName) != "" {
		name = pod.Spec.ServiceAccountName
	}
	account, err := c.Clientset.CoreV1().ServiceAccounts(namespace).Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	secrets := make([]string, 0, len(account.ImagePullSecrets))
	for _, ref := range account.ImagePullSecrets {
		if strings.TrimSpace(ref.Name) != "" {
			secrets = append(secrets, ref.Name)
		}
	}
	return secrets, nil
}

func unsupportedNetworkPolicyResources(resources []*metav1.APIResourceList) []string {
	var unsupported []string
	for _, list := range resources {
		if list == nil {
			continue
		}
		for _, resource := range list.APIResources {
			kind := strings.ToLower(resource.Kind)
			name := strings.ToLower(resource.Name)
			if !strings.Contains(kind, "networkpolicy") && !strings.Contains(name, "networkpolicy") {
				continue
			}
			if list.GroupVersion == "networking.k8s.io/v1" && resource.Kind == "NetworkPolicy" && resource.Namespaced {
				continue
			}
			unsupported = append(unsupported, list.GroupVersion+"/"+resource.Kind)
		}
	}
	return unsupported
}

func activeUnsupportedNetworkPolicies(ctx context.Context, c *kube.TypedClient, resources []*metav1.APIResourceList, namespaces ...string) ([]string, error) {
	if c == nil || c.Dynamic == nil {
		return nil, fmt.Errorf("dynamic Kubernetes client is unavailable for complete policy inventory")
	}
	var active []string
	for _, list := range resources {
		if list == nil {
			continue
		}
		gv, err := schema.ParseGroupVersion(list.GroupVersion)
		if err != nil {
			return nil, fmt.Errorf("invalid discovered policy API version %q: %w", list.GroupVersion, err)
		}
		for _, resource := range list.APIResources {
			kind, name := strings.ToLower(resource.Kind), strings.ToLower(resource.Name)
			if (!strings.Contains(kind, "networkpolicy") && !strings.Contains(name, "networkpolicy")) || strings.Contains(name, "/") {
				continue
			}
			if list.GroupVersion == "networking.k8s.io/v1" && resource.Kind == "NetworkPolicy" && resource.Namespaced {
				continue
			}
			gvr := gv.WithResource(resource.Name)
			if resource.Namespaced {
				for _, namespace := range namespaces {
					policies, err := c.Dynamic.Resource(gvr).Namespace(namespace).List(ctx, metav1.ListOptions{})
					if err != nil {
						return nil, fmt.Errorf("cannot inventory %s in namespace %s: %w", gvr.String(), namespace, err)
					}
					if len(policies.Items) > 0 {
						active = append(active, gvr.String()+" in "+namespace)
					}
				}
			} else {
				policies, err := c.Dynamic.Resource(gvr).List(ctx, metav1.ListOptions{})
				if err != nil {
					return nil, fmt.Errorf("cannot inventory cluster-scoped %s: %w", gvr.String(), err)
				}
				if len(policies.Items) > 0 {
					active = append(active, gvr.String())
				}
			}
		}
	}
	sort.Strings(active)
	return active, nil
}

func ensureSandboxNetworkPolicy(ctx context.Context, c *kube.TypedClient, expected *networkingv1.NetworkPolicy) error {
	if c == nil || c.Clientset == nil || expected == nil || expected.UID == "" {
		return fmt.Errorf("sandbox NetworkPolicy identity is incomplete")
	}
	policies, err := c.Clientset.NetworkingV1().NetworkPolicies(expected.Namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("cannot recheck sandbox NetworkPolicy: %w", err)
	}
	if len(policies.Items) != 1 {
		return fmt.Errorf("sandbox namespace does not contain exactly one NetworkPolicy")
	}
	actual := &policies.Items[0]
	if actual.Name != expected.Name || actual.UID != expected.UID || !isShadowObject(actual.Labels) || actual.Labels[labelSession] != expected.Labels[labelSession] {
		return fmt.Errorf("sandbox NetworkPolicy ownership or UID changed")
	}
	if len(actual.Spec.Ingress) != 0 || len(actual.Spec.Egress) != 0 || !apiequality.Semantic.DeepEqual(actual.Spec.PolicyTypes, expected.Spec.PolicyTypes) || !apiequality.Semantic.DeepEqual(actual.Spec.PodSelector, expected.Spec.PodSelector) {
		return fmt.Errorf("sandbox NetworkPolicy no longer denies both directions")
	}
	return nil
}

type gateFailure struct {
	status VerificationStatus
	err    error
}

func (e gateFailure) Error() string { return e.err.Error() }

func proveNetworkPolicy(ctx context.Context, c *kube.TypedClient, sandbox *corev1.Namespace, policy *networkingv1.NetworkPolicy, session, image string) (report IsolationReport, err error) {
	report = IsolationReport{Status: string(VerificationInconclusive), Summary: "NetworkPolicy enforcement was not proven"}
	defer func() {
		if failure, ok := err.(gateFailure); ok {
			report.Status = string(failure.status)
			report.Summary = failure.Error()
		}
	}()
	if c == nil || c.Clientset == nil {
		return report, gateFailure{VerificationBlocked, fmt.Errorf("typed Kubernetes client is unavailable for NetworkPolicy proof")}
	}
	if sandbox == nil || sandbox.UID == "" || !isShadowObject(sandbox.Labels) {
		return report, gateFailure{VerificationBlocked, fmt.Errorf("sandbox namespace ownership could not be proven")}
	}
	if policy == nil || strings.TrimSpace(session) == "" || strings.TrimSpace(image) == "" {
		return report, gateFailure{VerificationBlocked, fmt.Errorf("NetworkPolicy proof inputs are incomplete")}
	}
	gateCtx, cancel := context.WithTimeout(ctx, 75*time.Second)
	defer cancel()
	if c.Discovery == nil {
		return report, gateFailure{VerificationBlocked, fmt.Errorf("Kubernetes API discovery is unavailable; cannot rule out cluster-wide network policies")}
	}
	_, resources, discoveryErr := c.Discovery.ServerGroupsAndResources()
	if discoveryErr != nil {
		return report, gateFailure{VerificationBlocked, fmt.Errorf("network policy API inventory is incomplete: %w", discoveryErr)}
	}
	active, inventoryErr := activeUnsupportedNetworkPolicies(gateCtx, c, resources, sandbox.Name)
	if inventoryErr != nil {
		return report, gateFailure{VerificationBlocked, fmt.Errorf("nonstandard network policy inventory is incomplete: %w", inventoryErr)}
	}
	if len(active) != 0 {
		return report, gateFailure{VerificationBlocked, fmt.Errorf("active nonstandard or cluster-wide NetworkPolicies can affect isolation: %s", strings.Join(active, ", "))}
	}
	preexisting, err := c.Clientset.NetworkingV1().NetworkPolicies(sandbox.Name).List(gateCtx, metav1.ListOptions{})
	if err != nil {
		return report, gateFailure{VerificationBlocked, fmt.Errorf("cannot inspect sandbox NetworkPolicies: %w", err)}
	}
	if len(preexisting.Items) != 0 {
		return report, gateFailure{VerificationBlocked, fmt.Errorf("sandbox namespace has pre-existing NetworkPolicies")}
	}
	witnessName := sandbox.Name + "-witness"
	witness, err := c.CreateNamespace(gateCtx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name:        witnessName,
		Labels:      map[string]string{labelSandbox: "true", labelSession: session},
		Annotations: map[string]string{"fixora.io/control": "network-policy-witness"},
	}})
	if err != nil {
		if existing, getErr := c.GetNamespace(gateCtx, witnessName); getErr == nil && existing.Labels[labelSandbox] == "true" && existing.Labels[labelSession] == session && existing.Annotations["fixora.io/control"] == "network-policy-witness" && existing.UID != "" {
			cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
			cleanupErr := deleteOwnedNamespace(cleanupCtx, c, existing)
			cleanupCancel()
			if cleanupErr != nil {
				return report, gateFailure{VerificationBlocked, fmt.Errorf("witness namespace create was ambiguous and cleanup failed: %w", cleanupErr)}
			}
		}
		return report, gateFailure{VerificationBlocked, fmt.Errorf("create NetworkPolicy witness namespace: %w", err)}
	}
	defer func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanupCancel()
		if cleanupErr := deleteOwnedNamespace(cleanupCtx, c, witness); cleanupErr != nil {
			report = IsolationReport{Status: string(VerificationBlocked), Summary: "NetworkPolicy witness cleanup failed"}
			if err != nil {
				err = gateFailure{VerificationBlocked, fmt.Errorf("%v; witness cleanup failed: %w", err, cleanupErr)}
			} else {
				err = gateFailure{VerificationBlocked, fmt.Errorf("witness cleanup failed: %w", cleanupErr)}
			}
		}
	}()
	if witness.UID == "" {
		return report, gateFailure{VerificationBlocked, fmt.Errorf("API server did not return a witness namespace UID")}
	}
	witnessPolicies, err := c.Clientset.NetworkingV1().NetworkPolicies(witness.Name).List(gateCtx, metav1.ListOptions{})
	if err != nil {
		return report, gateFailure{VerificationBlocked, fmt.Errorf("cannot inspect witness NetworkPolicies: %w", err)}
	}
	if len(witnessPolicies.Items) != 0 {
		return report, gateFailure{VerificationBlocked, fmt.Errorf("witness namespace has pre-existing NetworkPolicies")}
	}
	active, inventoryErr = activeUnsupportedNetworkPolicies(gateCtx, c, resources, sandbox.Name, witness.Name)
	if inventoryErr != nil {
		return report, gateFailure{VerificationBlocked, fmt.Errorf("nonstandard witness policy inventory is incomplete: %w", inventoryErr)}
	}
	if len(active) != 0 {
		return report, gateFailure{VerificationBlocked, fmt.Errorf("active nonstandard NetworkPolicies affect witness namespaces: %s", strings.Join(active, ", "))}
	}
	// Establish explicit positive connectivity policies before creating Pods.
	// This works with CNI implementations that start unselected Pods in default
	// deny mode (including EKS VPC CNI strict mode), while the later negative
	// controls still prove that Fixora's sandbox deny policy is enforced.
	allowSandbox, err := c.CreateNetworkPolicy(gateCtx, isolationAllowPolicy(sandbox.Name, session))
	if err != nil {
		return report, gateFailure{VerificationBlocked, fmt.Errorf("create sandbox positive-control NetworkPolicy: %w", err)}
	}
	allowWitness, err := c.CreateNetworkPolicy(gateCtx, isolationAllowPolicy(witness.Name, session))
	if err != nil {
		return report, gateFailure{VerificationBlocked, fmt.Errorf("create witness positive-control NetworkPolicy: %w", err)}
	}
	if allowSandbox.UID == "" || allowWitness.UID == "" {
		return report, gateFailure{VerificationBlocked, fmt.Errorf("API server did not return positive-control NetworkPolicy identities")}
	}
	listenerSandbox := isolationListenerPod(sandbox.Name, session, image)
	listenerWitness := isolationListenerPod(witness.Name, session, image)
	listenerSandbox, err = c.CreatePod(gateCtx, listenerSandbox)
	if err != nil {
		return report, gateFailure{VerificationBlocked, fmt.Errorf("create sandbox NetworkPolicy witness: %w", err)}
	}
	listenerWitness, err = c.CreatePod(gateCtx, listenerWitness)
	if err != nil {
		return report, gateFailure{VerificationBlocked, fmt.Errorf("create external NetworkPolicy witness: %w", err)}
	}
	if err = waitPodReady(gateCtx, c, listenerSandbox); err != nil {
		return report, gateFailure{VerificationInconclusive, fmt.Errorf("sandbox NetworkPolicy witness did not become ready: %w", err)}
	}
	if err = waitPodReady(gateCtx, c, listenerWitness); err != nil {
		return report, gateFailure{VerificationInconclusive, fmt.Errorf("external NetworkPolicy witness did not become ready: %w", err)}
	}
	if err = runIsolationProbeWithRetry(gateCtx, c, sandbox.Name, session, image, listenerWitness); err != nil {
		return report, gateFailure{VerificationInconclusive, fmt.Errorf("positive sandbox egress control failed before Fixora's deny policy was installed; check CNI policy mode, cluster-wide policy, and pod security-group rules: %w", err)}
	}
	if err = runIsolationProbeWithRetry(gateCtx, c, witness.Name, session, image, listenerSandbox); err != nil {
		return report, gateFailure{VerificationInconclusive, fmt.Errorf("positive sandbox ingress control failed before Fixora's deny policy was installed; check CNI policy mode, cluster-wide policy, and pod security-group rules: %w", err)}
	}
	report.Checks = append(report.Checks, "explicit-allow positive egress and ingress controls passed")
	createdPolicy, createErr := c.CreateNetworkPolicy(gateCtx, policy)
	if createErr != nil {
		return report, gateFailure{VerificationBlocked, fmt.Errorf("create default-deny sandbox NetworkPolicy: %w", createErr)}
	}
	*policy = *createdPolicy.DeepCopy()
	if err = deleteOwnedNetworkPolicy(gateCtx, c, allowSandbox); err != nil {
		return report, gateFailure{VerificationBlocked, fmt.Errorf("remove sandbox positive-control NetworkPolicy: %w", err)}
	}
	// Keep the witness namespace explicitly allowed so the negative probes can
	// attribute a failed connection to the sandbox's deny policy.
	if err = ensureOwnedNetworkPolicy(gateCtx, c, allowWitness); err != nil {
		return report, gateFailure{VerificationBlocked, fmt.Errorf("witness positive-control NetworkPolicy changed: %w", err)}
	}
	if err = runIsolationProbe(gateCtx, c, sandbox.Name, session, image, listenerWitness, false); err != nil {
		return report, gateFailure{VerificationBlocked, fmt.Errorf("sandbox egress deny control was inconclusive: %w", err)}
	}
	if err = runIsolationProbe(gateCtx, c, witness.Name, session, image, listenerSandbox, false); err != nil {
		return report, gateFailure{VerificationBlocked, fmt.Errorf("sandbox ingress deny control was inconclusive: %w", err)}
	}
	if err = ensureSandboxNetworkPolicy(gateCtx, c, policy); err != nil {
		return report, gateFailure{VerificationBlocked, err}
	}
	active, inventoryErr = activeUnsupportedNetworkPolicies(gateCtx, c, resources, sandbox.Name, witness.Name)
	if inventoryErr != nil {
		return report, gateFailure{VerificationBlocked, fmt.Errorf("final network policy inventory is incomplete: %w", inventoryErr)}
	}
	if len(active) != 0 {
		return report, gateFailure{VerificationBlocked, fmt.Errorf("active nonstandard NetworkPolicies appeared during isolation controls: %s", strings.Join(active, ", "))}
	}
	if err = deleteOwnedPod(gateCtx, c, listenerSandbox); err != nil {
		return report, gateFailure{VerificationBlocked, fmt.Errorf("remove sandbox control pod: %w", err)}
	}
	report.Status = string(VerificationVerified)
	report.Summary = "default-deny ingress and egress enforcement proven"
	report.Checks = append(report.Checks, "sandbox egress denied", "sandbox ingress denied", "temporary witness namespace removed")
	return report, nil
}

func isolationAllowPolicy(namespace, session string) *networkingv1.NetworkPolicy {
	return &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "fixora-positive-control",
			Namespace: namespace,
			Labels:    map[string]string{labelSandbox: "true", labelSession: session},
		},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{labelSession: session}},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress},
			Ingress:     []networkingv1.NetworkPolicyIngressRule{{}},
			Egress:      []networkingv1.NetworkPolicyEgressRule{{}},
		},
	}
}

func deleteOwnedNetworkPolicy(ctx context.Context, c *kube.TypedClient, expected *networkingv1.NetworkPolicy) error {
	if c == nil || c.Clientset == nil || expected == nil || expected.UID == "" || !isShadowObject(expected.Labels) {
		return fmt.Errorf("positive-control NetworkPolicy identity is incomplete")
	}
	policies := c.Clientset.NetworkingV1().NetworkPolicies(expected.Namespace)
	current, err := policies.Get(ctx, expected.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if current.UID != expected.UID || current.Labels[labelSandbox] != "true" || current.Labels[labelSession] != expected.Labels[labelSession] || !apiequality.Semantic.DeepEqual(current.Spec, expected.Spec) {
		return fmt.Errorf("positive-control NetworkPolicy ownership or UID changed")
	}
	uid := current.UID
	if err := policies.Delete(ctx, current.Name, metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &uid}}); err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	for {
		_, err := policies.Get(ctx, current.Name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return nil
		}
		if err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("positive-control NetworkPolicy deletion did not complete before timeout")
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func ensureOwnedNetworkPolicy(ctx context.Context, c *kube.TypedClient, expected *networkingv1.NetworkPolicy) error {
	if c == nil || c.Clientset == nil || expected == nil || expected.UID == "" || !isShadowObject(expected.Labels) {
		return fmt.Errorf("positive-control NetworkPolicy identity is incomplete")
	}
	current, err := c.Clientset.NetworkingV1().NetworkPolicies(expected.Namespace).Get(ctx, expected.Name, metav1.GetOptions{})
	if err != nil {
		return err
	}
	if current.UID != expected.UID || current.Labels[labelSandbox] != "true" || current.Labels[labelSession] != expected.Labels[labelSession] || !apiequality.Semantic.DeepEqual(current.Spec, expected.Spec) {
		return fmt.Errorf("positive-control NetworkPolicy ownership or UID changed")
	}
	return nil
}

func isolationListenerPod(namespace, session, image string) *corev1.Pod {
	pod := isolationPod(namespace, "listener", session, image, []string{"--listen"}, []corev1.ContainerPort{{Name: "probe", ContainerPort: serviceprobe.IsolationListenerPort, Protocol: corev1.ProtocolTCP}})
	// Listener witnesses must remain alive through scheduling and the complete
	// isolation control sequence. The short deadline used by one-shot probes
	// can expire while parallel E2E checks are provisioning a policy-enforcing CNI.
	listenerDeadline := int64(300)
	pod.Spec.ActiveDeadlineSeconds = &listenerDeadline
	pod.Spec.Containers[0].ReadinessProbe = &corev1.Probe{
		ProbeHandler:     corev1.ProbeHandler{TCPSocket: &corev1.TCPSocketAction{Port: intstr.FromInt(int(serviceprobe.IsolationListenerPort))}},
		PeriodSeconds:    1,
		TimeoutSeconds:   1,
		FailureThreshold: 25,
		SuccessThreshold: 1,
	}
	return pod
}

func isolationPod(namespace, role, session, image string, args []string, ports []corev1.ContainerPort) *corev1.Pod {
	falseValue := false
	trueValue := true
	user := int64(65532)
	deadline := int64(25)
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "fixora-" + role + "-" + strings.ReplaceAll(session[:8], "-", ""),
			Namespace: namespace,
			Labels:    map[string]string{labelSandbox: "true", labelSession: session, "fixora.io/control": role},
		},
		Spec: corev1.PodSpec{
			RestartPolicy:                corev1.RestartPolicyNever,
			ActiveDeadlineSeconds:        &deadline,
			AutomountServiceAccountToken: &falseValue,
			EnableServiceLinks:           &falseValue,
			// The probe addresses targets by parsed IP, so it does not need
			// cluster DNS. DNSDefault avoids DNSPolicy=None's required dnsConfig
			// while keeping these controls independent of cluster DNS service.
			DNSPolicy: corev1.DNSDefault,
			Containers: []corev1.Container{{
				Name: "probe", Image: image, ImagePullPolicy: corev1.PullIfNotPresent, Args: args, Ports: ports,
				SecurityContext: &corev1.SecurityContext{RunAsNonRoot: &trueValue, RunAsUser: &user, AllowPrivilegeEscalation: &falseValue, ReadOnlyRootFilesystem: &trueValue, Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}}, SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}},
				Resources:       corev1.ResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("5m"), corev1.ResourceMemory: resource.MustParse("8Mi")}, Limits: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("100m"), corev1.ResourceMemory: resource.MustParse("32Mi")}},
			}},
		},
	}
}

func runIsolationProbe(ctx context.Context, c *kube.TypedClient, namespace, session, image string, target *corev1.Pod, expectConnect bool) error {
	return runIsolationProbeScoped(ctx, c, namespace, session, image, target, expectConnect, false)
}

type isolationProbeMismatch struct {
	message string
}

func (e isolationProbeMismatch) Error() string { return e.message }

func runIsolationProbeWithRetry(ctx context.Context, c *kube.TypedClient, namespace, session, image string, target *corev1.Pod) error {
	const maxAttempts = 3
	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		lastErr = runIsolationProbe(ctx, c, namespace, session, image, target, true)
		if lastErr == nil {
			return nil
		}
		var mismatch isolationProbeMismatch
		if !errors.As(lastErr, &mismatch) {
			return lastErr
		}
		if attempt == maxAttempts {
			break
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("positive TCP control retry interrupted: %w", ctx.Err())
		case <-time.After(500 * time.Millisecond):
		}
	}
	return fmt.Errorf("positive TCP connectivity did not become stable after %d attempts: %w", maxAttempts, lastErr)
}

func runIsolationProbeScoped(ctx context.Context, c *kube.TypedClient, namespace, session, image string, target *corev1.Pod, expectConnect, graphOrigin bool) error {
	address, err := netip.ParseAddr(target.Status.PodIP)
	if err != nil || !address.IsValid() || address.IsUnspecified() || address.IsMulticast() {
		return fmt.Errorf("witness pod has no usable IP address")
	}
	nonce := strings.ReplaceAll(uuid.NewString(), "-", "")
	request := serviceprobe.Request{Nonce: nonce, Targets: []serviceprobe.Target{{Address: address.String(), Port: serviceprobe.IsolationListenerPort, PodUID: string(target.UID)}}, Contract: serviceprobe.Contract{Method: "tcp", Timeout: 2 * time.Second}}
	data, err := json.Marshal(request)
	if err != nil {
		return err
	}
	client := isolationPod(namespace, "probe", session, image, []string{"--request-json=" + string(data)}, nil)
	if graphOrigin {
		client.Labels[labelGraph] = session
	}
	created, err := c.CreatePod(ctx, client)
	if err != nil {
		// A timed-out create can succeed at the API server even when the client
		// never receives its response. Look up the deterministic, session-owned
		// name with an independent cleanup context and remove it if ownership
		// markers still match.
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		existing, getErr := c.GetTypedPod(cleanupCtx, namespace, client.Name)
		if getErr == nil {
			if !isShadowObject(existing.Labels) || existing.Labels[labelSession] != session || existing.Labels["fixora.io/control"] != "probe" {
				return fmt.Errorf("create control probe failed and the object at its generated name could not be proven to belong to this run")
			}
			if cleanupErr := deleteOwnedPod(cleanupCtx, c, existing); cleanupErr != nil {
				return fmt.Errorf("create control probe: %v; cleanup after ambiguous create failed: %w", err, cleanupErr)
			}
		} else if !apierrors.IsNotFound(getErr) {
			return fmt.Errorf("create control probe: %v; cleanup after ambiguous create could not be checked: %w", err, getErr)
		}
		return fmt.Errorf("create control probe: %w", err)
	}
	exitCode, waitErr := waitPodExit(ctx, c, created)
	connected := exitCode == 0
	diagnostic := ""
	if waitErr == nil && connected != expectConnect {
		diagnostic = isolationProbeDiagnostic(ctx, c, namespace, created.Name)
	}
	// Verification may have timed out or been cancelled. Cleanup must outlive
	// that context so a failed control never strands its temporary Pod.
	cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
	deleteErr := deleteOwnedPod(cleanupCtx, c, created)
	cleanupCancel()
	if waitErr != nil {
		if deleteErr != nil {
			return fmt.Errorf("%w; cleanup of temporary control Pod failed: %v", waitErr, deleteErr)
		}
		return waitErr
	}
	if deleteErr != nil {
		return fmt.Errorf("cleanup of temporary control Pod failed: %w", deleteErr)
	}
	if connected != expectConnect {
		if expectConnect {
			message := fmt.Sprintf("expected TCP connectivity, probe exited %d", exitCode)
			if diagnostic != "" {
				message += ": " + diagnostic
			}
			return isolationProbeMismatch{message: message}
		}
		return isolationProbeMismatch{message: "TCP connectivity still works after default-deny policy"}
	}
	return nil
}

func isolationProbeDiagnostic(ctx context.Context, c *kube.TypedClient, namespace, pod string) string {
	if c == nil {
		return ""
	}
	logs, err := c.Logs(ctx, namespace, pod, false)
	if err != nil {
		return ""
	}
	return isolationProbeDiagnosticFromLogs(logs)
}

func isolationProbeDiagnosticFromLogs(logs string) string {
	line := strings.SplitN(strings.TrimSpace(logs), "\n", 2)[0]
	var result serviceprobe.Result
	if err := json.Unmarshal([]byte(line), &result); err != nil {
		return ""
	}
	for _, check := range result.Checks {
		switch check.Error {
		case "TCP connection failed":
			return "TCP connection to the listener failed"
		case "not every destination satisfied the verification contract":
			return "TCP verification contract failed"
		}
	}
	return ""
}

func waitPodReady(ctx context.Context, c *kube.TypedClient, pod *corev1.Pod) error {
	for {
		current, err := c.GetTypedPod(ctx, pod.Namespace, pod.Name)
		if err == nil {
			pod.Status = current.Status
			if current.Status.Phase == corev1.PodRunning && podReady(current) {
				return nil
			}
			if current.Status.Phase == corev1.PodFailed || current.Status.Phase == corev1.PodSucceeded {
				return fmt.Errorf("control pod terminated before ready")
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func waitPodExit(ctx context.Context, c *kube.TypedClient, pod *corev1.Pod) (int32, error) {
	for {
		current, err := c.GetTypedPod(ctx, pod.Namespace, pod.Name)
		if err == nil && (current.Status.Phase == corev1.PodSucceeded || current.Status.Phase == corev1.PodFailed) {
			for _, status := range current.Status.ContainerStatuses {
				if status.Name == "probe" && status.State.Terminated != nil {
					return status.State.Terminated.ExitCode, nil
				}
			}
			return 0, fmt.Errorf("control probe stopped without a container exit status")
		}
		select {
		case <-ctx.Done():
			return 0, fmt.Errorf("control probe did not finish: %w", ctx.Err())
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func deleteOwnedPod(ctx context.Context, c *kube.TypedClient, pod *corev1.Pod) error {
	if c == nil || c.Clientset == nil || pod == nil || (pod.UID == "" && !isShadowObject(pod.Labels)) {
		return fmt.Errorf("shadow Pod ownership markers are incomplete")
	}
	current, err := c.GetTypedPod(ctx, pod.Namespace, pod.Name)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if current.UID == "" || (pod.UID != "" && current.UID != pod.UID) || (pod.UID == "" && (!isShadowObject(current.Labels) || current.Labels[labelSession] != pod.Labels[labelSession])) {
		return fmt.Errorf("ownership markers did not match")
	}
	if err := c.DeletePodUID(ctx, current.Namespace, current.Name, types.UID(current.UID)); err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	for {
		_, err := c.GetTypedPod(ctx, current.Namespace, current.Name)
		if apierrors.IsNotFound(err) {
			return nil
		}
		if err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("pod deletion did not complete before timeout")
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func deleteOwnedNamespace(ctx context.Context, c *kube.TypedClient, namespace *corev1.Namespace) error {
	current, err := c.GetNamespace(ctx, namespace.Name)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if current.UID == "" || current.UID != namespace.UID || !isShadowObject(current.Labels) {
		return fmt.Errorf("namespace ownership markers did not match")
	}
	if err := c.DeleteNamespaceUID(ctx, current.Name, types.UID(current.UID)); err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	for {
		_, err := c.GetNamespace(ctx, current.Name)
		if apierrors.IsNotFound(err) {
			return nil
		}
		if err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("namespace deletion did not complete before timeout")
		case <-time.After(250 * time.Millisecond):
		}
	}
}
