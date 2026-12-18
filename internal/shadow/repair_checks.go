package shadow

import (
	"context"
	"fmt"
	"net"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/fixora/kubectl-fixora/internal/fix"
	"github.com/fixora/kubectl-fixora/internal/kube"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// These checks execute only fixed commands in the temporary candidate. No
// command, environment value, or output is returned to the MCP client.
type repairProbe struct {
	kind, container string
	command         []string
}

type repairProbeRunner func(context.Context, *corev1.Pod, repairProbe) (bool, error)

// Resolve only the two reviewed non-secret connection settings. Check the
// Service and its ready EndpointSlices again immediately before the TCP test.
func validateShadowDatabaseTarget(ctx context.Context, c *kube.TypedClient, pod *corev1.Pod, name, protocol string) (string, string, error) {
	if c == nil || c.Clientset == nil || pod == nil || pod.Namespace == "" {
		return "", "", fmt.Errorf("missing candidate")
	}
	values := map[string]string{}
	for _, container := range pod.Spec.Containers {
		if container.Name != name {
			continue
		}
		for _, env := range container.Env {
			if env.Name != "DB_HOST" && env.Name != "DB_PORT" {
				continue
			}
			if _, exists := values[env.Name]; exists {
				return "", "", fmt.Errorf("duplicate connection field")
			}
			value := env.Value
			if env.ValueFrom != nil {
				ref := env.ValueFrom.ConfigMapKeyRef
				if ref == nil || env.ValueFrom.SecretKeyRef != nil || env.ValueFrom.FieldRef != nil || env.ValueFrom.ResourceFieldRef != nil {
					return "", "", fmt.Errorf("unsupported connection reference")
				}
				cm, err := c.Clientset.CoreV1().ConfigMaps(pod.Namespace).Get(ctx, ref.Name, metav1.GetOptions{})
				if err != nil {
					return "", "", fmt.Errorf("connection ConfigMap unavailable")
				}
				var ok bool
				value, ok = cm.Data[ref.Key]
				if !ok {
					return "", "", fmt.Errorf("connection ConfigMap key unavailable")
				}
			}
			values[env.Name] = value
		}
	}
	host, portText := values["DB_HOST"], values["DB_PORT"]
	port, err := strconv.Atoi(portText)
	if !validConnectionHost(host, pod.Namespace) || err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != portText {
		return "", "", fmt.Errorf("invalid connection target")
	}
	serviceName := strings.Split(host, ".")[0]
	svc, err := c.Clientset.CoreV1().Services(pod.Namespace).Get(ctx, serviceName, metav1.GetOptions{})
	if err != nil || svc.Spec.Type == corev1.ServiceTypeExternalName {
		return "", "", fmt.Errorf("Service unavailable")
	}
	var target *corev1.ServicePort
	wantProtocol := corev1.ProtocolTCP
	if protocol == "udp" {
		wantProtocol = corev1.ProtocolUDP
	}
	for i := range svc.Spec.Ports {
		p := &svc.Spec.Ports[i]
		if int(p.Port) == port && (p.Protocol == "" || p.Protocol == wantProtocol) {
			if target != nil {
				return "", "", fmt.Errorf("ambiguous Service port")
			}
			target = p
		}
	}
	if target == nil {
		return "", "", fmt.Errorf("Service port unavailable")
	}
	slices, err := c.Clientset.DiscoveryV1().EndpointSlices(pod.Namespace).List(ctx, metav1.ListOptions{LabelSelector: "kubernetes.io/service-name=" + serviceName})
	if err != nil {
		return "", "", fmt.Errorf("EndpointSlices unavailable")
	}
	for _, slice := range slices.Items {
		portMatches := false
		for _, p := range slice.Ports {
			if p.Port == nil || p.Name == nil && target.Name != "" || p.Name != nil && *p.Name != target.Name ||
				p.Protocol != nil && *p.Protocol != wantProtocol {
				continue
			}
			expected := target.TargetPort
			if expected.Type == intstr.Int && expected.IntVal != 0 && *p.Port != expected.IntVal {
				continue
			}
			if expected.Type == intstr.Int && expected.IntVal == 0 && int(*p.Port) != port {
				continue
			}
			if *p.Port > 0 {
				portMatches = true
			}
		}
		if !portMatches {
			continue
		}
		for _, endpoint := range slice.Endpoints {
			if endpoint.Conditions.Ready == nil || !*endpoint.Conditions.Ready || endpoint.Conditions.Terminating != nil && *endpoint.Conditions.Terminating {
				continue
			}
			for _, address := range endpoint.Addresses {
				if net.ParseIP(address) != nil {
					return host, portText, nil
				}
			}
		}
	}
	return "", "", fmt.Errorf("Service has no verified ready %s endpoint", strings.ToUpper(string(wantProtocol)))
}

func assessRepairEvidence(ctx context.Context, c *kube.TypedClient, req Request, candidate *corev1.Pod, attempt Attempt) EvidenceModuleResult {
	return assessRepairEvidenceWith(ctx, req, candidate, attempt, func(ctx context.Context, pod *corev1.Pod, probe repairProbe) (bool, error) {
		if strings.HasPrefix(probe.kind, "database-") {
			host, port, err := validateShadowDatabaseTarget(ctx, c, pod, probe.container, strings.TrimPrefix(probe.kind, "database-"))
			if err != nil {
				return false, err
			}
			if len(probe.command) < 4 || probe.command[0] != "sh" || probe.command[1] != "-c" {
				return false, fmt.Errorf("invalid protocol check")
			}
			probe.command[2] = `[ "$DB_HOST" = "$1" ] && [ "$DB_PORT" = "$2" ] || exit 1; shift 2; ` + probe.command[2]
			probe.command = append(probe.command[:4], append([]string{host, port}, probe.command[4:]...)...)
		}
		return runRepairProbe(ctx, c, pod, probe)
	})
}

func assessRepairEvidenceWith(ctx context.Context, req Request, candidate *corev1.Pod, attempt Attempt, run repairProbeRunner) EvidenceModuleResult {
	module := assessFindingEvidenceModule(req.Finding, attempt.Evidence, attempt)
	kind := ""
	switch {
	case req.Plan.Strategy == "restore-command" && req.Plan.PolicyProof != nil:
		// Run performs the exact baseline witness check after this stability gate.
		if attempt.Ready && attempt.Restarts == 0 {
			return EvidenceModuleResult{Module: "startup-baseline", Status: EvidenceModulePassed, Summary: "candidate completed the stability check; the approved startup baseline is checked before verification is returned"}
		}
		return EvidenceModuleResult{Module: "startup-baseline", Status: failedOrInconclusive(attempt), Summary: "candidate did not complete the stability check"}
	case req.Plan.Strategy == "fix-architecture":
		return assessImageModule(attempt.Evidence, attempt)
	case req.Plan.Strategy == "probe" && req.Finding.Status == "CrashLoopBackOff" && hasFindingLabel(req, "Liveness probe port mismatch"):
		return assessProbeModule(attempt.Evidence, attempt)
	case req.Plan.Strategy == "env" && !dependencySameNamespaceMode(req.Plan) && req.Finding.Status == "CrashLoopBackOff":
		// A ConfigMap reference can resolve a startup failure when its keys
		// are present and the candidate remains stable.
		return assessConfigModule(attempt.Evidence, attempt)
	case req.Plan.Strategy == "filesystem" && hasShadowGuardrail(req, "proven-ephemeral-cache-write"):
		kind = "filesystem-write"
	case req.Plan.Strategy == "env" && dependencySameNamespaceMode(req.Plan):
		kind = "database-tcp"
		if req.Plan.ConnectionCheck != nil {
			kind = "database-" + strings.ToLower(req.Plan.ConnectionCheck.Protocol)
		}
	}
	if kind == "" {
		return module
	}
	result := EvidenceModuleResult{Module: kind, Status: EvidenceModuleInconclusive, Summary: "candidate-specific verification could not be completed"}
	if !attempt.Ready || attempt.Restarts != 0 {
		result.Status = failedOrInconclusive(attempt)
		result.Summary = "candidate did not remain Ready with zero restarts"
		return result
	}
	if strings.HasPrefix(kind, "database-") && !req.SameNamespace {
		result.Summary = "database verification requires approved same-namespace mode"
		return result
	}
	probes, err := candidateRepairProbes(req.Patch, candidate, kind, req.Plan.ConnectionCheck)
	if err != nil || len(probes) == 0 {
		result.Summary = "candidate does not contain the expected reviewed repair fields"
		return result
	}
	for _, probe := range probes {
		passed, err := run(ctx, candidate, probe)
		if err != nil {
			result.Summary = "candidate check unavailable; check pod exec permission and required utilities"
			return result
		}
		if !passed {
			result.Status = EvidenceModuleFailed
			result.Summary = "candidate failed the " + kind + " check"
			return result
		}
		if attempt.Evidence != nil {
			attempt.Evidence.RepairCheck = &RepairCheckEvidence{Kind: kind, Container: probe.container, Status: "passed"}
		}
	}
	result.Status = EvidenceModulePassed
	result.Summary = "candidate successfully wrote and removed a temporary file on the reviewed emptyDir"
	if strings.HasPrefix(kind, "database-") {
		result.Summary = "candidate passed the reviewed " + strings.TrimPrefix(kind, "database-") + " service check"
		if kind == "database-tcp" {
			result.Summary += "; database authentication and queries were not tested"
		}
	}
	return result
}

func hasFindingLabel(req Request, label string) bool {
	for _, e := range req.Finding.Evidence {
		if e.Label == label {
			return true
		}
	}
	return false
}

func hasShadowGuardrail(req Request, value string) bool {
	for _, guardrail := range req.Plan.Guardrails {
		if guardrail == value {
			return true
		}
	}
	return false
}

func candidateRepairProbes(patch string, pod *corev1.Pod, kind string, check *fix.ConnectionCheck) ([]repairProbe, error) {
	obj, err := parseSinglePatch(patch)
	if err != nil || pod == nil {
		return nil, fmt.Errorf("missing candidate")
	}
	spec, ok := patchPodSpec(obj)
	if !ok {
		return nil, fmt.Errorf("missing pod spec")
	}
	entries := sliceMaps(spec["containers"])
	if len(entries) != 1 {
		return nil, fmt.Errorf("one target container required")
	}
	name := stringValue(entries[0]["name"])
	var container *corev1.Container
	for i := range pod.Spec.Containers {
		if pod.Spec.Containers[i].Name == name {
			if container != nil {
				return nil, fmt.Errorf("ambiguous container")
			}
			container = &pod.Spec.Containers[i]
		}
	}
	if name == "" || container == nil {
		return nil, fmt.Errorf("target container missing")
	}
	switch kind {
	case "filesystem-write":
		if len(validateFilesystemSpec(spec)) != 0 {
			return nil, fmt.Errorf("invalid filesystem patch")
		}
		volumes := map[string]bool{}
		for _, volume := range pod.Spec.Volumes {
			if volume.EmptyDir != nil && volume.EmptyDir.Medium == "" {
				volumes[volume.Name] = true
			}
		}
		var probes []repairProbe
		for _, raw := range sliceMaps(entries[0]["volumeMounts"]) {
			volume, dir := stringValue(raw["name"]), stringValue(raw["mountPath"])
			if !safeEphemeralMountPath(dir) || path.Clean(dir) != dir || !volumes[volume] {
				return nil, fmt.Errorf("invalid emptyDir")
			}
			found := false
			for _, mount := range container.VolumeMounts {
				if mount.Name == volume && mount.MountPath == dir && !mount.ReadOnly && mount.SubPath == "" && mount.SubPathExpr == "" {
					found = true
				}
			}
			if !found {
				return nil, fmt.Errorf("candidate mount differs from patch")
			}
			probes = append(probes, repairProbe{kind: kind, container: name, command: []string{"sh", "-c",
				`command -v mktemp >/dev/null 2>&1 && command -v rm >/dev/null 2>&1 || exit 42; f=$(mktemp "$1/.fixora-verify-XXXXXX") || exit 1; trap 'rm -f "$f"' EXIT; : > "$f" && rm -f "$f" || exit 1; trap - EXIT`, "fixora-check", dir}})
		}
		if len(probes) == 0 {
			return nil, fmt.Errorf("no reviewed mount")
		}
		return probes, nil
	case "database-tcp", "database-http", "database-tls", "database-udp", "database-grpc", "database-postgres", "database-mysql":
		keys := map[string]bool{}
		for _, raw := range sliceMaps(entries[0]["env"]) {
			key := stringValue(raw["name"])
			if key != "DB_HOST" && key != "DB_PORT" || keys[key] {
				return nil, fmt.Errorf("unexpected database field")
			}
			keys[key] = true
		}
		if len(keys) == 0 || len(keys) > 2 {
			return nil, fmt.Errorf("missing database fields")
		}
		actual := map[string]corev1.EnvVar{}
		for _, env := range container.Env {
			if env.Name == "DB_HOST" || env.Name == "DB_PORT" {
				if _, exists := actual[env.Name]; exists {
					return nil, fmt.Errorf("duplicate database field")
				}
				actual[env.Name] = env
			}
		}
		if len(actual) != 2 {
			return nil, fmt.Errorf("database fields missing")
		}
		method := "tcp"
		if check != nil {
			method = strings.ToLower(check.Protocol)
		}
		var script string
		switch method {
		case "tcp":
			if check != nil && check.Request != "" {
				script = `command -v nc >/dev/null 2>&1 && command -v timeout >/dev/null 2>&1 || exit 42; response=$(printf '%s' "$1" | timeout 5 nc -w 3 "$DB_HOST" "$DB_PORT") || exit 1; [ "$response" = "$2" ]`
			} else {
				script = `command -v nc >/dev/null 2>&1 || exit 42; nc -z -w 3 "$DB_HOST" "$DB_PORT"`
			}
		case "http":
			script = `command -v curl >/dev/null 2>&1 || exit 42; code=$(curl --max-time 5 -sS -o /dev/null -w '%{http_code}' "http://$DB_HOST:$DB_PORT$1") || exit 1; [ "$code" = "$2" ]`
		case "tls":
			script = `command -v openssl >/dev/null 2>&1 || exit 42; timeout 6 openssl s_client -connect "$DB_HOST:$DB_PORT" -servername "$1" -verify_return_error </dev/null 2>&1 | grep -q 'Verify return code: 0'`
		case "udp":
			script = `command -v nc >/dev/null 2>&1 || exit 42; [ -n "$1" ] && [ -n "$2" ] || exit 42; response=$(printf '%s' "$1" | timeout 5 nc -u -w 3 "$DB_HOST" "$DB_PORT") || exit 1; [ "$response" = "$2" ]`
		case "grpc":
			script = `command -v grpc_health_probe >/dev/null 2>&1 || exit 42; grpc_health_probe -addr "$DB_HOST:$DB_PORT" -service "$1"`
		case "postgres":
			script = `command -v psql >/dev/null 2>&1 || exit 42; [ "${1%%;*}" = "$1" ] || exit 42; psql -h "$DB_HOST" -p "$DB_PORT" -v ON_ERROR_STOP=1 -Atqc "BEGIN READ ONLY; $1; ROLLBACK" | grep -Fx -- "$2"`
		case "mysql":
			script = `command -v mysql >/dev/null 2>&1 || exit 42; [ "${1%%;*}" = "$1" ] || exit 42; mysql --protocol=TCP -h "$DB_HOST" -P "$DB_PORT" -Nse "$1" | grep -Fx -- "$2"`
		default:
			return nil, fmt.Errorf("unsupported protocol check")
		}
		args := []string{"sh", "-c", script, "fixora-check"}
		if check != nil {
			switch method {
			case "http":
				args = append(args, check.Path, strconv.Itoa(check.ExpectedStatus))
			case "tls":
				args = append(args, check.ServerName)
			case "udp":
				args = append(args, check.Request, check.ExpectedResponse)
			case "tcp":
				if check.Request != "" {
					args = append(args, check.Request, check.ExpectedResponse)
				}
			case "grpc":
				args = append(args, check.Service)
			case "postgres", "mysql":
				args = append(args, check.Query, check.ExpectedResponse)
			}
		}
		return []repairProbe{{kind: kind, container: name, command: args}}, nil
	default:
		return nil, fmt.Errorf("unknown check")
	}
}

func runRepairProbe(ctx context.Context, c *kube.TypedClient, pod *corev1.Pod, probe repairProbe) (bool, error) {
	if c == nil || c.Clientset == nil || pod == nil || pod.UID == "" {
		return false, fmt.Errorf("candidate exec client or identity unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	confirm := func() error {
		live, err := c.GetTypedPod(ctx, pod.Namespace, pod.Name)
		if err != nil || live.UID != pod.UID || live.Labels[labelSession] != pod.Labels[labelSession] || pod.Labels[labelSession] == "" ||
			!sameJSON(live.Spec.Containers, pod.Spec.Containers) || !sameJSON(live.Spec.Volumes, pod.Spec.Volumes) {
			return fmt.Errorf("candidate identity changed")
		}
		return nil
	}
	if err := confirm(); err != nil {
		return false, err
	}
	// Use the configured kubectl transport, which also supports the cluster's
	// exec credential plugin. The wrapper emits only a fixed result marker.
	args := []string{"exec", "-n", pod.Namespace, pod.Name, "-c", probe.container, "--", "sh", "-c",
		`"$@" >/dev/null 2>&1; case $? in 0) printf FIXORA_PASS;; 42|126|127) printf FIXORA_UNAVAILABLE;; *) printf FIXORA_FAIL;; esac`, "fixora-check"}
	args = append(args, probe.command...)
	output, err := c.Fallback.Run(ctx, args...)
	if checkErr := confirm(); checkErr != nil {
		return false, checkErr
	}
	if err != nil {
		return false, fmt.Errorf("candidate exec unavailable")
	}
	switch strings.TrimSpace(string(output)) {
	case "FIXORA_PASS":
		return true, nil
	case "FIXORA_FAIL":
		return false, nil
	default:
		return false, fmt.Errorf("candidate check utility unavailable")
	}
}
