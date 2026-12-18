package infer

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/fixora/kubectl-fixora/internal/analyzer"
	"github.com/fixora/kubectl-fixora/internal/fix"
)

func init() { register(probeInferrer{}) }

type probeInferrer struct{}

func (probeInferrer) Name() string { return "probe" }

func (probeInferrer) Handles(plan fix.Plan) bool {
	return strings.EqualFold(plan.Strategy, "probe")
}

// Infer proposes the container's only declared port when a readiness probe
// mismatch is observed, or when a container-specific liveness failure has
// proven a liveness-port mismatch. It declines on ambiguous or already-correct
// evidence; the numeric value is substituted into YAML, so non-numeric ports
// are rejected.
func (probeInferrer) Infer(_ context.Context, _ kubeReader, f analyzer.Finding, _ fix.Plan) (Result, bool, error) {
	container := ContainerName(f)
	if container == "" {
		return Result{}, false, nil
	}
	declared := splitPorts(EvidenceValue(f, "Container ports"))
	if len(declared) != 1 {
		return Result{}, false, nil
	}
	kind := strings.TrimSpace(EvidenceValue(f, "Probe kind"))
	portLabel := "Readiness probe port"
	if kind == "liveness" {
		if !hasEvidenceLabel(f, "Liveness probe port mismatch") {
			return Result{}, false, nil
		}
		portLabel = "Liveness probe port"
	} else if kind != "" && kind != "readiness" {
		return Result{}, false, nil
	}
	if kind == "readiness" && !hasEvidenceLabel(f, "Readiness probe port mismatch") {
		return Result{}, false, nil
	}
	probePort := ""
	for _, evidence := range f.Evidence {
		if evidence.Label == portLabel {
			probePort = strings.TrimSpace(evidence.Value)
			break
		}
	}
	if !isNumericPort(probePort) {
		// Empty, or a named port like "http": nothing numeric to correct.
		return Result{}, false, nil
	}
	target := declared[0]
	if !isNumericPort(target) || target == probePort {
		return Result{}, false, nil
	}
	return Result{
		Options:   fix.ConcreteOptions{Container: container, ProbePort: target},
		Guardrail: "inferred-probe-from-containerport",
		Warning: fmt.Sprintf(
			"Container %s declares only port %s but its %s probe targets %s; verify the proposed port %s in shadow.",
			container, target, firstProbeKind(kind), probePort, target),
	}, true, nil
}

func firstProbeKind(kind string) string {
	if kind == "liveness" {
		return kind
	}
	return "readiness"
}

func hasEvidenceLabel(f analyzer.Finding, label string) bool {
	for _, item := range f.Evidence {
		if item.Label == label {
			return true
		}
	}
	return false
}

// splitPorts turns a comma-separated evidence value into a trimmed list.
func splitPorts(value string) []string {
	out := []string{}
	for _, part := range strings.Split(value, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// isNumericPort reports whether s is a plain positive integer string — all
// ASCII digits, no sign, no whitespace, in the valid port range.
func isNumericPort(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(s)
	return err == nil && n > 0 && n <= 65535
}
