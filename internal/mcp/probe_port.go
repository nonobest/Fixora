package mcp

import (
	"fmt"

	"github.com/fixora/kubectl-fixora/internal/analyzer"
	"github.com/fixora/kubectl-fixora/internal/infer"
)

// A declared port is only a candidate. Require a matching observed failure
// and verify the exact patch in shadow before allowing cluster delivery.
func validateProbePortFinding(f analyzer.Finding, port, container, strategy string) error {
	if port == "" {
		return nil
	}
	if strategy != "" && strategy != "probe" {
		return fmt.Errorf("probePort requires the probe strategy")
	}
	kind := infer.EvidenceValue(f, "Probe kind")
	if !(f.Status == "ProbeFailure" && kind == "readiness" && hasFindingEvidence(f, "Readiness probe port mismatch")) &&
		!(f.Status == "CrashLoopBackOff" && kind == "liveness" && hasFindingEvidence(f, "Liveness probe port mismatch")) {
		return fmt.Errorf("probePort requires an observed readiness or liveness port mismatch")
	}
	if declared := singleDeclaredProbePort(f); declared == "" || declared != port {
		return fmt.Errorf("probePort must match the container's only declared port from the analyzed evidence")
	}
	if container != "" && container != infer.EvidenceValue(f, "Probe container") {
		return fmt.Errorf("container must match the container with the observed probe failure")
	}
	return nil
}
