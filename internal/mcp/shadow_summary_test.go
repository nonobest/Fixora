package mcp

import (
	"strings"
	"testing"

	"github.com/fixora/kubectl-fixora/internal/shadow"
)

func TestCandidateDiagnosticsPreserveActionableEventsAndRedactValues(t *testing.T) {
	result := shadow.Result{Attempts: []shadow.Attempt{{
		Phase: "Pending", ExitReason: "ContainerCreating", Inconclusive: true,
		Message: "candidate did not reach Running before the startup allowance ended: ContainerCreating",
		Events:  []string{"Warning FailedMount: MountVolume.SetUp failed for volume config password=hunter2"},
	}}}
	got := candidateDiagnostics(result)
	if got == nil || got.Phase != "Pending" || got.WaitingState != "ContainerCreating" || len(got.Events) != 1 {
		t.Fatalf("candidate startup diagnostics missing: %#v", got)
	}
	joined := strings.Join(got.Events, " ")
	if !strings.Contains(joined, "FailedMount") || strings.Contains(joined, "hunter2") {
		t.Fatalf("event should remain actionable and redact sensitive values: %#v", got)
	}
}

func TestRevisedCandidatePassMustReturnToPreviewBeforeVerificationReceipt(t *testing.T) {
	result := shadow.Result{Verified: true, Status: shadow.VerificationVerified, VerifiedPatch: "candidate patch", Attempts: []shadow.Attempt{{Number: 2, Ready: true, Revised: true}}}
	bindShadowResultToPreview(&result, "original preview patch")
	if result.Verified || result.Status != shadow.VerificationInconclusive || !result.CandidatePatchChanged || !result.RevisedCandidatePassed {
		t.Fatalf("revised candidate must require a new preview: %#v", result)
	}
	if !strings.Contains(result.FailureSummary, "fresh preview") {
		t.Fatalf("missing fresh-preview instruction: %q", result.FailureSummary)
	}
}

func TestShadowRepairAttemptLimitIsBounded(t *testing.T) {
	server := Server{}
	if _, err := server.executeShadow(t.Context(), shadowInput{MaxRepairAttempts: 6}, false); err == nil || !strings.Contains(err.Error(), "maxRepairAttempts") {
		t.Fatalf("attempt count above the safety limit was accepted: %v", err)
	}
}

func TestRepairIterationSummaryIncludesAIReasoningWithoutLogs(t *testing.T) {
	result := shadow.Result{Attempts: []shadow.Attempt{{Number: 1, Phase: "Pending", ExitReason: "ContainerCreating", Inconclusive: true, Revised: true, RevisionSummary: "Check the volume mount event.", Logs: []string{"password=hunter2"}}}}
	iterations := repairIterationDiagnostics(result)
	if len(iterations) != 1 || !iterations[0].Revised || !strings.Contains(iterations[0].RevisionSummary, "volume mount") || len(iterations[0].Events) != 0 {
		t.Fatalf("repair iteration summary did not retain bounded AI reasoning: %#v", iterations)
	}
	if strings.Contains(iterations[0].RevisionSummary, "hunter2") {
		t.Fatalf("candidate logs leaked into the iteration summary: %#v", iterations)
	}
}
