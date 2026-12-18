package shadow

import (
	"context"
	"fmt"
	"strings"

	"github.com/fixora/kubectl-fixora/internal/ai"
	"github.com/fixora/kubectl-fixora/internal/analyzer"
	"github.com/fixora/kubectl-fixora/internal/redact"
)

func revisePatch(ctx context.Context, aiProvider ai.Provider, patch, planType string, attempt Attempt, redactionEnabled bool) (string, bool, error) {
	revised, ok, _, err := revisePatchWithDiagnosis(ctx, aiProvider, patch, planType, attempt, redactionEnabled)
	return revised, ok, err
}

func revisePatchWithDiagnosis(ctx context.Context, aiProvider ai.Provider, patch, planType string, attempt Attempt, redactionEnabled bool) (string, bool, string, error) {
	if aiProvider == nil {
		return patch, false, "", nil
	}
	if !redactionEnabled {
		return patch, false, "", fmt.Errorf("shadow AI retry disabled because redaction is not enabled")
	}
	summary := "Shadow pod verification failed. Waiting or exit state: " + attempt.ExitReason
	if strings.TrimSpace(attempt.Message) != "" {
		summary += ". Verification result: " + redact.KubernetesText(attempt.Message)
	}
	finding := analyzer.Finding{Summary: summary, Status: attempt.Phase}
	for _, l := range attempt.Logs {
		finding.Logs = append(finding.Logs, analyzer.LogSnippet{Source: attempt.CloneName, Text: redact.KubernetesText(l)})
	}
	for _, e := range attempt.Events {
		finding.Evidence = append(finding.Evidence, analyzer.Evidence{Label: "Event", Value: redact.KubernetesText(e)})
	}
	if attempt.Evidence != nil && attempt.Evidence.MemoryAssessment != nil {
		assessment := attempt.Evidence.MemoryAssessment
		if assessment.Status != "" || assessment.Summary != "" {
			value := strings.TrimSpace(assessment.Status + ": " + assessment.Summary)
			if len(value) > 240 {
				value = value[:237] + "..."
			}
			finding.Evidence = append(finding.Evidence, analyzer.Evidence{Label: "Memory assessment", Value: redact.KubernetesText(value)})
		}
	}
	finding.Evidence = append(finding.Evidence, analyzer.Evidence{Label: "Current Patch", Value: redact.KubernetesText(patch)})
	res, err := aiProvider.Explain(ctx, finding)
	if err != nil {
		return patch, false, "", err
	}
	if res == nil {
		return patch, false, "", nil
	}
	if res.Unstructured {
		// Unparseable AI responses must be ignored; fall back to the existing patch.
		return patch, false, "", nil
	}
	diagnosis := strings.TrimSpace(strings.Join([]string{res.Summary, res.RootCause}, ". "))
	diagnosis = strings.TrimSpace(redact.KubernetesText(diagnosis))
	if len(diagnosis) > 600 {
		diagnosis = diagnosis[:597] + "..."
	}
	candidate := strings.TrimSpace(res.PatchYAML)
	if candidate == "" {
		candidate = strings.TrimSpace(res.RecommendedFix)
	}
	if candidate == "" || strings.Contains(candidate, "Review the response manually") {
		return patch, false, diagnosis, nil
	}
	revised := trimFencedYAML(candidate)
	originalObject, originalErr := parseSinglePatch(revised)
	redactedObject, redactedErr := parseSinglePatch(redact.KubernetesText(revised))
	if originalErr != nil || redactedErr != nil || !sameJSON(originalObject, redactedObject) {
		return patch, false, diagnosis, fmt.Errorf("AI candidate rejected because it contains sensitive values")
	}
	// The dynamic repair policy is the shared validator for the feedback loop.
	// Dedicated policy families disable AI retries in Run because their proof
	// must remain bound to the original specialized patch.
	validationStrategy := planType
	if planType != "restore-command" && planType != "restore-placement" && planType != "security-strengthen" {
		validationStrategy = "dynamic"
	}
	if err := ValidateRevisedPatch(patch, revised, validationStrategy); err != nil {
		return patch, false, diagnosis, err
	}
	return revised, true, diagnosis, nil
}

func trimFencedYAML(value string) string {
	start := strings.Index(value, "```yaml")
	if start == -1 {
		start = strings.Index(value, "```yml")
	}
	if start == -1 {
		start = strings.Index(value, "```")
	}
	if start != -1 {
		end := strings.Index(value[start+3:], "```")
		if end != -1 {
			block := value[start : start+3+end+3]
			if strings.HasPrefix(block, "```yaml") {
				block = strings.TrimPrefix(block, "```yaml")
			} else if strings.HasPrefix(block, "```yml") {
				block = strings.TrimPrefix(block, "```yml")
			} else {
				block = strings.TrimPrefix(block, "```")
			}
			block = strings.TrimSuffix(block, "```")
			return strings.TrimSpace(block)
		}
	}
	return strings.TrimSpace(value)
}
