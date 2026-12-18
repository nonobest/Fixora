package ai

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/fixora/kubectl-fixora/internal/analyzer"
	"gopkg.in/yaml.v3"
)

var defaultOutputContract = OutputContract{
	RequiredFields: []string{"summary", "rootCause", "recommendedFix"},
}

func remediationSchema() map[string]any {
	properties := map[string]any{}
	for _, key := range []string{"summary", "rootCause", "recommendedFix", "patchYAML", "strategy"} {
		properties[key] = map[string]any{"type": "string"}
	}
	for _, key := range []string{"analyzers", "commands", "warnings"} {
		properties[key] = map[string]any{"type": "array", "items": map[string]any{"type": "string"}}
	}
	properties["confidence"] = map[string]any{"type": "integer", "minimum": 0, "maximum": 100}
	return map[string]any{
		"type":                 "object",
		"properties":           properties,
		"required":             []string{"summary", "rootCause", "recommendedFix", "patchYAML", "strategy", "confidence", "analyzers", "commands", "warnings"},
		"additionalProperties": false,
	}
}

func ValidateAIResult(content []byte) (*analyzer.AIResult, error) {
	content = []byte(stripJSONFence(strings.TrimSpace(string(content))))
	if len(bytes.TrimSpace(content)) == 0 {
		return nil, contractError("empty model output")
	}

	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	var result analyzer.AIResult
	if err := decoder.Decode(&result); err != nil {
		var typeError *json.UnmarshalTypeError
		if strings.Contains(err.Error(), "unknown field") {
			return nil, contractError("JSON contained an unsupported field")
		}
		if errors.As(err, &typeError) {
			return nil, contractError("JSON field had an unexpected type")
		}
		return nil, contractError("output was not valid JSON")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, contractError("JSON had trailing content")
	}

	contract := defaultOutputContract
	if len(contract.RequiredFields) == 0 {
		contract = OutputContract{RequiredFields: []string{"summary", "rootCause", "recommendedFix"}}
	}
	values := map[string]string{
		"summary":        result.Summary,
		"rootCause":      result.RootCause,
		"recommendedFix": result.RecommendedFix,
	}
	for _, field := range contract.RequiredFields {
		if strings.TrimSpace(values[field]) == "" {
			return nil, contractError("required explanation field was empty: " + field)
		}
	}
	if result.Confidence < 0 || result.Confidence > 100 {
		return nil, contractError("confidence was outside 0–100")
	}
	if strings.TrimSpace(result.PatchYAML) != "" {
		var patch map[string]any
		if err := yaml.Unmarshal([]byte(result.PatchYAML), &patch); err != nil || len(patch) == 0 {
			return nil, contractError("patchYAML was not a valid Kubernetes document")
		}
	}
	return &result, nil
}

func contractError(reason string) *ProviderError {
	return &ProviderError{Kind: ErrorContract, Reason: reason}
}

func stripJSONFence(content string) string {
	if !strings.HasPrefix(content, "```") {
		return content
	}
	newline := strings.IndexByte(content, '\n')
	if newline < 0 {
		return content
	}
	content = content[newline+1:]
	if end := strings.LastIndex(content, "```"); end >= 0 {
		content = content[:end]
	}
	return strings.TrimSpace(content)
}

func parseAIContent(content string) (*analyzer.AIResult, error) {
	trimmed := strings.TrimSpace(stripJSONFence(strings.TrimSpace(content)))
	result, err := ValidateAIResult([]byte(content))
	if err == nil {
		return result, nil
	}
	reason := "invalid JSON"
	if trimmed == "" {
		reason = "empty response"
	} else {
		var partial map[string]json.RawMessage
		if json.Unmarshal([]byte(trimmed), &partial) == nil {
			reason = "missing explanation fields"
		}
	}
	return unstructuredAIResultWithReason(content, reason), nil
}

func unstructuredAIResultWithReason(_ string, reason string) *analyzer.AIResult {
	return &analyzer.AIResult{
		Summary:      "AI response did not satisfy the JSON contract.",
		Warnings:     []string{fmt.Sprintf("AI response could not be parsed (%s); using the deterministic plan.", reason)},
		Unstructured: true,
	}
}
