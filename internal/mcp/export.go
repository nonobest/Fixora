package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/fixora/kubectl-fixora/internal/redact"
	"github.com/fixora/kubectl-fixora/internal/shadow"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"sigs.k8s.io/yaml"
)

var imageDigest = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)

// Check the structured manifest before exposing or exporting it. Image
// digests are public identifiers and otherwise resemble high-entropy secrets.
func safeRepairManifest(patch string) bool {
	raw, err := yaml.YAMLToJSON([]byte(patch))
	if err != nil {
		return false
	}
	var obj any
	if json.Unmarshal(raw, &obj) != nil {
		return false
	}
	var mask func(any)
	mask = func(v any) {
		switch item := v.(type) {
		case map[string]any:
			for key, child := range item {
				if s, ok := child.(string); ok && key == "image" && imageDigest.MatchString(s) {
					item[key] = imageDigest.ReplaceAllString(s, "@sha256:0000000000000000000000000000000000000000000000000000000000000000")
				} else {
					mask(child)
				}
			}
		case []any:
			for _, child := range item {
				mask(child)
			}
		}
	}
	mask(obj)
	normalized, err := json.Marshal(obj)
	if err != nil {
		return false
	}
	clean, err := redact.JSON(normalized)
	return err == nil && bytes.Equal(normalized, clean)
}

type exportFixInput struct {
	Resource                string `json:"resource" jsonschema:"Resource from preview-fix"`
	Namespace               string `json:"namespace" jsonschema:"Namespace from preview-fix"`
	ExpectedTargetUID       string `json:"expectedTargetUID"`
	ExpectedResourceVersion string `json:"expectedResourceVersion"`
	ExpectedPatchSHA256     string `json:"expectedPatchSHA256"`
	OutputPath              string `json:"outputPath" jsonschema:"New local .yaml or .yml file to create; existing files are never overwritten"`
	Confirm                 bool   `json:"confirm" jsonschema:"Approve writing the reviewed YAML to this local path"`
}

func addExportFixTool(server *sdk.Server, s Server) {
	sdk.AddTool[exportFixInput, any](server, &sdk.Tool{Name: "export-fix-yaml", Description: "Save the exact reviewed preview-fix YAML to a new local file. Requires confirmation and the preview identity and hash. Does not modify Kubernetes or overwrite files.", Annotations: &sdk.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: boolPointer(false)}}, func(ctx context.Context, req *sdk.CallToolRequest, input exportFixInput) (*sdk.CallToolResult, any, error) {
		result, err := s.exportFix(ctx, input)
		if err != nil {
			return nil, nil, fmt.Errorf("%s", redact.Text(err.Error()))
		}
		safe, text, err := safeRepairResult(result)
		if err != nil {
			return nil, nil, err
		}
		return &sdk.CallToolResult{Content: []sdk.Content{&sdk.TextContent{Text: text}}, StructuredContent: safe}, nil, nil
	})
}

func (s Server) exportFix(ctx context.Context, input exportFixInput) (map[string]any, error) {
	if !input.Confirm {
		return nil, fmt.Errorf("export requires confirm=true after reviewing the preview and output path")
	}
	if err := allowResourceRef(input.Resource); err != nil {
		return nil, err
	}
	if input.Namespace == "" || input.ExpectedTargetUID == "" || input.ExpectedResourceVersion == "" || len(input.ExpectedPatchSHA256) != 64 {
		return nil, fmt.Errorf("namespace and exact preview identity and hash are required")
	}
	ns, err := s.resourceNamespace(map[string]any{"namespace": input.Namespace})
	if err != nil {
		return nil, err
	}
	cached, ok := s.plannedRepairs.get(input.Resource, ns, input.ExpectedTargetUID, input.ExpectedResourceVersion, input.ExpectedPatchSHA256)
	if !ok {
		return nil, fmt.Errorf("preview is missing or expired; run preview-fix again")
	}
	patch := cached.Plan.PatchYAML()
	digest := sha256.Sum256([]byte(patch))
	if hex.EncodeToString(digest[:]) != strings.ToLower(input.ExpectedPatchSHA256) || strings.Contains(patch, "TODO_") {
		return nil, fmt.Errorf("preview patch is incomplete or changed")
	}
	if !safeRepairManifest(patch) {
		return nil, fmt.Errorf("patch contains potentially sensitive values; export a reference-only patch")
	}
	live, err := s.reader().GetResource(ctx, ns, input.Resource)
	if err != nil {
		return nil, err
	}
	meta, _ := live["metadata"].(map[string]any)
	if meta["uid"] != input.ExpectedTargetUID || meta["resourceVersion"] != input.ExpectedResourceVersion {
		return nil, fmt.Errorf("target changed since preview; run preview-fix again")
	}
	// Review-only AI proposals may be saved for source review even when their
	// fields cannot be shadowed or applied. They remain ineligible for delivery.
	reviewOnly := hasGuardrail(cached.Plan, "ai-patch-review-only")
	if reviewOnly {
		if err := validateMCPReviewPatch(patch); err != nil {
			return nil, fmt.Errorf("review patch rejected: %w", err)
		}
		if _, _, err := bindMCPPatchIdentity(live, patch); err != nil {
			return nil, fmt.Errorf("review patch identity rejected: %w", err)
		}
	} else if err := shadow.ValidateCandidatePatch(patch, mcpPlanValidationStrategy(cached.Plan), cached.Plan.Resource, ns); err != nil {
		return nil, fmt.Errorf("preview does not contain a supported concrete patch: %w", err)
	}
	if strings.TrimSpace(input.OutputPath) == "" {
		return nil, fmt.Errorf("outputPath is required")
	}
	ext := strings.ToLower(filepath.Ext(input.OutputPath))
	if ext != ".yaml" && ext != ".yml" {
		return nil, fmt.Errorf("outputPath must end in .yaml or .yml")
	}
	name, err := filepath.Abs(input.OutputPath)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, fmt.Errorf("create new YAML file: %w", err)
	}
	if _, err = f.WriteString(patch); err != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return nil, fmt.Errorf("write YAML file: %w", err)
	}
	if err = f.Close(); err != nil {
		_ = os.Remove(name)
		return nil, fmt.Errorf("close YAML file: %w", err)
	}
	return map[string]any{"path": name, "patchSHA256": input.ExpectedPatchSHA256, "applied": false, "reviewOnly": reviewOnly}, nil
}
