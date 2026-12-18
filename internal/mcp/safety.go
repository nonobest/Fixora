package mcp

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/fixora/kubectl-fixora/internal/config"
	"github.com/fixora/kubectl-fixora/internal/redact"
)

const maxMCPResultBytes = 128 * 1024

var allowedResourceTypes = map[string]bool{
	"pod": true, "pods": true, "deployment": true, "deployments": true, "statefulset": true, "statefulsets": true, "daemonset": true, "daemonsets": true, "replicaset": true, "replicasets": true, "job": true, "jobs": true, "cronjob": true, "cronjobs": true,
	"service": true, "services": true, "ingress": true, "ingresses": true, "networkpolicy": true, "networkpolicies": true, "persistentvolumeclaim": true, "persistentvolumeclaims": true, "pvc": true, "node": true, "nodes": true, "hpa": true, "poddisruptionbudget": true, "poddisruptionbudgets": true, "pdb": true, "storageclass": true, "storageclasses": true,
	"namespace": true, "namespaces": true,
}

func allowResourceType(resource string) error {
	if !allowedResourceTypes[strings.ToLower(strings.TrimSpace(resource))] {
		return fmt.Errorf("resource type is not available through MCP")
	}
	return nil
}
func allowResourceRef(resource string) error {
	parts := strings.Split(resource, "/")
	if len(parts) != 2 || parts[1] == "" || strings.ContainsAny(parts[1], " \t\n") {
		return fmt.Errorf("resource must be kind/name")
	}
	return allowResourceType(parts[0])
}

func allowReadableResourceRef(resource string) error {
	parts := strings.Split(resource, "/")
	if len(parts) == 2 && strings.EqualFold(parts[0], "configmap") {
		if parts[1] == "" || strings.ContainsAny(parts[1], " \t\n") {
			return fmt.Errorf("resource must be kind/name")
		}
		return nil
	}
	return allowResourceRef(resource)
}

// configMapReadSummary exposes names of keys so MCP can verify references
// without returning ConfigMap values, which may contain credentials.
func configMapReadSummary(obj map[string]any) map[string]any {
	metadata, _ := obj["metadata"].(map[string]any)
	dataKeys := mapKeys(obj["data"])
	binaryDataKeys := mapKeys(obj["binaryData"])
	return map[string]any{
		"apiVersion":     obj["apiVersion"],
		"kind":           obj["kind"],
		"metadata":       map[string]any{"name": metadata["name"], "namespace": metadata["namespace"], "resourceVersion": metadata["resourceVersion"]},
		"dataKeys":       dataKeys,
		"binaryDataKeys": binaryDataKeys,
		"immutable":      obj["immutable"],
	}
}

func mapKeys(value any) []string {
	values, _ := value.(map[string]any)
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func validContainerName(name string) bool {
	if len(name) == 0 || len(name) > 63 || name[0] == '-' || name[len(name)-1] == '-' {
		return false
	}
	for _, r := range name {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return false
		}
	}
	return true
}

func safeResult(value any) (any, string, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, "", err
	}
	if len(raw) > maxMCPResultBytes {
		return nil, "", fmt.Errorf("MCP result exceeds 128 KiB; narrow the request")
	}
	data, err := redact.JSON(raw)
	if err != nil {
		return nil, "", fmt.Errorf("could not safely encode MCP result")
	}
	var safe any
	if err := json.Unmarshal(data, &safe); err != nil {
		return nil, "", err
	}
	return safe, string(data), nil
}

// Repair handoffs need the server-generated digest and Kubernetes UID verbatim.
// Restore only these top-level, format-validated identifiers after redaction.
func safeRepairResult(value any) (any, string, error) {
	safe, _, err := safeResult(value)
	if err != nil {
		return nil, "", err
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, "", err
	}
	var original map[string]any
	if err := json.Unmarshal(raw, &original); err != nil {
		return nil, "", err
	}
	result, _ := safe.(map[string]any)
	if original != nil && result != nil {
		// Preserve a policy-checked manifest exactly, including public image
		// digests. Otherwise the displayed patch would differ from its hash.
		if patch, ok := original["patch"].(string); ok && safeRepairManifest(patch) {
			result["patch"] = patch
			if plan, ok := result["plan"].(map[string]any); ok {
				plan["patchTemplate"] = patch
				if patches, ok := plan["patches"].([]any); ok {
					for _, item := range patches {
						if entry, ok := item.(map[string]any); ok {
							entry["preview"] = patch
						}
					}
				}
			}
		}
		for _, key := range []string{"patchSHA256", "targetUID", "verificationID", "previewID"} {
			text, _ := original[key].(string)
			valid := false
			if key == "patchSHA256" && len(text) == 64 {
				_, err := hex.DecodeString(text)
				valid = err == nil
			}
			if (key == "verificationID" || key == "previewID") && len(text) == 32 {
				_, err := hex.DecodeString(text)
				valid = err == nil
			}
			if key == "targetUID" && len(text) == 36 {
				parts := strings.Split(text, "-")
				if len(parts) == 5 && len(parts[0]) == 8 && len(parts[1]) == 4 && len(parts[2]) == 4 && len(parts[3]) == 4 && len(parts[4]) == 12 {
					_, err := hex.DecodeString(strings.Join(parts, ""))
					valid = err == nil
				}
			}
			if valid {
				result[key] = text
			}
		}
	}
	data, err := json.Marshal(safe)
	return safe, string(data), err
}

func mcpPublicConfig(cfg config.Config) map[string]any {
	out := config.Public(cfg)
	// A custom provider URL can carry credentials in query parameters or userinfo.
	delete(out, "aiBaseURL")
	return out
}
