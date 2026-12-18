package shadow

import (
	"fmt"
	"github.com/fixora/kubectl-fixora/internal/kube"
	"k8s.io/apimachinery/pkg/util/validation"
	"sort"
	"strconv"
	"strings"
)

// ValidateCandidatePatch checks a generated concrete patch before an MCP
// request can create shadow resources. Unlike revision validation, this has
// no earlier patch to compare with, so it enforces the strategy allowlist and
// exact target identity against the plan.
func ValidateCandidatePatch(patch, strategy, resource, namespace string) error {
	strategy = strings.ToLower(strings.TrimSpace(strategy))
	if !allowedRevisionStrategy(strategy) {
		return PatchValidationError{Reasons: []string{"strategy is not eligible for shadow verification"}}
	}
	obj, err := parseSinglePatch(patch)
	if err != nil {
		return err
	}
	parts := strings.SplitN(resource, "/", 2)
	if len(parts) != 2 {
		return PatchValidationError{Reasons: []string{"resource must be kind/name"}}
	}
	meta, _ := nestedMap(obj, "metadata")
	var reasons []string
	if !strings.EqualFold(stringValue(obj["kind"]), parts[0]) {
		reasons = append(reasons, "patch kind differs from plan resource")
	}
	if stringValue(meta["name"]) != parts[1] {
		reasons = append(reasons, "patch name differs from plan resource")
	}
	if stringValue(meta["namespace"]) != namespace {
		reasons = append(reasons, "patch namespace differs from plan namespace")
	}
	reasons = append(reasons, validateCandidateShape(obj, parts[0])...)
	reasons = append(reasons, validatePatchObject(withoutIdentity(obj), strategy)...)
	spec, ok := patchPodSpec(obj)
	if ok {
		if !candidateHasStrategyField(spec, strategy) {
			reasons = append(reasons, "candidate patch does not contain a "+strategy+" change")
		}
		for key := range spec {
			if !allowedSpecKeys(strategy)[key] {
				reasons = append(reasons, "spec."+key+" is not allowed for strategy "+strategy)
			}
		}
		allowed := map[string]bool{"name": true}
		switch strategy {
		case "image", "fix-architecture":
			allowed["image"] = true
			reasons = append(reasons, validateImageRegistries(map[string]any{}, spec, activePatchPolicy())...)
		case "resources":
			allowed["resources"] = true
			reasons = append(reasons, validateResourceCeiling(spec, activePatchPolicy())...)
			reasons = append(reasons, validateCandidateResources(spec)...)
		case "env":
			allowed["env"] = true
			reasons = append(reasons, validateCandidateEnv(spec, namespace)...)
		case "restore-command":
			allowed["command"] = true
			allowed["args"] = true
			reasons = append(reasons, validateStartupSpec(spec)...)
		case "filesystem":
			allowed["volumeMounts"] = true
			reasons = append(reasons, validateFilesystemSpec(spec)...)
		case "probe":
			allowed["readinessProbe"] = true
			allowed["livenessProbe"] = true
			allowed["startupProbe"] = true
			reasons = append(reasons, validateProbeHandlers(spec)...)
		case "dynamic":
			allowed = dynamicContainerFields()
			reasons = append(reasons, validateDynamicContainerFields(spec)...)
			reasons = append(reasons, validateImageRegistries(map[string]any{}, spec, activePatchPolicy())...)
			reasons = append(reasons, validateResourceCeiling(spec, activePatchPolicy())...)
			reasons = append(reasons, validateCandidateResources(spec)...)
			reasons = append(reasons, validateCandidateEnv(spec, namespace)...)
			reasons = append(reasons, validateProbeHandlers(spec)...)
			if HasFilesystemCandidateFields(spec) {
				reasons = append(reasons, validateDynamicFilesystemSpec(spec)...)
			}
		}
		reasons = append(reasons, validateContainerKeys(spec, spec, allowed, strategy)...)
	}
	if len(reasons) > 0 {
		sort.Strings(reasons)
		return PatchValidationError{Reasons: reasons}
	}
	return nil
}

func validateCandidateShape(obj map[string]any, kind string) []string {
	var reasons []string
	for key := range obj {
		if key != "apiVersion" && key != "kind" && key != "metadata" && key != "spec" {
			reasons = append(reasons, "top-level "+key+" is not allowed")
		}
	}
	meta, ok := nestedMap(obj, "metadata")
	if !ok {
		reasons = append(reasons, "metadata must be an object")
	} else {
		for key := range meta {
			if key != "name" && key != "namespace" {
				reasons = append(reasons, "metadata."+key+" is not allowed")
			}
		}
	}
	if err := kube.ValidateWorkloadPatchEnvelope(obj, kind); err != nil {
		reasons = append(reasons, err.Error())
	}
	return reasons
}

func validateCandidateEnv(spec map[string]any, namespace string) []string {
	var reasons []string
	literalCount := 0
	for _, section := range []string{"containers", "initContainers"} {
		for _, container := range sliceMaps(spec[section]) {
			name := stringValue(container["name"])
			seen := map[string]bool{}
			for _, env := range sliceMaps(container["env"]) {
				key := stringValue(env["name"])
				if key == "" || seen[key] {
					reasons = append(reasons, "environment entries must have unique names")
				}
				seen[key] = true
				// Only the reviewed database pair may use literal values.
				// Other environment repairs must reference a ConfigMap.
				if value, ok := env["value"].(string); ok && env["valueFrom"] == nil && (len(env) == 2 || len(env) == 3) {
					valid := key == "DB_HOST" && validConnectionHost(value, namespace)
					if key == "DB_PORT" {
						n, err := strconv.Atoi(value)
						valid = err == nil && n > 0 && n <= 65535 && strconv.Itoa(n) == value
					}
					for field := range env {
						if field != "name" && field != "value" && field != "valueFrom" {
							valid = false
						}
					}
					if !valid || section != "containers" {
						reasons = append(reasons, "literal environment values are restricted to an in-namespace DB_HOST and numeric DB_PORT")
					}
					literalCount++
					continue
				}
				// null removes an obsolete literal when switching to valueFrom.
				if literal, exists := env["value"]; exists && literal == nil {
					copy := map[string]any{}
					for key, value := range env {
						if key != "value" {
							copy[key] = value
						}
					}
					env = copy
				}
				if len(env) != 2 || stringValue(env["name"]) == "" {
					reasons = append(reasons, fmt.Sprintf("%s.%s env entry must contain only name and valueFrom", section, name))
					continue
				}
				source, ok := nestedMap(env, "valueFrom")
				if !ok || len(source) != 1 {
					reasons = append(reasons, fmt.Sprintf("%s.%s env must use a ConfigMap key reference", section, name))
					continue
				}
				ref, ok := nestedMap(source, "configMapKeyRef")
				if !ok || len(ref) != 2 || stringValue(ref["name"]) == "" || stringValue(ref["key"]) == "" {
					reasons = append(reasons, fmt.Sprintf("%s.%s env must use only a named ConfigMap key", section, name))
				}
			}
		}
	}
	if literalCount != 0 {
		containers := sliceMaps(spec["containers"])
		if literalCount != 2 || len(containers) != 1 || len(sliceMaps(containers[0]["env"])) != 2 {
			reasons = append(reasons, "literal database repair must contain only DB_HOST and DB_PORT on one container")
		}
	}
	return reasons
}

func validConnectionHost(host, namespace string) bool {
	parts := strings.Split(host, ".")
	if len(parts) == 0 || len(validation.IsDNS1123Label(parts[0])) != 0 {
		return false
	}
	return len(parts) == 1 ||
		(len(parts) == 3 && parts[1] == namespace && parts[2] == "svc") ||
		(len(parts) == 5 && parts[1] == namespace && parts[2] == "svc" && parts[3] == "cluster" && parts[4] == "local")
}

func validateCandidateResources(spec map[string]any) []string {
	var reasons []string
	for _, section := range []string{"containers", "initContainers"} {
		for _, container := range sliceMaps(spec[section]) {
			resources, ok := nestedMap(container, "resources")
			if !ok {
				continue
			}
			for kind, raw := range resources {
				if kind != "requests" && kind != "limits" {
					reasons = append(reasons, "resources."+kind+" is not allowed")
					continue
				}
				dimensions, ok := raw.(map[string]any)
				if !ok {
					reasons = append(reasons, "resources."+kind+" must be a map")
					continue
				}
				for dimension := range dimensions {
					if dimension != "cpu" && dimension != "memory" {
						reasons = append(reasons, "resources."+kind+"."+dimension+" is not allowed")
					}
				}
			}
		}
	}
	return reasons
}

func candidateHasStrategyField(spec map[string]any, strategy string) bool {
	for _, section := range []string{"containers", "initContainers"} {
		for _, container := range sliceMaps(spec[section]) {
			switch strategy {
			case "image", "fix-architecture":
				if stringValue(container["image"]) != "" {
					return true
				}
			case "resources":
				if resources, ok := nestedMap(container, "resources"); ok {
					for _, kind := range []string{"requests", "limits"} {
						if values, ok := nestedMap(resources, kind); ok && (values["cpu"] != nil || values["memory"] != nil) {
							return true
						}
					}
				}
			case "env":
				if len(sliceMaps(container["env"])) > 0 {
					return true
				}
			case "restore-command":
				if command, ok := container["command"].([]any); ok && len(command) > 0 {
					return true
				}
			case "filesystem":
				if len(sliceMaps(container["volumeMounts"])) > 0 {
					return true
				}
			case "probe":
				for _, key := range []string{"readinessProbe", "livenessProbe", "startupProbe"} {
					if probe, ok := nestedMap(container, key); ok && len(probe) > 0 {
						return true
					}
				}
			case "dynamic":
				for key := range dynamicContainerFields() {
					if key != "name" && container[key] != nil {
						return true
					}
				}
			}
		}
	}
	return false
}
