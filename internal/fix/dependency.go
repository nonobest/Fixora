package fix

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/fixora/kubectl-fixora/internal/kube"
	"gopkg.in/yaml.v3"
	"k8s.io/apimachinery/pkg/util/validation"
)

// ConnectionConfig identifies an operator-approved ConfigMap connection source.
type ConnectionConfig struct {
	Container, ConfigMap string
	Keys                 []string
}

// WithConnectionValuesPatch creates an exact workload patch from an
// operator-selected, in-namespace Service endpoint. The caller must verify
// that the Service has ready endpoints before making the plan apply-eligible.
func WithConnectionValuesPatch(p Plan, container, host, port string) Plan {
	if p.Recovered || container == "" || len(validation.IsDNS1123Label(container)) > 0 || len(validation.IsDNS1123Subdomain(host)) > 0 {
		return p
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return p
	}
	kind, name, ok := strings.Cut(p.Resource, "/")
	if !ok || kube.WorkloadVersion(kind) == "" || len(validation.IsDNS1123Subdomain(name)) > 0 || len(validation.IsDNS1123Label(p.Namespace)) > 0 {
		return p
	}
	for _, reason := range p.BlockedReasons {
		if strings.Contains(reason, "GitOps") {
			return p
		}
	}
	patch, err := kube.WorkloadPatch(kind, name, p.Namespace, map[string]any{"containers": []any{map[string]any{
		"name": container,
		"env": []any{
			map[string]any{"name": "DB_HOST", "value": host, "valueFrom": nil},
			map[string]any{"name": "DB_PORT", "value": port, "valueFrom": nil},
		},
	}}})
	if err != nil {
		return p
	}
	data, err := yaml.Marshal(patch)
	if err != nil {
		return p
	}
	p.Strategy = "env"
	p.PatchTemplate = string(data)
	p.Patches = []Patch{{Type: "strategic-merge", Target: p.Resource, Description: "Set the database connection variables to the reviewed ready Service endpoint.", Preview: p.PatchTemplate}}
	p.Guardrails = appendUnique(p.Guardrails, "operator-selected-connection-target")
	p.Guardrails = appendUnique(p.Guardrails, "shadow-required")
	p.Warnings = appendUnique(p.Warnings, fmt.Sprintf("Only DB_HOST and DB_PORT are changed to the reviewed Service endpoint %s:%s; shadow verification must confirm application connectivity.", host, port))
	return Concretize(p, ConcreteOptions{})
}

func WithConnectionConfigPatch(p Plan, c ConnectionConfig) Plan {
	if p.Recovered || c.Container == "" || len(validation.IsDNS1123Label(c.Container)) > 0 || len(validation.IsDNS1123Subdomain(c.ConfigMap)) > 0 || len(c.Keys) == 0 || len(c.Keys) > 2 {
		return p
	}
	kind, name, ok := strings.Cut(p.Resource, "/")
	if !ok || kube.WorkloadVersion(kind) == "" || len(validation.IsDNS1123Subdomain(name)) > 0 || len(validation.IsDNS1123Label(p.Namespace)) > 0 {
		return p
	}
	for _, reason := range p.BlockedReasons {
		if strings.Contains(reason, "GitOps") {
			return p
		}
	}
	env := []any{}
	seen := map[string]bool{}
	for _, key := range c.Keys {
		if (key != "DB_HOST" && key != "DB_PORT") || seen[key] {
			return p
		}
		seen[key] = true
		env = append(env, map[string]any{"name": key, "value": nil, "valueFrom": map[string]any{"configMapKeyRef": map[string]any{"name": c.ConfigMap, "key": key}}})
	}
	patch, err := kube.WorkloadPatch(kind, name, p.Namespace, map[string]any{"containers": []any{map[string]any{"name": c.Container, "env": env}}})
	if err != nil {
		return p
	}
	data, err := yaml.Marshal(patch)
	if err != nil {
		return p
	}
	p.Strategy = "env"
	p.PatchTemplate = string(data)
	p.Patches = []Patch{{Type: "strategic-merge", Target: p.Resource, Description: "Use the operator-approved ConfigMap for the database endpoint.", Preview: p.PatchTemplate}}
	p.Guardrails = append(p.Guardrails, "operator-approved-connection-source", "shadow-required")
	return Concretize(p, ConcreteOptions{})
}
