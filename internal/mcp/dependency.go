package mcp

import (
	"context"
	"fmt"
	"strings"

	"github.com/fixora/kubectl-fixora/internal/debug"
	"github.com/fixora/kubectl-fixora/internal/kube"
)

// dependencySummary reports relationship metadata and names only. Secret and
// ConfigMap values are never read or returned.
func dependencySummary(ctx context.Context, reader kube.Reader, k kube.Kubectl, namespace, resource string) map[string]any {
	obj, err := reader.GetResource(ctx, namespace, resource)
	if err != nil {
		return map[string]any{"status": "error", "error": err.Error()}
	}
	metadata, _ := obj["metadata"].(map[string]any)
	labels, _ := metadata["labels"].(map[string]any)
	owners := []string{}
	if refs, ok := metadata["ownerReferences"].([]any); ok {
		for _, raw := range refs {
			if ref, ok := raw.(map[string]any); ok {
				owners = append(owners, fmt.Sprint(ref["kind"])+"/"+fmt.Sprint(ref["name"]))
			}
		}
	}
	selector := objectSelector(obj)
	matchedServices, matchedPods := []string{}, []string{}
	configMaps, secrets := []string{}, []string{}
	if len(selector) > 0 {
		if items, listErr := reader.GetResourceItems(ctx, namespace, false, "services"); listErr == nil {
			for _, item := range items {
				sel, _ := item["spec"].(map[string]any)
				if mapMatches(selector, stringMap(sel["selector"])) {
					matchedServices = appendBounded(matchedServices, itemRef(item))
				}
			}
		}
		if items, listErr := reader.GetResourceItems(ctx, namespace, false, "pods"); listErr == nil {
			for _, item := range items {
				meta, _ := item["metadata"].(map[string]any)
				podLabels := stringMap(meta["labels"])
				if mapMatches(selector, podLabels) {
					matchedPods = appendBounded(matchedPods, itemRef(item))
				}
			}
		}
	}
	template := podTemplate(obj)
	if template != nil {
		collectNamedRefs(template, "configMap", &configMaps)
		collectNamedRefs(template, "secret", &secrets)
	}
	result := map[string]any{"status": "ok", "resource": resource, "namespace": namespace, "ownerReferences": owners, "labels": labels, "selector": selector, "matchingServices": matchedServices, "matchingPods": matchedPods, "configMaps": configMaps, "secrets": secrets}
	if strings.HasPrefix(strings.ToLower(resource), "service/") {
		result["connectivityTrace"] = debug.Trace(ctx, k, namespace, resource)
	}
	return result
}

func objectSelector(obj map[string]any) map[string]string {
	spec, _ := obj["spec"].(map[string]any)
	if sel, ok := spec["selector"].(map[string]any); ok {
		if labels, ok := sel["matchLabels"].(map[string]any); ok {
			return stringMap(labels)
		}
		return stringMap(sel)
	}
	return nil
}

func podTemplate(obj map[string]any) map[string]any {
	spec, _ := obj["spec"].(map[string]any)
	if template, ok := spec["template"].(map[string]any); ok {
		return template
	}
	if _, ok := spec["containers"].([]any); ok {
		return map[string]any{"spec": spec}
	}
	return nil
}

func stringMap(value any) map[string]string {
	out := map[string]string{}
	values, _ := value.(map[string]any)
	for key, raw := range values {
		out[key] = fmt.Sprint(raw)
	}
	return out
}

func mapMatches(selector, labels map[string]string) bool {
	if len(selector) == 0 {
		return false
	}
	for key, expected := range selector {
		if labels[key] != expected {
			return false
		}
	}
	return true
}

func itemRef(item map[string]any) string {
	meta, _ := item["metadata"].(map[string]any)
	kind := fmt.Sprint(item["kind"])
	if kind == "" || kind == "<nil>" {
		kind = "Resource"
	}
	return kind + "/" + fmt.Sprint(meta["name"])
}

func appendBounded(items []string, value string) []string {
	if len(items) >= 50 {
		return items
	}
	return append(items, value)
}

func collectNamedRefs(value any, key string, out *[]string) {
	switch v := value.(type) {
	case map[string]any:
		for field, child := range v {
			if strings.EqualFold(field, key) {
				if ref, ok := child.(map[string]any); ok && ref["name"] != nil {
					*out = appendBounded(*out, fmt.Sprint(ref["name"]))
				}
			}
			collectNamedRefs(child, key, out)
		}
	case []any:
		for _, child := range v {
			collectNamedRefs(child, key, out)
		}
	}
}
