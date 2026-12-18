package analyzer

import "strings"

func DefaultIncidentFilters(quick bool) []string {
	return []string{"pod"}
}

func ComprehensiveDiagnosticFilters() []string {
	return []string{"pod", "deployment", "statefulset", "daemonset", "replicaset", "job", "cronjob", "service", "ingress", "hpa", "pdb", "pvc", "node", "networkpolicy", "configmap", "security"}
}

// AskFiltersForRequest selects a targeted analyzer group for known request
// domains and returns the full supported catalog for broad or unclassified
// requests. Quick mode intentionally remains Pod-only.
func AskFiltersForRequest(request string, quick bool) []string {
	if quick {
		return DefaultIncidentFilters(true)
	}
	text := strings.ToLower(strings.TrimSpace(request))
	if text == "" || containsAnyText(text,
		"everything", "all analyzers", "all issues", "all problems", "all resources",
		"what are the namespaces", "what namespaces", "list namespaces", "show namespaces", "namespace names", "how many namespaces",
		"across the cluster", "cluster-wide", "whole cluster", "entire cluster",
		"what workloads are failing", "which workloads are failing", "what workloads are unhealthy", "which workloads are unhealthy",
		"what is failing in my cluster", "what's failing in my cluster", "what needs attention in my cluster",
		"what is unhealthy", "what's unhealthy", "cluster health", "overall health",
		"what is configured", "what's configured", "cluster overview", "namespace overview",
		"what resources are running", "what is running in", "what's running in",
		"are any workloads healthy", "which workloads are healthy", "what is healthy", "what's healthy",
	) {
		return AllDiagnosticFilters()
	}
	if containsAnyText(text, "pod", "crashloop", "crash loop", "restarting", "restart", "probe", "oom", "oomkilled", "container") {
		return []string{"pod"}
	}
	filters := SmartFiltersFor("", text)
	if len(filters) == 1 && strings.EqualFold(filters[0], "pod") {
		return AllDiagnosticFilters()
	}
	return filters
}

func SmartFiltersFor(resource, status string) []string {
	kind, _ := splitResourceKindName(resource)
	text := strings.ToLower(kind + " " + status + " " + resource)
	add := func(values ...string) []string {
		out := []string{"pod"}
		seen := map[string]bool{"pod": true}
		for _, value := range values {
			value = strings.ToLower(strings.TrimSpace(value))
			if value != "" && !seen[value] {
				seen[value] = true
				out = append(out, value)
			}
		}
		return out
	}

	switch {
	case containsAnyText(text, "service", "endpoint", "endpoints", "noendpoints", "connectionrefused", "dns"):
		return add("service", "networking")
	case containsAnyText(text, "networkpolicy", "network policy", "netpol", "egress", "ingress blocked"):
		return add("networkpolicy", "service", "networking")
	case containsAnyText(text, "configmap", "configuration", "missing config", "stale config"):
		return add("configmap", "deployment", "statefulset", "daemonset")
	case containsAnyText(text, "ingress", "httproute", "gateway", "route"):
		return add("service", "ingress", "gateway", "networking")
	case containsAnyText(text, "hpa", "horizontalpodautoscaler", "autoscal"):
		return add("hpa", "deployment", "statefulset", "daemonset")
	case containsAnyText(text, "pdb", "poddisruptionbudget", "evicted", "disruption"):
		return add("pdb", "node", "deployment", "statefulset", "daemonset")
	case containsAnyText(text, "pvc", "persistentvolume", "storage", "volume", "mount"):
		return add("pvc", "storage", "storageclass", "node")
	case containsAnyText(text, "webhook", "admission"):
		return add("webhook", "service", "networking")
	case containsAnyText(text, "rbac", "role", "forbidden", "unauthorized"):
		return add("rbac", "security")
	case containsAnyText(text, "security", "policy", "kyverno", "trivy", "vulnerability"):
		return add("security", "policy", "policyreport", "vulnerabilityreport", "configauditreport")
	case containsAnyText(text, "olm", "operator", "catalogsource", "subscription", "installplan", "clusterserviceversion", "csv", "operatorgroup", "clustercatalog", "clusterextension"):
		return add("olm", "operator", "deployment", "service")
	case containsAnyText(text, "node", "pressure", "taint", "unschedulable", "pending", "scheduling"):
		return add("node", "pdb")
	case containsAnyText(text, "job", "cronjob"):
		return add("job", "cronjob")
	case containsAnyText(text, "deployment", "deploy"):
		return add("deployment", "service", "hpa", "pdb")
	case containsAnyText(text, "statefulset"):
		return add("statefulset", "pvc", "storage")
	case containsAnyText(text, "daemonset"):
		return add("daemonset", "node")
	case containsAnyText(text, "replicaset"):
		return add("replicaset", "deployment")
	default:
		return DefaultIncidentFilters(true)
	}
}

func splitResourceKindName(resource string) (string, string) {
	resource = strings.TrimSpace(resource)
	if resource == "" {
		return "", ""
	}
	parts := strings.SplitN(resource, "/", 2)
	if len(parts) != 2 {
		return strings.ToLower(resource), ""
	}
	return strings.ToLower(parts[0]), strings.ToLower(parts[1])
}

func containsAnyText(value string, needles ...string) bool {
	for _, needle := range needles {
		if strings.Contains(value, strings.ToLower(needle)) {
			return true
		}
	}
	return false
}
