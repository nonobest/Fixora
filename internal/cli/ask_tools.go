package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/fixora/kubectl-fixora/internal/ai"
	"github.com/fixora/kubectl-fixora/internal/analyzer"
	"github.com/fixora/kubectl-fixora/internal/asksession"
	"github.com/fixora/kubectl-fixora/internal/kube"
	"github.com/fixora/kubectl-fixora/internal/redact"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/validation"
)

const (
	maxAskAgentSteps       = 6
	maxAskToolItems        = 50
	maxAskToolEvidenceSize = 4096
)

type askResourceInfo struct {
	Kind       string
	Namespaced bool
}

type askAgentRuntime struct {
	execute            func(context.Context, options, ai.AskAgentAction, analyzer.Finding) (string, string, error)
	searchWeb          func(context.Context, string, analyzer.Finding, []ai.IncidentEvidence) (ai.WebSearchResult, error)
	webSearchAvailable bool
}

type askWebSearcher interface {
	SupportsWebSearch() bool
	SearchWeb(context.Context, string) (ai.WebSearchResult, error)
}

func makeAskAgentRuntime(reader kube.Reader, webSearchers ...askWebSearcher) askAgentRuntime {
	var webSearcher askWebSearcher
	if len(webSearchers) > 0 && webSearchers[0] != nil && webSearchers[0].SupportsWebSearch() {
		webSearcher = webSearchers[0]
	}
	catalog := make(map[string]askResourceInfo, len(askAgentResourceCatalog))
	for name, info := range askAgentResourceCatalog {
		catalog[name] = info
	}
	searchWeb := func(ctx context.Context, query string, target analyzer.Finding, evidence []ai.IncidentEvidence) (ai.WebSearchResult, error) {
		return askSearchWeb(ctx, webSearcher, query, target, evidence)
	}
	return askAgentRuntime{webSearchAvailable: webSearcher != nil, searchWeb: searchWeb, execute: func(ctx context.Context, current options, action ai.AskAgentAction, target analyzer.Finding) (string, string, error) {
		if action.Tool == "web_search" {
			result, err := searchWeb(ctx, action.Query, target, nil)
			if err != nil {
				return "", "", err
			}
			return "Web research", askToolJSON(result), nil
		}
		if action.Tool == "discover_resources" {
			return askToolDiscoverResources(ctx, reader, catalog)
		}
		return executeAskAgentTool(ctx, reader, current, action, target, makeAskEvidenceExpander(reader, current), catalog)
	}}
}

func askSearchWeb(ctx context.Context, webSearcher askWebSearcher, query string, target analyzer.Finding, evidence []ai.IncidentEvidence) (ai.WebSearchResult, error) {
	if webSearcher == nil {
		return ai.WebSearchResult{}, errors.New("web search is not supported by the configured AI provider")
	}
	query = strings.TrimSpace(query)
	if redact.Text(redact.KubernetesText(query)) != query {
		return ai.WebSearchResult{}, errors.New("web search query contains secret-like content; no search was sent")
	}
	for _, privateValue := range []string{target.ResourceName, target.Namespace} {
		if privateValue != "" && privateValue != "cluster" && askQueryContainsIdentity(query, privateValue) {
			return ai.WebSearchResult{}, errors.New("web search query contains a workload or namespace identity; no search was sent")
		}
	}
	if askSearchQueryContainsEvidenceIdentity(query, evidence) {
		return ai.WebSearchResult{}, errors.New("web search query contains a workload identity; no search was sent")
	}
	return webSearcher.SearchWeb(ctx, query)
}

func askQueryContainsIdentity(query, identity string) bool {
	identity = strings.ToLower(strings.TrimSpace(identity))
	for _, token := range strings.FieldsFunc(strings.ToLower(query), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '-' && r != '.'
	}) {
		if token == identity {
			return true
		}
	}
	return false
}

func askSearchQueryContainsEvidenceIdentity(query string, evidence []ai.IncidentEvidence) bool {
	for _, item := range evidence {
		resource := strings.TrimSpace(item.Resource)
		if slash := strings.LastIndex(resource, "/"); slash >= 0 {
			parts := strings.Fields(resource[slash+1:])
			if len(parts) > 0 && parts[0] != "cluster" && askQueryContainsIdentity(query, parts[0]) {
				return true
			}
		}
	}
	return false
}

// This catalog deliberately covers the common built-in resources and the
// reviewed Fixora analyzer catalog. Unknown resource names are rejected.
var askAgentResourceCatalog = func() map[string]askResourceInfo {
	catalog := map[string]askResourceInfo{
		"namespaces": {Kind: "Namespace"}, "nodes": {Kind: "Node"}, "persistentvolumes": {Kind: "PersistentVolume"},
		"clusterroles": {Kind: "ClusterRole"}, "clusterrolebindings": {Kind: "ClusterRoleBinding"}, "storageclasses": {Kind: "StorageClass"},
		"pods": {Kind: "Pod", Namespaced: true}, "deployments": {Kind: "Deployment", Namespaced: true},
		"replicasets": {Kind: "ReplicaSet", Namespaced: true}, "statefulsets": {Kind: "StatefulSet", Namespaced: true},
		"daemonsets": {Kind: "DaemonSet", Namespaced: true}, "jobs": {Kind: "Job", Namespaced: true}, "cronjobs": {Kind: "CronJob", Namespaced: true},
		"services": {Kind: "Service", Namespaced: true}, "endpoints": {Kind: "Endpoints", Namespaced: true}, "endpointslices": {Kind: "EndpointSlice", Namespaced: true},
		"ingresses": {Kind: "Ingress", Namespaced: true}, "networkpolicies": {Kind: "NetworkPolicy", Namespaced: true},
		"persistentvolumeclaims": {Kind: "PersistentVolumeClaim", Namespaced: true}, "configmaps": {Kind: "ConfigMap", Namespaced: true},
		"serviceaccounts": {Kind: "ServiceAccount", Namespaced: true}, "roles": {Kind: "Role", Namespaced: true}, "rolebindings": {Kind: "RoleBinding", Namespaced: true},
		"resourcequotas": {Kind: "ResourceQuota", Namespaced: true}, "limitranges": {Kind: "LimitRange", Namespaced: true},
		"hpa": {Kind: "HorizontalPodAutoscaler", Namespaced: true}, "poddisruptionbudgets": {Kind: "PodDisruptionBudget", Namespaced: true},
		"events": {Kind: "Event", Namespaced: true},
	}
	for _, definition := range analyzer.ListAnalyzers(nil) {
		if definition.Name == "Secret" { // Secret metadata is opt-in, like key-name inspection.
			continue
		}
		info := askResourceInfo{Kind: definition.Kind, Namespaced: definition.Scope != "cluster"}
		catalog[strings.ToLower(definition.Resource)] = info
		catalog[strings.ToLower(definition.Name)] = info
		catalog[strings.ToLower(definition.Kind)] = info
	}
	for alias, info := range catalog {
		if strings.Contains(alias, ".") {
			catalog[strings.SplitN(alias, ".", 2)[0]] = info
		}
	}
	return catalog
}()

func askAgentToolCatalog(opts options, webSearchAvailable bool) ([]string, []string) {
	names := []string{"discover_resources", "list_resources", "get_resource"}
	descriptions := []string{
		"discover_resources: query Kubernetes API discovery and return the installed resource names and scopes; use before querying an unfamiliar resource or CRD",
		"list_resources: list metadata and reviewed status summaries for a supported resource type; accepts namespace, label selector, and a maximum result limit",
		"get_resource: read one supported resource and return only metadata plus reviewed kind-specific context fields",
	}
	filters := splitCSV(opts.filters)
	if len(filters) == 0 || askFilterMatches(filters, "pod", "pods", "event", "events") {
		names = append(names, "list_events")
		descriptions = append(descriptions, "list_events: read recent Kubernetes events, optionally scoped to a namespace or named object")
	}
	if len(filters) == 0 || askFilterMatches(filters, "pod", "pods", "node", "nodes") {
		names = append(names, "get_metrics")
		descriptions = append(descriptions, "get_metrics: read kubectl top metrics for pods or nodes; set name to limit pod metrics to one pod")
	}
	if !opts.quick && (len(filters) == 0 || askToolAnalyzerInScope("workload", filters) || askToolAnalyzerInScope("networking", filters) || askToolAnalyzerInScope("storage", filters) || askToolAnalyzerInScope("scheduling", filters) || askToolAnalyzerInScope("autoscaling", filters) || askToolAnalyzerInScope("policy", filters) || askToolAnalyzerInScope("security", filters) || askToolAnalyzerInScope("configuration", filters) || askToolAnalyzerInScope("operator", filters) || askToolAnalyzerInScope("rbac", filters) || askToolAnalyzerInScope("webhook", filters)) {
		names = append(names, "analyze_workload")
		descriptions = append(descriptions, "analyze_workload: run one Fixora read-only analyzer group: workload, networking, storage, scheduling, autoscaling, policy, security, configuration, operator, rbac, or webhook")
	}
	if opts.includeLogs && (len(filters) == 0 || askFilterMatches(filters, "pod", "pods")) {
		names = append(names, "get_logs")
		descriptions = append(descriptions, "get_logs: read a bounded, redacted tail from the focused pod and optional container; enabled for focused diagnostics or with --include-logs")
	}
	if webSearchAvailable {
		names = append(names, "web_search")
		descriptions = append(descriptions, "web_search: use the configured AI provider's hosted web search for current Kubernetes documentation or project guidance; provide a short query, cite returned source URLs, and do not request searches about credentials or private data")
	}
	return names, descriptions
}

func executeAskAgentTool(ctx context.Context, reader kube.Reader, opts options, action ai.AskAgentAction, target analyzer.Finding, expander askEvidenceExpander, catalog map[string]askResourceInfo) (string, string, error) {
	if err := validateAskToolAction(action); err != nil {
		return "", "", err
	}
	if !askToolOperationInScope(action, opts) {
		return "", "", errors.New("requested operation is outside the selected Ask filter scope")
	}
	switch action.Tool {
	case "list_resources":
		return askToolListResources(ctx, reader, opts, action, catalog)
	case "get_resource":
		return askToolGetResource(ctx, reader, opts, action, catalog)
	case "list_events":
		return askToolListEvents(ctx, reader, opts, action)
	case "get_logs":
		return askToolGetLogs(ctx, reader, opts, action)
	case "get_metrics":
		return askToolGetMetrics(ctx, reader, opts, action)
	case "analyze_workload":
		if expander == nil {
			return "", "", errors.New("analyzer tool is unavailable")
		}
		group := strings.ToLower(strings.TrimSpace(action.Analyzer))
		if !allAskAnalyzerCategories[group] {
			return "", "", fmt.Errorf("unsupported analyzer group %q", group)
		}
		if action.Namespace != "" {
			ns, _, err := askToolScope(opts, action.Namespace, true)
			if err != nil {
				return "", "", err
			}
			target.Namespace = ns
		}
		findings, skipped := expander(ctx, target, []string{group})
		rows := make([]map[string]any, 0, len(findings))
		for _, finding := range findings {
			rows = append(rows, map[string]any{"resource": finding.ResourceKind + "/" + finding.ResourceName, "namespace": finding.Namespace, "status": finding.Status, "severity": finding.Severity, "summary": redact.KubernetesText(finding.Summary)})
			if len(rows) == maxAskToolItems {
				break
			}
		}
		result := map[string]any{"analyzer": group, "findings": rows, "findingCountReturned": len(rows)}
		if len(skipped) > 0 {
			result["coverageLimitations"] = skipped
		}
		return "Analyzer result", askToolJSON(result), nil
	default:
		return "", "", errors.New("requested tool is not available")
	}
}

func validateAskToolAction(action ai.AskAgentAction) error {
	allowed := map[string]map[string]bool{
		"discover_resources": {},
		"list_resources":     {"resource": true, "namespace": true, "selector": true, "limit": true},
		"get_resource":       {"resource": true, "namespace": true, "name": true},
		"list_events":        {"namespace": true, "resource": true, "name": true, "limit": true},
		"get_metrics":        {"resource": true, "namespace": true, "name": true},
		"analyze_workload":   {"namespace": true, "analyzer": true},
		"get_logs":           {"namespace": true, "pod": true, "container": true, "previous": true},
		"web_search":         {"query": true},
	}
	fields, ok := allowed[action.Tool]
	if !ok {
		return errors.New("tool is not registered")
	}
	values := map[string]bool{
		"resource": action.Resource != "", "namespace": action.Namespace != "", "name": action.Name != "", "selector": action.Selector != "", "limit": action.Limit != 0,
		"pod": action.Pod != "", "container": action.Container != "", "previous": action.Previous, "analyzer": action.Analyzer != "", "query": action.Query != "",
	}
	for name, present := range values {
		if present && !fields[name] {
			return fmt.Errorf("argument %q is not supported by tool %q", name, action.Tool)
		}
	}
	switch action.Tool {
	case "list_resources", "get_resource":
		if action.Resource == "" {
			return fmt.Errorf("tool %q requires a resource type", action.Tool)
		}
	case "list_events":
		if action.Limit < 0 || action.Limit > maxAskToolItems {
			return errors.New("event result limit must be 0 (default) or between 1 and 50")
		}
	case "get_metrics":
		if action.Resource == "" {
			return errors.New("metrics tool requires pods or nodes")
		}
	case "analyze_workload":
		if action.Analyzer == "" {
			return errors.New("analyzer tool requires an analyzer group")
		}
	case "get_logs":
		if action.Pod == "" {
			return errors.New("logs tool requires a pod name")
		}
	case "web_search":
		if action.Query == "" || len(action.Query) > 800 {
			return errors.New("web search requires a query of at most 800 bytes")
		}
	}
	if action.Tool == "list_resources" && (action.Limit < 0 || action.Limit > maxAskToolItems) {
		return errors.New("resource result limit must be 0 (default) or between 1 and 50")
	}
	if action.Tool == "get_resource" && action.Name == "" {
		return errors.New("resource lookup requires a name")
	}
	return nil
}

func askToolOperationInScope(action ai.AskAgentAction, opts options) bool {
	filters := splitCSV(opts.filters)
	if opts.quick && action.Tool == "analyze_workload" {
		return false
	}
	if len(filters) == 0 {
		return true
	}
	switch action.Tool {
	case "discover_resources":
		return true
	case "list_events":
		return askFilterMatches(filters, "pod", "event", "events")
	case "get_logs":
		return askFilterMatches(filters, "pod", "pods")
	case "analyze_workload":
		return askToolAnalyzerInScope(action.Analyzer, filters)
	case "get_metrics":
		return askToolResourceInScope(strings.ToLower(action.Resource), askResourceInfo{Kind: map[bool]string{true: "Pod", false: "Node"}[strings.EqualFold(action.Resource, "pod") || strings.EqualFold(action.Resource, "pods")]}, opts)
	default:
		return true // list/get resource checks the selected resource below.
	}
}

func askFilterMatches(filters []string, aliases ...string) bool {
	for _, filter := range filters {
		for _, alias := range aliases {
			if strings.EqualFold(filter, alias) {
				return true
			}
		}
	}
	return false
}

func askToolAnalyzerInScope(group string, filters []string) bool {
	group = strings.ToLower(strings.TrimSpace(group))
	if askFilterMatches(filters, group) {
		return true
	}
	aliases := map[string][]string{
		"workload":   {"pod", "deployment", "replicaset", "statefulset", "daemonset", "job", "cronjob"},
		"networking": {"service", "ingress", "gateway", "httproute", "networkpolicy"},
		"storage":    {"pvc", "persistentvolumeclaim", "storageclass", "statefulset"},
		"scheduling": {"node", "resourceclaim", "pdb"}, "autoscaling": {"hpa", "scaledobject"},
		"policy":        {"pdb", "policyreport", "webhook", "mutatingwebhookconfiguration", "validatingwebhookconfiguration"},
		"security":      {"secret", "vulnerabilityreport", "configauditreport", "policyreport"},
		"configuration": {"configmap", "secret"}, "operator": {"operatorgroup", "catalogsource", "subscription", "installplan", "clusterserviceversion", "clusterextension", "clustercatalog"},
		"rbac": {"role", "rolebinding", "clusterrole", "clusterrolebinding"}, "webhook": {"webhook", "mutatingwebhookconfiguration", "validatingwebhookconfiguration"},
	}
	return askFilterMatches(filters, aliases[group]...)
}

func askToolListResources(ctx context.Context, reader kube.Reader, opts options, action ai.AskAgentAction, catalog map[string]askResourceInfo) (string, string, error) {
	resource, info, err := askToolResource(action.Resource, opts, catalog)
	if err != nil {
		return "", "", err
	}
	namespace, allNS, err := askToolScope(opts, action.Namespace, info.Namespaced)
	if err != nil {
		return "", "", err
	}
	userSelector, err := askToolParseSelector(opts.labelSelector)
	if err != nil {
		return "", "", fmt.Errorf("invalid configured label selector: %w", err)
	}
	requestSelector, err := askToolParseSelector(action.Selector)
	if err != nil {
		return "", "", fmt.Errorf("invalid requested label selector: %w", err)
	}
	items, err := reader.GetResourceItems(ctx, namespace, allNS, resource)
	if err != nil {
		return "", "", err
	}
	sort.Slice(items, func(i, j int) bool {
		return askToolMetaName(items[i]) < askToolMetaName(items[j])
	})
	limit := action.Limit
	if limit <= 0 || limit > maxAskToolItems {
		limit = 25
	}
	rows := make([]map[string]any, 0, min(limit, len(items)))
	totalMatched := 0
	for _, item := range items {
		meta, _ := item["metadata"].(map[string]any)
		objectLabels := askObjectLabels(meta["labels"])
		if !userSelector.Matches(objectLabels) || !requestSelector.Matches(objectLabels) {
			continue
		}
		totalMatched++
		if len(rows) < limit {
			rows = append(rows, askToolProjectResource(info.Kind, item, true))
		}
	}
	result := map[string]any{"resourceType": resource, "items": rows, "countReturned": len(rows), "totalMatched": totalMatched, "truncated": len(rows) < totalMatched}
	if namespace != "" {
		result["namespace"] = namespace
	} else if allNS && info.Namespaced {
		result["scope"] = "all namespaces"
	}
	return "Resource inventory", askToolJSON(result), nil
}

func askToolParseSelector(input string) (labels.Selector, error) {
	if strings.TrimSpace(input) == "" {
		return labels.Everything(), nil
	}
	return labels.Parse(input)
}

func askToolGetResource(ctx context.Context, reader kube.Reader, opts options, action ai.AskAgentAction, catalog map[string]askResourceInfo) (string, string, error) {
	resource, info, err := askToolResource(action.Resource, opts, catalog)
	if err != nil {
		return "", "", err
	}
	name := strings.TrimSpace(action.Name)
	if name == "" || len(validation.IsDNS1123Subdomain(name)) > 0 {
		return "", "", errors.New("a valid resource name is required")
	}
	namespace, _, err := askToolScope(opts, action.Namespace, info.Namespaced)
	if err != nil {
		return "", "", err
	}
	obj, err := reader.GetResource(ctx, namespace, resource+"/"+name)
	if err != nil {
		return "", "", err
	}
	return "Resource details", askToolJSON(askToolProjectResource(info.Kind, obj, true)), nil
}

func askToolListEvents(ctx context.Context, reader kube.Reader, opts options, action ai.AskAgentAction) (string, string, error) {
	namespace := strings.TrimSpace(action.Namespace)
	if namespace == "" && !opts.allNS {
		namespace = opts.namespace
	}
	if namespace != "" {
		var err error
		namespace, _, err = askToolScope(opts, namespace, true)
		if err != nil {
			return "", "", err
		}
	} else if !opts.allNS {
		return "", "", errors.New("events require an allowed namespace scope")
	}
	events, err := reader.GetEvents(ctx, namespace, "")
	if err != nil {
		return "", "", err
	}
	limit := action.Limit
	if limit <= 0 {
		limit = 25
	}
	rows := make([]map[string]string, 0, min(len(events), limit))
	totalMatched := 0
	for _, event := range events {
		if action.Name != "" && !strings.EqualFold(event.InvolvedObject.Name, action.Name) {
			continue
		}
		if action.Resource != "" && !strings.EqualFold(event.InvolvedObject.Kind, action.Resource) {
			continue
		}
		totalMatched++
		if len(rows) >= limit {
			continue
		}
		rows = append(rows, map[string]string{"namespace": event.InvolvedObject.Namespace, "object": event.InvolvedObject.Kind + "/" + event.InvolvedObject.Name, "type": event.Type, "reason": event.Reason, "message": redact.KubernetesText(event.Message), "lastSeen": event.LastTime})
	}
	return "Kubernetes events", askToolJSON(map[string]any{"items": rows, "countReturned": len(rows), "totalMatched": totalMatched, "truncated": len(rows) < totalMatched}), nil
}

func askToolGetLogs(ctx context.Context, reader kube.Reader, opts options, action ai.AskAgentAction) (string, string, error) {
	if !opts.includeLogs {
		return "", "", errors.New("log access is unavailable for this request; ask to inspect logs or enable --include-logs")
	}
	pod := strings.TrimSpace(action.Pod)
	if pod == "" || len(validation.IsDNS1123Subdomain(pod)) > 0 {
		return "", "", errors.New("a valid pod name is required")
	}
	namespace, _, err := askToolScope(opts, action.Namespace, true)
	if err != nil {
		return "", "", err
	}
	if namespace == "" {
		return "", "", errors.New("pod logs require a namespace")
	}
	var logs string
	if action.Container == "" {
		logs, err = reader.Logs(ctx, namespace, pod, action.Previous)
		if err != nil {
			logs, err = askToolReadPodContainerLogs(ctx, reader, namespace, pod, action.Previous)
		}
	} else {
		if len(validation.IsDNS1123Label(action.Container)) > 0 {
			return "", "", errors.New("a valid container name is required")
		}
		args := []string{"logs", pod, "-n", namespace, "-c", action.Container, "--tail=120", "--limit-bytes=24000"}
		if action.Previous {
			args = append(args, "--previous")
		}
		var out []byte
		out, err = reader.Run(ctx, args...)
		logs = string(out)
	}
	if err != nil {
		return "", "", err
	}
	logs = redact.KubernetesText(logs)
	if len(logs) > 12*1024 {
		logs = logs[len(logs)-12*1024:]
	}
	return "Pod logs (redacted tail)", logs, nil
}

func askToolReadPodContainerLogs(ctx context.Context, reader kube.Reader, namespace, pod string, previous bool) (string, error) {
	items, err := reader.GetResourceItems(ctx, namespace, false, "pods")
	if err != nil {
		return "", err
	}
	var podObject map[string]any
	for _, item := range items {
		if strings.EqualFold(askToolMetaName(item), pod) {
			podObject = item
			break
		}
	}
	if podObject == nil {
		return "", fmt.Errorf("pod %s was not found in namespace %s", pod, namespace)
	}
	spec := mapStringMap(podObject["spec"])
	containers, _ := spec["containers"].([]any)
	statuses := map[string]map[string]any{}
	status := mapStringMap(podObject["status"])
	if rawStatuses, ok := status["containerStatuses"].([]any); ok {
		for _, raw := range rawStatuses {
			container := mapStringMap(raw)
			name := strings.TrimSpace(fmt.Sprint(container["name"]))
			statuses[name] = container
		}
	}
	type containerChoice struct {
		name  string
		ready bool
	}
	choices := make([]containerChoice, 0, len(containers))
	for _, raw := range containers {
		container := mapStringMap(raw)
		name := strings.TrimSpace(fmt.Sprint(container["name"]))
		if name == "" || name == "<nil>" {
			continue
		}
		choices = append(choices, containerChoice{name: name, ready: statuses[name]["ready"] == true})
	}
	sort.SliceStable(choices, func(i, j int) bool {
		if choices[i].ready != choices[j].ready {
			return !choices[i].ready
		}
		return choices[i].name < choices[j].name
	})
	if len(choices) > 3 {
		choices = choices[:3]
	}
	var output strings.Builder
	var lastErr error
	for _, choice := range choices {
		args := []string{"logs", pod, "-n", namespace, "-c", choice.name, "--tail=120", "--limit-bytes=24000"}
		if previous {
			args = append(args, "--previous")
		}
		out, readErr := reader.Run(ctx, args...)
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if output.Len() > 0 {
			output.WriteString("\n")
		}
		fmt.Fprintf(&output, "container %s:\n%s", choice.name, string(out))
		if output.Len() >= 12*1024 {
			break
		}
	}
	if output.Len() == 0 {
		if lastErr != nil {
			return "", lastErr
		}
		return "", errors.New("pod has no readable application containers")
	}
	return output.String(), nil
}

func askToolGetMetrics(ctx context.Context, reader kube.Reader, opts options, action ai.AskAgentAction) (string, string, error) {
	resource := strings.ToLower(strings.TrimSpace(action.Resource))
	if resource != "pods" && resource != "pod" && resource != "nodes" && resource != "node" {
		return "", "", errors.New("metrics support only pods or nodes")
	}
	if !askToolResourceInScope(resource, askResourceInfo{Kind: map[bool]string{true: "Pod", false: "Node"}[resource == "pods" || resource == "pod"]}, opts) {
		return "", "", fmt.Errorf("%s metrics are outside the selected Ask filter scope", resource)
	}
	args := []string{"top", resource}
	if resource == "pods" || resource == "pod" {
		namespace, allNS, err := askToolScope(opts, action.Namespace, true)
		if err != nil {
			return "", "", err
		}
		if action.Name != "" {
			if len(validation.IsDNS1123Subdomain(action.Name)) > 0 {
				return "", "", errors.New("a valid pod name is required for targeted metrics")
			}
			if namespace == "" {
				return "", "", errors.New("targeted pod metrics require a namespace")
			}
			args = []string{"top", "pod", action.Name, "-n", namespace}
		} else if allNS {
			args = append(args, "-A")
		} else {
			args = append(args, "-n", namespace)
		}
	}
	out, err := reader.Run(ctx, args...)
	if err != nil {
		return "", "", err
	}
	value := redact.KubernetesText(string(out))
	if len(value) > maxAskToolEvidenceSize {
		value = value[:maxAskToolEvidenceSize] + " [truncated]"
	}
	return "Kubernetes resource metrics", value, nil
}

func askToolResource(input string, opts options, catalog map[string]askResourceInfo) (string, askResourceInfo, error) {
	resource := strings.ToLower(strings.TrimSpace(input))
	if resource == "secret" || resource == "secrets" {
		if !opts.checkSecretKeys {
			return "", askResourceInfo{}, errors.New("Secret inventory is disabled; use the explicit secret-key inspection option to opt in")
		}
		return "secrets", askResourceInfo{Kind: "Secret", Namespaced: true}, nil
	}
	info, ok := catalog[resource]
	if !ok {
		return "", askResourceInfo{}, fmt.Errorf("resource %q is not in Fixora's safe Ask catalog", input)
	}
	if !askToolResourceInScope(resource, info, opts) {
		return "", askResourceInfo{}, fmt.Errorf("resource %q is outside the selected Ask filter scope", input)
	}
	return resource, info, nil
}

func askToolDiscoverResources(ctx context.Context, reader kube.Reader, catalog map[string]askResourceInfo) (string, string, error) {
	out, err := reader.Run(ctx, "api-resources", "--no-headers")
	if err != nil {
		return "", "", err
	}
	added := make([]string, 0)
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		name := strings.ToLower(fields[0])
		namespacedIndex := -1
		for i, field := range fields {
			if field == "true" || field == "false" {
				namespacedIndex = i
				break
			}
		}
		if namespacedIndex < 1 || namespacedIndex+1 >= len(fields) || !safeAskResourceToken(name) {
			continue
		}
		info := askResourceInfo{Kind: fields[namespacedIndex+1], Namespaced: fields[namespacedIndex] == "true"}
		catalog[name] = info
		catalog[strings.ToLower(info.Kind)] = info
		added = append(added, name)
	}
	sort.Strings(added)
	if len(added) > 100 {
		added = added[:100]
	}
	return "Discovered Kubernetes API resources", askToolJSON(map[string]any{"resources": added, "countReturned": len(added), "note": "Unknown resources are queried using metadata-only projections."}), nil
}

func safeAskResourceToken(value string) bool {
	if value == "" {
		return false
	}
	for i, r := range value {
		if i == 0 && !(r >= 'a' && r <= 'z') {
			return false
		}
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}

func askToolResourceInScope(resource string, info askResourceInfo, opts options) bool {
	if opts.quick {
		return strings.EqualFold(info.Kind, "Pod")
	}
	filters := splitCSV(opts.filters)
	if len(filters) == 0 {
		return true
	}
	for _, filter := range filters {
		if strings.EqualFold(filter, resource) || strings.EqualFold(filter, info.Kind) || strings.EqualFold(filter, strings.ToLower(info.Kind)) {
			return true
		}
		for _, def := range analyzer.AskInventoryDefinitions(filters) {
			if strings.EqualFold(def.Resource, resource) || strings.EqualFold(def.Kind, info.Kind) {
				return true
			}
		}
	}
	return false
}

func askToolScope(opts options, requested string, namespaced bool) (string, bool, error) {
	requested = strings.TrimSpace(requested)
	if !namespaced {
		if requested != "" {
			return "", false, errors.New("this resource is cluster-scoped; omit namespace")
		}
		return "", true, nil
	}
	if requested == "" {
		if opts.namespace != "" && !opts.allNS {
			requested = opts.namespace
		} else if opts.allNS {
			return "", true, nil
		}
	}
	if requested == "" {
		return "", false, errors.New("a namespace is required for this resource")
	}
	if opts.namespace != "" && !opts.allNS && requested != opts.namespace {
		return "", false, errors.New("requested namespace is outside the current Ask scope")
	}
	if len(validation.IsDNS1123Label(requested)) > 0 {
		return "", false, errors.New("invalid namespace")
	}
	return requested, false, nil
}

func askToolProjectResource(kind string, obj map[string]any, detailed bool) map[string]any {
	meta, _ := obj["metadata"].(map[string]any)
	projected := map[string]any{"kind": kind, "name": askToolMetaName(obj)}
	if ns := askNamespaceForObject(meta); ns != "" {
		projected["namespace"] = ns
	}
	if created, ok := meta["creationTimestamp"].(string); ok && created != "" {
		projected["createdAt"] = created
	}
	if detailed {
		contextEvidence := askObjectContextEvidence(kind, obj, kind == "Secret")
		facts := make([]map[string]string, 0, len(contextEvidence))
		for _, fact := range contextEvidence {
			facts = append(facts, map[string]string{"signal": fact.Label, "value": redact.KubernetesText(fact.Value)})
		}
		projected["facts"] = facts
	} else {
		contextEvidence := askObjectContextEvidence(kind, obj, kind == "Secret")
		allowed := map[string]bool{"Phase": true, "Ready replicas": true, "Available replicas": true, "Condition states": true, "Container status": true, "Service type": true, "PVC capacity": true, "PVC requested storage": true, "Node unschedulable": true, "Configured replicas": true, "Job progress": true, "DaemonSet scheduling": true, "StatefulSet replicas": true, "Operator phase": true, "Subscription state": true, "InstallPlan phase": true}
		facts := make([]map[string]string, 0, 4)
		for _, fact := range contextEvidence {
			if !allowed[fact.Label] {
				continue
			}
			facts = append(facts, map[string]string{"signal": fact.Label, "value": redact.KubernetesText(fact.Value)})
			if len(facts) == 4 {
				break
			}
		}
		if len(facts) > 0 {
			projected["status"] = facts
		}
	}
	return projected
}

func askToolMetaName(obj map[string]any) string {
	meta, _ := obj["metadata"].(map[string]any)
	name, _ := meta["name"].(string)
	return name
}

func askNamespaceForObject(meta map[string]any) string {
	ns, _ := meta["namespace"].(string)
	return ns
}

func askToolJSON(value any) string {
	raw, err := json.Marshal(value)
	if err != nil {
		return "tool result could not be encoded"
	}
	text := redact.KubernetesText(string(raw))
	if len(text) > maxAskToolEvidenceSize {
		text = text[:maxAskToolEvidenceSize] + " [truncated]"
	}
	return text
}

func runAskAgentLoop(ctx context.Context, stderr io.Writer, opts options, request string, scope askScopeDescriptor, target analyzer.Finding, prior []ai.PriorIncidentTurn, evidence []ai.IncidentEvidence, refs []asksession.EvidenceRef, runtime askAgentRuntime, responder askAgentPlanner) ([]ai.IncidentEvidence, []asksession.EvidenceRef, []ai.IncidentEvidence) {
	if responder == nil {
		return evidence, refs, nil
	}
	if runtime.execute == nil {
		return evidence, refs, nil
	}
	names, descriptions := askAgentToolCatalog(opts, runtime.webSearchAvailable)
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	used := map[string]bool{}
	var toolResults []ai.IncidentEvidence
	for step := 1; step <= maxAskAgentSteps; step++ {
		action, err := responder.NextAskAgentAction(ctx, ai.AskAgentInput{Request: request, Namespace: scope.Namespace, AllNamespaces: scope.AllNamespaces, Target: ai.IntentCandidate{ID: target.ID, Namespace: target.Namespace, ResourceKind: target.ResourceKind, ResourceName: target.ResourceName, Status: target.Status, Summary: truncateIntentSummary(target.Summary, 240)}, PriorTurns: prior, Evidence: evidence, AvailableTools: names, ToolDescriptions: descriptions, Step: step, ObservedAt: time.Now().UTC()})
		if err != nil {
			fmt.Fprintf(stderr, "warning: Ask tool planning stopped (%s); answering from evidence already collected.\n", ai.FailureSummary(err))
			break
		}
		if action.Done {
			break
		}
		// Prevent loops from repeating the same call with identical arguments.
		callKey := fmt.Sprintf("%s|%s|%s|%s|%s|%s|%s|%s|%s|%d|%t", action.Tool, action.Resource, action.Namespace, action.Name, action.Pod, action.Container, action.Selector, action.Analyzer, action.Query, action.Limit, action.Previous)
		if used[callKey] {
			break
		}
		used[callKey] = true
		if opts.proof {
			fmt.Fprintf(stderr, "Ask is using read-only tool %s.\n", action.Tool)
		}
		var signal, value string
		var toolErr error
		if action.Tool == "web_search" && askSearchQueryContainsEvidenceIdentity(action.Query, evidence) {
			toolErr = errors.New("web search query contains a workload identity; no search was sent")
		} else {
			signal, value, toolErr = runtime.execute(ctx, opts, action, target)
		}
		if toolErr != nil {
			signal, value = "Tool result", "The read-only query was unavailable: "+redact.KubernetesText(toolErr.Error())
		}
		if len(value) == 0 {
			value = "The tool returned no matching results."
		}
		if len(evidence) >= 64 {
			break
		}
		id := fmt.Sprintf("tool-%02d", step)
		resourceName := action.Resource
		if action.Name != "" {
			resourceName += "/" + action.Name
		}
		if action.Namespace != "" {
			resourceName += " in " + action.Namespace
		}
		if resourceName == "" {
			resourceName = action.Tool
		}
		observed := time.Now().UTC()
		evidence = append(evidence, ai.IncidentEvidence{ID: id, Resource: action.Tool + "/" + resourceName, Signal: truncateIntentSummary(signal, 128), Value: truncateIntentSummary(value, maxAskToolEvidenceSize), ObservedAt: observed})
		refs = append(refs, asksession.EvidenceRef{ID: id, Resource: action.Tool + "/" + resourceName, Signal: truncateIntentSummary(signal, 128), At: observed})
		toolResults = append(toolResults, evidence[len(evidence)-1])
	}
	return evidence, refs, toolResults
}

// collectAskAutomaticEvidence obtains the live evidence most incident turns
// need before the model writes its answer. These reads are narrow to the
// selected workload and use the same bounded, redacted tool implementations
// available to the planner.
func collectAskAutomaticEvidence(ctx context.Context, stderr io.Writer, opts options, request string, target analyzer.Finding, evidence []ai.IncidentEvidence, refs []asksession.EvidenceRef, runtime askAgentRuntime) ([]ai.IncidentEvidence, []asksession.EvidenceRef, []ai.IncidentEvidence) {
	if runtime.execute == nil {
		return evidence, refs, nil
	}
	var results []ai.IncidentEvidence
	collect := func(id, tool string, action ai.AskAgentAction) {
		if len(evidence) >= 64 {
			return
		}
		if opts.proof {
			fmt.Fprintf(stderr, "Ask is using read-only tool %s for %s/%s.\n", tool, target.ResourceKind, target.ResourceName)
		}
		signal, value, err := runtime.execute(ctx, opts, action, target)
		if err != nil {
			signal, value = "Tool result", "The read-only query was unavailable: "+redact.KubernetesText(err.Error())
		} else if strings.TrimSpace(value) == "" {
			value = "The tool returned no matching results."
		}
		item := ai.IncidentEvidence{ID: id, Resource: tool + "/" + target.ResourceKind + "/" + target.ResourceName, Signal: truncateIntentSummary(signal, 128), Value: truncateIntentSummary(value, maxAskToolEvidenceSize), ObservedAt: time.Now().UTC()}
		evidence = append(evidence, item)
		refs = append(refs, asksession.EvidenceRef{ID: item.ID, Resource: item.Resource, Signal: item.Signal, At: item.ObservedAt})
		results = append(results, item)
	}

	resource, name := target.ResourceKind, target.ResourceName
	if target.PodName != "" {
		resource, name = "Pod", target.PodName
	}
	collect("auto-events", "list_events", ai.AskAgentAction{Tool: "list_events", Resource: resource, Name: name, Namespace: target.Namespace, Limit: 12})

	if target.PodName != "" && askShouldReadLogs(opts, request) {
		opts.includeLogs = true
		collect("auto-logs", "get_logs", ai.AskAgentAction{Tool: "get_logs", Pod: target.PodName, Namespace: target.Namespace})
	}
	if target.PodName != "" && askWantsMetrics(request) {
		collect("auto-metrics", "get_metrics", ai.AskAgentAction{Tool: "get_metrics", Resource: "pods", Name: target.PodName, Namespace: target.Namespace})
	}
	return evidence, refs, results
}

func askNeedsAutomaticLogs(request string) bool {
	text := strings.ToLower(request)
	for _, cue := range []string{"log", "why", "fix", "diagnos", "troubleshoot", "failing", "failed", "unhealthy", "crash", "probe", "restart", "error"} {
		if strings.Contains(text, cue) {
			return true
		}
	}
	return false
}

func askShouldReadLogs(opts options, request string) bool {
	if opts.visited["include-logs"] && !opts.includeLogs {
		return false
	}
	return opts.includeLogs || askNeedsAutomaticLogs(request)
}

func askWantsMetrics(request string) bool {
	text := strings.ToLower(request)
	for _, cue := range []string{"metric", "cpu", "memory usage", "memory utilization", "resource usage", "resource utilization", "capacity", "top pods"} {
		if strings.Contains(text, cue) {
			return true
		}
	}
	return false
}

func writeAskToolResults(stdout io.Writer, results []ai.IncidentEvidence) {
	if len(results) == 0 {
		return
	}
	fmt.Fprintln(stdout, "Read-only query results:")
	for _, result := range results {
		fmt.Fprintf(stdout, "- %s (%s):\n  %s\n", result.Resource, result.Signal, result.Value)
	}
}

type askAgentPlanner interface {
	NextAskAgentAction(context.Context, ai.AskAgentInput) (ai.AskAgentAction, error)
}

var _ askAgentPlanner = ai.Client{}
