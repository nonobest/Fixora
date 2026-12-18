package cli

import (
	"context"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/fixora/kubectl-fixora/internal/analyzer"
	"github.com/fixora/kubectl-fixora/internal/asksession"
	"github.com/fixora/kubectl-fixora/internal/kube"
	"k8s.io/apimachinery/pkg/labels"
)

const maxAskNamespaceListBytes = 3000
const maxAskInventoryRows = 50

func askWantsNamespaceInventory(request string) bool {
	text := strings.ToLower(strings.TrimSpace(request))
	// Match requests about the namespace inventory itself. A namespace name
	// used as a scope ("pods in the fixora-demo namespace") must not turn a
	// resource question into a namespace listing.
	for _, phrase := range []string{
		"what namespaces", "which namespaces", "list namespaces", "show namespaces", "get namespaces",
		"available namespaces", "namespaces available", "namespace names", "names of namespaces",
		"how many namespaces", "do we have namespaces", "what are the namespaces", "what is the namespace list",
		"what namespace are available", "what namespace is available", "which namespace are available", "which namespace is available",
		"what namespace are there", "what namespaces are there", "which namespaces are there",
	} {
		if strings.Contains(text, phrase) {
			return true
		}
	}
	return false
}

func askExplicitNamespaceText(request string) (string, bool) {
	if askWantsNamespaceInventory(request) {
		return "", false
	}
	fields := strings.Fields(strings.ToLower(request))
	clean := func(field string) string { return strings.Trim(field, "`'\".,:;?!()") }
	for i, raw := range fields {
		field := clean(raw)
		if strings.HasPrefix(field, "--namespace=") {
			value := strings.TrimPrefix(field, "--namespace=")
			if value != "" {
				return value, true
			}
		}
		if strings.HasPrefix(field, "-n=") {
			value := strings.TrimPrefix(field, "-n=")
			if value != "" {
				return value, true
			}
		}
		if field == "-n" || field == "--namespace" {
			if i+1 < len(fields) && clean(fields[i+1]) != "this" && clean(fields[i+1]) != "current" {
				return clean(fields[i+1]), true
			}
		}
		if field == "namespace" && i+1 < len(fields) {
			next := clean(fields[i+1])
			if next != "this" && next != "current" && next != "is" && next != "available" && next != "all" && next != "namespaces" {
				return next, true
			}
		}
		if field == "namespace" || field == "ns" {
			if i > 0 && clean(fields[i-1]) != "this" && clean(fields[i-1]) != "current" && clean(fields[i-1]) != "all" {
				previous := clean(fields[i-1])
				if previous == "get" || previous == "list" || previous == "show" || previous == "available" || previous == "pods" || previous == "deployments" || previous == "what" || previous == "which" {
					continue
				}
				return previous, true
			}
			if field == "ns" && i+1 < len(fields) && clean(fields[i+1]) != "this" && clean(fields[i+1]) != "current" && clean(fields[i+1]) != "is" {
				return clean(fields[i+1]), true
			}
		}
	}
	return "", false
}

func askValidateTextNamespace(ctx context.Context, reader kube.Reader, request string) (string, bool, string, error) {
	requested, explicit := askExplicitNamespaceText(request)
	if !explicit {
		return "", false, "", nil
	}
	items, err := reader.GetResourceItems(ctx, "", true, "namespaces")
	if err != nil {
		return "", true, "", fmt.Errorf("could not validate namespace %q: %w", requested, err)
	}
	var names []string
	for _, item := range items {
		meta := mapStringMap(item["metadata"])
		name := strings.ToLower(strings.TrimSpace(fmt.Sprint(meta["name"])))
		if name == "" || name == "<nil>" {
			continue
		}
		names = append(names, name)
		if name == requested {
			return name, true, "", nil
		}
	}
	message := fmt.Sprintf("namespace %q was not found; request not run", requested)
	if suggestion := askClosestNamespace(requested, names); suggestion != "" {
		message += fmt.Sprintf("; did you mean %q?", suggestion)
	}
	return "", true, message, nil
}

func askClosestNamespace(input string, names []string) string {
	best, bestDistance := "", len(input)
	for _, name := range names {
		distance := askStringEditDistance(input, name)
		if distance < bestDistance {
			best, bestDistance = name, distance
		}
	}
	if bestDistance <= 2 || bestDistance <= len(input)/5 {
		return best
	}
	return ""
}

func askStringEditDistance(left, right string) int {
	previous := make([]int, len(right)+1)
	for j := range previous {
		previous[j] = j
	}
	for i, a := range left {
		current := make([]int, len(right)+1)
		current[0] = i + 1
		for j, b := range right {
			cost := 0
			if a != b {
				cost = 1
			}
			current[j+1] = min(current[j]+1, min(previous[j+1]+1, previous[j]+cost))
		}
		previous = current
	}
	return previous[len(right)]
}

func askResolveNamedPod(ctx context.Context, reader kube.Reader, request, namespace string) (string, string, bool, error) {
	lowerRequest := strings.ToLower(request)
	if !askWantsFix(request) && !strings.Contains(lowerRequest, "pod") && !strings.Contains(lowerRequest, "diagnos") && !strings.Contains(lowerRequest, "investigat") && !strings.Contains(lowerRequest, "why") {
		return "", "", false, nil
	}
	tokens := strings.FieldsFunc(strings.ToLower(request), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-')
	})
	candidates := map[string]bool{}
	for _, token := range tokens {
		if strings.Count(token, "-") >= 2 && strings.IndexFunc(token, func(r rune) bool { return r >= '0' && r <= '9' }) >= 0 {
			candidates[token] = true
		}
	}
	if len(candidates) == 0 {
		return "", "", false, nil
	}
	items, err := reader.GetResourceItems(ctx, namespace, namespace == "", "pods")
	if err != nil {
		return "", "", false, fmt.Errorf("could not resolve the named pod from live Kubernetes data: %w", err)
	}
	var foundNamespace, foundName string
	for _, item := range items {
		meta := mapStringMap(item["metadata"])
		name := strings.ToLower(strings.TrimSpace(fmt.Sprint(meta["name"])))
		if !candidates[name] {
			continue
		}
		namespace := strings.ToLower(strings.TrimSpace(fmt.Sprint(meta["namespace"])))
		if foundName != "" && namespace != foundNamespace {
			return "", name, false, fmt.Errorf("pod %q exists in multiple namespaces; specify its namespace", name)
		}
		foundNamespace, foundName = namespace, name
	}
	return foundNamespace, foundName, foundName != "", nil
}

// askResourceListRequest recognizes direct, read-only Kubernetes inventory
// requests so they can return exact API results without being summarized by
// the bounded incident-analysis context.
func askResourceListRequest(request string) (resource string, ok, allNamespaces bool) {
	request = strings.ToLower(strings.TrimSpace(request))
	for _, diagnosticWord := range []string{"unhealthy", "failing", "failed", "crashloop", "readiness", "liveness", "why", "problem", "broken"} {
		if strings.Contains(request, diagnosticWord) {
			return "", false, false
		}
	}
	fields := strings.Fields(request)
	if len(fields) == 0 {
		return "", false, false
	}
	if strings.Contains(request, "all namespaces") || strings.Contains(request, "across namespaces") {
		allNamespaces = true
	}
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] == "-a" || fields[i] == "--all-namespaces" {
			allNamespaces = true
		}
		if fields[i] == "-n" || fields[i] == "--namespace" {
			// The namespace itself is resolved by the live namespace inventory.
			continue
		}
	}
	first := strings.Trim(fields[0], "`'\";,:")
	verbIndex := -1
	if first == "kubectl" || first == "k" || first == "fixora" {
		for i := 1; i < len(fields); i++ {
			if fields[i] == "get" || fields[i] == "list" {
				verbIndex = i
				break
			}
		}
	} else if first == "get" || first == "list" {
		verbIndex = 0
	} else {
		for _, prefix := range []string{"what ", "which ", "list ", "show ", "get ", "tell me ", "give me "} {
			if strings.HasPrefix(strings.Trim(fieldsText(fields), "`'\""), prefix) {
				verbIndex = 0
				break
			}
		}
	}
	if verbIndex < 0 {
		return "", false, allNamespaces
	}
	start := verbIndex + 1
	if verbIndex == 0 && first != "get" && first != "list" {
		start = 0
	}
	for i := start; i < len(fields); i++ {
		token := strings.Trim(fields[i], "`'\".,:;?!()")
		if token == "-n" || token == "--namespace" || token == "-l" || token == "--selector" {
			i++
			continue
		}
		if strings.HasPrefix(token, "-") || token == "in" || token == "namespace" || token == "namespaces" || token == "available" || token == "running" || token == "unhealthy" || token == "across" || token == "all" || token == "the" || token == "are" || token == "is" || token == "my" || token == "here" || token == "currently" || token == "cluster" {
			continue
		}
		if token == "pods" || token == "pod" || token == "po" {
			return "pods", true, allNamespaces
		}
		if token == "deploy" || token == "deployment" || token == "deployments" {
			return "deployments", true, allNamespaces
		}
		if token == "svc" || token == "service" || token == "services" {
			return "services", true, allNamespaces
		}
		if token == "nodes" || token == "node" {
			return "nodes", true, allNamespaces
		}
		if token == "ns" || token == "namespaces" {
			return "namespaces", true, allNamespaces
		}
		if token == "events" || token == "event" {
			return "events", true, allNamespaces
		}
		if token == "statefulsets" || token == "statefulset" || token == "sts" {
			return "statefulsets", true, allNamespaces
		}
		if token == "daemonsets" || token == "daemonset" || token == "ds" {
			return "daemonsets", true, allNamespaces
		}
		if token == "jobs" || token == "job" {
			return "jobs", true, allNamespaces
		}
		if token == "cronjobs" || token == "cronjob" {
			return "cronjobs", true, allNamespaces
		}
		if token == "replicasets" || token == "replicaset" || token == "rs" {
			return "replicasets", true, allNamespaces
		}
		if token == "ingresses" || token == "ingress" {
			return "ingresses", true, allNamespaces
		}
		if token == "configmaps" || token == "configmap" {
			return "configmaps", true, allNamespaces
		}
		if token == "persistentvolumeclaims" || token == "persistentvolumeclaim" || token == "pvc" || token == "pvcs" {
			return "persistentvolumeclaims", true, allNamespaces
		}
		// The first non-scope word in a command is its resource; leave unknown
		// types to the model/tool path instead of guessing.
		if first == "kubectl" || first == "k" || first == "fixora" || first == "get" || first == "list" {
			break
		}
	}
	return "", false, allNamespaces
}

func fieldsText(fields []string) string { return strings.Join(fields, " ") }

func runAskResourceInventory(ctx context.Context, stdout, stderr io.Writer, opts options, clusterID string, store asksession.Store, reader kube.Reader, request, resource string, allNamespaces bool) int {
	info, exists := askAgentResourceCatalog[resource]
	if !exists {
		fmt.Fprintf(stderr, "error: resource %q is not supported for direct Ask inventory\n", resource)
		return 1
	}
	if resource == "namespaces" || !info.Namespaced {
		allNamespaces = true
		opts.namespace = ""
	} else if !opts.visited["namespace"] && !opts.visited["n"] {
		if namespace, found := askNamespaceMention(ctx, reader, request); found {
			opts.namespace = namespace
			opts.allNS = false
		} else if allNamespaces || opts.allNS {
			allNamespaces = true
			opts.namespace = ""
		}
	} else if allNamespaces {
		opts.namespace = ""
	}
	if allNamespaces {
		opts.allNS = true
	}
	namespace, allNS, err := askToolScope(opts, "", info.Namespaced)
	if err != nil {
		fmt.Fprintf(stderr, "error: %s inventory requires a namespace; name one or ask for all namespaces\n", resource)
		return 1
	}
	items, err := reader.GetResourceItems(ctx, namespace, allNS, resource)
	if err != nil {
		fmt.Fprintf(stderr, "error: list %s: %v\n", resource, err)
		return 1
	}
	selector, err := askToolParseSelector(opts.labelSelector)
	if err != nil {
		fmt.Fprintf(stderr, "error: invalid label selector: %v\n", err)
		return 2
	}
	filtered := items[:0]
	for _, item := range items {
		meta := mapStringMap(item["metadata"])
		if selector.Matches(askObjectLabels(meta["labels"])) {
			filtered = append(filtered, item)
		}
	}
	items = filtered
	sort.Slice(items, func(i, j int) bool {
		leftNS, rightNS := askNamespaceForObject(mapStringMap(items[i]["metadata"])), askNamespaceForObject(mapStringMap(items[j]["metadata"]))
		if leftNS != rightNS {
			return leftNS < rightNS
		}
		return askToolMetaName(items[i]) < askToolMetaName(items[j])
	})
	limit := len(items)
	if limit > maxAskInventoryRows {
		limit = maxAskInventoryRows
	}
	scope := namespace
	if allNS {
		scope = "all namespaces"
	}
	heading := fmt.Sprintf("Fixora · %s in %s (%d)", resource, scope, len(items))
	writeAskAnswer(stdout, opts, heading, "")
	if len(items) == 0 {
		fmt.Fprintln(stdout, "No resources found.")
	} else if resource == "namespaces" {
		for index, item := range items[:limit] {
			phase := askInventoryResourceStatus(resource, item)
			fmt.Fprintf(stdout, "%d. %s (%s)\n", index+1, askToolMetaName(item), phase)
		}
	} else if resource == "pods" {
		var table strings.Builder
		table.WriteString("| NAME | READY | STATUS | RESTARTS | NAMESPACE |\n| --- | --- | --- | ---: | --- |\n")
		for _, item := range items[:limit] {
			meta := mapStringMap(item["metadata"])
			status := mapStringMap(item["status"])
			name := strings.TrimSpace(fmt.Sprint(meta["name"]))
			phase := strings.TrimSpace(fmt.Sprint(status["phase"]))
			if phase == "<nil>" || phase == "" {
				phase = "Unknown"
			}
			if meta["deletionTimestamp"] != nil {
				phase = "Terminating"
			}
			ready, total, restarts := 0, 0, 0
			if statuses, ok := status["containerStatuses"].([]any); ok {
				total = len(statuses)
				for _, raw := range statuses {
					container := mapStringMap(raw)
					if container["ready"] == true {
						ready++
					}
					switch n := container["restartCount"].(type) {
					case float64:
						restarts += int(n)
					case int:
						restarts += n
					case int64:
						restarts += int(n)
					}
					state := mapStringMap(container["state"])
					for key, value := range state {
						if key == "waiting" {
							if reason := strings.TrimSpace(fmt.Sprint(mapStringMap(value)["reason"])); reason != "" && reason != "<nil>" {
								phase = reason
							}
						}
					}
				}
			}
			podNS := askNamespaceForObject(meta)
			fmt.Fprintf(&table, "| %s | %d/%d | %s | %d | %s |\n", name, ready, total, phase, restarts, podNS)
		}
		writeAskFormattedText(stdout, table.String(), askColorEnabled(opts))
	} else {
		var table strings.Builder
		includeNamespace := info.Namespaced && allNS
		if includeNamespace {
			table.WriteString("| NAME | STATUS | NAMESPACE |\n| --- | --- | --- |\n")
		} else {
			table.WriteString("| NAME | STATUS |\n| --- | --- |\n")
		}
		for _, item := range items[:limit] {
			meta := mapStringMap(item["metadata"])
			name := askToolMetaName(item)
			status := askInventoryResourceStatus(resource, item)
			if includeNamespace {
				fmt.Fprintf(&table, "| %s | %s | %s |\n", name, status, askNamespaceForObject(meta))
			} else {
				fmt.Fprintf(&table, "| %s | %s |\n", name, status)
			}
		}
		writeAskFormattedText(stdout, table.String(), askColorEnabled(opts))
	}
	if len(items) > limit {
		fmt.Fprintf(stdout, "Showing %d of %d; use a selector or narrower scope to refine the list.\n", limit, len(items))
	}
	sessionNamespace := namespace
	if allNS || sessionNamespace == "" {
		sessionNamespace = "cluster"
	}
	turn := asksession.Turn{Request: request, AnswerSummary: fmt.Sprintf("Listed %d %s in %s.", len(items), resource, scope), At: time.Now().UTC()}
	session, err := store.Create(asksession.Session{ClusterID: clusterID, Namespace: sessionNamespace, Scope: &asksession.Scope{AllNamespaces: allNS, LabelSelector: opts.labelSelector}, Status: "ScopeInventory", Summary: turn.AnswerSummary, Turns: []asksession.Turn{turn}})
	if err != nil {
		fmt.Fprintf(stderr, "warning: could not save Ask inventory context: %v\n", err)
		return 0
	}
	fmt.Fprintf(stdout, "Incident session: %s\n", session.ID)
	return 0
}

func mapStringMap(value any) map[string]any {
	if result, ok := value.(map[string]any); ok {
		return result
	}
	return map[string]any{}
}

func askInventoryResourceStatus(resource string, item map[string]any) string {
	status := mapStringMap(item["status"])
	spec := mapStringMap(item["spec"])
	value := func(raw any, fallback string) string {
		text := strings.TrimSpace(fmt.Sprint(raw))
		if text == "" || text == "<nil>" {
			return fallback
		}
		return text
	}
	count := func(value any) string {
		if value == nil {
			return "0"
		}
		return fmt.Sprint(value)
	}
	switch resource {
	case "namespaces":
		return value(status["phase"], "Unknown")
	case "deployments", "statefulsets", "replicasets":
		ready := status["readyReplicas"]
		if ready == nil {
			ready = status["availableReplicas"]
		}
		return "Ready " + count(ready) + "/" + count(spec["replicas"])
	case "daemonsets":
		return "Ready " + count(status["numberReady"]) + "/" + count(status["desiredNumberScheduled"])
	case "jobs":
		return fmt.Sprintf("Succeeded %s · Active %s · Failed %s", count(status["succeeded"]), count(status["active"]), count(status["failed"]))
	case "services":
		return firstAskValue(fmt.Sprint(spec["type"]), "ClusterIP")
	case "persistentvolumeclaims":
		return value(status["phase"], "Unknown")
	case "events":
		return value(item["type"], "Unknown") + "/" + value(item["reason"], "Event")
	}
	if phase := value(status["phase"], ""); phase != "" {
		return phase
	}
	return "—"
}

// askNamespaceInventoryFinding provides an exact, bounded namespace list for
// natural-language inventory questions. Namespace is cluster-scoped, so the
// query deliberately uses the cluster reader scope regardless of -n.
func askNamespaceInventoryFinding(ctx context.Context, reader kube.Reader, labelSelector string) (*analyzer.Finding, error) {
	selector := labels.Everything()
	if strings.TrimSpace(labelSelector) != "" {
		parsed, err := labels.Parse(labelSelector)
		if err != nil {
			return nil, fmt.Errorf("invalid label selector: %w", err)
		}
		selector = parsed
	}
	items, err := reader.GetResourceItems(ctx, "", true, "namespaces")
	if err != nil {
		return nil, fmt.Errorf("list namespaces: %w", err)
	}
	type namespaceInfo struct{ name, phase string }
	namespaces := make([]namespaceInfo, 0, len(items))
	for _, item := range items {
		meta, _ := item["metadata"].(map[string]any)
		name := strings.TrimSpace(fmt.Sprint(meta["name"]))
		if name == "" || name == "<nil>" || !selector.Matches(askObjectLabels(meta["labels"])) {
			continue
		}
		status, _ := item["status"].(map[string]any)
		phase := strings.TrimSpace(fmt.Sprint(status["phase"]))
		if phase == "<nil>" {
			phase = "Unknown"
		}
		namespaces = append(namespaces, namespaceInfo{name: name, phase: phase})
	}
	sort.Slice(namespaces, func(i, j int) bool { return namespaces[i].name < namespaces[j].name })
	if len(namespaces) == 0 {
		return &analyzer.Finding{ID: "ask/cluster/NamespaceList/all", Namespace: "cluster", ResourceKind: "NamespaceInventory", ResourceName: "all", Status: "Observed", Severity: "info", Category: "inventory", Summary: "No namespaces matched the selected label scope.", Evidence: []analyzer.Evidence{{Label: "Namespace count", Value: "0"}}}, nil
	}
	var list strings.Builder
	shown := 0
	for _, namespace := range namespaces {
		entry := namespace.name + " (" + namespace.phase + ")"
		if list.Len() > 0 {
			entry = ", " + entry
		}
		if list.Len()+len(entry) > maxAskNamespaceListBytes {
			break
		}
		list.WriteString(entry)
		shown++
	}
	value := fmt.Sprintf("%d namespaces: %s", len(namespaces), list.String())
	if shown < len(namespaces) {
		value += fmt.Sprintf("; %d additional names omitted to keep the response bounded", len(namespaces)-shown)
	}
	return &analyzer.Finding{
		ID: "ask/cluster/NamespaceList/all", Namespace: "cluster", ResourceKind: "NamespaceInventory", ResourceName: "all",
		Status: "Observed", Severity: "info", Category: "inventory", Summary: "Live cluster namespace inventory.",
		Evidence: []analyzer.Evidence{{Label: "Namespace list", Value: value}},
	}, nil
}

// askInventoryFindings builds bounded Ask targets and safe resource context.
// Secret objects are not read unless their existing opt-in is enabled, and
// their values are never included in generated context.
func askInventoryFindings(ctx context.Context, reader kube.Reader, opts options, filters []string) ([]analyzer.Finding, []analyzer.SkippedCheck) {
	selector := labels.Everything()
	if strings.TrimSpace(opts.labelSelector) != "" {
		parsed, err := labels.Parse(opts.labelSelector)
		if err != nil {
			return nil, []analyzer.SkippedCheck{{Name: "Ask inventory", Reason: "invalid label selector"}}
		}
		selector = parsed
	}

	var findings []analyzer.Finding
	var skipped []analyzer.SkippedCheck
	for _, def := range analyzer.AskInventoryDefinitions(filters) {
		if def.Name == "Secret" && !opts.checkSecretKeys {
			continue
		}
		namespace, allNS := opts.namespace, opts.allNS
		if def.Scope == "cluster" {
			namespace, allNS = "", true
		}
		items, err := reader.GetResourceItems(ctx, namespace, allNS, def.Resource)
		if err != nil {
			skipped = append(skipped, analyzer.SkippedCheck{Name: def.Resource, Reason: err.Error()})
			continue
		}
		for _, item := range items {
			meta, _ := item["metadata"].(map[string]any)
			name := strings.TrimSpace(fmt.Sprint(meta["name"]))
			if name == "" || name == "<nil>" {
				continue
			}
			objectNamespace := strings.TrimSpace(fmt.Sprint(meta["namespace"]))
			if objectNamespace == "<nil>" {
				objectNamespace = ""
			}
			if def.Scope != "cluster" && !opts.allNS && objectNamespace != opts.namespace {
				continue
			}
			if !selector.Matches(askObjectLabels(meta["labels"])) {
				continue
			}
			uid, _ := meta["uid"].(string)
			evidence := []analyzer.Evidence{{Label: "Resource identity", Value: def.Kind + "/" + name}}
			evidence = append(evidence, askObjectContextEvidence(def.Kind, item, opts.checkSecretKeys)...)
			findings = append(findings, analyzer.Finding{
				ID:           askInventoryID(objectNamespace, def.Kind, name),
				ResourceUID:  uid,
				Namespace:    firstAskValue(objectNamespace, "cluster"),
				ResourceKind: def.Kind,
				ResourceName: name,
				Status:       "Observed",
				Severity:     "info",
				Category:     "inventory",
				Summary:      "Live resource exists; selected analyzers reported no finding for this object.",
				Evidence:     evidence,
			})
		}
	}
	sort.Slice(findings, func(i, j int) bool {
		return askFindingIdentity(findings[i]) < askFindingIdentity(findings[j])
	})
	sort.Slice(skipped, func(i, j int) bool { return skipped[i].Name < skipped[j].Name })
	return findings, skipped
}

func askObjectLabels(value any) labels.Set {
	values, _ := value.(map[string]any)
	out := labels.Set{}
	for key, item := range values {
		out[key] = fmt.Sprint(item)
	}
	return out
}

func askInventoryID(namespace, kind, name string) string {
	if namespace == "" {
		namespace = "cluster"
	}
	return "ask/" + namespace + "/" + kind + "/" + name
}

func askFindingIdentity(finding analyzer.Finding) string {
	return strings.ToLower(firstAskValue(finding.Namespace, "cluster") + "/" + finding.ResourceKind + "/" + finding.ResourceName)
}

func mergeAskInventoryFindings(findings, inventory []analyzer.Finding) []analyzer.Finding {
	out := append([]analyzer.Finding(nil), findings...)
	seen := make(map[string]int, len(findings))
	for index, finding := range findings {
		seen[askFindingIdentity(finding)] = index
	}
	for _, finding := range inventory {
		identity := askFindingIdentity(finding)
		if index, exists := seen[identity]; exists {
			out[index].Evidence = mergeAskEvidence(out[index].Evidence, finding.Evidence)
			continue
		}
		seen[identity] = len(out)
		out = append(out, finding)
	}
	return out
}

func mergeAskEvidence(primary, additional []analyzer.Evidence) []analyzer.Evidence {
	out := append([]analyzer.Evidence(nil), primary...)
	seen := make(map[string]bool, len(out))
	for _, item := range out {
		seen[item.Label+"\x00"+item.Value] = true
	}
	for _, item := range additional {
		key := item.Label + "\x00" + item.Value
		if !seen[key] && len(out) < 32 {
			out = append(out, item)
			seen[key] = true
		}
	}
	return out
}

func rankAskFindings(findings []analyzer.Finding, request string, limit int) []analyzer.Finding {
	type rankedFinding struct {
		finding analyzer.Finding
		score   int
	}
	request = strings.ToLower(strings.TrimSpace(request))
	words := strings.FieldsFunc(request, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-')
	})
	ranked := make([]rankedFinding, 0, len(findings))
	for _, finding := range findings {
		name := strings.ToLower(finding.ResourceName)
		kind := strings.ToLower(finding.ResourceKind)
		namespace := strings.ToLower(finding.Namespace)
		status := strings.ToLower(finding.Status)
		score := 0
		if name != "" && strings.Contains(request, name) {
			score += 100
		}
		if namespace != "" && strings.Contains(request, namespace) {
			// Namespace is an exact user-supplied qualifier and should rank as
			// strongly as an exact workload-name mention.
			score += 100
		}
		for _, word := range words {
			if len(word) < 3 {
				continue
			}
			if strings.Contains(name, word) {
				score += 20
			}
			if strings.Contains(kind, word) {
				score += 10
			}
			if strings.Contains(namespace, word) {
				score += 8
			}
			if strings.Contains(status, word) {
				score += 5
			}
		}
		ranked = append(ranked, rankedFinding{finding: finding, score: score})
	}
	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].score != ranked[j].score {
			return ranked[i].score > ranked[j].score
		}
		left := askFindingIdentity(ranked[i].finding) + "/" + ranked[i].finding.Status + "/" + ranked[i].finding.ID
		right := askFindingIdentity(ranked[j].finding) + "/" + ranked[j].finding.Status + "/" + ranked[j].finding.ID
		return left < right
	})
	if limit <= 0 || limit > len(ranked) {
		limit = len(ranked)
	}
	out := make([]analyzer.Finding, 0, limit)
	for _, item := range ranked[:limit] {
		out = append(out, item.finding)
	}
	return out
}

// askRequestedNamespace recognizes an exact namespace token from the live
// candidate set. It lets Ask enforce an explicitly named namespace before
// target resolution, even when identical workload names exist elsewhere.
func askRequestedNamespace(request string, findings []analyzer.Finding) (string, bool) {
	words := strings.FieldsFunc(strings.ToLower(request), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-')
	})
	mentioned := map[string]struct{}{}
	for _, finding := range findings {
		namespace := strings.ToLower(strings.TrimSpace(finding.Namespace))
		if namespace == "" || namespace == "cluster" {
			continue
		}
		for _, word := range words {
			if word == namespace {
				mentioned[namespace] = struct{}{}
				break
			}
		}
	}
	if len(mentioned) != 1 {
		return "", false
	}
	for namespace := range mentioned {
		return namespace, true
	}
	return "", false
}

func filterAskFindingsByNamespace(findings []analyzer.Finding, namespace string) []analyzer.Finding {
	filtered := make([]analyzer.Finding, 0, len(findings))
	for _, finding := range findings {
		if strings.EqualFold(strings.TrimSpace(finding.Namespace), namespace) {
			filtered = append(filtered, finding)
		}
	}
	return filtered
}

func askWantsSummary(request string) bool {
	request = normalizeAskUtterance(request)
	for _, phrase := range []string{"summarize", "summary", "overview", "what is unhealthy", "what's unhealthy", "what workloads are unhealthy", "which workloads are unhealthy", "what workloads are failing", "which workloads are failing", "all issues", "all problems", "anything wrong", "across the cluster", "across namespaces"} {
		if strings.Contains(request, phrase) {
			return true
		}
	}
	return false
}

func normalizeAskUtterance(request string) string {
	text := strings.ToLower(strings.TrimSpace(request))
	for typo, correction := range map[string]string{
		"worloads":  "workloads",
		"worklods":  "workloads",
		"worklaods": "workloads",
	} {
		text = strings.ReplaceAll(text, typo, correction)
	}
	return text
}

func askWantsFix(request string) bool {
	words := strings.FieldsFunc(strings.ToLower(request), func(r rune) bool {
		return !(r >= 'a' && r <= 'z')
	})
	for _, word := range words {
		switch word {
		case "fix", "repair", "patch", "remediate", "preview":
			return true
		}
	}
	return false
}

func askRelatedFindings(findings []analyzer.Finding, primary analyzer.Finding, request string, allNS bool) []analyzer.Finding {
	limit := 8
	selected := []analyzer.Finding{primary}
	seen := map[string]bool{primary.ID: true}
	var candidates []analyzer.Finding
	broad := askWantsSummary(request)
	for _, finding := range findings {
		if finding.ID == primary.ID || seen[finding.ID] {
			continue
		}
		if !allNS && finding.Namespace != primary.Namespace {
			continue
		}
		if broad {
			if strings.EqualFold(finding.Status, "Observed") {
				continue
			}
			candidates = append(candidates, finding)
			continue
		}
		if strings.EqualFold(finding.ResourceName, primary.ResourceName) || (finding.PodName != "" && finding.PodName == primary.PodName) || askOwnerChainsOverlap(finding.OwnerChain, primary.OwnerChain) {
			candidates = append(candidates, finding)
		}
	}
	for _, finding := range rankAskFindings(candidates, request, limit-1) {
		if !seen[finding.ID] {
			selected = append(selected, finding)
			seen[finding.ID] = true
		}
	}
	return selected
}

func askOwnerChainsOverlap(left, right []string) bool {
	for _, a := range left {
		for _, b := range right {
			if a == b {
				return true
			}
		}
	}
	return false
}
