package cli

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/fixora/kubectl-fixora/internal/ai"
	"github.com/fixora/kubectl-fixora/internal/analyzer"
	"github.com/fixora/kubectl-fixora/internal/asksession"
	"github.com/fixora/kubectl-fixora/internal/kube"
	"github.com/fixora/kubectl-fixora/internal/output"
)

// runAskInteractiveConversation keeps a terminal Ask open across turns. Each
// turn still goes through the regular evidence collection and guarded preview
// path; the model cannot apply or deliver a repair.
func runAskInteractiveConversation(ctx context.Context, stdout, stderr io.Writer, opts options, a analyzer.Analyzer, reader kube.Reader, k kube.Kubectl, request string) int {
	sessionID := opts.askSession
	if strings.TrimSpace(request) == "" {
		if sessionID == "" {
			if clusterID, err := k.ClusterID(ctx); err == nil {
				if path, pathErr := asksession.DefaultPath(clusterID); pathErr == nil {
					if previous, loadErr := (asksession.Store{Path: path}).Latest(clusterID); loadErr == nil {
						sessionID = previous.ID
						fmt.Fprintf(stdout, "Resuming your latest Ask conversation (%s). Live evidence will be refreshed for each request.\n", sessionID)
					}
				}
			}
		}
		fmt.Fprintln(stdout, "Fixora Ask is ready. Ask about your cluster, workloads, or a Fixora command. Type /new for a fresh conversation or /done to finish.")
		var code int
		request, code = readAskConversationInput(opts, stdout)
		if code == 3 {
			sessionID = ""
			fmt.Fprintln(stdout, "Starting a fresh conversation. Earlier summaries remain available as background context.")
			request, code = readAskConversationInput(opts, stdout)
		}
		if code != 0 {
			if sessionID != "" {
				fmt.Fprintf(stdout, "Conversation remains saved as %s.\n", sessionID)
			}
			return 0
		}
	}
	for {
		turnOpts := opts
		turnOpts.askSession = sessionID
		var turnOut, turnErr bytes.Buffer
		turnCtx := ctx
		cancelTurn := func() {}
		if opts.timeout > 0 {
			turnCtx, cancelTurn = context.WithTimeout(ctx, opts.timeout)
		}
		code := runAskSessionCommand(turnCtx, io.MultiWriter(stdout, &turnOut), io.MultiWriter(stderr, &turnErr), turnOpts, a, reader, k, request)
		cancelTurn()
		if code != 0 {
			return code
		}
		if nextSessionID := askSessionIDFromOutput(turnOut.String()); nextSessionID != "" {
			sessionID = nextSessionID
		}
		if sessionID == "" {
			return 0
		}

		fmt.Fprintln(stdout, "Ask is ready for a follow-up. Type /done to finish.")
		request, code = readAskConversationInput(opts, stdout)
		if code == 3 {
			sessionID = ""
			fmt.Fprintln(stdout, "Starting a fresh conversation. Earlier summaries remain available as background context.")
			request, code = readAskConversationInput(opts, stdout)
		}
		if code == 1 { // End of input.
			fmt.Fprintf(stdout, "Conversation saved. Resume with `kubectl fixora ask --session %s \"<follow-up>\"`.\n", sessionID)
			return 0
		}
		if code == 2 { // Explicit /done, /exit, or /quit.
			fmt.Fprintf(stdout, "Conversation saved as %s.\n", sessionID)
			return 0
		}
	}
}

func readAskConversationInput(opts options, stdout io.Writer) (string, int) {
	for {
		fmt.Fprint(stdout, "You> ")
		line, err := opts.promptInput.ReadString('\n')
		request := strings.TrimSpace(line)
		if err != nil && request == "" {
			return "", 1
		}
		switch strings.ToLower(request) {
		case "/done", "/exit", "/quit":
			return "", 2
		case "/new":
			return "", 3
		case "":
			if err != nil {
				return "", 1
			}
			continue
		default:
			return request, 0
		}
	}
}

func askSessionIDFromOutput(text string) string {
	for _, marker := range []string{"Incident session: ", "ask --session "} {
		for remaining := text; ; {
			index := strings.Index(remaining, marker)
			if index < 0 {
				break
			}
			candidate := remaining[index+len(marker):]
			if len(candidate) >= 12 && regexpAskSessionID(candidate[:12]) {
				return candidate[:12]
			}
			remaining = candidate
		}
	}
	return ""
}

type targetResolver interface {
	ResolveTarget(context.Context, string, []ai.IntentCandidate) (ai.TargetIntent, error)
}

type askPreviewer func(context.Context, options, analyzer.Finding, string) int

type askReport struct {
	Status         string                   `json:"status"`
	Request        string                   `json:"request"`
	Interpretation string                   `json:"interpretation,omitempty"`
	Intent         ai.TargetIntent          `json:"intent,omitempty"`
	Target         *ai.IntentCandidate      `json:"target,omitempty"`
	Candidates     []ai.IntentCandidate     `json:"candidates,omitempty"`
	PreviewOnly    bool                     `json:"previewOnly"`
	NoChangesMade  bool                     `json:"noChangesMade"`
	Next           string                   `json:"next,omitempty"`
	SessionID      string                   `json:"sessionId,omitempty"`
	Answer         string                   `json:"answer,omitempty"`
	Observed       []ai.IncidentClaim       `json:"observed,omitempty"`
	LikelyCause    ai.IncidentClaim         `json:"likelyCause,omitempty"`
	Unknowns       []string                 `json:"unknowns,omitempty"`
	FollowUp       string                   `json:"followUp,omitempty"`
	EvidenceRefs   []asksession.EvidenceRef `json:"evidenceRefs,omitempty"`
	ToolResults    []ai.IncidentEvidence    `json:"toolResults,omitempty"`
	AIAvailable    bool                     `json:"aiAvailable"`
	Coverage       []string                 `json:"coverage,omitempty"`
	Scope          *askScopeDescriptor      `json:"scope,omitempty"`
}

func runAskCommand(ctx context.Context, stdout, stderr io.Writer, opts options, a analyzer.Analyzer, reader kube.Reader, k kube.Kubectl, request string) int {
	if err := validateAskOptions(opts); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	request = strings.TrimSpace(request)
	if request == "" {
		fmt.Fprintln(stderr, "error: ask requires a natural-language request")
		return 2
	}
	namespace, explicit, message, namespaceErr := askValidateTextNamespace(ctx, reader, request)
	if namespaceErr != nil {
		fmt.Fprintf(stderr, "error: %v\n", namespaceErr)
		return 1
	} else if explicit && message != "" {
		fmt.Fprintf(stderr, "error: %s\n", message)
		return 2
	} else if explicit && !opts.visited["namespace"] && !opts.visited["n"] {
		opts.namespace, opts.allNS = namespace, false
	}
	if !opts.visited["namespace"] && !opts.visited["n"] && !explicit {
		if namespace, ok := askNamespaceMention(ctx, reader, request); ok {
			opts.namespace, opts.allNS = namespace, false
		}
	}
	podNamespace, podName, podFound, podErr := askResolveNamedPod(ctx, reader, request, opts.namespace)
	if podErr != nil {
		fmt.Fprintf(stderr, "error: %v\n", podErr)
		return 2
	}
	if podFound {
		if opts.namespace != "" && !strings.EqualFold(opts.namespace, podNamespace) {
			fmt.Fprintf(stderr, "error: pod %s is in namespace %s, outside the selected namespace %s\n", podName, podNamespace, opts.namespace)
			return 2
		}
		opts.namespace, opts.allNS, opts.askPodName = podNamespace, false, podName
	}
	if askWantsNamespaceInventory(request) {
		// Namespace objects are cluster-scoped; a resource list request should
		// not be constrained by the current kubectl namespace.
		opts.namespace = ""
		opts.allNS = true
	}
	inventoryFilters := splitCSV(opts.filters)
	if len(inventoryFilters) == 0 {
		inventoryFilters = analyzer.AskFiltersForRequest(request, opts.quick)
	}
	report := a.ScanReport(ctx)
	report, broadened := broadenAskScan(report, opts, request, func(filters []string) analyzer.ScanReport {
		return analyzer.New(reader, askAnalyzerOptions(opts, opts.namespace, filters)).ScanReport(ctx)
	})
	if broadened {
		inventoryFilters = analyzer.AllDiagnosticFilters()
	}
	inventory, inventorySkipped := askInventoryFindings(ctx, reader, opts, inventoryFilters)
	report.Findings = mergeAskInventoryFindings(report.Findings, inventory)
	report.Skipped = append(report.Skipped, inventorySkipped...)
	if askWantsNamespaceInventory(request) {
		namespaceInventory, namespaceErr := askNamespaceInventoryFinding(ctx, reader, opts.labelSelector)
		if namespaceErr != nil {
			report.Skipped = append(report.Skipped, analyzer.SkippedCheck{Name: "namespaces", Reason: namespaceErr.Error()})
		} else if namespaceInventory != nil {
			report.Findings = mergeAskInventoryFindings(report.Findings, []analyzer.Finding{*namespaceInventory})
		}
	}
	if opts.askSession == "" && opts.allNS && !opts.visited["namespace"] && !opts.visited["n"] && !opts.visited["all-namespaces"] && !opts.visited["A"] {
		if namespace, explicit := askRequestedNamespace(request, report.Findings); explicit {
			opts.namespace = namespace
			opts.allNS = false
			report.Findings = filterAskFindingsByNamespace(report.Findings, namespace)
		}
	}
	opts.askCoverage = askCoverageSummary(report, broadened)
	if err := askScanError(report); err != nil {
		fmt.Fprintf(stderr, "error: could not resolve an ask target because the scan was incomplete: %s\n", err)
		return 1
	}
	findings := report.Findings
	if len(findings) == 0 {
		return runAskWithFindings(ctx, stdout, stderr, opts, request, findings, nil, nil)
	}
	resolver, err := ai.NewFromEnv()
	if err != nil {
		fmt.Fprintf(stderr, "error: natural-language ask requires a configured AI provider: %s\n", err.Error())
		return 1
	}
	if resolver.Provider == "noop" {
		fmt.Fprintln(stderr, "error: natural-language ask requires a configured AI provider; the noop provider cannot resolve targets")
		return 1
	}
	return runAskWithFindings(ctx, stdout, stderr, opts, request, findings, resolver, func(ctx context.Context, previewOpts options, selected analyzer.Finding, ref string) int {
		analysisCtx, cancel := fixAnalysisContext(ctx, previewOpts.timeout)
		defer cancel()
		finding, plan, prepared, err := prepareFixPlan(analysisCtx, reader, k, previewOpts, ref, stderr)
		if err != nil {
			fmt.Fprintf(stderr, "error preparing guarded preview: %v\n", err)
			return 1
		}
		return runPreparedFix(ctx, stdout, stderr, prepared, reader, k, finding, plan, ref)
	})
}

func askScanError(report analyzer.ScanReport) error {
	if len(report.Skipped) == 0 || len(report.Findings) > 0 {
		return nil
	}
	return fmt.Errorf("%s", report.Skipped[0].Reason)
}

func askWantsScopeInvestigation(request string) bool {
	if askHasExplicitWorkloadReference(request) {
		return false
	}
	if askWantsSummary(request) || askWantsResourceInventory(request) {
		return true
	}
	request = strings.ToLower(strings.TrimSpace(request))
	for _, phrase := range []string{
		"what are the namespaces", "what namespaces", "list namespaces", "show namespaces", "namespace names", "how many namespaces",
		"what is configured", "what's configured", "show configuration", "configuration in this namespace",
		"how is this namespace set up", "how is the cluster set up", "cluster overview", "namespace overview",
		"what resources are running", "what is running in", "what's running in", "show me the workloads",
		"what workloads are failing", "which workloads are failing", "what workloads are unhealthy", "which workloads are unhealthy",
		"what is failing in my cluster", "what's failing in my cluster", "what needs attention in my cluster", "cluster-wide",
		"are any workloads healthy", "which workloads are healthy", "what is healthy", "what's healthy",
	} {
		if strings.Contains(request, phrase) {
			return true
		}
	}
	return false
}

func askWantsWebResearch(request string) bool {
	text := strings.ToLower(strings.TrimSpace(request))
	for _, phrase := range []string{"search the web", "search online", "search official", "search documentation", "search docs", "look up", "find official docs", "find documentation", "web search", "official kubernetes docs", "official kubernetes documentation", "official documentation", "kubernetes documentation", "upstream docs", "release notes", "best practice", "best practices", "how do i", "how can i", "how to configure", "how should i configure"} {
		if strings.Contains(text, phrase) {
			return true
		}
	}
	return false
}

func askIsStandaloneWebResearch(request string) bool {
	if !askWantsWebResearch(request) || askWantsFix(request) || askHasExplicitWorkloadReference(request) {
		return false
	}
	text := strings.ToLower(strings.TrimSpace(request))
	for _, phrase := range []string{"search", "documentation", "official docs", "source links", "sources for", "find documentation"} {
		if strings.Contains(text, phrase) {
			return true
		}
	}
	return false
}

func askHasExplicitWorkloadReference(request string) bool {
	kinds := map[string]bool{"deployment": true, "deploy": true, "statefulset": true, "sts": true, "daemonset": true, "ds": true, "replicaset": true, "rs": true, "pod": true, "job": true, "cronjob": true, "service": true, "svc": true, "ingress": true, "pvc": true, "persistentvolumeclaim": true}
	for _, token := range strings.FieldsFunc(strings.ToLower(request), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '/' || r == '.')
	}) {
		parts := strings.SplitN(token, "/", 2)
		if len(parts) == 2 && kinds[parts[0]] && parts[1] != "" {
			return true
		}
	}
	return false
}

func askNamespaceMention(ctx context.Context, reader kube.Reader, request string) (string, bool) {
	items, err := reader.GetResourceItems(ctx, "", true, "namespaces")
	if err != nil {
		return "", false
	}
	words := strings.FieldsFunc(strings.ToLower(request), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-')
	})
	mentioned := map[string]bool{}
	for _, item := range items {
		meta, _ := item["metadata"].(map[string]any)
		name := strings.ToLower(strings.TrimSpace(fmt.Sprint(meta["name"])))
		if name == "" || name == "<nil>" {
			continue
		}
		for _, word := range words {
			if word == name {
				mentioned[name] = true
			}
		}
	}
	if len(mentioned) != 1 {
		return "", false
	}
	for name := range mentioned {
		return name, true
	}
	return "", false
}

func askWantsResourceInventory(request string) bool {
	text := strings.ToLower(strings.TrimSpace(request))
	resourceTerms := []string{"namespace", "pod", "deployment", "replicaset", "statefulset", "daemonset", "job", "cronjob", "service", "ingress", "gateway", "route", "node", "pvc", "volume", "storageclass", "configmap", "secret", "networkpolicy", "hpa", "autoscaler", "pdb", "policy", "webhook", "operator"}
	mentionsResource := false
	for _, term := range resourceTerms {
		if strings.Contains(text, term) {
			mentionsResource = true
			break
		}
	}
	if !mentionsResource {
		return false
	}
	for _, prefix := range []string{"list ", "show ", "get ", "what are ", "what is ", "what pods ", "what deployments ", "what services ", "which are ", "which pods ", "which deployments ", "which services ", "how many "} {
		if strings.HasPrefix(text, prefix) {
			return true
		}
	}
	return false
}

func askShouldBroaden(report analyzer.ScanReport, opts options, request string) bool {
	if opts.quick || strings.TrimSpace(opts.filters) != "" {
		return false
	}
	if sameStringValues(analyzer.AskFiltersForRequest(request, false), analyzer.AllDiagnosticFilters()) {
		return false
	}
	return len(report.Findings) == 0 || len(report.Skipped) > 0
}

func broadenAskScan(initial analyzer.ScanReport, opts options, request string, scan func([]string) analyzer.ScanReport) (analyzer.ScanReport, bool) {
	if scan == nil || !askShouldBroaden(initial, opts, request) {
		return initial, false
	}
	return scan(analyzer.AllDiagnosticFilters()), true
}

func sameStringValues(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

func askCoverageSummary(report analyzer.ScanReport, broadened bool) []string {
	coverage := []string{}
	if broadened {
		coverage = append(coverage, "expanded to the analyzer catalog after targeted evidence was inconclusive")
	}
	if len(report.Skipped) > 0 {
		coverage = append(coverage, fmt.Sprintf("%d analyzer checks were unavailable; results may be incomplete", len(report.Skipped)))
	}
	return coverage
}

type askScopeFallback func() int

func runAskWithFindings(ctx context.Context, stdout, stderr io.Writer, opts options, request string, findings []analyzer.Finding, resolver targetResolver, preview askPreviewer, scopeFallback ...askScopeFallback) int {
	if err := validateAskOptions(opts); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	request = strings.TrimSpace(request)
	if request == "" {
		fmt.Fprintln(stderr, "error: ask requires a natural-language request")
		return 2
	}
	if opts.askPodName != "" {
		podFindings := make([]analyzer.Finding, 0, len(findings))
		for _, finding := range findings {
			if strings.EqualFold(finding.Namespace, opts.namespace) && strings.EqualFold(finding.PodName, opts.askPodName) {
				podFindings = append(podFindings, finding)
			}
		}
		findings = podFindings
		if len(findings) == 0 {
			return writeAskNoFinding(stdout, opts, askReport{Status: "no-match", Request: request, PreviewOnly: true, NoChangesMade: true, Next: "No active Fixora finding is attached to that pod. Run `kubectl fixora why pod/" + opts.askPodName + " -n " + opts.namespace + " --proof` to inspect its current state."})
		}
	}
	if len(findings) == 0 {
		return writeAskNoFinding(stdout, opts, askReport{Status: "no-findings", Request: request, PreviewOnly: true, NoChangesMade: true, Next: "Use `kubectl fixora scan` to inspect the selected scope."})
	}
	if resolver == nil {
		fmt.Fprintln(stderr, "error: natural-language target resolver is unavailable")
		return 1
	}
	if preview == nil {
		fmt.Fprintln(stderr, "error: guarded fix preview is unavailable")
		return 1
	}
	candidateFindings := make([]analyzer.Finding, 0, len(findings))
	seenCandidateIDs := make(map[string]bool, len(findings))
	duplicateCandidateID := false
	for _, finding := range findings {
		id := strings.TrimSpace(finding.ID)
		if id != "" && seenCandidateIDs[id] {
			duplicateCandidateID = true
			continue
		}
		if id == "" || strings.TrimSpace(finding.Namespace) == "" || strings.TrimSpace(finding.ResourceKind) == "" || strings.TrimSpace(finding.ResourceName) == "" || strings.TrimSpace(finding.Status) == "" {
			continue
		}
		seenCandidateIDs[id] = true
		candidateFindings = append(candidateFindings, finding)
	}
	if duplicateCandidateID {
		fmt.Fprintln(stderr, "error: analyzer results contain duplicate finding IDs; no AI request was made")
		return 1
	}
	if len(candidateFindings) < len(findings) {
		fmt.Fprintf(stderr, "warning: skipped %d analyzer result(s) with incomplete resource identity; they were not sent to AI\n", len(findings)-len(candidateFindings))
	}
	if len(candidateFindings) == 0 {
		if len(scopeFallback) > 0 && scopeFallback[0] != nil {
			return scopeFallback[0]()
		}
		return writeAskNoFinding(stdout, opts, askReport{Status: "no-match", Request: request, PreviewOnly: true, NoChangesMade: true, Next: "Name a workload or ask for a scoped summary."})
	}
	if namespace, explicit := askRequestedNamespace(request, findings); explicit {
		candidateFindings = filterAskFindingsByNamespace(candidateFindings, namespace)
	}
	candidateFindings = collapseAskResourceFindings(candidateFindings)
	if len(candidateFindings) == 0 {
		if len(scopeFallback) > 0 && scopeFallback[0] != nil {
			return scopeFallback[0]()
		}
		return writeAskNoFinding(stdout, opts, askReport{Status: "no-match", Request: request, PreviewOnly: true, NoChangesMade: true, Next: "No active finding matched the named namespace."})
	}
	ordered := rankAskFindings(candidateFindings, request, aiIntentCandidateLimit)
	candidates := make([]ai.IntentCandidate, 0, len(ordered))
	findingByID := make(map[string]analyzer.Finding, len(ordered))
	for _, finding := range ordered {
		candidate := ai.IntentCandidate{
			ID:           finding.ID,
			Namespace:    finding.Namespace,
			ResourceKind: finding.ResourceKind,
			ResourceName: finding.ResourceName,
			Status:       finding.Status,
			Summary:      truncateIntentSummary(finding.Summary, 240),
		}
		candidates = append(candidates, candidate)
		findingByID[candidate.ID] = finding
	}
	intent, err := resolver.ResolveTarget(ctx, request, candidates)
	if err != nil {
		message := ai.FailureSummary(err)
		if strings.Contains(err.Error(), "target resolution") || strings.Contains(err.Error(), "candidate list contains") {
			message = err.Error()
		}
		fmt.Fprintf(stderr, "error: AI target resolution failed: %s\n", message)
		return 1
	}
	if intent.Interpretation == "" || intent.CandidateIDs == nil {
		fmt.Fprintln(stderr, "error: AI target response was incomplete; no preview started")
		return 1
	}
	selectedIDs := make([]string, 0, len(intent.CandidateIDs))
	seen := make(map[string]struct{}, len(intent.CandidateIDs))
	for _, id := range intent.CandidateIDs {
		if _, ok := findingByID[id]; !ok {
			fmt.Fprintln(stderr, "error: AI selected a finding outside the live candidate set; no preview started")
			return 1
		}
		if _, ok := seen[id]; ok {
			fmt.Fprintln(stderr, "error: AI selected a finding more than once; no preview started")
			return 1
		}
		seen[id] = struct{}{}
		selectedIDs = append(selectedIDs, id)
	}
	if len(selectedIDs) == 0 {
		if len(scopeFallback) > 0 && scopeFallback[0] != nil {
			return scopeFallback[0]()
		}
		return writeAskNoFinding(stdout, opts, askReport{Status: "no-match", Request: request, Interpretation: intent.Interpretation, Intent: intent, PreviewOnly: true, NoChangesMade: true, Next: "Name a workload or narrow the scope, then try `kubectl fixora ask` again."})
	}
	matches := make([]ai.IntentCandidate, 0, len(selectedIDs))
	for _, candidate := range candidates {
		if _, ok := seen[candidate.ID]; ok {
			matches = append(matches, candidate)
		}
	}
	selected, code := chooseAskTarget(ctx, stdout, stderr, opts, request, intent, matches, findingByID)
	if code != 0 {
		return code
	}
	if selected == nil {
		return 0
	}
	if opts.output == "text" && !opts.askConversation {
		fmt.Fprintf(stdout, "Fixora understood: %s\nTarget: %s/%s (%s)\n", intent.Interpretation, selected.ResourceKind, selected.ResourceName, selected.Namespace)
	}
	continueToPreview := opts.askContinue || opts.askConversation
	if !continueToPreview && opts.output == "text" && opts.interactive {
		continueToPreview = promptAskPreview(opts, stdout)
		if !continueToPreview {
			fmt.Fprintln(stdout, "No preview started; no changes made.")
			return 0
		}
	}
	if !continueToPreview {
		report := askReport{Status: "interpreted", Request: request, Interpretation: intent.Interpretation, Intent: intent, Target: selected, PreviewOnly: true, NoChangesMade: true, Next: "Add --continue to render the guarded fix preview."}
		return writeAskNoFinding(stdout, opts, report)
	}
	if opts.output != "text" && !opts.askConversation {
		fmt.Fprintf(stderr, "Fixora understood: %s; target %s/%s in namespace %s. Rendering guarded preview only.\n", intent.Interpretation, selected.ResourceKind, selected.ResourceName, selected.Namespace)
	}
	selectedFinding := findingByID[selected.ID]
	if askWantsFix(request) && selectedFinding.Status == "Observed" {
		fmt.Fprintln(stdout, "No active finding supports a repair preview for that resource; no changes made.")
		return 0
	}
	ref := selected.ResourceKind + "/" + selected.ResourceName
	previewOpts := opts
	previewOpts.askRelatedFindings = askRelatedFindings(findings, selectedFinding, request, opts.allNS)
	if selected.Namespace == "cluster" {
		previewOpts.namespace = ""
	} else {
		previewOpts.namespace = selected.Namespace
	}
	previewOpts.preview = true
	previewOpts.useAI = true
	previewOpts.noAI = false
	previewOpts.apply = false
	previewOpts.yes = false
	previewOpts.autoFix = false
	previewOpts.sourcePatch = false
	previewOpts.editPatch = false
	previewOpts.commit = false
	previewOpts.shadowVerify = false
	previewOpts.keepShadow = false
	previewOpts.delivery = "patch"
	delete(previewOpts.visited, "delivery")
	return preview(ctx, previewOpts, selectedFinding, ref)
}

// collapseAskResourceFindings gives target resolution one candidate per live
// Kubernetes object. Other findings for the selected object remain available
// as related evidence in the incident turn.
func collapseAskResourceFindings(findings []analyzer.Finding) []analyzer.Finding {
	positions := make(map[string]int, len(findings))
	result := make([]analyzer.Finding, 0, len(findings))
	for _, finding := range findings {
		key := strings.ToLower(strings.TrimSpace(finding.Namespace) + "/" + strings.TrimSpace(finding.ResourceKind) + "/" + strings.TrimSpace(finding.ResourceName))
		if index, exists := positions[key]; exists {
			if askPrimaryFindingScore(finding) > askPrimaryFindingScore(result[index]) {
				result[index] = finding
			}
			continue
		}
		positions[key] = len(result)
		result = append(result, finding)
	}
	return result
}

func askPrimaryFindingScore(finding analyzer.Finding) int {
	status := strings.ToLower(strings.TrimSpace(finding.Status))
	score := 0
	switch {
	case strings.Contains(status, "probe"):
		score = 100
	case strings.Contains(status, "crashloop"), strings.Contains(status, "imagepull"), strings.Contains(status, "failedscheduling"), strings.Contains(status, "oom"), strings.Contains(status, "backoff"):
		score = 90
	case strings.Contains(status, "replicasmismatch"), strings.Contains(status, "minimumreplicasunavailable"):
		score = 20
	case strings.Contains(status, "condition=") || strings.Contains(status, "conditions="):
		score = 10
	}
	switch strings.ToLower(strings.TrimSpace(finding.Severity)) {
	case "critical":
		score += 8
	case "high":
		score += 6
	case "medium":
		score += 4
	case "low":
		score += 2
	}
	return score
}

func chooseAskTarget(ctx context.Context, stdout, stderr io.Writer, opts options, request string, intent ai.TargetIntent, matches []ai.IntentCandidate, findings map[string]analyzer.Finding) (*ai.IntentCandidate, int) {
	if len(matches) == 0 {
		fmt.Fprintln(stderr, "error: AI target resolution returned no valid candidates")
		return nil, 1
	}
	if opts.askSelect != "" {
		choice, err := strconv.Atoi(opts.askSelect)
		if err != nil || choice < 1 || choice > len(matches) {
			fmt.Fprintf(stderr, "error: --select must be a number from 1 to %d for the AI-matched candidates\n", len(matches))
			return nil, 2
		}
		return &matches[choice-1], 0
	}
	if len(matches) == 1 {
		return &matches[0], 0
	}
	if askWantsSummary(request) && !askWantsFix(request) {
		return &matches[0], 0
	}
	report := askReport{Status: "ambiguous", Request: request, Interpretation: intent.Interpretation, Intent: intent, Candidates: matches, PreviewOnly: true, NoChangesMade: true, Next: "Use an interactive terminal to choose a target, or rerun with --select <number>."}
	if opts.output != "text" {
		return nil, output.Write(stdout, opts.output, report)
	}
	fmt.Fprintf(stdout, "Fixora found %d possible targets:\n", len(matches))
	for i, candidate := range matches {
		fmt.Fprintf(stdout, "  %d. %s/%s (%s) — %s\n", i+1, candidate.ResourceKind, candidate.ResourceName, candidate.Namespace, candidate.Status)
	}
	if !opts.interactive {
		fmt.Fprintln(stdout, "No preview started; choose with --select <number> and add --continue.")
		return nil, 2
	}
	fmt.Fprint(stdout, "Select target (1-N): ")
	line, err := bufio.NewReader(inputFor(opts)).ReadString('\n')
	if err != nil && strings.TrimSpace(line) == "" {
		fmt.Fprintf(stderr, "error: could not read target selection: %v\n", err)
		return nil, 2
	}
	choice, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil || choice < 1 || choice > len(matches) {
		fmt.Fprintln(stderr, "error: invalid target selection")
		return nil, 2
	}
	return &matches[choice-1], 0
}

func promptAskPreview(opts options, stdout io.Writer) bool {
	fmt.Fprint(stdout, "Continue to guarded fix preview? [y/N]: ")
	line, err := bufio.NewReader(inputFor(opts)).ReadString('\n')
	if err != nil && strings.TrimSpace(line) == "" {
		return false
	}
	answer := strings.ToLower(strings.TrimSpace(line))
	return answer == "y" || answer == "yes"
}

func writeAskNoFinding(stdout io.Writer, opts options, report askReport) int {
	report.Coverage = append([]string(nil), opts.askCoverage...)
	if opts.output != "text" {
		return output.Write(stdout, opts.output, report)
	}
	switch report.Status {
	case "no-findings":
		fmt.Fprintln(stdout, "No active findings in the selected scope; no changes made.")
	case "no-match":
		fmt.Fprintf(stdout, "No active finding matched that request: %s\nNo changes made.\n", report.Interpretation)
		fmt.Fprintln(stdout, report.Next)
	case "interpreted":
		fmt.Fprintf(stdout, "Fixora understood: %s\nTarget: %s/%s (%s)\nNo preview started; no changes made.\n%s\n", report.Interpretation, report.Target.ResourceKind, report.Target.ResourceName, report.Target.Namespace, report.Next)
	}
	if opts.proof {
		writeAskCoverageDetails(stdout, report.Coverage)
	} else if len(report.Coverage) > 0 && !askWantsNamespaceInventory(report.Request) {
		fmt.Fprintln(stdout, "Note: Some checks were unavailable; results may be incomplete.")
	}
	return 0
}

func writeAskCoverageDetails(stdout io.Writer, coverage []string) {
	if len(coverage) > 0 {
		fmt.Fprintf(stdout, "Coverage details: %s.\n", strings.Join(coverage, "; "))
	}
}

func validateAskOptions(opts options) error {
	if opts.noAI {
		return fmt.Errorf("ask requires AI; remove --no-ai")
	}
	if opts.apply || opts.yes || opts.autoFix || opts.sourcePatch || opts.editPatch || opts.commit || opts.shadowVerify || opts.keepShadow {
		return fmt.Errorf("ask is preview-only; remove --apply, --yes, --auto-fix, --source-patch, --edit-patch, --commit, --shadow, and --keep-shadow")
	}
	if opts.visited["delivery"] && !strings.EqualFold(strings.TrimSpace(opts.delivery), "patch") {
		return fmt.Errorf("ask is preview-only; use `fix` for cluster or PR delivery")
	}
	return nil
}

func truncateIntentSummary(summary string, maxBytes int) string {
	summary = strings.TrimSpace(summary)
	if len(summary) <= maxBytes {
		return summary
	}
	var builder strings.Builder
	for _, r := range summary {
		if builder.Len()+utf8.RuneLen(r) > maxBytes {
			break
		}
		builder.WriteRune(r)
	}
	return builder.String()
}

const aiIntentCandidateLimit = 50

var _ targetResolver = ai.Client{}

type incidentResponder interface {
	RespondToIncident(context.Context, ai.IncidentTurnInput) (ai.IncidentTurnResponse, error)
}

type askEvidenceExpander func(context.Context, analyzer.Finding, []string) ([]analyzer.Finding, []string)

// runAskSessionCommand is the command entry point for resumable Ask sessions.
func runAskSessionCommand(ctx context.Context, stdout, stderr io.Writer, opts options, a analyzer.Analyzer, reader kube.Reader, k kube.Kubectl, request string) int {
	if err := validateAskOptions(opts); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	request = strings.TrimSpace(request)
	if request == "" {
		fmt.Fprintln(stderr, "error: ask requires a natural-language request")
		return 2
	}
	requestedTextNamespace, hasTextNamespace := "", false
	if namespace, explicit, message, err := askValidateTextNamespace(ctx, reader, request); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	} else if explicit && message != "" {
		fmt.Fprintf(stderr, "error: %s\n", message)
		return 2
	} else if explicit && !opts.visited["namespace"] && !opts.visited["n"] {
		opts.namespace, opts.allNS = namespace, false
		requestedTextNamespace, hasTextNamespace = namespace, true
	}
	if !hasTextNamespace && !opts.visited["namespace"] && !opts.visited["n"] {
		if namespace, ok := askNamespaceMention(ctx, reader, request); ok {
			requestedTextNamespace, hasTextNamespace = namespace, true
			opts.namespace, opts.allNS = namespace, false
		}
	}
	podNamespace, podName, podFound, podErr := askResolveNamedPod(ctx, reader, request, opts.namespace)
	if podErr != nil {
		fmt.Fprintf(stderr, "error: %v\n", podErr)
		return 2
	}
	if podFound {
		if opts.namespace != "" && !strings.EqualFold(opts.namespace, podNamespace) {
			fmt.Fprintf(stderr, "error: pod %s is in namespace %s, outside the selected namespace %s\n", podName, podNamespace, opts.namespace)
			return 2
		}
		opts.namespace, opts.allNS, opts.askPodName = podNamespace, false, podName
	}
	if askWantsNamespaceInventory(request) {
		opts.namespace = ""
		opts.allNS = true
	}
	inventoryFilters := splitCSV(opts.filters)
	if len(inventoryFilters) == 0 {
		inventoryFilters = analyzer.AskFiltersForRequest(request, opts.quick)
	}
	clusterID, err := k.ClusterID(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "error: cannot identify the current Kubernetes cluster for Ask sessions: %v\n", err)
		return 1
	}
	path, err := asksession.DefaultPath(clusterID)
	if err != nil {
		fmt.Fprintf(stderr, "error: cannot create Ask session storage path: %v\n", err)
		return 1
	}
	store := asksession.Store{Path: path}
	var resumedSession *asksession.Session
	if opts.askSession != "" {
		session, loadErr := store.Load(opts.askSession, clusterID)
		if loadErr != nil {
			fmt.Fprintf(stderr, "error: %v\n", loadErr)
			return 1
		}
		resumedCopy := session
		resumedSession = &resumedCopy
		if session.Scope != nil {
			if hasTextNamespace && !askHasExplicitWorkloadReference(request) && !podFound && !askIsStandaloneWebResearch(request) && (session.Scope.AllNamespaces || !strings.EqualFold(requestedTextNamespace, session.Namespace)) {
				fmt.Fprintf(stderr, "Starting a new namespace-scoped investigation for %s; scope session %s is unchanged.\n", requestedTextNamespace, session.ID)
				opts.askSession = ""
				resumedSession = nil
				opts.namespace, opts.allNS = requestedTextNamespace, false
				if len(splitCSV(opts.filters)) == 0 {
					inventoryFilters = analyzer.AskFiltersForRequest(request, opts.quick)
				}
				a = analyzer.New(reader, askAnalyzerOptions(opts, opts.namespace, inventoryFilters))
			} else if (askHasExplicitWorkloadReference(request) || podFound) && !askIsStandaloneWebResearch(request) {
				// Scope sessions can naturally pivot to a named workload. Start a
				// fresh incident session, keeping the saved scope conversation intact.
				fmt.Fprintf(stderr, "Starting a focused workload investigation; scope session %s is unchanged.\n", session.ID)
				opts.askSession = ""
				resumedSession = nil
				if podFound {
					// The exact live pod match already supplied a validated namespace.
				} else if namespace, ok := askNamespaceMention(ctx, reader, request); ok {
					opts.namespace = namespace
					opts.allNS = false
				} else if opts.visited["namespace"] || opts.visited["n"] || hasTextNamespace {
					// Keep the explicitly selected namespace.
				} else if session.Scope.AllNamespaces {
					opts.namespace = ""
					opts.allNS = true
				} else {
					opts.namespace = askReadNamespace(session.Namespace)
					opts.allNS = false
				}
				if len(splitCSV(opts.filters)) == 0 {
					inventoryFilters = analyzer.AskFiltersForRequest(request, opts.quick)
				}
				a = analyzer.New(reader, askAnalyzerOptions(opts, opts.namespace, inventoryFilters))
			} else {
				if err := askScopeSessionError(opts, session); err != nil {
					fmt.Fprintf(stderr, "error: %v\n", err)
					return 2
				}
				opts.namespace = askReadNamespace(session.Namespace)
				opts.allNS = session.Scope.AllNamespaces
				if askWantsNamespaceInventory(request) {
					opts.namespace = ""
					opts.allNS = true
				}
				if !opts.visited["selector"] && !opts.visited["l"] {
					opts.labelSelector = session.Scope.LabelSelector
				}
				filters := splitCSV(opts.filters)
				if len(filters) == 0 {
					filters = mergeAskFilters(session.AnalyzerFilters, analyzer.AskFiltersForRequest(request, opts.quick))
				}
				inventoryFilters = filters
				a = analyzer.New(reader, askAnalyzerOptions(opts, opts.namespace, filters))
			}
		} else if (askHasExplicitWorkloadReference(request) || podFound) && !askIsStandaloneWebResearch(request) {
			if podFound {
				fmt.Fprintf(stderr, "Starting a focused investigation of Pod/%s in namespace %s; incident session %s is unchanged.\n", podName, podNamespace, session.ID)
			} else {
				fmt.Fprintf(stderr, "Starting a focused workload investigation; incident session %s is unchanged.\n", session.ID)
			}
			opts.askSession = ""
			resumedSession = nil
			if podFound {
				opts.namespace, opts.allNS = podNamespace, false
			} else if !hasTextNamespace && !opts.visited["namespace"] && !opts.visited["n"] && session.Namespace != "cluster" {
				opts.namespace, opts.allNS = session.Namespace, false
			} else if opts.namespace == "" {
				opts.allNS = true
			}
			if len(splitCSV(opts.filters)) == 0 {
				inventoryFilters = analyzer.AskFiltersForRequest(request, opts.quick)
			}
			a = analyzer.New(reader, askAnalyzerOptions(opts, opts.namespace, inventoryFilters))
		} else if askWantsScopeInvestigation(request) || askIsStandaloneWebResearch(request) {
			// A broad follow-up changes the conversation's target from one
			// workload to a scope query or web research. Start a new session and
			// leave the original incident session intact for later resumption.
			if askIsStandaloneWebResearch(request) {
				fmt.Fprintf(stderr, "Starting web research; incident session %s is unchanged.\n", session.ID)
				opts.namespace = ""
				opts.allNS = true
			} else {
				fmt.Fprintf(stderr, "Starting a new scope investigation; incident session %s is unchanged.\n", session.ID)
			}
			opts.askSession = ""
			resumedSession = nil
			if askWantsNamespaceInventory(request) {
				opts.namespace = ""
				opts.allNS = true
			}
			if len(splitCSV(opts.filters)) == 0 {
				inventoryFilters = analyzer.AskFiltersForRequest(request, opts.quick)
			}
			a = analyzer.New(reader, askAnalyzerOptions(opts, opts.namespace, inventoryFilters))
		} else {
			if err := askSessionNamespaceError(opts, session.Namespace); err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return 2
			}
			opts.namespace = askReadNamespace(session.Namespace)
			ref := session.ResourceKind + "/" + session.ResourceName
			resource, getErr := reader.GetResource(ctx, opts.namespace, ref)
			if getErr != nil || resource == nil {
				fmt.Fprintf(stderr, "error: saved target %s/%s could not be revalidated; start a new Ask session\n", session.Namespace, ref)
				return 1
			}
			if currentUID := resourceUID(resource); session.ResourceUID != "" && currentUID != session.ResourceUID {
				fmt.Fprintf(stderr, "Starting a fresh investigation: %s/%s in %s was replaced since the saved session; prior conversation remains unchanged.\n", session.ResourceKind, session.ResourceName, session.Namespace)
				opts.askSession = ""
				resumedSession = nil
				filters := splitCSV(opts.filters)
				if len(filters) == 0 {
					filters = analyzer.AskFiltersForRequest(request, opts.quick)
				}
				inventoryFilters = filters
				a = analyzer.New(reader, askAnalyzerOptions(opts, opts.namespace, filters))
			} else {
				opts.askTargetUID = resourceUID(resource)
				filters := splitCSV(opts.filters)
				if len(filters) == 0 {
					filters = mergeAskFilters(mergeAskFilters(session.AnalyzerFilters, analyzer.AskFiltersForRequest(request, opts.quick)), analyzer.SmartFiltersFor(ref, request+" "+session.Status))
					inventoryFilters = filters
				}
				a = analyzer.New(reader, askAnalyzerOptions(opts, opts.namespace, filters))
			}
		}
	}

	if resource, ok, allNamespaces := askResourceListRequest(request); ok {
		if opts.askSession != "" {
			fmt.Fprintf(stderr, "Starting a direct resource listing; saved Ask session %s is unchanged.\n", opts.askSession)
		}
		return runAskResourceInventory(ctx, stdout, stderr, opts, clusterID, store, reader, request, resource, allNamespaces)
	}

	client, aiErr := ai.NewFromEnv()
	var resolver targetResolver
	var responder incidentResponder
	if aiErr == nil && client.Provider != "noop" {
		resolver = client
		responder = client
		if opts.askSession == "" {
			if askIsStandaloneWebResearch(request) {
				fmt.Fprintf(stderr, "AI provider %s (%s) will search the web; cluster evidence is not sent.\n", client.Provider, client.Model)
			} else {
				fmt.Fprintf(stderr, "AI provider %s (%s) will receive redacted evidence.\n", client.Provider, client.Model)
			}
		}
	} else if opts.askSession == "" && !askWantsScopeInvestigation(request) {
		if aiErr != nil {
			fmt.Fprintf(stderr, "error: natural-language ask requires a configured AI provider: %s\n", aiErr.Error())
		} else {
			fmt.Fprintln(stderr, "error: natural-language ask requires a configured AI provider; the noop provider cannot resolve targets")
		}
		return 1
	} else if aiErr != nil || client.Provider == "noop" {
		reason := "the noop provider cannot answer natural-language questions"
		if aiErr != nil {
			reason = ai.FailureSummary(aiErr)
		}
		fmt.Fprintf(stderr, "warning: AI unavailable (%s); using deterministic evidence for this Ask turn.\n", reason)
	}
	var webSearcher askWebSearcher
	if candidate, ok := responder.(askWebSearcher); ok {
		webSearcher = candidate
	}
	runtime := makeAskAgentRuntime(reader, webSearcher)
	if askIsStandaloneWebResearch(request) {
		webScope := scopeDescriptor(opts)
		if resumedSession == nil {
			webScope = askScopeDescriptor{AllNamespaces: true}
		}
		return runAskWebResearchTurn(ctx, stdout, stderr, opts, clusterID, store, request, resumedSession, webScope, runtime)
	}

	report := a.ScanReport(ctx)
	report, broadened := broadenAskScan(report, opts, request, func(filters []string) analyzer.ScanReport {
		return analyzer.New(reader, askAnalyzerOptions(opts, opts.namespace, filters)).ScanReport(ctx)
	})
	if broadened {
		inventoryFilters = analyzer.AllDiagnosticFilters()
	}
	inventory, inventorySkipped := askInventoryFindings(ctx, reader, opts, inventoryFilters)
	report.Findings = mergeAskInventoryFindings(report.Findings, inventory)
	report.Skipped = append(report.Skipped, inventorySkipped...)
	if askWantsNamespaceInventory(request) {
		namespaceInventory, namespaceErr := askNamespaceInventoryFinding(ctx, reader, opts.labelSelector)
		if namespaceErr != nil {
			report.Skipped = append(report.Skipped, analyzer.SkippedCheck{Name: "namespaces", Reason: namespaceErr.Error()})
		} else if namespaceInventory != nil {
			report.Findings = mergeAskInventoryFindings(report.Findings, []analyzer.Finding{*namespaceInventory})
		}
	}
	if opts.askSession == "" && opts.allNS && !opts.visited["namespace"] && !opts.visited["n"] && !opts.visited["all-namespaces"] && !opts.visited["A"] {
		if namespace, explicit := askRequestedNamespace(request, report.Findings); explicit {
			opts.namespace = namespace
			opts.allNS = false
			report.Findings = filterAskFindingsByNamespace(report.Findings, namespace)
		}
	}
	opts.askCoverage = askCoverageSummary(report, broadened)
	if err := askScanError(report); err != nil && !askWantsScopeInvestigation(request) && !askWantsWebResearch(request) {
		fmt.Fprintf(stderr, "error: could not refresh Ask incident evidence because the scan was incomplete: %s\n", err)
		return 1
	}
	opts.askScopeFilters = append([]string(nil), inventoryFilters...)
	return runAskSessionWithFindings(ctx, stdout, stderr, opts, clusterID, store, request, report.Findings, resolver, responder, func(ctx context.Context, previewOpts options, selected analyzer.Finding, ref string) int {
		analysisCtx, cancel := fixAnalysisContext(ctx, previewOpts.timeout)
		defer cancel()
		finding, plan, prepared, err := prepareFixPlan(analysisCtx, reader, k, previewOpts, ref, stderr)
		if err != nil {
			fmt.Fprintf(stderr, "error preparing guarded preview: %v\n", err)
			return 1
		}
		return runPreparedFix(ctx, stdout, stderr, prepared, reader, k, finding, plan, ref)
	}, runtime)
}

func runAskSessionWithFindings(ctx context.Context, stdout, stderr io.Writer, opts options, clusterID string, store asksession.Store, request string, findings []analyzer.Finding, resolver targetResolver, responder incidentResponder, preview askPreviewer, runtimes ...askAgentRuntime) int {
	if err := validateAskOptions(opts); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	request = strings.TrimSpace(request)
	if request == "" {
		fmt.Fprintln(stderr, "error: ask requires a natural-language request")
		return 2
	}
	var runtime askAgentRuntime
	if len(runtimes) > 0 {
		runtime = runtimes[0]
	}
	if opts.askSession == "" {
		if askWantsScopeInvestigation(request) {
			return runAskScopeTurn(ctx, stdout, stderr, opts, clusterID, store, request, nil, findings, scopeResponderFor(responder), responder != nil, runtime)
		}
		if len(findings) == 0 {
			if askWantsWebResearch(request) {
				return runAskScopeTurn(ctx, stdout, stderr, opts, clusterID, store, request, nil, findings, scopeResponderFor(responder), responder != nil, runtime)
			}
			return writeAskNoFinding(stdout, opts, askReport{Status: "no-findings", Request: request, PreviewOnly: true, NoChangesMade: true, Next: "Use `kubectl fixora scan` to inspect the selected scope."})
		}
		conversationOpts := opts
		conversationOpts.askConversation = true
		return runAskWithFindings(ctx, stdout, stderr, conversationOpts, request, findings, resolver, func(turnCtx context.Context, turnOpts options, selected analyzer.Finding, ref string) int {
			return runAskIncidentTurn(turnCtx, stdout, stderr, turnOpts, clusterID, store, request, nil, selected, turnOpts.askRelatedFindings, responder, preview, responder != nil, runtime)
		}, func() int {
			return runAskScopeTurn(ctx, stdout, stderr, opts, clusterID, store, request, nil, findings, scopeResponderFor(responder), responder != nil, runtime)
		})
	}

	session, err := store.Load(opts.askSession, clusterID)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if session.Scope != nil {
		return runAskScopeTurn(ctx, stdout, stderr, opts, clusterID, store, request, &session, findings, scopeResponderFor(responder), responder != nil, runtime)
	}
	var selected *analyzer.Finding
	for i := range findings {
		finding := &findings[i]
		if finding.Namespace == session.Namespace && strings.EqualFold(finding.ResourceKind, session.ResourceKind) && finding.ResourceName == session.ResourceName {
			selected = finding
			break
		}
	}
	if selected == nil {
		if len(session.OwnerChain) > 0 {
			fmt.Fprintln(stderr, "error: cannot verify the saved target owner chain from refreshed findings; refusing to classify this session as recovered")
			return 1
		}
		return runAskSessionRecovered(ctx, stdout, stderr, opts, store, session, request, false)
	}
	if opts.askTargetUID != "" {
		// The saved workload was already revalidated directly from the API.
		// Analyzer findings may carry an owner UID or no UID depending on the
		// evidence path; bind this turn to the canonical live target identity.
		selected.ResourceUID = opts.askTargetUID
	}
	if session.ResourceUID != "" && selected.ResourceUID != session.ResourceUID {
		fmt.Fprintln(stderr, "error: saved target identity changed; start a new Ask session")
		return 1
	}
	if opts.askTargetUID == "" && len(session.OwnerChain) > 0 && !sameOwnerChain(session.OwnerChain, selected.OwnerChain) {
		fmt.Fprintln(stderr, "error: saved target identity changed because its owner chain changed; start a new Ask session")
		return 1
	}
	if isHealthyAskFinding(selected.Status) {
		return runAskSessionRecovered(ctx, stdout, stderr, opts, store, session, request, true)
	}
	conversationOpts := opts
	conversationOpts.askConversation = true
	return runAskIncidentTurn(ctx, stdout, stderr, conversationOpts, clusterID, store, request, &session, *selected, askRelatedFindings(findings, *selected, request, opts.allNS), responder, preview, responder != nil, runtime)
}

func runAskIncidentTurn(ctx context.Context, stdout, stderr io.Writer, opts options, clusterID string, store asksession.Store, request string, session *asksession.Session, finding analyzer.Finding, related []analyzer.Finding, responder incidentResponder, preview askPreviewer, aiAvailable bool, runtime askAgentRuntime) int {
	evidence, refs := askIncidentEvidence(finding, related...)
	coverage := append([]string(nil), opts.askCoverage...)
	evidence, refs = appendAskCoverageEvidence(evidence, refs, coverage)
	var prior []ai.PriorIncidentTurn
	if session != nil {
		for _, turn := range session.Turns {
			prior = append(prior, ai.PriorIncidentTurn{Request: turn.Request, AnswerSummary: turn.AnswerSummary, FollowUp: turn.FollowUp})
		}
	} else if remembered, err := store.RecentTurns(clusterID, "", 20); err == nil {
		prior = askPriorTurns(remembered)
	}
	agentScope := askScopeDescriptor{Namespace: finding.Namespace, AllNamespaces: opts.allNS}
	agentOpts := opts
	if finding.Namespace == "cluster" {
		agentScope = askScopeDescriptor{AllNamespaces: true}
		agentOpts.namespace = ""
		agentOpts.allNS = true
	} else {
		agentOpts.namespace = finding.Namespace
		agentOpts.allNS = false
	}
	if finding.PodName != "" && askShouldReadLogs(opts, request) {
		// A focused diagnostic request authorizes a bounded, redacted log tail
		// for this pod. No namespace-wide or unrelated pod logs are collected.
		agentOpts.includeLogs = true
	}
	var automaticToolResults []ai.IncidentEvidence
	evidence, refs, automaticToolResults = collectAskAutomaticEvidence(ctx, stderr, agentOpts, request, finding, evidence, refs, runtime)
	var agent askAgentPlanner
	if candidate, ok := responder.(askAgentPlanner); ok {
		agent = candidate
	}
	evidence, refs, toolResults := runAskAgentLoop(ctx, stderr, agentOpts, request, agentScope, finding, prior, evidence, refs, runtime, agent)
	toolResults = append(automaticToolResults, toolResults...)
	input := ai.IncidentTurnInput{
		Request:  request,
		Target:   ai.IntentCandidate{ID: finding.ID, Namespace: finding.Namespace, ResourceKind: finding.ResourceKind, ResourceName: finding.ResourceName, Status: finding.Status, Summary: truncateIntentSummary(finding.Summary, 240)},
		Evidence: evidence, ObservedAt: time.Now().UTC(),
	}
	input.PriorTurns = prior
	var response ai.IncidentTurnResponse
	if responder != nil {
		var err error
		response, err = responder.RespondToIncident(ctx, input)
		if err != nil {
			fmt.Fprintf(stderr, "warning: AI unavailable (%s); using current deterministic finding evidence.\n", ai.FailureSummary(err))
			aiAvailable = false
		}
	}
	if !aiAvailable {
		response = deterministicAskResponse(finding, evidence)
	}
	previewRequested := response.PreviewRequested || opts.askContinue
	if previewRequested {
		// A provider can ask for a preview while its prose still says that a
		// detail is unknown. Let the guarded preview be the source of truth for
		// whether a concrete patch can be produced; avoid contradictory prose.
		response.Answer = "Preparing a guarded preview from the verified workload evidence. No changes will be applied."
		response.FollowUp = ""
	}
	if session == nil {
		session = &asksession.Session{
			ClusterID: clusterID, Namespace: finding.Namespace, ResourceKind: finding.ResourceKind,
			ResourceName: finding.ResourceName, ResourceUID: finding.ResourceUID, OwnerChain: append([]string(nil), finding.OwnerChain...),
			FindingID: finding.ID, Status: finding.Status,
			AnalyzerFilters: analyzer.SmartFiltersFor(finding.ResourceKind+"/"+finding.ResourceName, request+" "+finding.Status),
		}
	} else {
		session.FindingID = finding.ID
		session.Status = finding.Status
		if session.ResourceUID == "" {
			session.ResourceUID = finding.ResourceUID
		}
		if len(session.OwnerChain) == 0 && len(finding.OwnerChain) > 0 {
			session.OwnerChain = append([]string(nil), finding.OwnerChain...)
		}
		session.AnalyzerFilters = mergeAskFilters(session.AnalyzerFilters, analyzer.SmartFiltersFor(finding.ResourceKind+"/"+finding.ResourceName, request+" "+finding.Status))
	}
	session.EvidenceRefs = refs
	session.OpenQuestion = response.FollowUp
	session.Summary = truncateIntentSummary(response.Answer, 256)
	session.Turns = append(session.Turns, asksession.Turn{Request: request, AnswerSummary: response.Answer, FollowUp: response.FollowUp, At: time.Now().UTC()})
	if session.ID == "" {
		created, err := store.Create(*session)
		if err != nil {
			fmt.Fprintf(stderr, "error creating Ask session: %v\n", err)
			return 1
		}
		*session = created
	} else if err := store.Save(*session); err != nil {
		fmt.Fprintf(stderr, "error saving Ask session; prior session contents were preserved: %v\n", err)
		return 1
	}

	target := ai.IntentCandidate{ID: finding.ID, Namespace: finding.Namespace, ResourceKind: finding.ResourceKind, ResourceName: finding.ResourceName, Status: finding.Status}
	if code := writeAskConversation(stdout, opts, request, *session, target, response, refs, aiAvailable, toolResults); code != 0 {
		return code
	}
	if previewRequested {
		if preview == nil {
			fmt.Fprintln(stderr, "error: guarded fix preview is unavailable")
			return 1
		}
		previewOpts := guardedAskPreviewOptions(opts)
		return preview(ctx, previewOpts, finding, finding.ResourceKind+"/"+finding.ResourceName)
	}
	return 0
}

func askPriorTurns(turns []asksession.Turn) []ai.PriorIncidentTurn {
	prior := make([]ai.PriorIncidentTurn, 0, len(turns))
	for _, turn := range turns {
		prior = append(prior, ai.PriorIncidentTurn{Request: turn.Request, AnswerSummary: turn.AnswerSummary, FollowUp: turn.FollowUp})
	}
	return prior
}

func runAskSessionRecovered(ctx context.Context, stdout, stderr io.Writer, opts options, store asksession.Store, session asksession.Session, request string, healthy bool) int {
	answer := "No active finding was returned by the selected analyzers on this turn. This does not prove the workload is healthy; the current checks did not reproduce the original incident."
	if healthy {
		answer = "The selected analyzers now report the workload as healthy. This reflects the checked signals and does not guarantee application-level health."
	}
	session.Status = "Recovered"
	session.OpenQuestion = ""
	session.Summary = answer
	session.Turns = append(session.Turns, asksession.Turn{Request: request, AnswerSummary: answer, At: time.Now().UTC()})
	if err := store.Save(session); err != nil {
		fmt.Fprintf(stderr, "error saving Ask session; prior session contents were preserved: %v\n", err)
		return 1
	}
	report := askReport{Status: "recovered", Request: request, SessionID: session.ID, Answer: answer, Target: &ai.IntentCandidate{Namespace: session.Namespace, ResourceKind: session.ResourceKind, ResourceName: session.ResourceName, Status: session.Status}, PreviewOnly: true, NoChangesMade: true, AIAvailable: false, Next: "Resume this session later or run a broader scan to check other signals."}
	if opts.output != "" && opts.output != "text" {
		return output.Write(stdout, opts.output, report)
	}
	fmt.Fprintf(stdout, "Incident session: %s\n%s/%s (%s)\n%s\nNo changes made.\n", session.ID, session.ResourceKind, session.ResourceName, session.Namespace, answer)
	return 0
}

func deterministicAskResponse(finding analyzer.Finding, evidence []ai.IncidentEvidence) ai.IncidentTurnResponse {
	answer := "AI unavailable. Current analyzer finding: " + analyzer.RedactFindingForAI(finding).Summary
	response := ai.IncidentTurnResponse{Answer: answer, Observed: []ai.IncidentClaim{}, LikelyCause: ai.IncidentClaim{EvidenceIDs: []string{}}, Unknowns: []string{"This deterministic finding summary is not a complete root-cause assessment."}, FollowUp: ""}
	if len(evidence) > 0 {
		response.Observed = []ai.IncidentClaim{{Text: analyzer.RedactFindingForAI(finding).Summary, EvidenceIDs: []string{evidence[0].ID}}}
	}
	return response
}

func askIncidentEvidence(finding analyzer.Finding, related ...analyzer.Finding) ([]ai.IncidentEvidence, []asksession.EvidenceRef) {
	now := time.Now().UTC()
	var evidence []ai.IncidentEvidence
	appendEvidence := func(signal, value, source string) {
		if len(evidence) >= 64 {
			return
		}
		value = strings.TrimSpace(value)
		if value == "" {
			return
		}
		id := fmt.Sprintf("ev-%02d", len(evidence)+1)
		value = truncateIntentSummary(value, 2048)
		evidence = append(evidence, ai.IncidentEvidence{ID: id, Resource: source, Signal: truncateIntentSummary(signal, 128), Value: value, ObservedAt: now})
	}
	findings := append([]analyzer.Finding{finding}, related...)
	seen := map[string]bool{}
	for _, item := range findings {
		if seen[item.ID] {
			continue
		}
		seen[item.ID] = true
		safe := analyzer.RedactFindingForAI(item)
		resource := safe.ResourceKind + "/" + safe.ResourceName
		for _, item := range safe.Evidence {
			appendEvidence(item.Label, item.Value, resource)
		}
		for _, item := range safe.Logs {
			appendEvidence(item.Source, item.Text, firstAskValue(safe.PodName, resource))
		}
	}
	if len(evidence) == 0 {
		safe := analyzer.RedactFindingForAI(finding)
		appendEvidence("findingSummary", safe.Summary, safe.ResourceKind+"/"+safe.ResourceName)
	}
	refs := make([]asksession.EvidenceRef, 0, len(evidence))
	for _, item := range evidence {
		refs = append(refs, asksession.EvidenceRef{ID: item.ID, Resource: item.Resource, Signal: item.Signal, At: item.ObservedAt})
	}
	return evidence, refs
}

func appendAskCoverageEvidence(evidence []ai.IncidentEvidence, refs []asksession.EvidenceRef, coverage []string) ([]ai.IncidentEvidence, []asksession.EvidenceRef) {
	now := time.Now().UTC()
	for _, note := range coverage {
		if len(evidence) >= 64 {
			break
		}
		id := fmt.Sprintf("ev-%02d", len(evidence)+1)
		evidence = append(evidence, ai.IncidentEvidence{ID: id, Resource: "scan/coverage", Signal: "Coverage limitation", Value: truncateIntentSummary(note, 512), ObservedAt: now})
		refs = append(refs, asksession.EvidenceRef{ID: id, Resource: "scan/coverage", Signal: "Coverage limitation", At: now})
	}
	return evidence, refs
}

func writeAskConversation(stdout io.Writer, opts options, request string, session asksession.Session, target ai.IntentCandidate, response ai.IncidentTurnResponse, refs []asksession.EvidenceRef, aiAvailable bool, results ...[]ai.IncidentEvidence) int {
	var toolResults []ai.IncidentEvidence
	if len(results) > 0 {
		toolResults = results[0]
	}
	report := askReport{Status: "conversation", Request: request, Target: &target, PreviewOnly: true, NoChangesMade: true, SessionID: session.ID, Answer: response.Answer, Observed: response.Observed, LikelyCause: response.LikelyCause, Unknowns: response.Unknowns, FollowUp: response.FollowUp, EvidenceRefs: refs, ToolResults: toolResults, AIAvailable: aiAvailable, Next: fmt.Sprintf("Continue with `kubectl fixora ask --session %s \"<follow-up>\"`.", session.ID)}
	report.Coverage = append([]string(nil), opts.askCoverage...)
	if opts.output != "" && opts.output != "text" {
		return output.Write(stdout, opts.output, report)
	}
	writeAskAnswer(stdout, opts, fmt.Sprintf("Fixora · %s/%s (%s)", target.ResourceKind, target.ResourceName, target.Namespace), response.Answer)
	if !opts.proof {
		writeAskVisibleEvidence(stdout, opts, response.Observed)
		writeAskCompactEvidenceRefs(stdout, response, refs)
		writeAskCompactUnknowns(stdout, response.Unknowns)
		fmt.Fprintln(stdout, "Use --proof to show complete evidence and response details.")
	}
	if opts.proof {
		writeAskToolResults(stdout, toolResults)
		writeAskCoverageDetails(stdout, report.Coverage)
		for _, claim := range response.Observed {
			fmt.Fprintf(stdout, "Evidence: %s [%s]\n", claim.Text, strings.Join(claim.EvidenceIDs, ", "))
		}
		if strings.TrimSpace(response.LikelyCause.Text) != "" {
			fmt.Fprintf(stdout, "Likely cause: %s [%s]\n", response.LikelyCause.Text, strings.Join(response.LikelyCause.EvidenceIDs, ", "))
		}
		for _, unknown := range response.Unknowns {
			fmt.Fprintf(stdout, "Unknown: %s\n", unknown)
		}
		for _, ref := range askEvidenceRefsForDisplay(response, refs, len(refs)) {
			fmt.Fprintf(stdout, "Evidence %s: %s · %s · %s\n", ref.ID, ref.Resource, ref.Signal, ref.At.Format(time.RFC3339))
		}
	} else if len(report.Coverage) > 0 {
		fmt.Fprintln(stdout, "Note: Some checks were unavailable; results may be incomplete.")
	}
	if response.FollowUp != "" {
		fmt.Fprintf(stdout, "\nFollow-up: %s\n", response.FollowUp)
	}
	fmt.Fprintf(stdout, "Incident session: %s\n", session.ID)
	return 0
}

func writeAskVisibleEvidence(stdout io.Writer, opts options, claims []ai.IncidentClaim) {
	var list strings.Builder
	seen := map[string]bool{}
	shown := 0
	for _, claim := range claims {
		text := strings.TrimSpace(claim.Text)
		if text == "" || seen[text] || shown >= 3 {
			continue
		}
		seen[text] = true
		shown++
		if list.Len() == 0 {
			writeAskAnswer(stdout, opts, "Evidence", "")
		}
		fmt.Fprintf(&list, "- %s", text)
		if len(claim.EvidenceIDs) > 0 {
			fmt.Fprintf(&list, " [%s]", strings.Join(claim.EvidenceIDs, ", "))
		}
		list.WriteByte('\n')
	}
	if list.Len() > 0 {
		writeAskFormattedText(stdout, list.String(), askColorEnabled(opts))
	}
	if remaining := len(uniqueAskClaims(claims)) - shown; remaining > 0 {
		fmt.Fprintf(stdout, "%d additional observations. Use --proof for details.\n", remaining)
	}
}

func uniqueAskClaims(claims []ai.IncidentClaim) []ai.IncidentClaim {
	unique := make([]ai.IncidentClaim, 0, len(claims))
	seen := make(map[string]bool, len(claims))
	for _, claim := range claims {
		text := strings.TrimSpace(claim.Text)
		if text == "" || seen[text] {
			continue
		}
		seen[text] = true
		unique = append(unique, claim)
	}
	return unique
}

func writeAskCompactEvidenceRefs(stdout io.Writer, response ai.IncidentTurnResponse, refs []asksession.EvidenceRef) {
	visible := askEvidenceRefsForDisplay(response, refs, 5)
	for _, ref := range visible {
		fmt.Fprintf(stdout, "Evidence %s: %s · %s · %s\n", ref.ID, ref.Resource, ref.Signal, ref.At.Format(time.RFC3339))
	}
	if remaining := len(refs) - len(visible); remaining > 0 {
		fmt.Fprintf(stdout, "%d additional evidence references. Use --proof for details.\n", remaining)
	}
}

func writeAskCompactUnknowns(stdout io.Writer, unknowns []string) {
	const limit = 3
	for i, unknown := range unknowns {
		if i == limit {
			break
		}
		fmt.Fprintf(stdout, "Unknown: %s\n", unknown)
	}
	if remaining := len(unknowns) - limit; remaining > 0 {
		fmt.Fprintf(stdout, "%d additional unknowns. Use --proof for details.\n", remaining)
	}
}

func askEvidenceRefsForDisplay(response ai.IncidentTurnResponse, refs []asksession.EvidenceRef, limit int) []asksession.EvidenceRef {
	if limit <= 0 || len(refs) == 0 {
		return nil
	}
	if len(refs) <= limit {
		return refs
	}
	byID := make(map[string]asksession.EvidenceRef, len(refs))
	for _, ref := range refs {
		byID[ref.ID] = ref
	}
	selected := make([]asksession.EvidenceRef, 0, limit)
	seen := make(map[string]bool, limit)
	appendID := func(id string) {
		if len(selected) >= limit || seen[id] {
			return
		}
		if ref, ok := byID[id]; ok {
			selected = append(selected, ref)
			seen[id] = true
		}
	}
	// Keep the causal claim's citations visible before other observations.
	for _, id := range response.LikelyCause.EvidenceIDs {
		appendID(id)
	}
	for _, claim := range response.Observed {
		for _, id := range claim.EvidenceIDs {
			appendID(id)
		}
	}
	for _, ref := range refs {
		if len(selected) >= limit {
			break
		}
		appendID(ref.ID)
	}
	return selected
}

func guardedAskPreviewOptions(opts options) options {
	opts.preview = true
	opts.useAI = true
	opts.noAI = false
	opts.apply = false
	opts.yes = false
	opts.autoFix = false
	opts.sourcePatch = false
	opts.editPatch = false
	opts.commit = false
	opts.shadowVerify = false
	opts.keepShadow = false
	opts.delivery = "patch"
	delete(opts.visited, "delivery")
	return opts
}

func askAnalyzerOptions(opts options, namespace string, filters []string) analyzer.Options {
	return analyzer.Options{Namespace: namespace, AllNS: opts.allNS, IncludeLogs: opts.includeLogs, Redact: opts.redact || opts.paranoid, Filters: filters, LabelSelector: opts.labelSelector, CheckSecretKeys: opts.checkSecretKeys, CheckCertExpiry: opts.checkCertExpiry}
}

func mergeAskFilters(existing []string, additional []string) []string {
	out := make([]string, 0, len(existing)+len(additional))
	seen := map[string]bool{}
	for _, filter := range append(append([]string(nil), existing...), additional...) {
		filter = strings.ToLower(strings.TrimSpace(filter))
		if filter != "" && !seen[filter] {
			seen[filter] = true
			out = append(out, filter)
		}
	}
	return out
}

func sameOwnerChain(left, right []string) bool {
	left = workloadOwnerChain(left)
	right = workloadOwnerChain(right)
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		leftKind, leftName, leftOK := strings.Cut(left[i], "/")
		rightKind, rightName, rightOK := strings.Cut(right[i], "/")
		if !leftOK || !rightOK || !strings.EqualFold(leftKind, rightKind) {
			return false
		}
		// A controller rollout can replace an intermediate ReplicaSet while
		// leaving the saved Deployment identity intact. Require the terminal
		// workload identity to match; intermediate owner kinds must still match.
		if i == len(left)-1 && leftName != rightName {
			return false
		}
	}
	return true
}

func workloadOwnerChain(chain []string) []string {
	if len(chain) > 0 && strings.HasPrefix(chain[0], "Pod/") {
		return chain[1:]
	}
	return chain
}

func isHealthyAskFinding(status string) bool {
	return strings.EqualFold(strings.TrimSpace(status), "Healthy") || strings.EqualFold(strings.TrimSpace(status), "OwnedPodsHealthy")
}

func resourceUID(resource map[string]any) string {
	metadata, _ := resource["metadata"].(map[string]any)
	uid, _ := metadata["uid"].(string)
	return uid
}

func firstAskValue(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return "unknown"
}

type askSessionListItem struct {
	ID        string    `json:"id"`
	Target    string    `json:"target"`
	UpdatedAt time.Time `json:"updatedAt"`
	State     string    `json:"state"`
}

// runAskSessionsCommand manages local sessions without exposing conversation text.
func runAskSessionsCommand(stdout, stderr io.Writer, clusterID string, store asksession.Store, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: kubectl fixora ask sessions list | delete <ID>")
		return 2
	}
	switch args[0] {
	case "list":
		if len(args) != 1 {
			fmt.Fprintln(stderr, "usage: kubectl fixora ask sessions list")
			return 2
		}
		sessions, err := store.List(clusterID)
		if err != nil {
			fmt.Fprintf(stderr, "error listing Ask sessions: %v\n", err)
			return 1
		}
		if len(sessions) == 0 {
			fmt.Fprintln(stdout, "No saved Ask sessions for this cluster.")
			return 0
		}
		fmt.Fprintln(stdout, "ID            TARGET                              LAST ACTIVITY          STATE")
		for _, session := range sessions {
			state := session.Status
			if state == "" {
				state = "open"
			}
			target := session.Namespace + "/" + session.ResourceKind + "/" + session.ResourceName
			if session.Scope != nil {
				target = "all namespaces"
				if !session.Scope.AllNamespaces {
					target = "namespace/" + session.Namespace
				}
				state = "scope conversation"
			}
			fmt.Fprintf(stdout, "%-12s  %-35s  %-20s  %s\n", session.ID, target, session.UpdatedAt.Format(time.RFC3339), state)
		}
		return 0
	case "delete":
		if len(args) != 2 || !regexpAskSessionID(args[1]) {
			fmt.Fprintln(stderr, "usage: kubectl fixora ask sessions delete <ID>")
			return 2
		}
		if err := store.Delete(args[1], clusterID); err != nil {
			fmt.Fprintf(stderr, "error deleting Ask session: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "Deleted Ask session %s.\n", args[1])
		return 0
	default:
		fmt.Fprintln(stderr, "usage: kubectl fixora ask sessions list | delete <ID>")
		return 2
	}
}

func regexpAskSessionID(id string) bool {
	if len(id) != 12 {
		return false
	}
	for _, char := range id {
		if !(char >= '0' && char <= '9' || char >= 'a' && char <= 'f') {
			return false
		}
	}
	return true
}

func askSessionNamespaceError(opts options, sessionNamespace string) error {
	explicit := opts.visited["namespace"] || opts.visited["n"]
	if explicit && askReadNamespace(opts.namespace) != askReadNamespace(sessionNamespace) {
		return fmt.Errorf("session targets namespace %q; omit -n or use that namespace", sessionNamespace)
	}
	return nil
}

func askReadNamespace(namespace string) string {
	if namespace == "cluster" {
		return ""
	}
	return namespace
}
