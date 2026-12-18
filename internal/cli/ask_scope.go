package cli

import (
	"context"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/fixora/kubectl-fixora/internal/ai"
	"github.com/fixora/kubectl-fixora/internal/analyzer"
	"github.com/fixora/kubectl-fixora/internal/asksession"
	"github.com/fixora/kubectl-fixora/internal/output"
)

const maxAskScopeResources = 32

type askScopeDescriptor struct {
	Namespace     string `json:"namespace,omitempty"`
	AllNamespaces bool   `json:"allNamespaces"`
}

type scopeResponder interface {
	RespondToScope(context.Context, ai.ScopeTurnInput) (ai.ScopeTurnResponse, error)
}

func scopeResponderFor(responder incidentResponder) scopeResponder {
	if scope, ok := responder.(scopeResponder); ok {
		return scope
	}
	return nil
}

func askScopeSessionError(opts options, session asksession.Session) error {
	if session.Scope == nil {
		return fmt.Errorf("saved Ask session is not bound to a scope")
	}
	if err := askSessionNamespaceError(opts, session.Namespace); err != nil {
		return err
	}
	allNSExplicit := opts.visited["all-namespaces"] || opts.visited["A"]
	if allNSExplicit && opts.allNS != session.Scope.AllNamespaces {
		return fmt.Errorf("session targets %s; do not change --all-namespaces while resuming it", askScopeLabel(sessionScopeDescriptor(session)))
	}
	selectorExplicit := opts.visited["selector"] || opts.visited["l"]
	if selectorExplicit && opts.labelSelector != session.Scope.LabelSelector {
		return fmt.Errorf("session uses its saved label selector; start a new Ask session to change the scope")
	}
	return nil
}

func askScopeEvidence(findings []analyzer.Finding, coverage []string) ([]ai.IncidentEvidence, []asksession.EvidenceRef) {
	ordered := append([]analyzer.Finding(nil), findings...)
	sort.SliceStable(ordered, func(i, j int) bool {
		leftNamespaceList := ordered[i].ResourceKind == "NamespaceInventory"
		rightNamespaceList := ordered[j].ResourceKind == "NamespaceInventory"
		if leftNamespaceList != rightNamespaceList {
			return leftNamespaceList
		}
		left := askFindingIdentity(ordered[i])
		right := askFindingIdentity(ordered[j])
		if left != right {
			return left < right
		}
		leftObserved := strings.EqualFold(ordered[i].Status, "Observed")
		rightObserved := strings.EqualFold(ordered[j].Status, "Observed")
		return !leftObserved && rightObserved
	})

	selected := make([]analyzer.Finding, 0, maxAskScopeResources)
	seenResources := make(map[string]bool, maxAskScopeResources)
	for _, finding := range ordered {
		identity := askFindingIdentity(finding)
		if seenResources[identity] {
			continue
		}
		if len(selected) == maxAskScopeResources {
			coverage = append(append([]string(nil), coverage...), "scope context capped at 32 resources; additional resources were not included")
			break
		}
		seenResources[identity] = true
		selected = append(selected, finding)
	}
	if len(selected) == 0 {
		return nil, nil
	}
	for i := range selected {
		selected[i].Logs = nil
		safeEvidence := make([]analyzer.Evidence, 0, len(selected[i].Evidence))
		for _, item := range selected[i].Evidence {
			label := strings.ToLower(item.Label)
			if strings.Contains(label, "command") || strings.Contains(label, "args") || strings.Contains(label, "environment value") || strings.Contains(label, "configmap value") || strings.Contains(label, "secret data") {
				continue
			}
			safeEvidence = append(safeEvidence, item)
		}
		selected[i].Evidence = safeEvidence
	}
	evidence, refs := askIncidentEvidence(selected[0], selected[1:]...)
	coverageCount := len(coverage)
	if coverageCount > 8 {
		coverageCount = 8
		coverage = coverage[:coverageCount]
	}
	if len(evidence)+coverageCount > 64 {
		evidence = evidence[:64-coverageCount]
		refs = refs[:len(evidence)]
	}
	evidence, refs = appendAskCoverageEvidence(evidence, refs, coverage)
	return evidence, refs
}

func scopeDescriptor(opts options) askScopeDescriptor {
	if opts.allNS {
		return askScopeDescriptor{AllNamespaces: true}
	}
	return askScopeDescriptor{Namespace: opts.namespace}
}

func sessionScopeDescriptor(session asksession.Session) askScopeDescriptor {
	if session.Scope != nil && session.Scope.AllNamespaces {
		return askScopeDescriptor{AllNamespaces: true}
	}
	return askScopeDescriptor{Namespace: session.Namespace}
}

func deterministicAskScopeResponse(scope askScopeDescriptor, evidence []ai.IncidentEvidence) ai.ScopeTurnResponse {
	where := "namespace " + scope.Namespace
	if scope.AllNamespaces {
		where = "all namespaces"
	}
	response := ai.ScopeTurnResponse{
		Answer:      fmt.Sprintf("AI is unavailable. Collected %d bounded evidence signals for %s.", len(evidence), where),
		Observed:    []ai.IncidentClaim{},
		LikelyCause: ai.IncidentClaim{EvidenceIDs: []string{}},
		Unknowns:    []string{"This evidence summary is not a complete cluster-health or root-cause assessment."},
		FollowUp:    "",
	}
	limit := len(evidence)
	if limit > 3 {
		limit = 3
	}
	for _, item := range evidence[:limit] {
		response.Observed = append(response.Observed, ai.IncidentClaim{Text: item.Resource + ": " + item.Signal + " — " + item.Value, EvidenceIDs: []string{item.ID}})
	}
	return response
}

func runAskScopeTurn(ctx context.Context, stdout, stderr io.Writer, opts options, clusterID string, store asksession.Store, request string, session *asksession.Session, findings []analyzer.Finding, responder scopeResponder, aiAvailable bool, runtime askAgentRuntime) int {
	scope := scopeDescriptor(opts)
	if session != nil {
		scope = sessionScopeDescriptor(*session)
	}
	if askIsStandaloneWebResearch(request) {
		return runAskWebResearchTurn(ctx, stdout, stderr, opts, clusterID, store, request, session, scope, runtime)
	}
	coverage := append([]string(nil), opts.askCoverage...)
	evidence, refs := askScopeEvidence(findings, coverage)

	var prior []ai.PriorIncidentTurn
	if session != nil {
		for _, turn := range session.Turns {
			prior = append(prior, ai.PriorIncidentTurn{Request: turn.Request, AnswerSummary: turn.AnswerSummary, FollowUp: turn.FollowUp})
		}
	} else if remembered, err := store.RecentTurns(clusterID, "", 20); err == nil {
		prior = askPriorTurns(remembered)
	}
	var agent askAgentPlanner
	if candidate, ok := any(responder).(askAgentPlanner); ok {
		agent = candidate
	}
	evidence, refs, toolResults := runAskAgentLoop(ctx, stderr, opts, request, scope, analyzer.Finding{Namespace: scope.Namespace}, prior, evidence, refs, runtime, agent)
	if len(evidence) == 0 {
		report := askReport{Status: "no-evidence", Request: request, Scope: &scope, PreviewOnly: true, NoChangesMade: true, AIAvailable: false, Coverage: append([]string(nil), opts.askCoverage...), Next: "No safe live evidence was collected for this scope. Try a supported read-only query or narrow the question."}
		if opts.output != "text" {
			return output.Write(stdout, opts.output, report)
		}
		fmt.Fprintf(stdout, "No live evidence found for %s. Try naming a workload or namespace.\n", askScopeLabel(scope))
		if opts.proof {
			writeAskCoverageDetails(stdout, report.Coverage)
		} else if len(report.Coverage) > 0 {
			fmt.Fprintln(stdout, "Some checks were unavailable; results may be incomplete.")
		}
		return 0
	}
	input := ai.ScopeTurnInput{Request: request, Namespace: scope.Namespace, AllNamespaces: scope.AllNamespaces, PriorTurns: prior, Evidence: evidence, ObservedAt: time.Now().UTC()}
	response := deterministicAskScopeResponse(scope, evidence)
	if responder != nil {
		aiResponse, err := responder.RespondToScope(ctx, input)
		if err != nil {
			fmt.Fprintf(stderr, "warning: AI unavailable (%s); summarizing bounded scope evidence.\n", ai.FailureSummary(err))
			aiAvailable = false
		} else {
			response = aiResponse
			aiAvailable = true
		}
	} else {
		aiAvailable = false
	}
	if !aiAvailable {
		response = deterministicAskScopeResponse(scope, evidence)
	}

	if session == nil {
		namespace := scope.Namespace
		if scope.AllNamespaces {
			namespace = "cluster"
		}
		session = &asksession.Session{ClusterID: clusterID, Namespace: namespace, Scope: &asksession.Scope{AllNamespaces: scope.AllNamespaces, LabelSelector: opts.labelSelector}, Status: "ScopeInvestigation"}
	} else if session.Scope == nil {
		fmt.Fprintln(stderr, "error: saved Ask session is not a scope conversation")
		return 1
	}
	session.Scope = &asksession.Scope{AllNamespaces: scope.AllNamespaces, LabelSelector: opts.labelSelector}
	session.AnalyzerFilters = mergeAskFilters(opts.askScopeFilters, nil)
	session.EvidenceRefs = refs
	session.OpenQuestion = response.FollowUp
	session.Summary = truncateIntentSummary(response.Answer, 256)
	session.Turns = append(session.Turns, asksession.Turn{Request: request, AnswerSummary: response.Answer, FollowUp: response.FollowUp, At: time.Now().UTC()})
	if session.ID == "" {
		created, err := store.Create(*session)
		if err != nil {
			fmt.Fprintf(stderr, "error creating Ask scope session: %v\n", err)
			return 1
		}
		*session = created
	} else if err := store.Save(*session); err != nil {
		fmt.Fprintf(stderr, "error saving Ask scope session; prior session contents were preserved: %v\n", err)
		return 1
	}
	return writeAskScopeConversation(stdout, opts, request, *session, scope, response, refs, aiAvailable, namespaceInventoryItems(findings), findings, toolResults)
}

func runAskWebResearchTurn(ctx context.Context, stdout, stderr io.Writer, opts options, clusterID string, store asksession.Store, request string, session *asksession.Session, scope askScopeDescriptor, runtime askAgentRuntime) int {
	if runtime.searchWeb == nil || !runtime.webSearchAvailable {
		fmt.Fprintln(stderr, "error: web research is unavailable for the configured AI provider")
		return 1
	}
	result, err := runtime.searchWeb(ctx, request, analyzer.Finding{Namespace: scope.Namespace}, nil)
	if err != nil {
		fmt.Fprintf(stderr, "error: web search failed: %s\n", ai.WebSearchFailureSummary(err))
		return 1
	}
	if session == nil {
		namespace := scope.Namespace
		if scope.AllNamespaces || namespace == "" {
			namespace = "cluster"
		}
		session = &asksession.Session{ClusterID: clusterID, Namespace: namespace, Scope: &asksession.Scope{AllNamespaces: scope.AllNamespaces, LabelSelector: opts.labelSelector}, Status: "ScopeInvestigation"}
	}
	refs := make([]asksession.EvidenceRef, 0, len(result.Citations))
	claims := make([]ai.IncidentClaim, 0, len(result.Citations))
	for index, citation := range result.Citations {
		id := fmt.Sprintf("web-%02d", index+1)
		refs = append(refs, asksession.EvidenceRef{ID: id, Resource: citation.Title, Signal: citation.URL, At: time.Now().UTC()})
		claims = append(claims, ai.IncidentClaim{Text: citation.Title + ": " + citation.URL, EvidenceIDs: []string{id}})
	}
	session.Scope = &asksession.Scope{AllNamespaces: scope.AllNamespaces, LabelSelector: opts.labelSelector}
	session.EvidenceRefs = refs
	session.OpenQuestion = ""
	session.Summary = truncateIntentSummary(result.Summary, 256)
	session.Turns = append(session.Turns, asksession.Turn{Request: request, AnswerSummary: result.Summary, At: time.Now().UTC()})
	if session.ID == "" {
		created, createErr := store.Create(*session)
		if createErr != nil {
			fmt.Fprintf(stderr, "error creating Ask web research session: %v\n", createErr)
			return 1
		}
		*session = created
	} else if err := store.Save(*session); err != nil {
		fmt.Fprintf(stderr, "error saving Ask session; prior session contents were preserved: %v\n", err)
		return 1
	}
	report := askReport{Status: "web-research", Request: request, Scope: &scope, PreviewOnly: true, NoChangesMade: true, SessionID: session.ID, Answer: result.Summary, Observed: claims, EvidenceRefs: refs, AIAvailable: true, Next: fmt.Sprintf("Continue with `kubectl fixora ask --session %s \"<follow-up>\"`.", session.ID)}
	if len(result.Citations) == 0 {
		report.Unknowns = []string{"The provider returned no source links for this search."}
	}
	if opts.output != "" && opts.output != "text" {
		return output.Write(stdout, opts.output, report)
	}
	writeAskAnswer(stdout, opts, "Fixora · Web research", result.Summary)
	if len(result.Citations) > 0 {
		fmt.Fprintln(stdout, "Sources:")
		for _, citation := range result.Citations {
			writeAskFormattedText(stdout, "- "+citation.Title+" — "+citation.URL, askColorEnabled(opts))
		}
	}
	fmt.Fprintf(stdout, "Incident session: %s\n", session.ID)
	return 0
}

func askScopeLabel(scope askScopeDescriptor) string {
	if scope.AllNamespaces {
		return "all namespaces"
	}
	return "namespace " + scope.Namespace
}

func namespaceInventoryItems(findings []analyzer.Finding) []string {
	for _, finding := range findings {
		if !strings.EqualFold(finding.ResourceKind, "NamespaceInventory") {
			continue
		}
		for _, item := range finding.Evidence {
			if !strings.EqualFold(item.Label, "Namespace list") {
				continue
			}
			value := strings.TrimSpace(item.Value)
			_, namespaces, found := strings.Cut(value, ":")
			if !found {
				return nil
			}
			entries := strings.Split(namespaces, ",")
			items := make([]string, 0, len(entries))
			for _, entry := range entries {
				entry = strings.TrimSpace(entry)
				if entry == "" || strings.Contains(entry, "additional names omitted") {
					continue
				}
				items = append(items, entry)
			}
			return items
		}
	}
	return nil
}

func askScopeWorkloadTableRows(findings []analyzer.Finding, scope askScopeDescriptor, request string) []analyzer.Finding {
	text := strings.ToLower(request)
	wantsHealthList := strings.Contains(text, "unhealthy") || strings.Contains(text, "failing") || strings.Contains(text, "failed") || strings.Contains(text, "not ready") || strings.Contains(text, "crashloop")
	wantsWorkloads := strings.Contains(text, "workload") || strings.Contains(text, "pod") || strings.Contains(text, "deployment") || strings.Contains(text, "replica")
	if !wantsHealthList || !wantsWorkloads {
		return nil
	}
	active := make([]analyzer.Finding, 0, len(findings))
	for _, finding := range findings {
		if !scope.AllNamespaces && !strings.EqualFold(finding.Namespace, scope.Namespace) {
			continue
		}
		if strings.EqualFold(finding.Status, "Observed") || isHealthyAskFinding(finding.Status) || strings.EqualFold(finding.ResourceKind, "NamespaceInventory") {
			continue
		}
		switch strings.ToLower(finding.ResourceKind) {
		case "pod", "deployment", "statefulset", "daemonset", "replicaset", "replicationcontroller", "job", "cronjob":
			active = append(active, finding)
		}
	}
	active = collapseAskResourceFindings(active)
	sort.SliceStable(active, func(i, j int) bool {
		if active[i].Namespace != active[j].Namespace {
			return active[i].Namespace < active[j].Namespace
		}
		if active[i].ResourceKind != active[j].ResourceKind {
			return active[i].ResourceKind < active[j].ResourceKind
		}
		return active[i].ResourceName < active[j].ResourceName
	})
	return active
}

func askScopeWorkloadTable(findings []analyzer.Finding, includeNamespace bool) string {
	var table strings.Builder
	if includeNamespace {
		table.WriteString("| Namespace | Workload | Status | Severity | Reason |\n| --- | --- | --- | --- | --- |\n")
	} else {
		table.WriteString("| Workload | Status | Severity | Reason |\n| --- | --- | --- | --- |\n")
	}
	for _, finding := range findings {
		workload := finding.ResourceKind + "/" + finding.ResourceName
		reason := strings.TrimSpace(finding.Summary)
		if reason == "" {
			reason = finding.Status
		}
		reason = truncateIntentSummary(strings.ReplaceAll(strings.ReplaceAll(reason, "|", "/"), "\n", " "), 140)
		if includeNamespace {
			fmt.Fprintf(&table, "| %s | %s | %s | %s | %s |\n", finding.Namespace, workload, finding.Status, finding.Severity, reason)
		} else {
			fmt.Fprintf(&table, "| %s | %s | %s | %s |\n", workload, finding.Status, finding.Severity, reason)
		}
	}
	return table.String()
}

func writeAskScopeConversation(stdout io.Writer, opts options, request string, session asksession.Session, scope askScopeDescriptor, response ai.ScopeTurnResponse, refs []asksession.EvidenceRef, aiAvailable bool, namespaceItems []string, findings []analyzer.Finding, results ...[]ai.IncidentEvidence) int {
	var toolResults []ai.IncidentEvidence
	if len(results) > 0 {
		toolResults = results[0]
	}
	report := askReport{
		Status: "scope-conversation", Request: request, Scope: &scope, PreviewOnly: true, NoChangesMade: true,
		SessionID: session.ID, Answer: response.Answer, Observed: response.Observed, LikelyCause: response.LikelyCause,
		Unknowns: response.Unknowns, FollowUp: response.FollowUp, EvidenceRefs: refs, ToolResults: toolResults, AIAvailable: aiAvailable,
		Coverage: append([]string(nil), opts.askCoverage...), Next: fmt.Sprintf("Continue with `kubectl fixora ask --session %s \"<follow-up>\"`.", session.ID),
	}
	if askWantsFix(request) {
		report.Next = "No active finding was selected, so no guarded repair preview is available. Name a workload with an active finding to preview a fix."
	}
	if opts.output != "" && opts.output != "text" {
		return output.Write(stdout, opts.output, report)
	}
	if askWantsNamespaceInventory(request) && len(namespaceItems) > 0 {
		fmt.Fprintf(stdout, "Fixora · %s\nAvailable namespaces (%d):\n", askScopeLabel(scope), len(namespaceItems))
		var list strings.Builder
		for index, item := range namespaceItems {
			fmt.Fprintf(&list, "%d. %s\n", index+1, item)
		}
		writeAskFormattedText(stdout, list.String(), askColorEnabled(opts))
	} else {
		writeAskAnswer(stdout, opts, "Fixora · "+askScopeLabel(scope), response.Answer)
		if rows := askScopeWorkloadTableRows(findings, scope, request); len(rows) > 0 {
			writeAskFormattedText(stdout, askScopeWorkloadTable(rows, scope.AllNamespaces), askColorEnabled(opts))
		} else if !opts.proof {
			writeAskVisibleEvidence(stdout, opts, response.Observed)
		}
	}
	if opts.proof {
		writeAskToolResults(stdout, toolResults)
		writeAskCoverageDetails(stdout, report.Coverage)
		for _, claim := range response.Observed {
			fmt.Fprintf(stdout, "Evidence: %s [%s]\n", claim.Text, strings.Join(claim.EvidenceIDs, ", "))
		}
		if response.LikelyCause.Text != "" {
			fmt.Fprintf(stdout, "Likely cause: %s [%s]\n", response.LikelyCause.Text, strings.Join(response.LikelyCause.EvidenceIDs, ", "))
		}
		for _, unknown := range response.Unknowns {
			fmt.Fprintf(stdout, "Unknown: %s\n", unknown)
		}
		incidentResponse := ai.IncidentTurnResponse{Observed: response.Observed, LikelyCause: response.LikelyCause}
		for _, ref := range askEvidenceRefsForDisplay(incidentResponse, refs, len(refs)) {
			fmt.Fprintf(stdout, "Source %s: %s · %s · %s\n", ref.ID, ref.Resource, ref.Signal, ref.At.Format(time.RFC3339))
		}
	} else if len(report.Coverage) > 0 && !askWantsNamespaceInventory(request) {
		fmt.Fprintln(stdout, "Note: Some checks were unavailable; results may be incomplete.")
	}
	if response.FollowUp != "" {
		fmt.Fprintf(stdout, "\nFollow-up: %s\n", response.FollowUp)
	}
	fmt.Fprintf(stdout, "Incident session: %s\n", session.ID)
	return 0
}
