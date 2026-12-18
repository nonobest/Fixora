package cli

import (
	"fmt"
	"io"
	"strings"
)

// printCommandHelp keeps the common tasks short while leaving the full
// reference available through help --advanced.
func printCommandHelp(w io.Writer, command string) bool {
	var help string
	switch command {
	case "helm":
		help = `Usage: kubectl fixora helm compare <kind/name> -n namespace [flags]

Compare a live workload with its published Helm chart and suggest a repair.
Fixora reads installed release values when available and also checks chart defaults.
This command downloads and renders the chart locally. It makes no cluster changes.

Examples:
  kubectl fixora helm compare deployment/api -n payments
  kubectl fixora helm compare deployment/api -n payments --chart-name myapp --chart-version 1.2.3 --chart-repo https://charts.example.org

Use --helm-release NAME if the release is unknown, --chart-defaults-only to skip
reading release values, --no-ai to skip the AI summary, or -o json for full output.
`
	case "mcp":
		help = `Usage: kubectl fixora mcp setup <claude-code|antigravity|codex> [--scope user|project] [--context NAME] [-n NAMESPACE] [--kubeconfig PATH] [--aws-profile PROFILE] [--apply]

Print host-native setup instructions to register Fixora's local MCP server.
--apply updates the host's MCP configuration. The AI host uses its own sign-in;
Fixora does not receive the host's subscription credentials.

Examples:
  kubectl fixora mcp setup claude-code --aws-profile fixora
  kubectl fixora mcp setup codex --kubeconfig ~/.kube/config --apply
  kubectl fixora mcp setup antigravity --context staging -n payments --apply
  kubectl fixora mcp setup codex --scope user --apply
`
	case "scan", "incidents":
		help = `Usage: kubectl fixora scan [-A | -n namespace] [flags]

List current workload failures. Logs and typed Kubernetes reads are included.

Examples:
  kubectl fixora scan -A
  kubectl fixora scan -n prod -o json

Useful flags: --context, --selector, --no-ai, --filter
`
	case "why":
		help = `Usage: kubectl fixora why <kind/name> [-n namespace] [flags]

Explain the likely cause, supporting evidence, and a safe next step.
Omit the resource in a terminal to select an incident interactively.

Examples:
  kubectl fixora why deployment/api -n prod
  kubectl fixora why service/api -n prod --proof

Useful flags: --context, --ai, --proof, -o json
`
	case "ask":
		help = `Usage: kubectl fixora ask <request> [-n namespace] [--continue] [--select number]
       kubectl fixora ask --session ID <follow-up>
       kubectl fixora ask sessions list | delete <ID>

Ask Kubernetes questions in natural language. Ask scans all namespaces by
default and selects relevant analyzers. Use -n to narrow the scan; workload and
namespace names in the request help select the matching live target. Fixora then
resolves the request to findings and live resource identities in scope. The AI
can request a bounded sequence of read-only queries for resources, events,
metrics, logs (enabled by default; use --include-logs=false to opt out), or Fixora analyzers; Fixora validates the
scope and returns exact bounded results for the answer. In an interactive
terminal, start Fixora without a command or enter a request directly at the
root prompt. The latest saved conversation for the current cluster resumes
automatically; live evidence is recollected for each turn. Type /done to finish.
Sessions can also be resumed with --session. Repair requests only open the
existing guarded fix preview; Ask never applies or delivers a repair.

Examples:
  kubectl fixora ask "why is Deployment/api crashing in namespace payments?"
  kubectl fixora ask "what namespaces are in the cluster?"
  kubectl fixora ask "list deployments in payments"
  kubectl fixora ask "show the recent events for Deployment/api" -n payments
  kubectl fixora ask "why is runtime-liveness restarting in fixora-ai-tests?"
  kubectl fixora ask --session a1b2c3d4e5f6 "what changed since last time?"
  kubectl fixora ask "preview a fix for the API" -n payments
  kubectl fixora ask sessions list
  kubectl fixora ask sessions delete a1b2c3d4e5f6

Text output is compact by default; use --proof for all bounded claims and
evidence references, or -o json for the complete structured result. Session
summaries are stored locally with private file permissions, scoped to the
current cluster, and expire after 30 days. Each AI-backed turn sends current
redacted incident evidence and bounded conversation summaries to the
configured provider. Session listing never prints conversation text.
`
	case "fix", "repair":
		help = `Usage: kubectl fixora fix <kind/name> [-n namespace] [flags]

Walk through the cause, proposed change, shadow verification, and delivery.
Omit the resource in a terminal to select an incident interactively.

Delivery:
  --delivery patch    Save a local patch (default)
  --delivery cluster  Apply after validation and confirmation
  --delivery pr       Open a PR/MR from --repo

HPA repairs require an exact local --hpa-policy. Only approved missing CPU/memory requests can be proposed;
cluster delivery requires --delivery=cluster and confirmation. Source-managed targets remain review-only.

Examples:
  kubectl fixora fix deployment/api -n prod --preview
  kubectl fixora fix deployment/api -n prod --container api --image ghcr.io/acme/api:v1.2.3
  kubectl fixora fix deployment/api -n prod --repo ./charts/api --delivery pr --yes
  kubectl fixora fix pvc/data -n prod --pvc-policy ./pvc-repair.yaml --preview
  kubectl fixora fix hpa/api-scale -n prod --hpa-policy ./hpa-repair.yaml --preview

Useful flags: --context, --ai, --no-ai, --yes, --quick, --edit-patch, --startup-baseline, --shadow-shell, -o json
Startup baselines must match the Deployment and image; restoration always runs shadow verification.
Fix enables AI when configured; --no-ai disables it. AI candidates and startup/cache
repairs require shadow verification, including with --quick. Other quick repairs
skip shadow verification. Use --yes for scripted delivery.
PVC repairs require an exact local --pvc-policy. Expansion is non-rollbackable and remains
pending until the provisioner reports capacity; Fixora never mounts a production PVC in a shadow.
--shadow-shell opens an optional post-verdict shell in the isolated candidate; it requires a TTY and pods/exec.
NetworkPolicy replacement requires an exact local --networkpolicy-policy. Preview is read-only;
--apply runs isolated declared TCP tests and requires explicit consent. AI cannot change policy intent.
`
	case "coordinate", "fix-set":
		help = `Usage: kubectl fixora coordinate <kind/name>... [-n namespace] [flags]

Validate an ordered set of fixes, then confirm delivery together.

Examples:
  kubectl fixora coordinate deployment/api configmap/api-config -n prod
  kubectl fixora coordinate --from deployment/api -n prod

Useful flags: --context, --yes, --from
`
	case "doctor":
		help = `Usage: kubectl fixora doctor [-A | -n namespace] [flags]

Check access and capabilities needed for incident analysis.

Examples:
  kubectl fixora doctor -A
  kubectl fixora ai doctor

Useful flags: --context, -o json
`
	case "cleanup":
		help = `Usage: kubectl fixora cleanup [--context name] [--yes] [-o json]

Preview isolated Fixora shadow run namespaces. NetworkPolicy witness namespaces
and other user namespaces are excluded. Add --yes to request UID-guarded deletion.

Examples:
  kubectl fixora cleanup
  kubectl fixora cleanup --context staging --yes
`
	case "demo":
		help = `Usage: kubectl fixora demo [oom|config|probe] [--preview] [--ai] [--yes] [--context name]

Create one labeled workload in a unique namespace, verify an eligible proposed
repair in an isolated shadow, and delete the demo namespace on exit. Optional AI
can make at most two bounded revisions after measured failures. No repair is
delivered or applied to the demo workload.

Fixtures:
  probe   Readiness probe targets the wrong declared port (default; concrete correction)
  config  Missing ConfigMap key reference (may require operator evidence)
  oom     Container exceeds its memory limit

Examples:
  kubectl fixora demo --preview
  kubectl fixora demo --yes
  kubectl fixora demo oom --yes
`
	case "ai":
		help = `Usage: kubectl fixora ai doctor

Check the configured AI provider without scanning the cluster.
`
	case "auth":
		help = `Usage: kubectl fixora auth login chatgpt
       kubectl fixora auth logout chatgpt
       kubectl fixora auth set <provider> <api-key> [base-url] [model]

Sign in with ChatGPT to use eligible ChatGPT plan usage (development build).
Claude Code uses its own subscription through the Fixora MCP plugin.
`
	case "debug":
		help = `Usage: kubectl fixora debug <tool> [resource] [flags]

Tools: trace, graph, storage, rbac, dns, security, node-pressure,
       changes, readiness, rollback

Examples:
  kubectl fixora debug trace service/api -n prod
  kubectl fixora debug storage -A
`
	case "rbac":
		help = `Usage: kubectl fixora rbac [service-account] [verb] [resource] [-n namespace]
       kubectl fixora rbac repair -n namespace --rbac-policy ./rbac-repair.yaml [--apply] [--yes]
       kubectl fixora rbac grants list
       kubectl fixora rbac grants export --grant <id> --out <path>
       kubectl fixora rbac grants import --file <path>
       kubectl fixora rbac revoke --grant <id> -n namespace [--apply] [--yes]

The original form checks one authorization action. The repair form previews a namespaced Role and
RoleBinding from an exact local policy. Apply creates only those objects and never claims workload recovery.
The policy namespace must match -n. Secret access, ServiceAccount changes, workload mutations, and
permission escalation are denied. A successful grant is saved in a private local receipt. ` + "`rbac grants list`" + ` reads local receipts only. Export writes sensitive authorization metadata to a new mode-0600 file; import requires the same cluster and verifies the exact live Role and RoleBinding before saving locally. Import makes no cluster changes. ` + "`rbac revoke`" + ` previews by default and deletes only the recorded UIDs.
Known Helm/GitOps-managed targets remain review-only.

Examples:
  kubectl fixora rbac api get configmaps -n payments
  kubectl fixora rbac repair -n payments --rbac-policy ./rbac-repair.yaml
  kubectl fixora rbac repair -n payments --rbac-policy ./rbac-repair.yaml --apply
  kubectl fixora rbac grants list
  kubectl fixora rbac grants export --grant a1b2c3d4e5f6 --out ./grant-receipt.json
  kubectl fixora rbac grants import --file ./grant-receipt.json
  kubectl fixora rbac revoke --grant a1b2c3d4e5f6 -n payments
`
	case "source":
		help = `Usage: kubectl fixora source <tool> [path] [flags]

Tools: repo, validate, lint, preflight, policy-check

Examples:
  kubectl fixora source validate ./charts/api
  kubectl fixora source preflight -f manifests/deployment.yaml
`
	case "ui", "cluster", "dashboard":
		help = `Usage: kubectl fixora ui [-A | -n namespace] [flags]
       kubectl fixora cluster [flags]

Open a compact incident dashboard or the full-screen cluster dashboard.

Examples:
  kubectl fixora ui -A
  kubectl fixora cluster
`
	default:
		if suggestCommand(command) == command {
			printAdvancedHelp(w)
			return true
		}
		return false
	}
	fmt.Fprint(w, help)
	return true
}

var suggestedCommands = []string{
	"scan", "why", "fix", "coordinate", "ui", "cluster", "doctor",
	"debug", "source", "ai", "auth", "config", "version", "status",
	"filters", "integrations", "serve", "health", "watch", "report",
	"bundle", "predict", "cost", "graph", "trace", "storage", "rbac",
	"dns", "security", "node-pressure", "repo", "validate", "changes",
	"preflight", "policy-check", "lint", "profiles", "cache", "memory", "cleanup", "demo", "ask",
}

func suggestCommand(input string) string {
	input = strings.ToLower(strings.TrimSpace(input))
	best, distance := "", 3
	for _, candidate := range suggestedCommands {
		d := commandDistance(input, candidate)
		if d < distance {
			best, distance = candidate, d
		}
	}
	if distance <= 2 {
		return best
	}
	return ""
}

func commandDistance(a, b string) int {
	if a == b {
		return 0
	}
	if len(a) == len(b) {
		for i := 0; i+1 < len(a); i++ {
			if a[:i]+a[i+1:i+2]+a[i:i+1]+a[i+2:] == b {
				return 1
			}
		}
	}
	previous := make([]int, len(b)+1)
	for j := range previous {
		previous[j] = j
	}
	for i := 1; i <= len(a); i++ {
		current := make([]int, len(b)+1)
		current[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 0
			if a[i-1] != b[j-1] {
				cost = 1
			}
			current[j] = min(current[j-1]+1, previous[j]+1, previous[j-1]+cost)
		}
		previous = current
	}
	return previous[len(b)]
}
