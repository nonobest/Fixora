---
layout: default
title: MCP server
description: Connect an AI assistant to Fixora's local MCP tools with an explicit permission boundary.
permalink: /guides/mcp/
section: guides
---

# MCP server

Fixora runs a local MCP stdio server for assistants. The assistant inherits the Kubernetes access of the local process and the selected kubeconfig context. Use a dedicated least-privilege service account for routine investigation.

**Effect:** Starts a local MCP server that reads cluster state through the configured Kubernetes identity. It does not change cluster resources.

```bash
kubectl-fixora serve --mcp -n prod --context my-cluster
```

By default, `serve --mcp` scans all namespaces and exposes Fixora's guarded MCP toolset: investigation, resource/log/event reads, shared workload repair planning and preview, shadow verification, verified sandbox inspection, guarded apply, and post-fix verification. Use `-n NAMESPACE` to limit the server to one namespace, or `--mcp-read-only` to expose only investigation and read tools. Pull/merge request creation remains opt-in because it requires an explicit local repository via `--mcp-pr-repo`.

Targeted workload tools still accept a `namespace` argument; a server started with `-n` rejects requests outside that scope.

**Effect:** Starts the MCP server with access scoped to all namespaces in the selected cluster. It does not change cluster resources by itself.

```bash
kubectl-fixora serve --mcp -A --context my-cluster
```

The MCP server uses the host assistant for natural-language interpretation. The assistant can turn a request such as “why is checkout failing in payments?” into an `investigate` call for the named workload and namespace, then continue gathering evidence based on the result.

## Investigation tools

| Need | Tools |
| --- | --- |
| Diagnose and gather a single evidence bundle | `investigate` |
| Inspect one diagnosis or incident runbook | `analyze`, `runbook` |
| Check cluster-wide incidents and health | `incidents`, `health`, `mcp-doctor` |
| Inspect recent revisions, image signals, and related events | `change-context` |
| Inspect service or workload relationships | `dependency-context` |
| Read resources, logs, and Events | `get-resource`, `list-resources`, `get-logs`, `list-events` |
| Review, export, verify, and apply a repair | `plan-fix`, `preview-fix`, `export-fix-yaml`, `shadow-verify`, `apply-fix`, `verify-repair`, `watch-rollout` |
| Compare a Helm workload with a published chart | `compare-public-helm` |
| Discover analyzers and public configuration | `list-filters`, `config` |

Use the default `list-namespaces` tool or `list-resources` with `type=namespaces` to retrieve the namespace inventory. The default server scope is all namespaces; a server explicitly limited with `-n` retains that scope. `investigate` returns the diagnosis, deterministic repair plan, runbook, recent change signals, and dependency context together. Follow with narrower reads only when needed. Results are bounded and redacted.

## Applying a repair

The `apply-fix`, `shadow-verify`, `open-sandbox`, and `close-sandbox` tools are available by default. To expose only read-only tools:

**Effect:** Starts a read-only MCP server scoped to the selected namespace. Its investigation tools read cluster state, while write-capable tools are not exposed.

```bash
kubectl-fixora serve --mcp --mcp-read-only -n payments --context my-cluster
```

The assistant first calls `investigate` and `preview-fix` for the workload and namespace, then presents the exact patch and server-side diff. The preview returns `targetUID`, `resourceVersion`, `patchSHA256`, and `recommendedShadowMode`. A preview is not a successful verification. If no concrete patch is available, follow the blocked reasons and gather the missing evidence.

After review, `export-fix-yaml` can save the exact patch to a new local `.yaml` or `.yml` file. Supply the preview identity and hash, `outputPath`, and `confirm=true`. Existing files are never overwritten. The file is a workload patch, not a complete standalone manifest.

With operator approval, call `shadow-verify` with `expectedTargetUID`, `expectedResourceVersion`, and `expectedPatchSHA256` from the preview and `confirm=true`. A successful result returns a one-time `verificationID`. If the operator approves cluster delivery, call `apply-fix` with the same identity and hash, that ID, and `confirm=true`. All cluster applies require successful shadow verification. Fixora rechecks the target and any bound repair evidence, runs a Kubernetes server-side dry-run, applies with UID/resourceVersion preconditions, and checks the rollout. Previews expire after 15 minutes and verification receipts after 10 minutes or one use. Start a new preview if either has expired or the workload changed.

For a `ProbeFailure`, a failing request does not by itself prove that the path or port is wrong. Fixora does not guess a replacement. After confirming the application endpoint, pass it as `probePath` to `preview-fix` (for example, `/health`). The preview changes only the readiness HTTP path, infers the container from analyzer evidence when possible, and remains review-only until the endpoint passes shadow verification. A successful run returns the one-time receipt required by `apply-fix` for this candidate.

For readiness and liveness probe port failures, Fixora can propose a port change only when evidence identifies the failing probe and container, the probe target is numeric, and that container declares exactly one different numeric port. `preview-fix` shows a patch for the affected probe. A declared `containerPort` does not prove the application listens there, so the plan requires successful shadow verification before `apply-fix`; pass the same `container` and `probePort` to `shadow-verify` and `apply-fix`. Ambiguous failures and workloads with multiple declared ports remain review-only.

For a `PermissionDenied` cache failure, `preview-fix` supports the explicit `strategy=filesystem` repair. Supply the diagnosed `container`, a safe `cacheDirectory` under `/var/cache` or `/tmp`, the confirmed `cacheGroup`, and both `confirmTransientCache=true` and `confirmCacheWritable=true`. Fixora generates an `emptyDir` mount and preserves existing container security settings. Shadow verification runs a write check in the candidate workload. Review the selected group against the container's actual identity and permissions before confirming the preview. The same cache inputs can be supplied to `shadow-verify` or `apply-fix` if the server no longer has the in-memory preview record.

For workload repairs handled by Fixora's shared planner, MCP uses the same evidence inferrers as the CLI when repair values are omitted. Partial values do not disable inference for other fields. Inferred patches require shadow verification before delivery. If required values remain unknown, `preview-fix` returns a blocked explanation instead of presenting an unresolved template as a diff. `plan-fix` may still show the template so an operator can see which evidence is missing. `forceRisky` is carried through inference, preview, shadow verification, and apply; it does not bypass any other guardrail.

AI-generated workload patches may combine multiple supported repair fields, such as an image, resource request, and network readiness probe change. Fixora validates every field family, keeps the exact patch bound to the preview identity and hash, and routes eligible candidates through the same shadow verification and confirmed apply gates. Fields outside the workload policy remain review-only.

Dependency repairs can include a `connectionCheck` contract in `preview-fix`. Supported protocols are `tcp`, `http`, `tls`, `grpc`, `udp`, `postgres`, and `mysql`. HTTP requires `path` and `expectedStatus`; TLS requires `serverName`; gRPC requires `service`; UDP requires bounded `request` and `expectedResponse`; database checks require a single read-only `SELECT`, `SHOW`, or `EXPLAIN` query and its expected response. The same contract is bound to the preview digest and must be used by shadow verification and apply. Checks run against the candidate using its reviewed `DB_HOST` and `DB_PORT` values. Missing client utilities or unsupported/incomplete contracts produce an inconclusive result. Database query output is compared to the expected response and never returned to the MCP client.

Targeted repair planning, shadow verification, and apply collect bounded Pod logs as evidence and redact them before analysis. General resource reads remain governed by the configured MCP scope. Automatic dependency inference requires the workload to identify its intended connection ConfigMap and Fixora to confirm that endpoint maps to a ready in-namespace Service. Without that annotation, Fixora waits for an operator-confirmed endpoint before producing an apply-eligible patch.

For a workload without that ConfigMap annotation, the assistant can inspect the named Service and ask the operator to confirm the intended endpoint. It then passes `connectionHost`, `connectionPort`, and `container` to `preview-fix`. Fixora validates the Service and ready TCP endpoints and patches only the existing literal `DB_HOST` and `DB_PORT` values. The assistant must show the diff and ask before shadow verification. Isolated mode may not reach the database; same-namespace mode is available after separate approval, uses labels that cannot match the source controller, and is blocked unless Fixora can prove no standard, nonstandard, or cluster-wide NetworkPolicy would be bypassed. `apply-fix` still requires the reviewed preview identity, successful shadow receipt, and explicit confirmation.

CrashLoopBackOff command/args restoration is also available through MCP when the operator provides a healthy, matching workload manifest as `startupBaselineYAML`. Fixora accepts a single document up to 1 MiB, requires the same workload identity and container images, rejects Secret references, and derives only the failing container's command/args patch. It never invents startup behavior. Pass the same baseline with the preview, shadow, and apply calls; the patch remains bound to the target identity and digest.

MCP's shared workload repair path now covers evidence-backed repairs across the demo workload classes: missing ConfigMap references, dependency endpoints, startup command/args restoration from an operator baseline, probe failures, image pulls, resource pressure, and supported filesystem fixes. It still does not expose every specialized CLI workflow. Service routing, PVC changes, HPA/PDB policy repairs, NetworkPolicy repairs, RBAC grants/revocation, and other operator-authored security or placement baselines require dedicated policy-authority tools; do not substitute a generic workload patch for those workflows.

The guarded apply capability does not bypass Kubernetes RBAC, Fixora plan eligibility, preview binding, confirmation, or verification requirements. Prefer GitOps/source changes for GitOps-managed resources. After a repair, use `verify-repair` to check rollout health and re-analyze the workload.

## Shadow verification and sandbox tools

Each `shadow-verify` call requires the reviewed `expectedTargetUID`, `expectedResourceVersion`, and `expectedPatchSHA256` from `preview-fix`; Fixora rejects a changed patch or target before creating resources and rechecks the target after verification. The default `mode=isolated` creates a temporary namespace, proves positive and negative NetworkPolicy controls, and never delivers the patch to the target workload. Verification may still be inconclusive when CNI configuration, pod security-group rules, image availability, or workload dependencies prevent the controls or candidate from running.

`mode=same-namespace` is an optional parity mode. The assistant must ask the operator before setting `confirmSameNamespace=true`. It reuses the source namespace's ConfigMaps, referenced Secrets, labels, and existing NetworkPolicies, while keeping service-account token automount disabled. Before creating the candidate, Fixora checks Service selectors, workload-controller selectors, HPA target selectors, and PodDisruptionBudget selectors both before and after admission; it blocks if the Pod could receive Service traffic, be adopted, affect autoscaling metrics, or change disruption accounting. This mode does not independently prove NetworkPolicy enforcement and can still trigger application side effects through network access or initialization. Use isolated mode when that risk is not acceptable. Both modes clean up the temporary Pod and report cleanup failures.

If isolated verification cannot prove NetworkPolicy enforcement, its result includes the isolation report and a guarded next step. With operator approval, `continueWithoutNetworkPolicy=true` lets Fixora continue candidate checks while retaining an explicit warning that network access may be unrestricted. For candidates that are safe to run in the source namespace, ask for separate operator approval before retrying with `mode=same-namespace` and `confirmSameNamespace=true`. This fallback exercises the workload in its real namespace context but does not prove isolation.

When an AI provider is configured, `shadow-verify` runs a bounded repair loop after failed or inconclusive candidate attempts. It sends redacted health, event, log, and repair-check evidence to the provider, validates any proposed revision against Fixora's shared dynamic repair policy, and tests the revised candidate in a fresh shadow run. `maxRepairAttempts` controls the total number of attempts from 1 to 5 and defaults to 3 when AI is available. If the loop changes the patch, the result includes `candidatePatch` and the target identity. Even when that candidate passes shadow, Fixora issues no verification receipt for the old preview. Pass the returned candidate, target identity, and `sourcePreviewSHA256` to `preview-fix`. Fixora preserves the original repair-specific verification checks and target policy, then creates a fresh preview. Review its diff and shadow-verify that exact preview before applying. When evidence is insufficient, the loop stops without treating workload health as a repair pass.

A verified sandbox is retained only after the verification gates pass. Fixora returns an opaque inspection handle and local `kubectl exec` arguments; MCP does not execute shell commands. Sandboxes expire after 30 minutes, are capped per server process, and are cleaned up when the server exits. If cleanup is denied after a crash, use `kubectl fixora cleanup` to inspect the remaining Fixora namespaces.

## Assistant setup

Use `kubectl fixora mcp setup claude-code`, `kubectl fixora mcp setup antigravity`, or `kubectl fixora mcp setup codex` to print host-native setup instructions. Add `--apply` to update the host configuration. The default scope is `user`; use `--scope project` for a project entry. Add `--context NAME` or `-n NAMESPACE` to define the server's cluster scope. Without `--apply`, no host configuration is changed. Setup carries through `PATH` and any configured kubeconfig or cloud profile selectors so GUI-launched MCP processes can find `kubectl`, `az`, `kubelogin`, and exec credential helpers. For AWS clusters, pass `--aws-profile fixora` to store only the AWS profile name; AWS keys stay in the normal AWS credential provider and are never copied into host configuration. For a non-default kubeconfig, pass `--kubeconfig PATH`; AKS uses the kubeconfig context and existing Azure CLI login, and ordinary clusters use their configured kubeconfig authentication. Fixora does not copy short-lived tokens or secret environment variables. Antigravity setup writes the local stdio server to `~/.gemini/config/mcp_config.json` for user scope or `.agents/mcp_config.json` for project scope; verify it with `agy mcp list` or `/mcp`. Codex user scope uses `~/.codex/config.toml` and the Codex CLI; project scope writes `.codex/config.toml` and requires a trusted project. Codex and the ChatGPT desktop app share the Codex MCP configuration; verify it with `codex mcp list` or the app's MCP settings.

This setup connects local Codex and ChatGPT desktop workflows. ChatGPT on the web cannot launch Fixora's local stdio process; it needs a remote MCP endpoint or an OpenAI Secure MCP Tunnel, which this setup does not configure.

After registration, check the host connection with `claude mcp list` or `agy mcp list` / `/mcp`. `kubectl fixora ai doctor --live` checks Fixora's configured AI provider; `mcp-doctor` checks Kubernetes access, server scope, and enabled MCP capabilities.

## Pull request creation

Start MCP with `--mcp-pr-repo /path/to/repository` to expose `create-pr`. The repository must have a recognized GitHub or GitLab `origin`, a clean worktree, and a branch ahead of the requested base. The tool first returns a preview; after review, confirm with the preview ID and echoed branch and commit IDs. It pushes the reviewed commit and opens a pull or merge request. It does not edit source files or change Kubernetes resources. Review the branch diff and verification summary; Fixora cannot prove an arbitrary existing branch matches a previous shadow run.

## Helm source repairs

Use `compare-public-helm` to investigate a Helm-managed workload against the
published chart version. The tool discovers the chart from the workload label,
uses a same-namespace Flux HelmRepository when available, or searches Artifact
Hub. If multiple publishers match, select the correct repository explicitly.
Chart labels alone cannot establish publisher identity.

For example, ask the assistant to compare `Deployment/api` in `payments`
with its published chart and suggest the smallest repair. The tool accepts
`resource`, `namespace`, and optional `chart`, `version`, `release`, and
`repository`. Repositories can be public HTTPS Helm repositories or OCI
registry paths. Network access and the local `helm` executable are required.
The chart name is sent to Artifact Hub when discovery is needed.

Fixora tries to read the installed release values using the configured
Kubernetes context and renders them locally. If they are unavailable, it uses
chart defaults. It also compares defaults separately when release values are
available. Use `defaultsOnly=true` to skip the release-values read.
The result includes the chart reference, archive SHA-256, relevant field
differences, limitations, and a review-only workload patch when one can be
constructed under Fixora's field policy. It also identifies possible values
keys from the owning template where possible. Database endpoint differences
can be shown as review-only proposals. The optional AI summary receives
redacted evidence. The comparison never changes the cluster or source files.

The same comparison is available from the CLI

**Effect:** Reads the workload, Helm release values, and selected chart sources, then prints a review-only comparison. It does not write chart files or change the cluster.

```bash
kubectl fixora helm compare deployment/api -n payments
kubectl fixora helm compare deployment/api -n payments \
  --chart-name myapp --chart-version 1.2.3 \
  --chart-repo https://charts.example.org --helm-release payments-api
```

Use `--chart-defaults-only`, `--no-ai`, or `-o json` as needed.
Public defaults can differ from intended release configuration. Review the
suggestion against the actual source and verify it before delivery.
Artifact Hub discoveries use chart defaults only until you select a repository
explicitly. This keeps installed release values from being rendered with an
unverified publisher's chart.

MCP exposes `preview-helm-fix`, `verify-helm-fix`, and `write-helm-fix` by default. It uses the MCP process working directory as the local chart repository. Set `--mcp-source-repo /path/to/chart-repository` when charts live elsewhere. The preview runs the shared AI and deterministic repair path, then renders the chart and accepts a values edit only when the rendered output contains the exact reviewed workload change and other rendered objects remain unchanged. It also runs Kubernetes server-side dry-run validation. No files or cluster resources are changed by preview.

The source workflow covers Fixora's shadow-eligible workload repair families, including image, resources, environment, probes, ephemeral filesystem changes, operator-baselined startup restoration, and mixed safe-field patches. Values keys can vary by chart. Fixora searches the selected values layers for edits that reproduce the exact rendered patch; pass ordered `valuesFiles` and `editValuesPath` when the release has multiple layers, or `mappings` when values are ambiguous. Unsupported resource kinds and fields remain review-only.

Review both `workloadPatch` and `valuesDiff`. If the chart, release, or ordered values layers cannot be identified safely, pass `chartPath`, `release`, `valuesFiles`, and `editValuesPath`; `mappings` can resolve ambiguous values keys. For charts with Kubernetes capability conditionals, pass `kubeVersion` and `apiVersions` so local rendering matches the cluster. Fixora rejects stale source or workload state. After reviewing the diff, explicitly approve `verify-helm-fix`; it creates a temporary shadow candidate and must pass before `write-helm-fix` will accept `confirm=true`. The write changes only the certified local values file. Commit it and let GitOps reconcile, or deploy it through the established Helm release workflow; MCP does not issue `helm upgrade` and does not patch the Helm-managed object directly.

For production use, review the [safety model]({{ '/safety/' | relative_url }}) and grant only the Kubernetes permissions needed by the enabled tools.
