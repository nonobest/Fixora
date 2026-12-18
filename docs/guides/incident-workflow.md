---
layout: default
title: Incident workflow
description: Move from a Kubernetes finding to an evidence-backed, reviewable patch.
permalink: /guides/incident-workflow/
section: guides
---

# Incident workflow

Fixora's main loop is **scan → why → fix**. Keep the context and namespace explicit throughout an incident, and inspect the result of each step before continuing.

## Discover and inspect proof

**Effect:** Reads cluster objects, Events, and bounded container logs by default. No writes. Use `--include-logs=false` on each command to prevent log reads when your data policy requires it.

```bash
kubectl fixora scan -n prod
kubectl fixora why deployment/api -n prod --proof
```

The finding connects a status to supporting signals and a likely cause. `--proof` exposes the evidence trail; it does not turn a hypothesis into a guarantee. Use `-o json` for a machine-readable result, and [analyzer filters]({{ '/reference/analyzers/' | relative_url }}) when narrowing a scan.

## Review the plan before any mutation

`fix` can guide you from explanation through a concrete patch. Specify values such as the target container and pinned image; unresolved placeholders are not an executable fix.

**Effect:** Reads cluster evidence, including bounded logs by default, and produces a preview. Use `--include-logs=false` to skip logs. `--preview` does not apply to the live workload.

```bash
kubectl fixora fix deployment/api -n prod --container api --image ghcr.io/example/api:v1.2.3 --preview
```

Review the target, diff, strategy, blocked reasons, and rollback hint. A low-confidence, risky, or non-concrete plan may remain **review-only**. `--force-risky` changes eligibility after review; it is not proof of safety.

## Verification is a separate result

An enabled shadow check creates isolated resources, applies the patch to a clone, waits for selected health signals, and reports what it observed. A `--quick` path can skip that check. A skipped, failed, or inconclusive check must be treated differently from a verified result. See [delivery and verification]({{ '/guides/delivery/' | relative_url }}).

After shadow verification, Fixora prints a compact evidence card with the target, finding, verdict, attempt count, and available readiness, memory, and parity measurements. Failed runs show this concise card by default; `--proof` includes detailed failure evidence. A verified PR description reuses the same summary, while review-only PRs explicitly state that shadow verification was not run.

For policy-approved Helm-managed Service routing, use the explicit values workflow in [delivery and verification]({{ '/guides/delivery/' | relative_url }}). Its preview certifies the rendered values effect without creating verifier resources; source delivery runs the temporary route verifier before writing. The Helm values change remains a proposal until the owning deployment or GitOps controller reconciles it.

Fixora also keeps a small local history for the same cluster and workload. After a shadow run it records the outcome and available numeric readiness or memory measurements. Only a verified session can appear as “Seen before” in a later analysis; this history is context, never approval to reuse a patch or bypass current checks. The profile is stored under `~/.fixora/<cluster-hash>/profiles.json` with private file permissions. If the profile cannot be read or written, the current fix continues without history.

## Interactive or scripted

For a guided fix, run one command with the workload and namespace. Fixora uses AI when configured, then asks whether to run isolated shadow verification. The shadow check creates temporary test pods and uses Fixora's probe to verify NetworkPolicy isolation. If skipped, Fixora saves an unverified patch for review; cluster delivery remains unavailable until verification passes.

**Effect:** Reads workload evidence and may send redacted evidence to the configured AI provider. The command prompts before shadow verification and delivery; declining shadow verification leaves a review-only patch.

```bash
kubectl fixora fix deployment/api -n prod
```

For scripts, use `--preview` or `-o json`, and explicitly select verification and delivery behavior. Bare `kubectl fixora` opens the interactive command chooser.

## Try a disposable demo

Use `kubectl fixora demo [oom|config|probe]` to create one labeled workload in a generated namespace, with default-deny ingress and egress, inspect the live analyzer finding, and display the regular guarded repair preview. The command asks before creating resources; `--yes` opts into creation for scripts, while `--preview` shows the fixture without creating it. The namespace is removed on success, errors, timeout, and interrupt using a UID precondition. If deletion fails, Fixora prints the exact namespace and a recovery command. Demo repairs are always preview-only.

**Effect:** Creates a temporary namespace, default-deny NetworkPolicy, and one test Deployment after explicit confirmation. Deletes the namespace on exit. It does not apply a repair.

```bash
kubectl fixora demo --preview
kubectl fixora demo config
kubectl fixora demo oom --yes
```

## Ask a follow-up and resume an incident

Use `ask` to investigate Kubernetes resources and analyzer findings in natural language. By default, it scans all namespaces; use `-n <namespace>` to narrow scope. Include workload and namespace names in the request to help Fixora resolve the exact live target. In an interactive terminal, Ask stays open for follow-up questions; type `/done` to finish. The conversation is saved locally and can be resumed with its session ID. Fixora chooses relevant analyzers from the question, broadens once if the inferred scan is inconclusive, and adds registry-wide, allow-listed summaries for live resources while preserving their namespace and identity. The summaries include selected operational facts such as readiness, workload images and resource requests, Service and route references, storage state, scaling bounds, policy report counts, and operator progression. Unknown fields and unavailable optional CRDs remain unknown; Fixora does not send raw objects to fill gaps. A repair preview still requires one exact target. Ask sends bounded, redacted evidence to the configured AI provider and saves a short local session summary so you can continue in a later command:

**Effect:** Reads scoped cluster evidence and may read bounded logs, sends bounded redacted context to the configured AI provider, and stores a local session summary. These questions do not apply cluster changes.

```bash
kubectl fixora ask "why is the API crashing?" -n payments
kubectl fixora ask --session <id> "what changed since my last question?"
kubectl fixora ask sessions list
kubectl fixora ask sessions delete <id>
```

A resumed turn is bound to the current cluster and revalidates the original resource before collecting fresh evidence. Missing, recreated, or re-owned targets are rejected. Session files live under `~/.fixora/<cluster-hash>/ask-sessions.json`, use private local permissions, keep bounded summaries rather than raw logs or Kubernetes objects, and expire after 30 days. Every AI-backed turn sends current redacted incident evidence and bounded prior-turn summaries to the configured provider. Review provider and data handling settings before use.

Text output shows a compact summary with a few cited signals; add `--proof` to display all bounded claims and evidence references, or use `-o json` for the complete structured result. A recovery is reported only when fresh analyzer evidence confirms a healthy target and its saved controller chain. If that identity evidence is missing, Fixora stops rather than claiming recovery.

Ask is preview-only. A repair request may open Fixora's guarded repair preview, but the model cannot authorize apply or delivery.
