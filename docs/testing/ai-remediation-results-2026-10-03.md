---
layout: default
title: AI-assisted remediation results
description: Historical validation results for AI-assisted workload repair.
permalink: /testing/ai-remediation-results/
section: testing
---

# AI-assisted remediation results — 2026-10-03

This follow-up validates Fixora's AI-assisted flow separately from the eight deterministic demo recoveries. Original workloads remain in `fixora-demo`; temporary failure variants use `fixora-ai-tests` on EKS `fixora-test`, us-east-1.

## Result and limits

The configured Gemini provider (`gemini-3.8-flash`) generated a concrete readiness-path repair for `Deployment/custom-readiness`. The application explicitly serves `/health` on port 9090; its probe queried `/not-ready`, receiving HTTP 404. Deterministic probe inference only corrects a mismatched numeric port and could not infer this path repair. Gemini explained the causal chain from the application configuration, probe events, and logs, proposed a path-only patch, and supplied verification/rollback advice. Fixora selected the AI candidate, passed shadow verification at 100% parity, applied it, and passed the rollout gate.

Follow-up live requests for liveness-induced restarts and an unspecified startup command returned HTTP 429, including sequential retries. Those calls fell back to deterministic diagnosis and made no changes. They are **not live AI validation successes**. The first liveness attempt caught the workload during a briefly Ready interval and correctly made no repair; the fixture was then adjusted so restart cycles cannot become Ready before the next liveness failure.

The temporary namespace was deleted after verification. Its manifests intentionally recreate failures, so applying them again resets the readiness repair too. All original eight demo Deployments and the supporting PostgreSQL Deployment remain available.

## Reusable behavior changes

- Non-AI probe diagnosis names the configured endpoint and Kubernetes' observed response when one container can be unambiguously identified. Anonymous historical events are not attributed across multiple probe-bearing containers.
- AI receives bounded live command/args, probes, ports, resources, security settings, storage references, and environment references. Literal environment values are omitted. Existing redaction and token-budget checks still apply. The bounded configuration JSON remains intact rather than being truncated into a fragment.
- AI diagnosis describes evidence, uncertainty, possible alternatives, the proposed repair, verification, rollback, and prerequisites. Diagnostic commands and caveats are displayed for review, never automatically executed.
- AI candidates are considered even when deterministic inference has produced a repair. Validation selects the change family from actual fields, independently of the initial failure category or deterministic patch template.
- Live resource identity and existing container names are checked. ConfigMap keys must exist; image proposals undergo repository/platform checks; cache mounts cannot overlay existing workload storage. Working deterministic candidates survive rejected or review-only AI alternatives.
- AI candidates require shadow verification before cluster delivery, including with `--quick`. Model confidence is preserved rather than raised to meet an apply threshold. Healthy/recovered workloads and explicit operator startup baselines are preserved. Source-managed changes remain review-only.
- Command/args changes without an approved healthy baseline, mixed change families, and other unsupported proposals remain source-review suggestions. A process becoming Ready does not establish correct application behavior. AI must not manufacture credentials or replace a workload with an idle loop to hide a failure.
- Structured `why`/`fix` output includes the evidence-based diagnosis and available AI explanation under `diagnosis`.

## Reproduce

```sh
source awsume fixora
kubectl apply -f test/demo-eks/ai-variants.yaml
./bin/kubectl-fixora why Deployment/custom-readiness -n fixora-ai-tests --no-ai
./bin/kubectl-fixora fix Deployment/custom-readiness -n fixora-ai-tests --ai --delivery cluster --yes --out /tmp/fixora-ai-readiness.yaml
./bin/kubectl-fixora fix Deployment/runtime-liveness -n fixora-ai-tests --ai --preview
./bin/kubectl-fixora fix Deployment/unknown-startup -n fixora-ai-tests --ai --preview
kubectl delete namespace fixora-ai-tests
```

Use one live provider request at a time and check for an AI assessment and AI-generated patch warning. An `--ai` invocation that reports provider failure and falls back does not establish that AI generated the repair.

Automated coverage includes unfamiliar failure categories, eligible deterministic alternatives, missing ConfigMap keys, wrong/duplicate live container identity, low confidence, recovered workloads, explicit baseline preservation, existing storage, source-managed workloads, non-template alternatives, mandatory shadow delivery, structured diagnosis, context bounding, and ambiguous probe attribution. Full Go tests, targeted race checks, and vet were run; the kind integration suite was not executed.
