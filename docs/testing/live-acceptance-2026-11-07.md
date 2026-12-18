---
layout: default
title: Live acceptance checkpoint
description: Historical live cluster acceptance checkpoint for Fixora.
permalink: /testing/live-acceptance-2026-11-07/
section: testing
---

# Live acceptance checkpoint — 2026-11-07

This checkpoint records live validation of the merged Fixora main snapshot
(`c2f00ee`). It supplements the historical Deployment-only EKS run dated
2026-10-03; it does not replace the Kind acceptance suite.

## Environment

- AWS region: `us-east-1`
- EKS cluster: `fixora-test`
- Kubernetes control plane: `1.36`; worker nodes reported `v1.36.5-eks-6e7947a`
- Two EKS managed worker nodes; both reported `Ready`
- VPC CNI add-on: `v1.23.2-eksbuild.10`, `ACTIVE`, with no add-on configuration
  values. NetworkPolicy enforcement was not enabled for this cluster.
- EBS CSI add-on: `v1.67.2-eksbuild.1`, `ACTIVE`
- Container runtime for local tests: unavailable (`docker` is not installed),
  so disposable Kind/Calico harnesses could not run.

The cluster was recreated from the isolated `infra/eks-test` Terraform root.
The reviewed plan contained 62 creates, zero changes, and zero destroys; apply
completed with 62 resources added. The cluster remains active for continued
Fixora testing, and its EKS, EC2, NAT, and public IPv4 resources continue to
incur AWS charges while running.

## Results

### PVC policy acceptance on EKS

`hack/e2e-pvc.sh` passed against `fixora-test` with the current main binary. It
verified the EBS CSI controller and node plugin, preview/refusal behavior,
policy-bound StorageClass assignment, 1Gi-to-2Gi expansion within a 3Gi
maximum, and filesystem resize completion. The script removed its unique test
namespace, PVs, and temporary StorageClass. A follow-up read confirmed only
the cluster's original `gp2` StorageClass remained.

### Deployment diagnosis previews

The eight synthetic Deployment fixtures were restored in `fixora-demo` with
the approved synthetic PostgreSQL and Secret prerequisites. The current binary
ran `fix --no-ai --preview -o json` for each workload; every command exited
successfully and made no changes.

| Workload | Observed diagnosis | Plan result |
|---|---|---|
| `crashloop-demo` | `CrashLoopBackOff` | Correctly review-only without a startup baseline |
| `dependency-demo` | `DatabaseUnreachable` | Concrete env repair candidate |
| `imagepull-demo` | `ImagePullBackOff` | Concrete image repair candidate |
| `missing-config-demo` | `CreateContainerConfigError` | Concrete ConfigMap-reference candidate |
| `oomkilled-demo` | `OOMKilled` | Concrete resource repair candidate |
| `pending-demo` | `Pending` | Concrete resource/placement candidate |
| `probe-demo` | `ProbeFailure` | Concrete probe repair candidate |
| `security-demo` | `PermissionDenied` | Concrete filesystem repair candidate |

`postgres-demo` and `fixora-startup-baseline` reached Ready. The dependency
fixture uses its explicit ConfigMap annotation and a long-running client
command. These tests were previews only; the broken scenarios remain available
for future operator-led repair checks.

### Ask and AI provider behavior

The configured Gemini model is `gemini-3.8-flash`. A live Ask diagnosis and a
separate `why --ai` call both timed out during `generateContent`; no AI answer
or preview was produced. Authenticated model metadata returned HTTP 200 and
`countTokens` returned HTTP 200 in about 0.2 seconds. A tiny `generateContent`
probe timed out after 30 seconds. The AI doctor reported `ok`, but the current
doctor checks Gemini configuration only and does not test generation. This
isolates the observed failure to the generation path or its upstream service;
it does not establish why that service stalled.

## Remaining live acceptance

- Run the HPA, PDB, Service-routing, NetworkPolicy, and shadow-isolation live
  harnesses. Their existing scripts require a local Kind cluster; Docker is
  unavailable here. NetworkPolicy tests additionally require Calico, which is
  not installed in the EKS cluster.
- Exercise controller repair and rollback paths for StatefulSet, DaemonSet,
  Job, and CronJob against a live API server.
- Verify Helm source rendering and guarded source writes end to end.
- Re-run Ask and the AI provider matrix after Gemini `generateContent` is
  responsive; include provider/model and response mode in the result record.
