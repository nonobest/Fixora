---
layout: default
title: Get started
description: Build Fixora from the current repository source, select a Kubernetes context, and complete a safe first investigation.
permalink: /get-started/
section: get-started
---

# Get started

Fixora is a local `kubectl` plugin. It uses your kubeconfig and your existing Kubernetes permissions; there is no Fixora account or hosted control plane.

## 1. Build from the current source

This repository does not have a published release yet. Build the current source branch with Go 1.26.12.

**Effect:** Clones source and builds a local executable. It does not access a cluster.

```bash
git clone --branch codex/fixora-cli-latest https://github.com/nonobest/Fixora.git
cd Fixora
make build
./bin/kubectl-fixora version
```

You need `kubectl` and a working kubeconfig. Building from source uses the Go version in [`go.mod`](https://github.com/nonobest/Fixora/blob/codex/fixora-cli-latest/go.mod). Helm or Kustomize are needed only for the matching source workflows. AI credentials are optional.

## 2. Choose the target deliberately

Check your active context and available permissions before reading production resources. `-n` limits a namespaced investigation; `--context` selects another kubeconfig context without changing your default.

**Effect:** Reads local kubeconfig, then reads cluster status and capability information.

```bash
kubectl config current-context
kubectl fixora status --context my-cluster -n payments
```

The [RBAC example](https://github.com/nonobest/Fixora/blob/codex/fixora-cli-latest/docs/rbac.yaml) includes a read-only ClusterRole and a separate optional shadow Role. Tailor its permissions to your workflow. Missing permission or optional CRDs can reduce coverage.

## 3. Scan and explain

**Effect:** Reads workload status, Events, related resources, and bounded container logs in `payments` by default. It does not change cluster objects. Add `--include-logs=false` to each incident command when logs must not be read; that also removes log evidence from the diagnosis.

```bash
kubectl fixora scan -n payments --context my-cluster
kubectl fixora why deployment/payments-api -n payments --context my-cluster --proof
```

Read the proof and confidence alongside the proposed cause. The explanation can be incomplete when RBAC, Events, or workload history are unavailable. To request AI analysis, [configure a provider]({{ '/guides/ai/' | relative_url }}) and pass `--ai`; verify its answer against the cluster evidence.

## 4. Preview a concrete fix

Start with a resource and explicit patch inputs. A plan with unresolved placeholders may remain review-only.

**Effect:** Reads cluster evidence, including bounded logs by default, and prepares a local preview. Use `--include-logs=false` to skip logs. `--preview` does not apply a production patch or complete shadow verification.

```bash
kubectl fixora fix deployment/payments-api -n payments --container api --image ghcr.io/example/payments:v1.2.3 --preview
```

Continue with the [incident workflow]({{ '/guides/incident-workflow/' | relative_url }}) and [safety model]({{ '/safety/' | relative_url }}) before selecting a delivery mode.
