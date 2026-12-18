# Synthetic EKS demo prerequisites and repair baselines

These fixtures support the remaining tests in namespace `fixora-demo`. All Secret values are synthetic and public test values. PostgreSQL is exposed only by an in-cluster Service, uses ephemeral emptyDir storage, and is not a production database.

## Setup versus repair

`prerequisites.yaml` creates the missing Secret, an ephemeral PostgreSQL Deployment/Service, and an explicit connection ConfigMap. Creating the named Secret resolves `missing-config-demo` without a workload patch; Fixora then reports the workload as healthy.

`dependency-fixture-setup.yaml` makes the demo client's connectivity check long-running while retaining its broken DB_HOST/DB_PORT literals. The original one-shot command can terminate even after a successful connection, which is unsuitable for a Deployment. The annotation `fixora.io/connection-configmap` identifies the intended endpoint source; Fixora does not guess a database from arbitrary Services.

`crashloop-healthy.yaml` supplies an explicit startup baseline for the same Deployment/container/image. Its HTTP server writes and serves a synthetic test page. `startup-baseline-pod.yaml` verifies that exact command with an HTTP readiness probe before restoration.

## Reproduce

Authenticate with `awsume fixora`, then run from the repository root:

```sh
kubectl apply -f test/demo-eks/prerequisites.yaml
kubectl rollout status deployment/postgres-demo -n fixora-demo --timeout=120s
kubectl apply --server-side --field-manager=fixora-demo-setup --force-conflicts -f test/demo-eks/dependency-fixture-setup.yaml
kubectl apply -f test/demo-eks/startup-baseline-pod.yaml
kubectl wait --for=condition=Ready pod/fixora-startup-baseline -n fixora-demo --timeout=90s

./bin/kubectl-fixora fix Deployment/missing-config-demo -n fixora-demo --no-ai --preview
./bin/kubectl-fixora fix Deployment/dependency-demo -n fixora-demo --no-ai --delivery cluster --yes --out /tmp/fixora-dependency.yaml
./bin/kubectl-fixora fix Deployment/crashloop-demo -n fixora-demo --no-ai --startup-baseline test/demo-eks/crashloop-healthy.yaml --delivery cluster --yes --out /tmp/fixora-startup.yaml

kubectl delete pod fixora-startup-baseline -n fixora-demo
```

Both inferred connection repairs and explicit startup restorations require shadow verification. Startup restoration changes only command/args and rejects AI revisions or edits that diverge from the supplied baseline. It does not infer arbitrary application commands.

## MCP workload repair coverage

MCP uses the same repair planner and per-target preview/shadow/apply gates. In `fixora-demo`, investigate each unhealthy workload separately; Fixora does not bulk-apply a namespace scan.

| Workload case | MCP repair path | Guardrail |
| --- | --- | --- |
| A misspelled ConfigMap reference with one close match and the required key | Preview the inferred reference correction | Exact preview, shadow receipt, operator confirmation |
| A database client with a reviewed Service endpoint | Preview only the `DB_HOST`/`DB_PORT` change after confirming the intended Service | Ready Service endpoints, same-namespace shadow approval when needed, shadow receipt |
| `crashloop-demo` startup command | Supply `crashloop-healthy.yaml` as `startupBaselineYAML` | Same workload identity and images, one failing container, shadow receipt |
| A genuinely missing Secret or missing key/value | MCP explains the missing dependency; the operator restores it from the approved secret/configuration source | Fixora does not invent or print secret values |

The healthy `postgres-demo` and `fixora-startup-baseline` resources are dependencies/verifiers, not repair targets. After shadow verification, MCP applies only the reviewed patch for that one workload and reports rollout status.

The dependency client checks TCP connectivity; it does not test SQL queries or database authentication. Deleting the prerequisites will break workloads that depend on them, so retain them until the demo cluster is torn down.

Use your own approved source values and healthy workload baseline for real workloads. These synthetic fixtures are only for Fixora CLI testing.
