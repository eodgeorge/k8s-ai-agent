# NGINX diagnostic rollout workloads

These Kustomize manifests provide controlled healthy and failing `Deployment` revisions for live GKE acceptance testing of the Kubernetes AI Agent's in-cluster diagnostic collector.

The diagnostic workloads live separately from the agent identity and RBAC manifests:

- **Agent namespace**: `ai-proj-k8s-dev` (ServiceAccount `ai-proj-k8s-dev-investigator`, managed under [deployment/kubernetes/overlays/dev](../deployment/kubernetes/overlays/dev/)).
- **Collector target namespace**: `default` (read-only cross-namespace `Role` and `RoleBinding` scoped to `default`).
- **Workload namespace**: `default` (managed independently under `deployment/kubernetes/workloads/nginx-rollout/`).

Applying the agent overlay never deploys the diagnostic workload or introduces a failing rollout.

## Architecture and lifecycle

```text
deployment/kubernetes/workloads/nginx-rollout/
  image/                        # Hardened unprivileged NGINX image build inputs (separate lifecycle)
  base/
    deployment.yaml             # Environment-neutral Deployment specification
    kustomization.yaml          # Common recommended labels (includeTemplates: true)
  overlays/
    dev-healthy/
      kustomization.yaml        # Pins dev namePrefix, default namespace, image digest and dev labels
      patches/.gitkeep          # No patches; preserves upstream default startup command and args
    dev-failing/
      kustomization.yaml        # Same identity, labels, image digest and security settings as dev-healthy
      patches/missing-config.yaml # Adds controlled missing-config args to container nginx
```

No `staging` or `production` failure overlays exist. No `Service`, `Ingress`, `LoadBalancer`, `NodePort`, `PersistentVolumeClaim`, `Secret`, `ConfigMap`, `ServiceAccount`, `Role`, `RoleBinding` or cloud resources are created.

## Immutable image provenance

Both development overlays use Kustomize `images` transformations to substitute the base placeholder `ai-proj-k8s-nginx` with the published, digest-pinned image built from [docs/nginx_workload_image.md](nginx_workload_image.md):

```text
europe-west2-docker.pkg.dev/agent-k8s-management-516108/ai-proj-k8s-dev-registry/ai-proj-k8s-nginx@sha256:b0c4499f9ab59357ab9f18bfcec720dd99be1d54dbcbb9c901fb701f329d79f9
```

Both revisions use the exact same image digest so rollout diagnosis verifies startup-field change detection (`args`) rather than image drift.

## Security controls and `emptyDir` notes

- Pod `automountServiceAccountToken: false` and no `serviceAccountName` (does not use `ai-proj-k8s-dev-investigator` and holds no Kubernetes or Google Cloud permissions).
- Pod `securityContext`: `runAsNonRoot: true`, `runAsUser: 101`, `runAsGroup: 101`, `fsGroup: 101`, `seccompProfile.type: RuntimeDefault`.
- Container `securityContext`: `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`.
- Resource requests/limits (initial development settings): `50m`/`32Mi` requests, `500m`/`128Mi` limits.
- Writable memory-backed `emptyDir` mounted at `/tmp` with `sizeLimit: 32Mi` for NGINX temporary files and PID storage.

> [!NOTE]
> The earlier offline Docker validation ([ci_nginx_workload.sh](../scripts/ci_nginx_workload.sh)) mounted `/tmp` with `--tmpfs /tmp:rw,noexec,nodev,nosuid,size=32m,uid=101,gid=101,mode=0700`. Standard Kubernetes `emptyDir` does not expose per-volume `noexec`, `nodev`, `nosuid` or `mode=0700` mount options. Ownership is managed via `fsGroup: 101` and `runAsUser`/`runAsGroup: 101`, `sizeLimit: 32Mi` is enforced by kubelet eviction rather than a hard kernel mount option, and memory-backed `emptyDir` usage counts against the container's `128Mi` memory limit. Hardening therefore relies on `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, dropped capabilities and `RuntimeDefault` seccomp.

## Expected rollout behaviour and diagnostic evidence

The `dev-failing` overlay patches only `args` on container `nginx`:

```yaml
args:
  - nginx
  - -g
  - "daemon off;"
  - -c
  - /etc/nginx/ai-proj-nginx-rollout-missing.conf
```

This matches the controlled failure verified against the published image (NGINX logs `open() "/etc/nginx/ai-proj-nginx-rollout-missing.conf" failed (2: No such file or directory)` and exits with code `1`).

With `replicas: 1`, `revisionHistoryLimit: 2`, `progressDeadlineSeconds: 60`, and `RollingUpdate` (`maxUnavailable: 0`, `maxSurge: 1`):

- **Controlled failure**: The previous healthy Pod remains available while the failing replacement Pod enters restart backoff. Two ReplicaSets exist under `ai-proj-k8s-dev-nginx-rollout` during the stalled rollout (no automatic rollback is configured).
- **Evidence available to the collector (`default` namespace)**:
  - Unhealthy replacement Pod status, readiness failure, restart count and `CrashLoopBackOff`/waiting state.
  - Current and previous container logs showing the missing-configuration `[emerg]` error.
  - Pod UID-correlated warning events (`BackOff`, etc.).
  - Deployment `ai-proj-k8s-dev-nginx-rollout` rollout status (`ProgressDeadlineExceeded` after 60s) and retained ReplicaSet history.
  - `desired_vs_previous` comparison reporting identical `previous_image`/`desired_image` digests and `changed_fields: ["args"]` (without retaining raw argument values).

### Controlled failure versus unexpected infrastructure failure

| Signal | Expected controlled failure | Unexpected infrastructure failure |
| --- | --- | --- |
| Container exit code | `1` | Non-`1` codes (e.g., `137` OOMKilled, `126`/`127` runtime error) |
| NGINX log error | `open() "/etc/nginx/ai-proj-nginx-rollout-missing.conf" failed (2: No such file or directory)` | `ImagePullBackOff`, `ErrImagePull`, permission denied, read-only `/tmp`, bind/port errors, node scheduling failures |
| Healthy replica | Remains Ready and Serving (`maxUnavailable: 0`) | Also evicted, unready or unschedulable |
| Image digests | Identical across both ReplicaSets | Mismatched or failed registry pull |

Stop and investigate if any unexpected infrastructure failure appears.

## Offline rendering

```bash
KUBECONFIG=/dev/null kubectl kustomize deployment/kubernetes/workloads/nginx-rollout/overlays/dev-healthy
KUBECONFIG=/dev/null kubectl kustomize deployment/kubernetes/workloads/nginx-rollout/overlays/dev-failing
.venv/bin/python -m pytest -q tests/deployment
```

## Operator commands (live GKE — operator-controlled only)

Always verify the exact GKE project, zone, cluster and kubeconfig context before any live operation. Never deploy from CI or against an unexpected context.

```bash
set -euo pipefail
project=agent-k8s-management-516108
zone=europe-west2-a
cluster=ai-proj-k8s-dev-gke
expected_ctx="gke_${project}_${zone}_${cluster}"
test "$(kubectl config current-context)" = "$expected_ctx"

# 1. Deploy healthy baseline (revision 1)
kubectl --context="$expected_ctx" apply --dry-run=server \
  -k deployment/kubernetes/workloads/nginx-rollout/overlays/dev-healthy
kubectl --context="$expected_ctx" apply \
  -k deployment/kubernetes/workloads/nginx-rollout/overlays/dev-healthy
kubectl --context="$expected_ctx" rollout status deployment/ai-proj-k8s-dev-nginx-rollout \
  -n default --timeout=90s

# 2. Trigger controlled failing rollout (revision 2; stalls by design)
kubectl --context="$expected_ctx" apply --dry-run=server \
  -k deployment/kubernetes/workloads/nginx-rollout/overlays/dev-failing
kubectl --context="$expected_ctx" apply \
  -k deployment/kubernetes/workloads/nginx-rollout/overlays/dev-failing
kubectl --context="$expected_ctx" get deployment,replicaset,pod -n default \
  -l app.kubernetes.io/instance=ai-proj-k8s-dev-nginx-rollout

# 3. After investigation, recover using the healthy overlay
kubectl --context="$expected_ctx" apply \
  -k deployment/kubernetes/workloads/nginx-rollout/overlays/dev-healthy
kubectl --context="$expected_ctx" rollout status deployment/ai-proj-k8s-dev-nginx-rollout \
  -n default --timeout=90s

# 4. Cleanup using the healthy overlay
kubectl --context="$expected_ctx" delete \
  -k deployment/kubernetes/workloads/nginx-rollout/overlays/dev-healthy --ignore-not-found
```
