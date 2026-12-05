## Incident summary

A live cluster inspection of the `default` namespace in context `kind-k8s-ai-agent-vs` discovered two unhealthy pods:
1. `crashloop-pod-vs`: A standalone pod in `CrashLoopBackOff` repeatedly failing on startup with a database connection error.
2. `ai-proj-nginx-rollout-6d785569f-wqckr`: A Deployment-managed pod in `CrashLoopBackOff` following a rollout attempt, causing the Deployment `ai-proj-nginx-rollout` to stall and exceed its progress deadline (`ProgressDeadlineExceeded`).

The inspection query was bounded to the `default` namespace with bounded log tails. No collection errors or omitted pods were reported (`pods_omitted: 0`, `unhealthy_count: 2`).

---

## Affected resources

- **Standalone Pod**:
  - `crashloop-pod-vs` (Namespace: `default`, Node: `k8s-ai-agent-vs-worker`) — No owning controller.
- **Deployment & Managed ReplicaSets**:
  - Deployment: `ai-proj-nginx-rollout` (Namespace: `default`, generation 2, observed generation 2).
  - Desired / Affected Revision (Revision 2): ReplicaSet `ai-proj-nginx-rollout-6d785569f` (Creation timestamp: `2026-12-05T08:06:11Z`, replicas: 1, ready: 0, available: 0).
  - Previous Available Revision (Revision 1): ReplicaSet `ai-proj-nginx-rollout-5df694dc66` (Creation timestamp: `2026-12-05T08:02:50Z`, replicas: 1, ready: 1, available: 1).
  - Failed Pod (Revision 2): `ai-proj-nginx-rollout-6d785569f-wqckr` (Node: `k8s-ai-agent-vs-worker`).

---

## Supporting evidence

- **`crashloop-pod-vs`**:
  - **Status & State**: Phase `Running`, `ready: false`, state `waiting: CrashLoopBackOff`. The container has restarted 597 times. The last state was `terminated` with exit code `1` (reason: `Error`, finished at `2026-12-05T09:26:36Z`).
  - **Logs**: Both current and previous log tails show:
    ```
    2026-12-05T09:26:36.722537321Z ERROR: Database connection refused
    ```
  - **Events**: Warning event `BackOff` recorded 1,443 times (`Back-off restarting failed container crashloop-pod-vs in pod crashloop-pod-vs_default...`).
- **`ai-proj-nginx-rollout` Rollout & Pod `ai-proj-nginx-rollout-6d785569f-wqckr`**:
  - **Rollout Configuration Changes**: Comparing revision 1 to revision 2 indicates changes to both `image` (from `docker.io/library/nginx:1.28.0-alpine@sha256:30f1c...` to `docker.io/library/nginx:1.28.1-alpine@sha256:52e3a...`) and container startup `args`.
  - **Deployment Status**: Condition `Available` is `True` (`MinimumReplicasAvailable`), as the old ReplicaSet `ai-proj-nginx-rollout-5df694dc66` coexists with 1 available replica. However, condition `Progressing` is `False` with reason `ProgressDeadlineExceeded` (`ReplicaSet "ai-proj-nginx-rollout-6d785569f" has timed out progressing`).
  - **Pod Status & State**: State `waiting: CrashLoopBackOff` with 20 restarts. Terminated with exit code `1`.
  - **Logs**: Container `nginx` startup logs show entrypoint scripts completing, followed by an immediate fatal error:
    ```
    2026/12/05 09:25:41 [emerg] 1#1: open() "/etc/nginx/ai-proj-nginx-rollout-missing.conf" failed (2: No such file or directory)
    nginx: [emerg] open() "/etc/nginx/ai-proj-nginx-rollout-missing.conf" failed (2: No such file or directory)
    ```
  - **Events**: Warning events include readiness probe failures (`Get "http://10.244.2.3:80/": dial tcp 10.244.2.3:80: connect: connection refused`) and repeated `BackOff` restarting container `nginx`.

---

## Probable root cause

1. **Deployment `ai-proj-nginx-rollout` failure**:
   - The failure correlates directly with the modified container startup fields (`args`).
   - Nginx exits immediately because it was instructed to load a configuration file (`/etc/nginx/ai-proj-nginx-rollout-missing.conf`) that does not exist in the container filesystem. The failure is supported by the log error `[emerg] open() "/etc/nginx/ai-proj-nginx-rollout-missing.conf" failed (2: No such file or directory)`. The image bump co-occurred, but the missing configuration path referenced in startup parameters is the concrete cause of container termination.
2. **Pod `crashloop-pod-vs` failure**:
   - The container exits with code 1 due to an application-level connection failure indicated by `ERROR: Database connection refused`. This is an application connection symptom and does not verify an actual database outage.

---

## Recommended remediation

1. **For `ai-proj-nginx-rollout`**:
   - **Immediate rollback (mitigation)**: Roll back to revision 1 (`kubectl rollout undo deployment/ai-proj-nginx-rollout --to-revision=1`) to restore steady-state rollout health if desired, though the old ReplicaSet is currently maintaining 1 available replica.
   - **Correct configuration**: Inspect the Deployment manifest's `args` and volume mounts. Either remove the reference to `-c /etc/nginx/ai-proj-nginx-rollout-missing.conf` or mount the required ConfigMap/Secret to that exact path.
2. **For `crashloop-pod-vs`**:
   - Verify network connectivity, target database host, port, and endpoint availability from within the cluster.
   - Inspect the pod's environment variables or configuration to verify that connection parameters (host, port, credentials) are accurately configured.
   - Because this is a standalone pod without an owner controller, consider managing it via a Deployment or Job once connectivity is restored.

---

## Missing evidence and uncertainty

- **Application Traffic Verification**: While Kubernetes reports 1 available replica on the old ReplicaSet `ai-proj-nginx-rollout-5df694dc66`, availability is solely a controller status signal; end-user or ingress application traffic was not directly tested or verified.
- **Database Status**: The log entry `ERROR: Database connection refused` in `crashloop-pod-vs` demonstrates only an application-level connection failure symptom; it is unknown whether the database service is down, unreachable via network policy/DNS, or misconfigured.
- **Deployment History Completeness**: Revision timestamps reflect ReplicaSet creation dates (`2026-12-05T08:06:11Z` for rev 2 and `2026-12-05T08:02:50Z` for rev 1). Only retained ReplicaSets were visible; earlier revisions, if any existed, were pruned and are unknown.
- **Cluster Scope**: The investigation was constrained to the `default` namespace; cluster-wide node status, network policies, or resources in other namespaces were not gathered.
