# In-cluster Kubernetes diagnostics

The zero-argument ADK tool `investigate_live_kubernetes` runs in the application process. Set `K8S_AGENT_BACKEND` before starting each worker. Unset or exactly `kind` retains the [local KIND contract](walkthrough.md#access-and-evidence-boundaries). Exactly `in-cluster` selects the development Pod identity below. An empty, misspelled or unsupported value fails live collection. There is no probing or fallback. Restart workers to change modes. Preserve separate sessions and configuration for each deployment.

Both MCP transports serve only the historical file reader. STDIO forwards the explicit recognized backend name without Kubernetes connection settings. The reader needs no Kubernetes credentials. A same-container subprocess shares the operating system access of the application, so keep its file confinement and treat it as trusted code. Retain authenticated loopback for HTTP. Neither transport, a request, a file nor a model argument can choose the Kubernetes endpoint or identity.

## Contract for a future Pod

Use the approved [dev overlay](../deployment/kubernetes/overlays/dev/). Before enabling live reads, verify the actual `default/kubernetes` Service IP matches the expected first address in the reviewed dev Service range. This repository has no live discovery step. Stop on any discrepancy and review the pinned contract.

| Setting | Required value |
| --- | --- |
| Pod namespace | `ai-proj-k8s-dev` |
| Pod `serviceAccountName` | `ai-proj-k8s-dev-investigator` |
| ServiceAccount and Pod `automountServiceAccountToken` | `false` |
| Application environment | `K8S_AGENT_BACKEND=in-cluster` |
| Kubernetes-injected service environment | `KUBERNETES_SERVICE_HOST=10.90.1.1`, `KUBERNETES_SERVICE_PORT_HTTPS=443`, `KUBERNETES_SERVICE_PORT=443` if present |
| API-authenticated username | `system:serviceaccount:ai-proj-k8s-dev:ai-proj-k8s-dev-investigator` |
| Diagnostic namespace | `default` |

Use this **Pod spec fragment** only when the application Deployment is reviewed. It describes the volume contract and creates no objects by itself. Merge the mount into the application container. Keep the entire projection read-only and omit `subPath` so kubelet rotation works. Use the [container security settings](container.md) with `runAsUser`, `runAsGroup` and Pod `fsGroup` set to 10001. Verify both files are readable by the intended process, owned by root or its UID and have no group write, group execute or other permissions.

```yaml
volumes:
  - name: ai-proj-k8s-api
    projected:
      defaultMode: 0440
      sources:
        - serviceAccountToken:
            path: token
            expirationSeconds: 1800
        - configMap:
            name: kube-root-ca.crt
            items:
              - key: ca.crt
                path: ca.crt
containers:
  - name: investigator
    volumeMounts:
      - name: ai-proj-k8s-api
        mountPath: /var/run/ai-proj-k8s/api
        readOnly: true
```

Omit the audience to use the Kubernetes API server default. Kubelet projects the namespace CA without granting the investigator ConfigMap reads. The transport opens the fixed directory and pins one local `..data` generation per collection. It verifies the public links, opens regular children without following additional links and caps the token at 16 KiB and CA at 64 KiB. A rotation race that removes the files fails the call. The next invocation opens the new generation. No token is persisted or refreshed by the application. Local subject and lifetime checks reject malformed, expired, future-issued or longer-than-one-hour tokens. Only the API can authenticate them.

HTTPS verifies the Service IP against the projected CA. The sole POST is a non-persistent [SelfSubjectReview](https://kubernetes.io/docs/reference/access-authn-authz/authentication/#self-subject-review) at `/apis/authentication.k8s.io/v1/selfsubjectreviews` before any diagnostic reads. If cluster policy denies this self-check, stop and review the built-in authenticated-user permissions. No RBAC is added by the application. A successful response identifies the workload. The `in-cluster` context is a mode label and does not attest a GKE cluster name.

Google Workload Identity Federation supplies ADC for Google APIs separately. Never use the node identity, Google OAuth tokens or an operator kubeconfig for Kubernetes collection. Control who can run Pods under this ServiceAccount. Historical memory is scoped by app and authenticated operator with a separate in-cluster key. Existing KIND keys remain valid. Replicas or clusters using the same mode, app, operator and store can share historical topics. Isolate stores across trust boundaries. A match has unknown cluster provenance and cannot satisfy live evidence checks.

## Bounds and failure semantics

The existing locked `aiohttp` client provides streamed chunks, explicit TLS context, request deadlines and retry control. The official Python client would require another dependency and custom configuration for the projection, bounded response handling and transport policy. The small fixed REST surface needs no discovery, model deserialization or credential plugin. The collector disables redirects, proxy/environment discovery, cookies, transparent decompression and connection retries.

- At most 20 API attempts including identity, five seconds per request and a 30-second collection budget. Deadlines bound network waits with elapsed-time checks between requests and at completion. They cannot preempt local CPU or filesystem stalls.
- JSON bodies are capped at 512 KiB. One page of up to 200 objects is permitted per list. Continuation or remaining items invalidate that list. An invalid or incomplete Pod list fails collection. A complete zero-unhealthy result describes only this namespace and snapshot.
- Reads cover Pod get/list, current and previous logs, Pod UID-filtered event lists, and apps/v1 ReplicaSet and Deployment get/list. The current ownership walk gets the named Deployment. It lists ReplicaSets to compare retained revisions.
- At most two unhealthy Pods, two containers each, 25 lines and 1,800 bytes per log tail, five events per Pod and five retained ReplicaSets. Name, namespace and owner UID checks, rollout projection and screening are shared with KIND. Optional evidence failures produce explicit errors or missing history. TLS verification failures, access denial and redirects abort collection. Failed live collections cannot complete a required live investigation or write memory.
- Filtered output remains untrusted. Never assume arbitrary application data is safe to send to a model. Use approved workloads and review the existing [evidence precautions](walkthrough.md#access-and-evidence-boundaries).

## Controlled acceptance after deployment review

Serving requires [Google OIDC and the authenticated operator client](operator_authentication.md). Direct collector tests remain independent of human authentication.

1. Reconfirm the [isolated GKE context, annotation and effective RBAC](../deployment/README.md#operator-only-admission-and-apply). Verify the API Service address and issuer policy separately. Stop on unexpected access.
2. In a separately authorized temporary workload, use the reviewed image, projected volume and runtime identity. Leave memory disabled. Invoke the direct collector without Gemini. Inspect only the result status, context, verified identity, namespace, counts and sanitized error categories. Never print the token, CA, headers or raw responses.
3. Repeat after kubelet rotation in the same process. Verify the self-review and that audit records show only the approved reads. Check healthy and approved failing workload cases, current and previous logs, Pod event correlation and ownership. Verify timeout, missing projection and wrong identity rejection in isolated test conditions.
4. Separately approve any paid inference or managed memory acceptance. Verify `require_live`, report completion, authenticated comparisons and existing budgets. Remove temporary workload resources under operator control. Keep the persistent infrastructure and Memory Bank intact.
