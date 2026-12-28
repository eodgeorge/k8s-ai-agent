# Google operator authentication

## Trust boundaries

Serve the reviewed `k8s_investigator.fast_api_app:app` entry point. Its ASGI
middleware authenticates the operator before request processing, session
creation, model calls, tools or memory. Standalone ADK commands and separate
servers do not inherit this gate. Do not expose them alongside a secure server.

- A human operator presents a Google ID token for one dedicated desktop client.
  The verified Google issuer and subject determine the local allowlist entry.
  Email, forwarded headers and request IDs confer no access.
- The [projected Kubernetes identity](in_cluster_diagnostics.md) authenticates
  diagnostic reads under namespace-scoped RBAC. A human's kubectl access to
  establish a tunnel is an independent administrative permission.
- The Google runtime service account uses Workload Identity Federation and
  ADC for Vertex AI and optional Memory Bank. No operator credential is
  forwarded to those services, the model, MCP or the Kubernetes collector.
  The separate MCP loopback capability remains required for HTTP transport.

## Server configuration

Set trusted process configuration before startup. Restart every replica after
changes. Missing or invalid mandatory settings prevent startup.

| Variable | Accepted values |
| --- | --- |
| `K8S_AGENT_BACKEND` | Unset or `kind` for development, `in-cluster` for the Pod |
| `K8S_AGENT_AUTH_MODE` | `google-oidc` required in-cluster and optional on KIND. Only KIND allows unset or `local-kind` for trusted local use |
| `K8S_AGENT_OIDC_AUDIENCE` | Required in secure mode. One case-sensitive Google client ID matching `[A-Za-z0-9][A-Za-z0-9_-]*\.apps\.googleusercontent\.com`, at most 256 characters |
| `K8S_AGENT_OPERATOR_POLICY` | Required in secure mode. A nonempty JSON object of canonical principal IDs to single roles. Maximum 256 entries and 32,768 UTF-8 bytes. Duplicate keys, wildcards as roles and unknown roles fail startup |

Synthetic configuration for the future application process follows.

```bash
export K8S_AGENT_BACKEND=in-cluster
export K8S_AGENT_AUTH_MODE=google-oidc
export K8S_AGENT_OIDC_AUDIENCE=123456789012-example.apps.googleusercontent.com
export K8S_AGENT_OPERATOR_POLICY='{"https://accounts.google.com|100000000000000000001":"investigator","https://accounts.google.com|100000000000000000002":"memory-operator"}'
```

Use the canonical issuer exactly as shown. Subjects are 1–255 printable ASCII
characters excluding spaces, @ and the vertical bar. Keys are literal matches.
Protect policy integrity and operator privacy. Never put the desktop JSON or
Google ID tokens in the server configuration.

The server uses google-auth to verify RS256 signatures and Google's two issuer
spellings. It checks the exact audience, authorized party (`azp`) when present,
subject, issuance, expiry and optional `nbf`. Maximum lifetime is 3,900 seconds
with five seconds of clock tolerance. Keep clocks synchronized. Both issuers
normalize to `https://accounts.google.com`. Authorization headers are stripped
before forwarding authenticated requests to the application.

## Routes and roles

Only GET `/healthz`, GET `/readyz` and POST `/investigate` are available in
secure mode. Health indicates process availability. Readiness checks local
startup and configuration without contacting Google or testing dependencies.
ADK UI, native API, SSE, sessions, artifacts, A2A and documentation return
404. WebSockets close with 1008. Wrong methods on allowed paths return 405.
Local KIND retains its existing development routes. Bind those to loopback.

Send exactly one `Authorization: Bearer <Google ID token>` header. Both
`investigator` and `memory-operator` may submit ordinary investigations.
Only `memory-operator` may also request one `X-Investigation-Memory` action
from `remember`, `agent`, `OOMKilled`, `CrashLoopBackOff` or `ImagePullBackOff`.
Authorization does not enable a memory backend. See the [memory controls](../README.md).
The application hashes the canonical principal and prefixes in-cluster keys
with `in-cluster-`. Original local key derivation is unchanged. Multiple clusters
using the same app, backend mode and store can share history. Separate stores
across trust boundaries. Comparisons require fresh verified live evidence.

| HTTP | Meaning |
| --- | --- |
| 400 | Unsupported or duplicate memory action after authentication |
| 401 | Missing, malformed, duplicate or invalid ID token |
| 403 | Verified subject absent from policy or insufficient role |
| 503 | Verification infrastructure unavailable or server unready |

Normal request validation, report completion and model failure responses still apply.

## Desktop registration and onboarding

1. Have an authorized administrator configure the Google OAuth consent audience
   and register a dedicated [Desktop app client](https://developers.google.com/identity/protocols/oauth2/native-app).
   Restrict eligible users and testing access. Distribute its installed-client
   JSON privately outside the repository with owner-only permissions or Windows
   ACLs. Check the client ID independently. The file must supply client ID,
   client secret, Google's accounts authorization URL and
   `https://oauth2.googleapis.com/token`. No service account key is involved.
2. Install the operator extra in a trusted workstation checkout. Use the same
   approved client ID on the server. Ordinary gcloud identity tokens may have
   a different audience and are unsuitable for this workflow.

   ```bash
   uv sync --locked --extra operator --inexact
   client="$HOME/.config/ai-proj/desktop.json"
   .venv/bin/python scripts/operator_client.py whoami --client-config "$client"
   ```

3. Sign in privately. The client requests only `openid` with online access,
   PKCE S256, random state and a single ephemeral IPv4 loopback callback.
   It verifies the returned token before use. `whoami` intentionally displays
   only the canonical ID. Independently confirm ownership with the operator
   through a trusted channel before adding the least privileged role. Protect
   this identifier as personal data. Never request a token or callback URL.
4. Remove the exact policy entry and restart all replicas to revoke application
   access. For the last entry, stop serving until a valid policy is available.
   Existing requests can finish. Removal does not erase historical data.
   There is no per-token revocation lookup or replay database.

On WSL, add `--no-browser` and open the one-time authorization URL privately in
the Windows browser. Windows must forward localhost to the WSL callback. Keep
the terminal private and avoid logging the URL. If loopback forwarding fails,
run the client and tunnel together on Windows using
`.venv\Scripts\python.exe scripts\operator_client.py` with a Windows config
path. Never open the callback on all interfaces. The callback wait is 180
seconds. Each command signs in anew. The client stores no refresh or ID token.

## Controlled port-forward acceptance

Retire unauthenticated GKE calls through `scripts/live_acceptance.py`. Keep
that workflow for trusted local KIND. Upgrade the image and set all secure
variables together. Never switch a Pod to local mode to recover access.

After separate deployment approval, verify the expected context and approved
Pod identity through the [deployment procedure](../deployment/README.md).
Use a trusted workstation with an unoccupied loopback port. Replace the Pod
placeholder with the reviewed running Pod. Stop if forwarding fails.

```bash
ctx=gke_agent-k8s-management-516108_europe-west2-a_ai-proj-k8s-dev-gke
test "$(kubectl config current-context)" = "$ctx" &&
kubectl --context "$ctx" -n ai-proj-k8s-dev port-forward \
  --address 127.0.0.1 pod/REVIEWED_POD 8000:8080
```

In another terminal verify both probes return 200, docs return 404 and an
anonymous investigation returns 401 before authorizing any paid request.

```bash
for path in healthz readyz docs; do
  curl --noproxy '*' -sS -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:8000/$path"
done
curl --noproxy '*' -sS -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:8000/investigate
```

Only after inference approval, run one investigation with the tunnel active.

```bash
client="$HOME/.config/ai-proj/desktop.json"
.venv/bin/python scripts/operator_client.py investigate --client-config "$client" \
  --target-url http://127.0.0.1:8000/investigate --require-live
```

The client accepts only literal 127.0.0.1 or [::1], an explicit port and the
exact investigation path over HTTP. It disables proxies and redirects. A local
malicious listener could still steal a bearer token. Protect the workstation
and verify tunnel ownership. Inspect the private capture under `reports/raw/`
for completion and live evidence. The private metadata.json includes any returned memory status or direct historical match. A successful report alone does not establish a memory write. Never publish raw captures. With separate
memory approval test `--memory-action remember`, then `--memory-action agent`
and a different account's isolation. Stop the tunnel with Ctrl+C.

## Verification connectivity and limits

Both client and server require trusted HTTPS access to
`www.googleapis.com/oauth2/v1/certs` for [Google ID token verification](https://developers.google.com/identity/openid-connect/openid-connect).
The workstation also needs the Google sign-in and token endpoints. Verify
private DNS, Google API routing and egress policy for the Pod before rollout.
No network call is required at secure startup.

Each worker serializes certificate retrieval, caps responses at 64 KiB and
uses five-second network timeouts with a six-second asynchronous verification
budget. A timed-out worker thread can finish later. Cache freshness respects
max-age, Age and shorter shared limits up to one hour. Uncacheable responses
are not reused. An unknown signing key can prompt early refresh after 60
seconds. Retrieval failures have a 15-second cooldown. A newly rotated key
may briefly receive 401. Plan protected transport, access logging redaction,
rate limits and audited policy changes before exposing any broader service.
