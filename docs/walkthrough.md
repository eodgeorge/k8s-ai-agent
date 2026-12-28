# Live Kubernetes investigation walkthrough

The same ADK agent handles live incident requests, historical evidence files and pasted diagnostics. It retains the existing Gemini Enterprise model and ADC. The local FastAPI server adds `POST /investigate` for a fresh one-shot session and a final-only report. The ADK web, streaming and A2A routes remain available. Keep this developer server on loopback.

This walkthrough covers the default KIND backend. For Pod execution use the [in-cluster contract](in_cluster_diagnostics.md).

## How collection works

The model receives the operator's request and chooses the bundled live tool or an evidence-file tool. Live discovery checks namespace pod phase, readiness, waiting states and restarts. It prioritizes crash loops and samples one standalone and one ReplicaSet-backed unhealthy pod when both are present. It refreshes status for up to two pods and includes details for up to two containers per pod. It captures up to five recent events per pod using the pod UID, current logs and previous logs when status indicates a previous instance. Logs use a 25-line tail and a 1,800-byte cap per stream. The agent reports the sample limits, read failures and missing evidence. It distinguishes the synthetic database connection symptom from verified database availability.

The normal live sequence is two Gemini calls, one to select the tool and one to generate the report. Historical list-then-read can take three. The invocation cap defaults to four and can be lowered using `K8S_AGENT_MAX_MODEL_CALLS`. The last call is reserved for reporting. An exhausted or oversized run stops locally. Model contents are limited to 64 KiB serialized per request, the output allowance to 4,096 tokens with LOW thinking and Gemini's default temperature, and each Gemini request to one attempt. A failed request is captured without a continuation or regeneration. Each kubectl command has a five-second deadline and bounded stdout. Cloud trace and telemetry export are disabled in the server. The startup command below also disables the OpenTelemetry SDK and Agents CLI telemetry.

For Deployment-backed pods, collection verifies the Pod → ReplicaSet → Deployment controller chain by namespace, name and UID. It reports the Deployment revision annotation, affected ReplicaSet revision, replica counts, rollout conditions and up to five owned ReplicaSet summaries with creation timestamps. The previous available revision is the highest unique retained number below the desired revision. A failed update can have both a healthy older ReplicaSet and a failing newer one. The Deployment's observed generation helps identify stale status, and ReplicaSet creation timestamps only date object creation.

Template comparison uses the desired Deployment and the previous available ReplicaSet. It returns up to four changed containers, their image references and names of changed startup fields such as args, probes and environment configuration. Values for commands, arguments, probes, environment variables and unrestricted annotations remain local. The report relates changes to status, logs and events and distinguishes observations, correlation and probable cause.

## Access and evidence boundaries

The adapter requires a private, token-only kubeconfig outside the repository and the operator-pinned loopback TLS endpoint for `kind-k8s-ai-agent-vs`. It validates the context, cluster, namespace and short-lived service-account token shape, and the API confirms the authenticated service-account identity before workload reads. kubectl uses a private snapshot, a fixed namespace and a stripped environment. Kubernetes RBAC permits pod get/list, pod log get, event list, and apps Deployment and ReplicaSet get/list in `default`. The setup utility checks those permissions and verifies denied cases including workload writes, pod exec, Secret access and pod listing outside `default`.

Tool responses contain projected fields and locally filtered diagnostic text. kubectl stderr, full pod specs, Kubernetes credentials and kubeconfig contents are excluded. Redaction recognizes common credential markers, URIs and key/token formats and cannot identify every application-specific sensitive value. Kubernetes diagnostic text is untrusted. Use synthetic or otherwise approved workload evidence and review report contents before publication. Raw report captures are in private per-run directories under `reports/raw/`, which Git ignores.

## Operator procedure

Run from the repository root with the existing Enterprise configuration and ADC. Apply operations change the cluster, token issuance requests a short-lived credential, and acceptance invokes Gemini. Perform them after operator approval.

### Prepare the two-revision fixture

The test uses official NGINX images with explicit version tags and multi-platform index digests. The initial revision uses 1.28.0 Alpine. The second uses 1.28.1 Alpine and passes a missing configuration path to NGINX, which should appear in startup logs. [Initial image metadata](https://hub.docker.com/layers/library/nginx/1.28.0-alpine/images/sha256-09ab424a8c788f8d0fe3a64429f6d19dfa526885c8609b748d0943a75dcb9f8c) · [Subsequent image metadata](https://hub.docker.com/layers/library/nginx/1.28.1-alpine/images/sha256-867ffbd7b978efe094fff09086a96086750b6eed139b64649071c86b54ec4faa?tab=layers)

```bash
k() { kubectl --context=kind-k8s-ai-agent-vs --namespace=default "$@"; }
k apply -f infra/kubernetes/nginx-healthy.yaml &&
  k rollout status deployment/ai-proj-nginx-rollout --timeout=120s &&
  k apply -f infra/kubernetes/nginx-failing.yaml
k get pods -l app=ai-proj-nginx-rollout -w
```

Wait until the new pod reaches `CrashLoopBackOff` and the old pod remains ready, then stop the watch with Ctrl-C. Confirm both revisions, the retained ready replica, and the original standalone failure before making the paid request.

```bash
k get pod crashloop-pod-vs
k get replicasets -l app=ai-proj-nginx-rollout
k rollout history deployment/ai-proj-nginx-rollout
k describe deployment/ai-proj-nginx-rollout
```

### Apply RBAC and start the server

```bash
umask 077
kubectl --context=kind-k8s-ai-agent-vs --namespace=default apply -f infra/kubernetes/investigator-rbac.yaml &&
access_dir=$(mktemp -d /tmp/k8s-agent-access.XXXXXXXX) &&
export K8S_AGENT_KUBECONFIG="$access_dir/config.json" &&
K8S_AGENT_API_SERVER=$(PYTHONPATH=src .venv/bin/python scripts/prepare_live_access.py "$K8S_AGENT_KUBECONFIG") &&
export K8S_AGENT_API_SERVER &&
AGENTS_CLI_TELEMETRY=0 OTEL_SDK_DISABLED=true K8S_AGENT_MAX_MODEL_CALLS=4 \
  PYTHONPATH=src .venv/bin/python -m k8s_investigator.fast_api_app
```

The setup script reads the endpoint and CA from the operator's explicit context and obtains a 30-minute token without copying the admin user entry. The shell starts the server after the setup permission checks pass. Prepare a new private directory and restart the server when the token expires.

### Run one combined investigation

In a second terminal:

```bash
.venv/bin/python scripts/live_acceptance.py
```

The command returns the captured investigation status and prints the report location. Each run creates `reports/raw/live-YYYYMMDD.unique-id/` with:

- `investigation.md` for the final report or available partial text
- `metadata.json` for HTTP status, the model and configured limits, model-call count, tool names, per-call and aggregate Gemini token counts, completion reason, live collection and report status, and failure reason
- `stderr.log` for a local failure diagnostic
- `exit-status` for the shell return value

Token fields use the SDK's prompt, candidate-output, thinking and total counts. Candidate-output counts can include tool calls. A JSON `null` means the value was unavailable. Totals are reported only when the value is available for every model call. Partial and final events from the same call contribute one set of counts. The capture excludes thinking text, tool payloads and credentials.

The endpoint validates the live collector's output structure, the model's STOP reason and all six populated sections. It returns the available report and metadata even when an investigation fails. The client preserves that body on non-success HTTP responses and returns a nonzero status. Operator acceptance also requires evidence for both workloads, distinct revision roles, image and startup argument changes, and a diagnosis supported by logs rather than timing alone. After review, archive the approved report under `reports/live-kubernetes-investigation-YYYYMMDD.md` with its matching `.exit-status` file. Leave the raw capture ignored.

Stop the server with Ctrl-C in the server terminal and remove the private credential directory in that same shell.

```bash
case "${access_dir:-}" in
  /tmp/k8s-agent-access.*) rm -r -- "$access_dir" ;;
esac
unset access_dir K8S_AGENT_KUBECONFIG K8S_AGENT_API_SERVER
```

## Files and implementation choices

| Files | Purpose |
| --- | --- |
| `src/k8s_investigator/kubernetes.py` | Validated kubectl adapter with bundled pod and rollout diagnostics |
| `agent.py`, `tools.py` | ADK registration, invocation budget, report instructions and filtered historical evidence |
| `fast_api_app.py` | Final-only local endpoint and disabled cloud telemetry |
| `infra/kubernetes/investigator-rbac.yaml`, `scripts/prepare_live_access.py` | Namespace-limited pod and rollout RBAC and verified ephemeral credential setup |
| `infra/kubernetes/nginx-{healthy,failing}.yaml` | Digest-pinned two-revision fixture for operator acceptance |
| `scripts/live_acceptance.py`, `.env.example`, `.gitignore` | Acceptance command, environment variables and capture exclusions |
| `tests/unit/`, `tests/integration/`, `tests/eval/datasets/k8s_investigator.json` | Security and contract tests, mocked API and ADK flows, updated historical eval criteria |
| `README.md`, `GEMINI.md`, `.agents-cli-spec.md`, `docs/` | Repository guidance, milestone plan and operator workflow |

## Limitations

The collector samples a small namespace and does not paginate beyond its bounded list response. It cannot recover expired events, deleted pods or log history beyond the current and last container instance. Kubernetes resource reads can race with pod changes. Standalone pods and workloads without a verified Deployment owner have no Deployment history. Garbage-collected or unnumbered ReplicaSets and ambiguous revisions limit comparisons. Reports depend on the model's interpretation and operator review. Live execution requires kubectl, the authorized Kind endpoint and a current restricted token. Local validation uses mocks. Real RBAC application and Gemini acceptance are operator steps.

## Original live collector validation

| Command | Result | Exit |
| --- | --- | --- |
| `AGENTS_CLI_TELEMETRY=0 OTEL_SDK_DISABLED=true timeout 180s .venv/bin/python -m pytest -q -o faulthandler_timeout=30 tests/unit tests/integration` | 48 passed in 35.57 seconds | 0 |
| `.venv/bin/ruff check src scripts tests` | Passed | 0 |
| `.venv/bin/ruff format --check src/k8s_investigator/{agent,kubernetes,tools,fast_api_app}.py scripts tests/integration tests/unit/{test_kubernetes,test_agent_contract}.py` | 11 files already formatted | 0 |
| `.venv/bin/ty check src scripts tests` | Passed | 0 |
| `.venv/bin/codespell README.md GEMINI.md .agents-cli-spec.md docs src/k8s_investigator/{agent,kubernetes,tools,fast_api_app}.py scripts infra/kubernetes tests/integration tests/unit/test_kubernetes.py` | Passed | 0 |
| `git diff --check` | Passed | 0 |
| `kubectl version --client` | kubectl v1.36.1 | 0 |
| `kubectl --context=kind-k8s-ai-agent-vs config view --minify -o 'jsonpath={.current-context}'` | Local kubeconfig resolved the expected context | 0 |

Earlier pytest attempts were interrupted with exit 130 after the synchronous ASGI test harness stalled during startup. The final suite exercises the same API routes using async, in-process ASGI transport. The successful mocked live turn used two model calls. The exhaustion test made four calls and stopped locally. Local kubeconfig inspection did not query the Kubernetes API.

## Rollout extension validation

| Command | Result | Exit |
| --- | --- | --- |
| `AGENTS_CLI_TELEMETRY=0 OTEL_SDK_DISABLED=true timeout 180s .venv/bin/python -m pytest -q -o faulthandler_timeout=30 tests/unit tests/integration` | 58 passed. The combined endpoint investigation finished in two mocked model calls. | 0 |
| `.venv/bin/ruff check src scripts tests` | Passed | 0 |
| `.venv/bin/ruff format --check src/k8s_investigator/{agent,kubernetes}.py scripts tests/integration/test_server_e2e.py tests/unit/test_{kubernetes,live_operator_scripts}.py` | Seven files already formatted | 0 |
| `.venv/bin/ty check src scripts tests` | Passed | 0 |
| `.venv/bin/codespell README.md GEMINI.md .agents-cli-spec.md docs src/k8s_investigator/{agent,kubernetes}.py scripts infra/kubernetes tests/integration/test_server_e2e.py tests/unit/test_{kubernetes,live_operator_scripts}.py` | Passed | 0 |
| `git check-ignore -v reports/raw/live-probe/investigation.md` | Matched the anchored raw report exclusion | 0 |
| `git ls-files reports/raw` | No tracked raw files | 0 |
| `git diff --check` | Passed | 0 |

The tests include wrong owner UIDs, unavailable ReplicaSet history, redacted startup configuration, success and failure capture, and denied RBAC permissions. NGINX images were verified through registry metadata. Image pulls, manifest application, restricted cluster access and Gemini inference were left for operator acceptance.

## First live acceptance and report correction

This procedure is for local KIND. For GKE use the [authenticated operator workflow](operator_authentication.md).

The operator confirmed discovery of both unhealthy workloads and rollout history. The original capture in `reports/raw/live-20261205.r7p68owp/` contains a 177-word report with two of the six required sections. The API returned HTTP 200 and the acceptance command returned exit 1. The original capture remains unchanged. The finish reason was unavailable, so the evidence neither confirms token exhaustion nor establishes another model-side cause.

The previous endpoint accepted any final text and discarded failure response bodies in the client. The corrected endpoint uses ADK 2.15.1's streamed deltas and final aggregate, with finish and usage fields from Google Gen AI 2.34.0. The endpoint returns the final aggregate once, retains streamed text when the model fails, and does not treat `MAX_TOKENS` or an unconfirmed model stop as a complete report. Report guidance distinguishes Kubernetes available replicas from verified application traffic.

The following restart procedure was used for the second live acceptance and remains applicable to subsequent investigations.. If the same shell still has valid restricted credentials, restart with the existing exported `K8S_AGENT_KUBECONFIG` and `K8S_AGENT_API_SERVER`. If the token expired, prepare a new private credential directory using the procedure above. The fixture and RBAC do not require reapplication for this correction.

```bash
AGENTS_CLI_TELEMETRY=0 OTEL_SDK_DISABLED=true K8S_AGENT_MAX_MODEL_CALLS=4 \
  PYTHONPATH=src .venv/bin/python -m k8s_investigator.fast_api_app
```

From a second terminal, run one authorized acceptance request.

```bash
.venv/bin/python scripts/live_acceptance.py
```

### Report correction validation

| Command | Result | Exit |
| --- | --- | --- |
| `AGENTS_CLI_TELEMETRY=0 OTEL_SDK_DISABLED=true timeout 180s .venv/bin/python -m pytest -q -o faulthandler_timeout=30 tests/unit tests/integration` | 70 passed in 31.58 seconds | 0 |
| `.venv/bin/ruff check src scripts tests` | Passed | 0 |
| `.venv/bin/ruff format --check src/k8s_investigator/{agent,fast_api_app}.py scripts/live_acceptance.py tests/integration/{conftest,test_server_e2e}.py tests/unit/test_{agent_contract,live_operator_scripts}.py` | Seven files already formatted | 0 |
| `.venv/bin/ty check src scripts tests` | Passed | 0 |
| `.venv/bin/codespell README.md .agents-cli-spec.md docs src/k8s_investigator/{agent,fast_api_app}.py scripts/live_acceptance.py tests/integration/{conftest,test_server_e2e}.py tests/unit/test_{agent_contract,live_operator_scripts}.py` | Passed | 0 |
| `git diff --check` | Passed | 0 |
| `git check-ignore -v reports/raw/live-20261205.r7p68owp/investigation.md` | Matched the raw capture exclusion | 0 |
| `sha256sum -c` against the three pre-edit capture hashes | Original report, stderr and exit status unchanged | 0 |

The combined mocked live investigation completed in two model calls. The suite also exercises repeated usage metadata, token-limit truncation, a missing finish reason, stream interruption, an invalid collector result and four-call exhaustion.

## Successful live acceptance — 5 December 2026

The second live acceptance completed successfully using the updated model configuration and report validation.

| Validation | Result |
| --- | --- |
| Automated tests | 70 passed |
| HTTP status | 200 |
| Acceptance exit status | 0 |
| Unhealthy workloads discovered | 2 |
| Pods omitted | 0 |
| Diagnostic tool invocations | 1 |
| Model calls | 2 of 4 permitted |
| Completion reason | STOP |
| Report completeness | All six sections populated |
| Input tokens | 4,394 |
| Candidate output tokens | 1,827 |
| Thinking tokens | 1,174 |
| Total tokens | 7,395 |
| Collection errors | None reported |
| stderr | Empty |
| Cloud telemetry | Disabled |

The agent autonomously discovered both unhealthy workloads using restricted, read-only Kubernetes credentials. It verified Deployment ownership, compared retained rollout revisions and identified the missing NGINX startup configuration file as the cause of container termination.

The report distinguished the synthetic database connection symptom from a verified database outage and Kubernetes replica availability from verified application traffic.

The successful generation supports the original token-exhaustion hypothesis, but the cause of the first incomplete response remains unconfirmed.

### Archived execution evidence

- `reports/live-kubernetes-investigation-20261205.md`
- `reports/live-kubernetes-investigation-20261205.metadata.json`
- `reports/live-kubernetes-investigation-20261205.exit-status`

The original failed capture and successful raw capture remain unchanged under the Git-ignored `reports/raw/` directory.

The live Kubernetes investigation milestone has passed operator acceptance.
