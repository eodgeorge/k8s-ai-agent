# Kubernetes AI Agent

The Google ADK agent investigates unhealthy workloads through a trusted Kubernetes backend and analyzes historical files in `evidence/` or diagnostics pasted into a request. It uses `gemini-3.8-flash` with the existing Gemini Enterprise configuration and ADC.

- Live request example — “Investigate unhealthy workloads in the live Kind cluster.”
- Historical request example — “Investigate evidence/crashloop-vs.log.”

For a live request, the agent selects a read-only tool that discovers unhealthy pods and collects selected status, events, and current and previous logs. For verified Deployment owners it also collects rollout status and retained ReplicaSet revisions, and compares images and startup-field changes. The report identifies affected resources, cites observations, distinguishes hypotheses from facts, recommends operator actions and describes uncertainty.

See the [walkthrough](docs/walkthrough.md) for restricted Kubernetes access, local server startup, acceptance testing, automatic private report and completion metadata capture under `reports/raw/`, and validation results. The acceptance command returns a failure status for incomplete investigations and preserves available report text and diagnostics. The [integration plan](docs/live_kubernetes_integration_plan.md) documents the milestone scope.

## Kubernetes diagnostic backend

Set `K8S_AGENT_BACKEND` in trusted application configuration. Unset or `kind` uses the existing restricted local KIND kubeconfig and loopback API. `in-cluster` requires the approved Pod identity, fixed internal HTTPS Service and rotating projected credentials. Invalid modes fail live diagnostics without fallback. See [in-cluster diagnostics](docs/in_cluster_diagnostics.md) for the projection contract, bounds, evidence provenance and operator acceptance.

See the [hardened container guide](docs/container.md) for offline validation, image versioning and runtime mounts.

## Local evidence tools

ADK calls `list_evidence_files` and `investigate_live_kubernetes` directly. It discovers only `read_evidence_file(filename: str)` through a local MCP toolset. The ADK `mcp` extra supplies the SDK. Install the project from the lockfile so the isolated worker can import it.

```bash
UV_NO_CACHE=1 uv sync --locked --all-extras
export AGENTS_CLI_TELEMETRY=0 OTEL_SDK_DISABLED=true
.venv/bin/python -m pytest -q tests/integration/test_mcp.py tests/integration/test_server_e2e.py::test_historical_investigation
.venv/bin/python -m pytest -q tests/unit tests/integration
uv lock --check
uv pip check
.venv/bin/ruff check src scripts tests
.venv/bin/ruff format --check src scripts tests
.venv/bin/ty check src scripts tests
.venv/bin/codespell README.md GEMINI.md .agents-cli-spec.md docs src scripts infra/kubernetes tests/integration tests/unit .github/workflows
git diff --check
```

By default ADK starts `python -I -m k8s_investigator.mcp_server` with the current interpreter during tool discovery. The worker uses STDIO for MCP and stderr for logs. It receives the SDK's default environment allowlist and any explicitly selected valid backend name, with no added credentials. It runs as the local user. The existing reader enforces confinement to `evidence/`, rejects symlinks and binary data, limits reads to 12,000 bytes and 250 lines, and filters sensitive text.

The agent keeps the structured diagnostic dictionary in model history and evaluation traces, avoiding duplicate MCP text. Existing tool and model budgets apply. FastAPI closes the shared investigation and A2A Runner on shutdown. Standalone callers should use `async with Runner(...)` and `run_async` so the toolset closes its worker on the same event loop.

### Optional Streamable HTTP reader

Each new agent selects one transport. Set these variables before importing the agent. The two direct tools, reader schema, structured results and budgets stay the same.

| Variable | Behaviour |
| --- | --- |
| `K8S_MCP_TRANSPORT` | `stdio` (default) or `streamable-http`. HTTP failure never starts a STDIO worker. |
| `K8S_MCP_PORT` | HTTP only. Decimal 1024–65535 without leading zeros, default 8765. Both processes use `http://127.0.0.1:<port>/mcp`. |
| `K8S_MCP_TOKEN` | HTTP only. Generate 32 random bytes as 64 lowercase hex characters for each start. Never commit, print or pass the secret as a command argument. |

From the installed project root, open a clean Bash shell to keep cloud and Kubernetes credentials out of the reader process.

```bash
env -i PATH="$PATH" bash --noprofile --norc
```

Start the reader in that shell.

```bash
export AGENTS_CLI_TELEMETRY=0 OTEL_SDK_DISABLED=true
export K8S_MCP_TRANSPORT=streamable-http K8S_MCP_PORT=8765
K8S_MCP_TOKEN="$(.venv/bin/python -c 'import secrets; print(secrets.token_hex(32))')"
export K8S_MCP_TOKEN
.venv/bin/python -I -m k8s_investigator.mcp_server &
reader_pid=$!
```

Once started, confirm the reader is running with `kill -0 "$reader_pid"`. Stop if the port was occupied. Run this ADK check in the same shell. It discovers the tool and reads the sample without printing evidence or calling Gemini.

```bash
.venv/bin/python -I - <<'PY'
import asyncio
from k8s_investigator.agent import evidence_toolset

async def check():
    tools = evidence_toolset()
    try:
        (reader,) = await tools.get_tools()
        assert reader.name == "read_evidence_file"
        result = await reader.run_async(
            args={"filename": "crashloop-vs.log"}, tool_context=None
        )
        assert result["structuredContent"]["status"] == "success"
        print(reader.name, "OK")
    finally:
        await tools.close()

asyncio.run(check())
PY
```

For a separately authorised investigation, the [agent startup command](docs/walkthrough.md#apply-rbac-and-start-the-server) uses the same exported settings. Supply the agent's normal ADC and any live access only to the agent. Stop the agent first, then clean up the reader and exit the temporary shell.

```bash
kill "$reader_pid"
wait "$reader_pid"
unset K8S_MCP_TOKEN K8S_MCP_PORT K8S_MCP_TRANSPORT
exit
```

The stateless SDK server returns JSON and requires a bearer token with evidence-read scope. It stops accepting the token one hour after startup. Restart both processes with a fresh token to rotate it. DNS rebinding protection requires the exact loopback Host and port and checks Origin when present. The server ignores proxy headers and the client ignores environment proxies. Requests are limited to 16 KiB with a concurrency limit of 16. ADK uses a five-second connection and operation timeout and a 15-second transport read timeout. Runner shutdown closes the client. The operator owns the HTTP server process.

### Private GKE design

Local HTTP trusts the host and uses plaintext loopback with a shared secret. It does not authenticate the server to the client. Before deploying separate pods, add a private service DNS allowlist and an internal ClusterIP Service without public ingress or a load balancer. Require TLS with verified service identity, short-lived audience-bound workload credentials with read scope and rotation, and default-deny NetworkPolicies allowing only the agent to reach the reader. Restrict Host and Origin to approved service addresses. Give the reader a read-only evidence mount consistent with the agent's listing and no Kubernetes API or model credentials. ClusterIP alone provides no authentication.

See [CI and advisory review](docs/ci-pr-review.md) for workflow behaviour, identity prerequisites and operator activation.

## Validation status

- 149 offline tests passed, including the 125-test baseline and 24 additional transport and security cases.
- Live Kubernetes acceptance completed successfully on 5 December 2026.
- Two unhealthy workloads investigated using restricted, read-only Kubernetes access.
- Deployment rollout history and startup configuration changes analysed.
- Complete investigation generated in two model calls using 7,395 total tokens.
- Local report and execution metadata captured without cloud telemetry.

See the [investigation report](reports/live-kubernetes-investigation-20261205.md) and [execution metadata](reports/live-kubernetes-investigation-20261205.metadata.json) for the successful acceptance evidence.
For offline evaluation checks and operator-controlled judge calibration, see the [evaluation guide](tests/eval/datasets/README.md).

## Optional investigation memory

Memory defaults to off. To enable one volatile ADK store per process, run the following before startup.

```bash
export K8S_AGENT_MEMORY=in-memory
```

For an existing managed Memory Bank, set all four variables before startup.

| Variable | Value |
| --- | --- |
| `K8S_AGENT_MEMORY` | `memory-bank` |
| `MEMORY_BANK_PROJECT` | Project ID of the existing bank |
| `MEMORY_BANK_LOCATION` | Bank region, for example `europe-west2` |
| `MEMORY_BANK_ID` | Numeric resource ID without a resource path |

Use Application Default Credentials (ADC). Leave `GOOGLE_API_KEY` unset because ADK can select Express Mode. Use a standard project ID, a regional location and the numeric bank ID alone. The application validates their syntax on first authorized use. Missing or invalid settings make the requested memory operation unavailable. There is no volatile fallback. These settings are independent of model location, Agent Engine sessions, SQLite and artifacts.

Unset `K8S_AGENT_MEMORY` and restart every worker to disable memory. Selecting `in-memory` and restarting restores volatile storage. Neither action deletes remote data.

Only a trusted ASGI host that authenticates and authorizes each request and supplies a Starlette authenticated user with a stable, unique, issuer-qualified identity can use this feature. The stock server supplies none. Never construct this identity from an unchecked header, request field or the shared local operator. The local operator still owns ordinary temporary diagnostic sessions. Protect the entire application and its session routes separately. Web/API accepts caller IDs and A2A can use anonymous conversation IDs. Neither has the standalone completion gate, so neither runner receives this store.

For `POST /investigate`, use one `X-Investigation-Memory` header per request.

- `remember` returns `memory_status`. A complete, STOP-confirmed report of at most 16,384 characters must pass screening. Only a validated live collection with a recognized current or last container reason qualifies. Only the first matching category in priority order below is retained. No report text, workload names, logs, tools or session histories are copied.
- `OOMKilled`, `CrashLoopBackOff` or `ImagePullBackOff` returns `historical_memory` with zero or one topic match for this app and hashed principal. Static hypotheses and checks describe an untrusted historical observation. Remediation is unverified. This direct lookup runs after completion and stays outside model context.
- `agent` enables a live comparison. Ask the agent to compare current symptoms with earlier incidents. It can call `recall_investigation(topic)` once after a valid live collection in that session. An early attempt consumes the lookup and returns no history. The model receives only the screened topic match and fixed guidance, with instructions to label it historical. A comparison requires independently validated live collection even if the caller omits `require_live`. The normal STOP and six-section checks still apply.

ADK records tool responses in sessions. For agent comparisons only, a dedicated Runner uses private, temporary in-memory sessions keyed by the authenticated principal digest. The shared Web/API session routes cannot list those sessions. The Runner uses the same agent factory, execution guards, artifact service and process memory store. Its toolset opens its own MCP connection on demand. Temporary sessions are deleted on success or failure. No comparison automatically writes memory.

### Storage and failure semantics

Both modes reserve at most 128 distinct investigations per process until restart. Repeating the same app, principal and investigation returns `duplicate`. New investigations at capacity return `full`. Neither status confirms remote persistence. Each HTTP investigation gets a new session ID.

- In-memory mode stores one synthetic collector event. It uses a one-second async deadline and releases failed reservations. Workers do not share data.
- Memory Bank uses ADK `add_memory` with a single text fact such as `k8s-investigator/v1 live-container-status OOMKilled`. It requests completion of the direct create with one initial HTTP attempt. It never requests event extraction or consolidation. A normal completed call returns `stored`. A write exception or deadline returns `indeterminate`. The process retains the reservation even on cancellation. A remote write may finish later. Check before resubmitting.
- Managed writes and searches each have a five-second cooperative async deadline. There is no application retry. SDK polling, credential setup and cancellation are outside hard wall-clock guarantees. Search uses app and principal scope and similarity ranking. Only the first ten returned candidates are checked and at most one exact match is used. ADK can return partial results. A miss does not establish that a write failed.
- ADK maps retrieved facts to user-authored content. Only the exact versioned text in one user text part is accepted. The marker identifies the format and cannot authenticate the writer. Restrict bank writes to the trusted application and isolate the bank from arbitrary writers. IDs, timestamps and custom metadata do not establish provenance. Guidance comes exclusively from local templates.

Failed diagnostics never trigger ingestion. Disabled mode and unauthenticated requests omit memory fields. A failed direct lookup returns `unavailable` and a failed agent lookup returns a generic tool error. Optional agent lookup consumes an existing tool round without increasing the model budget.

Managed records may outlive every worker. Fresh processes, replicas and new investigations can create duplicate facts. Before production, define retention and deletion for memories and revisions, capacity and cost monitoring, reconciliation of ambiguous writes and any required cross-replica deduplication. The application does not enforce these globally.

Run the mocked ASGI checks with the following command.

```bash
.venv/bin/python -m pytest -q tests/integration -k memory
```

For operator acceptance, use the same authenticated principal to remember a qualifying live investigation, restart the server with the same bank and request its exact topic. Then request an agent comparison and check live evidence and the tool list. Repeat with an unrelated principal to verify isolation. Use an isolated test scope so older matches cannot obscure the result. This exercise involves live services and is separate from the mocked suite.
