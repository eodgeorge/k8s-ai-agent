# Kubernetes AI Agent

The Google ADK agent investigates unhealthy workloads in the local Kind cluster and analyzes historical files in `evidence/` or diagnostics pasted into a request. It uses `gemini-3.8-flash` with the existing Gemini Enterprise configuration and ADC.

- Live request example — “Investigate unhealthy workloads in the live Kind cluster.”
- Historical request example — “Investigate evidence/crashloop-vs.log.”

For a live request, the agent selects a read-only tool that discovers unhealthy pods and collects selected status, events, and current and previous logs. For verified Deployment owners it also collects rollout status and retained ReplicaSet revisions, and compares images and startup-field changes. The report identifies affected resources, cites observations, distinguishes hypotheses from facts, recommends operator actions and describes uncertainty.

See the [walkthrough](docs/walkthrough.md) for restricted Kubernetes access, local server startup, acceptance testing, automatic private report and completion metadata capture under `reports/raw/`, and validation results. The acceptance command returns a failure status for incomplete investigations and preserves available report text and diagnostics. The [integration plan](docs/live_kubernetes_integration_plan.md) documents the milestone scope.

## Local evidence tools

ADK calls `list_evidence_files` and `investigate_live_kubernetes` directly. It discovers only `read_evidence_file(filename: str)` through a local MCP toolset. The ADK `mcp` extra supplies the SDK. Install the project from the lockfile so the isolated worker can import it.

```bash
UV_NO_CACHE=1 uv sync --locked --all-extras
export AGENTS_CLI_TELEMETRY=0 OTEL_SDK_DISABLED=true
.venv/bin/python -m pytest -q tests/integration/test_mcp.py tests/integration/test_server_e2e.py::test_historical_investigation
.venv/bin/python -m pytest -q tests/unit tests/integration
.venv/bin/ruff check src scripts tests
.venv/bin/ty check src scripts tests
.venv/bin/codespell README.md GEMINI.md .agents-cli-spec.md docs src/k8s_investigator/{__init__,agent,kubernetes,tools,mcp_server,fast_api_app}.py scripts infra/kubernetes tests/integration tests/unit/test_{agent_contract,kubernetes,live_operator_scripts}.py
git diff --check
```

ADK starts `python -I -m k8s_investigator.mcp_server` with the current interpreter during tool discovery. The worker uses STDIO for MCP and stderr for logs. It receives the SDK's default environment allowlist with no added credentials. It runs as the local user. The existing reader enforces confinement to `evidence/`, rejects symlinks and binary data, limits reads to 12,000 bytes and 250 lines, and filters sensitive text.

The agent keeps the structured diagnostic dictionary in model history and evaluation traces, avoiding duplicate MCP text. Existing tool and model budgets apply. FastAPI closes the shared investigation and A2A Runner on shutdown. Standalone callers should use `async with Runner(...)` and `run_async` so the toolset closes its worker on the same event loop.

See [CI and advisory review](docs/ci-pr-review.md) for workflow behaviour, identity prerequisites and operator activation.

## Validation status

- 125 offline tests passed, including the 117-test MCP baseline and eight advisory review tests.
- Live Kubernetes acceptance completed successfully on 5 December 2026.
- Two unhealthy workloads investigated using restricted, read-only Kubernetes access.
- Deployment rollout history and startup configuration changes analysed.
- Complete investigation generated in two model calls using 7,395 total tokens.
- Local report and execution metadata captured without cloud telemetry.

See the [investigation report](reports/live-kubernetes-investigation-20261205.md) and [execution metadata](reports/live-kubernetes-investigation-20261205.metadata.json) for the successful acceptance evidence.
For offline evaluation checks and operator-controlled judge calibration, see the [evaluation guide](tests/eval/datasets/README.md).
