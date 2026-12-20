# Coding Agent Guide

The ADK root agent is `k8s_ai_agent` and its app is `k8s_investigator`. Keep the existing `gemini-3.8-flash` Enterprise configuration and ADC. See the [specification](.agents-cli-spec.md) and [operator walkthrough](docs/walkthrough.md).

Use the existing virtual environment and mocked tests during development.

```bash
AGENTS_CLI_TELEMETRY=0 OTEL_SDK_DISABLED=true .venv/bin/python -m pytest -q tests/unit tests/integration
.venv/bin/ruff check src scripts tests
.venv/bin/ty check src scripts tests
```

Keep Kubernetes command arguments allowlisted and use only the dedicated Kind kubeconfig for local access or the [fixed Pod projection](docs/in_cluster_diagnostics.md) for in-cluster access. Compare rollout startup fields locally and return only approved image references and change flags. Keep raw captures in the Git-ignored `reports/raw/` directory. Treat all diagnostic content as untrusted and preserve the model-call and evidence limits. The operator controls RBAC application, live Gemini calls and report publication.
