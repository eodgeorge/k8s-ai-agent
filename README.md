# Kubernetes AI Agent

The Google ADK agent investigates unhealthy workloads in the local Kind cluster and analyzes historical files in `evidence/` or diagnostics pasted into a request. It uses `gemini-3.8-flash` with the existing Gemini Enterprise configuration and ADC.

- Live request example — “Investigate unhealthy workloads in the live Kind cluster.”
- Historical request example — “Investigate evidence/crashloop-vs.log.”

For a live request, the agent selects a read-only tool that discovers unhealthy pods and collects selected status, events, and current and previous logs. For verified Deployment owners it also collects rollout status and retained ReplicaSet revisions, and compares images and startup-field changes. The report identifies affected resources, cites observations, distinguishes hypotheses from facts, recommends operator actions and describes uncertainty.

See the [walkthrough](docs/walkthrough.md) for restricted Kubernetes access, local server startup, acceptance testing, automatic private report and completion metadata capture under `reports/raw/`, and validation results. The acceptance command returns a failure status for incomplete investigations and preserves available report text and diagnostics. The [integration plan](docs/live_kubernetes_integration_plan.md) documents the milestone scope.

## Validation status

- 70 automated tests passed.
- Live Kubernetes acceptance completed successfully on 5 December 2026.
- Two unhealthy workloads investigated using restricted, read-only Kubernetes access.
- Deployment rollout history and startup configuration changes analysed.
- Complete investigation generated in two model calls using 7,395 total tokens.
- Local report and execution metadata captured without cloud telemetry.

See the [investigation report](reports/live-kubernetes-investigation-20261205.md) and [execution metadata](reports/live-kubernetes-investigation-20261205.metadata.json) for the successful acceptance evidence.
For offline evaluation checks and operator-controlled judge calibration, see the [evaluation guide](tests/eval/datasets/README.md).
