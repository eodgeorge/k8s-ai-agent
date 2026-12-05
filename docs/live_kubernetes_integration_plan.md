# Live Kubernetes integration plan

The existing ADK agent supports pasted diagnostics and confined evidence files. It has no discovery or live collection, retries model requests, and the FastAPI scaffold enables cloud telemetry. Some existing integration tests make real model calls.

Keep the ADK agent, API routes, Enterprise model and ADC, and evidence-file implementation. Add a single model-selectable live tool that discovers unhealthy pods, projects container status, and gathers current and previous logs and pod events. A typical live turn uses two model calls. An invocation-level budget reserves its last call for reporting, with four calls by default, no retries, and bounded evidence and model requests.

Run fixed kubectl commands against a dedicated, private, short-lived service-account kubeconfig. Match the Kind context, default namespace and operator-pinned loopback API endpoint, verify the service account through the API, and expose only selected fields with local filtering. Namespace RBAC grants pod get/list, pod-log get and event list. The operator applies RBAC and verifies allowed and denied permissions before acceptance.

Expected changes include the Kubernetes adapter, agent and server configuration, RBAC and local operator utilities, tests, and updated guidance and walkthrough. Preserve historical artifacts. Mock kubectl and Gemini to verify autonomous and historical investigations, budgets, failure paths and auth and input controls. Run local tests and quality checks. Leave RBAC application, chargeable inference and report publication to the operator.

## Rollout history extension

Keep the existing bundled tool and two-call path. Sample one standalone and one ReplicaSet-backed unhealthy pod when both are present. Verify Pod, ReplicaSet and Deployment controller references by namespace, name and UID. Read Deployment status and bounded ReplicaSet history using namespace Role get/list access on apps Deployments and ReplicaSets. Compare the desired template with the highest unique retained revision below the desired revision. Preserve the affected revision separately and report incomplete history. Project image references and startup-field change flags. Keep raw configuration values local.

Add a two-revision, digest-pinned NGINX fixture and automate capture under ignored `reports/raw/`. Validate combined evidence through the application endpoint with mocked Kubernetes and Gemini, and test captures, Git exclusion and RBAC locally. Operator acceptance includes verifying the healthy revision, the subsequent failing update and retained history before making one Gemini request.

## Report completion reliability

The first live acceptance collected both unhealthy workloads and rollout history. The captured report returned HTTP 200 with 177 words and two of six required sections. The acceptance command returned exit 1. The capture contains no model finish reason, so token exhaustion remains a hypothesis.

Keep the model, evidence limits and four-call cap. Use LOW thinking with 4,096 output tokens and let Gemini use its default temperature. Prefer ADK's final aggregate over partial deltas, and retain streamed text on interruption. Validate the live tool result and the six populated sections. Return structured completion or failure metadata with either HTTP outcome and preserve it locally without extra model requests.
