# Kubernetes AI Agent image

## Build and exercise locally

Run from the repository root with Docker BuildKit and Linux amd64 support.
The build needs access to the pinned images and locked packages on a cold cache.
Runtime startup and the synthetic checks require only loopback.

```bash
docker build --platform linux/amd64 --build-arg AGENT_VERSION="$(git rev-parse --short HEAD)" \
  -t ai-proj-k8s-agent:local .
bash scripts/ci_container.sh --worktree
# After publication, repeat with committed image inputs
bash scripts/ci_container.sh
```

The default version is `0.0.0`. Use an approved release version for the A2A card.
Set a trusted `APP_URL` for the actual advertised endpoint before deployment.
The smoke script uses a disposable version and tag, synthetic Docker volumes
and a test harness streamed over stdin. Only the fixture writer runs as UID 0
to emulate kubelet ownership. No operator mounts or live API calls are needed.

For a standalone offline startup check, use a unique container name.

```bash
docker run -d --name ai-proj-k8s-offline --platform linux/amd64 \
  --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
  --tmpfs /tmp:rw,noexec,nodev,nosuid,size=64m,uid=10001,gid=10001,mode=0700 \
  ai-proj-k8s-agent:local
# Wait for application startup in the logs
docker logs ai-proj-k8s-offline
docker stop --signal SIGTERM --time 30 ai-proj-k8s-offline
docker logs ai-proj-k8s-offline
docker rm ai-proj-k8s-offline
```

## Image contract

Both stages use the same digest-pinned Python 3.12 slim filesystem.
Only the builder receives uv. The first locked sync caches runtime dependencies.
The second installs the application editable without development or evaluation
extras and checks package consistency. Keep the exact module allowlist in
`.dockerignore` current when adding package files. No project metadata files
are needed alongside the installed environment at runtime.

Root owns the immutable source and virtual environment at their original
`/code/src` and `/code/.venv` paths. This keeps ADK discovery, isolated
`sys.executable -I -m k8s_investigator.mcp_server` imports and the evidence root
consistent. Uvicorn runs directly as PID 1 on port 8080 with access logging and
proxy header trust disabled. The image defaults to disabled OpenTelemetry SDK
export. SIGTERM starts ASGI shutdown. Allow time for active requests to drain
and test the grace period under load. Schema readiness does not establish
backend availability. Protect all serving surfaces with reviewed authentication
and network controls before allowing traffic.

## Future GKE runtime settings

- Set Pod `serviceAccountName: ai-proj-k8s-dev-investigator` and
  `automountServiceAccountToken: false`. Set Pod security context
  `runAsNonRoot: true`, `runAsUser: 10001`, `runAsGroup: 10001`,
  `fsGroup: 10001` and `seccompProfile.type: RuntimeDefault`.
- Set container `allowPrivilegeEscalation: false`,
  `readOnlyRootFilesystem: true` and `capabilities.drop: ["ALL"]`.
  Mount a writable `emptyDir` at `/tmp` for HOME, temporary files and caches.
  Start with `medium: Memory` and `sizeLimit: 64Mi`. Budget this against Pod
  memory. No host paths are required. Default sessions and artifacts are in
  memory. Review storage, dependencies and write paths separately before
  enabling persistent services such as SQLite.
- Optionally mount approved plain text evidence read-only at `/code/evidence`.
  The image ships an empty directory. Use regular files readable by the runtime.
  Absolute paths, traversal, symlinks and binary inputs are rejected. Reads
  remain bounded and screened. Prefer STDIO. The optional authenticated
  Streamable HTTP worker requires separate startup on loopback only.
- Configure [Google operator authentication](operator_authentication.md) before startup. Set `K8S_AGENT_BACKEND=in-cluster` and use the exact
  [projected volume](in_cluster_diagnostics.md) at `/var/run/ai-proj-k8s/api`.
  Mount the directory read-only without `subPath`. Project `token` for 1800
  seconds and the namespace CA as `ca.crt` with `defaultMode: 0440`.
  Verify group readability and rotation after admission. Missing credentials
  fail closed. Unset or `kind` preserves local development behavior requiring
  host kubectl and the restricted loopback kubeconfig outside this image.
- Google ADC comes separately from GKE Workload Identity Federation. Verify
  metadata access, private registry pulls and private Google API connectivity
  before live acceptance. Never mount personal credentials. Memory stays
  disabled by default. Test authenticated managed services separately.
