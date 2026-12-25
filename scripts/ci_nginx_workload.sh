#!/usr/bin/env bash
# Build HEAD inputs by default. Use --worktree to validate local workload image edits.
set -euo pipefail

readonly IMAGE_DIR="deployment/kubernetes/workloads/nginx-rollout/image"
readonly EXPECTED_BASE_DIGEST="sha256:68069c02fe0c6c463c156022a2f082488504adef547c2423e94e01e1d92646fd"
readonly EXPECTED_SOURCE="https://github.com/eodgeorge/k8s-ai-agent"
readonly EXPECTED_MISSING_CONF="/etc/nginx/ai-proj-nginx-rollout-missing.conf"
readonly EXPECTED_MISSING_ERROR="nginx: [emerg] open() \"${EXPECTED_MISSING_CONF}\" failed (2: No such file or directory)"
readonly BUILD_TIMEOUT_SECONDS=300
readonly CONTAINER_TIMEOUT_SECONDS=30
readonly EXEC_TIMEOUT_SECONDS=10
readonly READINESS_ATTEMPTS=30

mode=""
case "${1:-}" in
    "") mode="head" ;;
    --worktree) mode="worktree" ;;
    *) echo "Usage: bash scripts/ci_nginx_workload.sh [--worktree]" >&2; exit 2 ;;
esac
if [[ $# -gt 1 ]]; then
    echo "Usage: bash scripts/ci_nginx_workload.sh [--worktree]" >&2
    exit 2
fi

for tool in docker timeout mktemp diff find sort grep; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "Required tool not available: ${tool}" >&2
        exit 1
    fi
done

work="$(mktemp -d)"
run_suffix="$(date -u +%Y%m%d%H%M%S)-$$-${RANDOM}"
image="ai-proj-k8s-nginx:ci-${run_suffix}"
healthy_container="ai-proj-k8s-nginx-healthy-${run_suffix}"
failing_container="ai-proj-k8s-nginx-failing-${run_suffix}"
image_built=0
healthy_created=0
failing_created=0
image_id=""

cleanup() {
    local status=$?
    set +e
    if [[ $healthy_created -eq 1 ]]; then
        docker rm -f "$healthy_container" >/dev/null 2>&1 || true
    fi
    if [[ $failing_created -eq 1 ]]; then
        docker rm -f "$failing_container" >/dev/null 2>&1 || true
    fi
    if [[ $image_built -eq 1 ]]; then
        docker image rm "$image" >/dev/null 2>&1 || true
    fi
    rm -rf "$work"
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if [[ "$mode" == "head" ]]; then
    context_root="$work/build"
    mkdir -p "$context_root"
    git archive HEAD "$IMAGE_DIR" | tar -xf - -C "$context_root"
    context="${context_root}/${IMAGE_DIR}"
    revision="$(git rev-parse HEAD)"
else
    context="$IMAGE_DIR"
    if [[ -n "$(git status --porcelain -- "$IMAGE_DIR")" ]]; then
        revision="$(git rev-parse HEAD)-worktree"
    else
        revision="$(git rev-parse HEAD)"
    fi
fi

# Probe Docker's ignore rules using only empty synthetic files.
probe="$work/probe"
mkdir -p "$probe"
cp "$context/Dockerfile" "$probe/Dockerfile"
cp "$context/.dockerignore" "$probe/.dockerignore"
printf 'Dockerfile\n' > "$work/expected"
for name in .env .env.local gha-creds-test.json kubeconfig key.pem adc.json \
    terraform.tfstate saved.tfplan extra.conf .git/config \
    src/k8s_investigator/agent.py reports/raw/example.md tests/test.py; do
    mkdir -p "$probe/$(dirname "$name")"
    touch "$probe/$name"
done
BUILDX_GIT_INFO=false timeout "$BUILD_TIMEOUT_SECONDS" \
    docker build --output "type=local,dest=$work/filtered" -f - "$probe" <<'EOF'
FROM scratch
COPY . /
EOF
find "$work/filtered" -type f -printf '%P\n' | sort | diff -u "$work/expected" -
echo "Build context allowlist verified (Dockerfile only)"

image_built=1
timeout "$BUILD_TIMEOUT_SECONDS" docker build \
    --platform linux/amd64 \
    --build-arg "VCS_REF=${revision}" \
    -t "$image" \
    "$context"

image_id="$(docker image inspect -f '{{.Id}}' "$image")"
if [[ -z "$image_id" ]]; then
    echo "Failed to resolve built image ID for ${image}" >&2
    exit 1
fi
echo "Built workload image ID: ${image_id}"

inspect_line="$(docker image inspect -f \
    '{{.Os}}/{{.Architecture}}|{{.Config.User}}|{{range .Config.Entrypoint}}{{.}};{{end}}|{{range .Config.Cmd}}{{.}};{{end}}|{{range $k, $v := .Config.ExposedPorts}}{{$k}};{{end}}|{{index .Config.Labels "org.opencontainers.image.source"}}|{{index .Config.Labels "org.opencontainers.image.revision"}}|{{index .Config.Labels "org.opencontainers.image.base.digest"}}' \
    "$image_id")"
IFS='|' read -r platform user entrypoint cmd ports label_source label_revision label_base_digest <<< "$inspect_line"

if [[ "$platform" != "linux/amd64" ]]; then
    echo "Unexpected image platform: ${platform}" >&2
    exit 1
fi
if [[ "$user" != "101:101" ]]; then
    echo "Unexpected image USER: ${user} (expected 101:101)" >&2
    exit 1
fi
if [[ "$entrypoint" != "/docker-entrypoint.sh;" ]]; then
    echo "Unexpected image ENTRYPOINT: ${entrypoint}" >&2
    exit 1
fi
if [[ "$cmd" != "nginx;-g;daemon off;;" ]]; then
    echo "Unexpected image CMD: ${cmd}" >&2
    exit 1
fi
case ";${ports}" in
    *";8080/tcp;"*) ;;
    *) echo "Expected exposed port 8080/tcp, got: ${ports}" >&2; exit 1 ;;
esac
if [[ "$label_source" != "$EXPECTED_SOURCE" ]]; then
    echo "Unexpected OCI source label: ${label_source}" >&2
    exit 1
fi
if [[ "$label_revision" != "$revision" ]]; then
    echo "Unexpected OCI revision label: ${label_revision} (expected ${revision})" >&2
    exit 1
fi
if [[ "$label_base_digest" != "$EXPECTED_BASE_DIGEST" ]]; then
    echo "Unexpected OCI base digest label: ${label_base_digest}" >&2
    exit 1
fi
echo "Image metadata contract verified (${platform}, user ${user}, port 8080/tcp)"

# Shared restricted runtime flags: no network, read-only rootfs, no capabilities,
# no privilege escalation, bounded memory-backed /tmp, resource limits, no host
# ports, no host credentials and no --user override.
runtime_args=(
    --platform linux/amd64
    --network none
    --read-only
    --cap-drop ALL
    --security-opt no-new-privileges
    --tmpfs /tmp:rw,noexec,nodev,nosuid,size=32m,uid=101,gid=101,mode=0700
    --memory 128m
    --cpus 0.5
)

# Healthy scenario: original image command against the exact built image ID.
healthy_created=1
timeout "$CONTAINER_TIMEOUT_SECONDS" docker run -d \
    --name "$healthy_container" \
    "${runtime_args[@]}" \
    "$image_id" >/dev/null

ready=0
for _ in $(seq 1 "$READINESS_ATTEMPTS"); do
    running="$(docker inspect -f '{{.State.Running}}' "$healthy_container" 2>/dev/null || echo false)"
    if [[ "$running" != "true" ]]; then
        echo "Healthy container exited prematurely" >&2
        docker logs "$healthy_container" >&2 || true
        exit 1
    fi
    if timeout "$EXEC_TIMEOUT_SECONDS" docker exec "$healthy_container" sh -ec '
        headers=/tmp/ai-proj-probe.headers
        body=/tmp/ai-proj-probe.body
        trap "rm -f \"$headers\" \"$body\"" EXIT
        if command -v wget >/dev/null 2>&1; then
            wget -S -T 5 -O "$body" http://127.0.0.1:8080/ >/dev/null 2>"$headers"
        elif command -v curl >/dev/null 2>&1; then
            curl -sS --max-time 5 -D "$headers" -o "$body" http://127.0.0.1:8080/
        else
            echo "No HTTP probe tool available in container" >&2
            exit 2
        fi
        grep -Eq "^[[:space:]]*HTTP/1\.[01] 200([[:space:]]|$)" "$headers"
        grep -Fq "Welcome to nginx!" "$body"
    ' >/dev/null 2>&1; then
        ready=1
        break
    fi
    sleep 1
done
if [[ $ready -ne 1 ]]; then
    echo "Healthy NGINX container did not become ready on 127.0.0.1:8080" >&2
    docker logs "$healthy_container" >&2 || true
    exit 1
fi

effective_ids="$(timeout "$EXEC_TIMEOUT_SECONDS" docker exec "$healthy_container" sh -ec 'printf "%s:%s\n" "$(id -u)" "$(id -g)"')"
if [[ "$effective_ids" != "101:101" ]]; then
    echo "Unexpected effective UID:GID in healthy container: ${effective_ids}" >&2
    exit 1
fi

pid1_status="$(timeout "$EXEC_TIMEOUT_SECONDS" docker exec "$healthy_container" cat /proc/1/status)"
printf '%s\n' "$pid1_status" | grep -Eq '^Uid:[[:space:]]+101[[:space:]]+101[[:space:]]+101[[:space:]]+101$'
printf '%s\n' "$pid1_status" | grep -Eq '^Gid:[[:space:]]+101[[:space:]]+101[[:space:]]+101[[:space:]]+101$'
printf '%s\n' "$pid1_status" | grep -Eq '^CapEff:[[:space:]]+0000000000000000$'
printf '%s\n' "$pid1_status" | grep -Eq '^NoNewPrivs:[[:space:]]+1$'

timeout "$EXEC_TIMEOUT_SECONDS" docker exec "$healthy_container" sh -ec '
    test -w /tmp
    if touch /etc/nginx/.ai-proj-ro-check 2>/tmp/ai-proj-ro.err; then
        rm -f /etc/nginx/.ai-proj-ro-check /tmp/ai-proj-ro.err
        echo "/etc/nginx is unexpectedly writable" >&2
        exit 1
    fi
    if ! grep -Fq "Read-only file system" /tmp/ai-proj-ro.err; then
        echo "Unexpected error testing read-only rootfs:" >&2
        cat /tmp/ai-proj-ro.err >&2
        rm -f /tmp/ai-proj-ro.err
        exit 1
    fi
    rm -f /tmp/ai-proj-ro.err
    tmp_opts="$(awk "\$2 == \"/tmp\" && \$3 == \"tmpfs\" { print \$4 }" /proc/mounts)"
    if [ -z "$tmp_opts" ]; then
        echo "/tmp is not mounted as tmpfs" >&2
        exit 1
    fi
    for opt in rw noexec nodev nosuid uid=101 gid=101; do
        case ",${tmp_opts}," in
            *",${opt},"*) ;;
            *) echo "/tmp missing ${opt} mount option: ${tmp_opts}" >&2; exit 1 ;;
        esac
    done
    case ",${tmp_opts}," in
        *,mode=700,*|*,mode=0700,*) ;;
        *) echo "/tmp missing mode=0700 mount option: ${tmp_opts}" >&2; exit 1 ;;
    esac
    case ",${tmp_opts}," in
        *,size=32768k,*|*,size=32m,*) ;;
        *) echo "/tmp missing 32 MiB size mount option: ${tmp_opts}" >&2; exit 1 ;;
    esac
'

nginx_test_output="$(timeout "$EXEC_TIMEOUT_SECONDS" docker exec "$healthy_container" nginx -t 2>&1)"
printf '%s\n' "$nginx_test_output" | grep -Fq 'syntax is ok'
printf '%s\n' "$nginx_test_output" | grep -Fq 'test is successful'

# Verify graceful shutdown via NGINX's SIGQUIT handler.
timeout "$CONTAINER_TIMEOUT_SECONDS" docker stop --signal SIGQUIT --time 15 "$healthy_container" >/dev/null
healthy_state="$(docker inspect -f '{{.State.ExitCode}}|{{.State.OOMKilled}}' "$healthy_container")"
if [[ "$healthy_state" != "0|false" ]]; then
    echo "Unexpected healthy container shutdown state: ${healthy_state} (expected 0|false)" >&2
    docker logs "$healthy_container" >&2 || true
    exit 1
fi
docker logs "$healthy_container" >"$work/healthy.logs" 2>&1
if grep -Ev '^[0-9]+-[^:]+: info: ' "$work/healthy.logs" | \
    grep -Eiq '\[(emerg|alert|crit)\]|permission denied|operation not permitted|no space left on device|cannot allocate memory'; then
    echo "Unexpected error entries in healthy container logs:" >&2
    cat "$work/healthy.logs" >&2
    exit 1
fi
echo "Healthy scenario passed (UID:GID 101:101, nginx -t, HTTP 200 welcome, graceful exit 0)"

# Controlled failure scenario: same image ID and runtime restrictions, missing config arg.
failing_created=1
fail_run_status=0
timeout "$CONTAINER_TIMEOUT_SECONDS" docker run \
    --name "$failing_container" \
    "${runtime_args[@]}" \
    "$image_id" \
    nginx -g 'daemon off;' -c "$EXPECTED_MISSING_CONF" \
    >"$work/failing.stdout" 2>"$work/failing.stderr" || fail_run_status=$?

if [[ $fail_run_status -eq 124 ]]; then
    echo "Controlled failure container timed out" >&2
    exit 1
fi

failing_state="$(docker inspect -f '{{.State.ExitCode}}|{{.State.OOMKilled}}' "$failing_container")"
if [[ "$failing_state" != "1|false" || $fail_run_status -ne 1 ]]; then
    echo "Unexpected controlled failure result: run_status=${fail_run_status} state=${failing_state} (expected 1|false)" >&2
    docker logs "$failing_container" >&2 || true
    exit 1
fi

docker logs "$failing_container" >"$work/failing.logs" 2>&1 || true
if ! grep -Fq "$EXPECTED_MISSING_ERROR" "$work/failing.logs"; then
    echo "Missing expected NGINX configuration error in failure logs:" >&2
    cat "$work/failing.logs" >&2
    exit 1
fi

# Strip only benign entrypoint info lines before checking for unrelated runtime,
# permission or filesystem errors.
grep -Ev '^[0-9]+-[^:]+: info: ' "$work/failing.logs" >"$work/failing.noninfo.logs" || true
# NGINX logs the missing config error both with a timestamp and with the "nginx:" prefix.
# Every [emerg]/[alert]/[crit] line must match the expected missing config error.
unexpected_emerg="$(
    grep -E '\[(emerg|alert|crit)\]' "$work/failing.noninfo.logs" |
        grep -Fv "open() \"${EXPECTED_MISSING_CONF}\" failed (2: No such file or directory)" || true
)"
if [[ -n "$unexpected_emerg" ]]; then
    echo "Unexpected NGINX critical/emerg error in failure logs:" >&2
    printf '%s\n' "$unexpected_emerg" >&2
    exit 1
fi
if grep -Eiq 'permission denied|read-only file system|operation not permitted|no space left on device|cannot allocate memory|exec format error|executable file not found|oci runtime|mkdir\(|chown\(|chmod\(|bind\(|listen\(|socket\(' "$work/failing.noninfo.logs"; then
    echo "Unexpected unrelated runtime/permission/filesystem error in failure logs:" >&2
    cat "$work/failing.logs" >&2
    exit 1
fi

echo "Controlled failure scenario passed (exit code 1, exact missing config error verified)"
