#!/usr/bin/env bash
# Build HEAD by default. Use --worktree for reviewed local Docker inputs.
set -euo pipefail
work=$(mktemp -d)
image="ai-proj-k8s-agent:smoke-${work##*.}"
version=0.0.0-smoke
container=""
projection=""
evidence=""
cleanup() {
    set +e
    if [[ -n ${container:-} ]]; then docker rm -f "$container" >/dev/null; fi
    if [[ -n ${projection:-} ]]; then docker volume rm "$projection" >/dev/null; fi
    if [[ -n ${evidence:-} ]]; then docker volume rm "$evidence" >/dev/null; fi
    docker image rm "$image" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT

case "${1:-}" in
    "") context="$work/build"
        mkdir "$context"
        git archive HEAD Dockerfile .dockerignore pyproject.toml uv.lock src/k8s_investigator |
            tar -xf - -C "$context" ;;
    --worktree) context=. ;;
    *) echo "Usage: bash scripts/ci_container.sh [--worktree]" >&2; exit 2 ;;
esac

# Probe Docker's actual ignore semantics using only empty synthetic inputs.
probe="$work/probe"
package=src/k8s_investigator
mkdir -p "$probe/$package/app_utils"
cp "$context/.dockerignore" "$probe/"
{ printf '%s\n' Dockerfile pyproject.toml uv.lock; find "$context/$package" -name '*.py' -printf '%P\n' | sed "s|^|$package/|"; } |
    sort -u > "$work/expected"
while read -r file; do touch "$probe/$file"; done < "$work/expected"
for path in "" "$package/" "$package/app_utils/"; do
    for name in .env .env.local gha-creds-test.json kubeconfig key.pem adc.json \
        session.db terraform.tfstate saved.tfplan extra.py __pycache__/test.pyc \
        .git/config .venv/example .adk/state evidence/example.log reports/raw tests/test.py; do
        mkdir -p "$probe/$path$(dirname "$name")"
        touch "$probe/$path$name"
    done
done
BUILDX_GIT_INFO=false docker build --output "type=local,dest=$work/filtered" -f - "$probe" <<'EOF'
FROM scratch
COPY . /
EOF
find "$work/filtered" -type f -printf '%P\n' | sort | diff -u "$work/expected" -

docker build --platform linux/amd64 --build-arg AGENT_VERSION="$version" -t "$image" "$context"
test "$(docker image inspect -f '{{.Os}}/{{.Architecture}} {{.Config.User}}' "$image")" = "linux/amd64 10001:10001"
docker image inspect -f 'Runtime image size {{.Size}} bytes' "$image"
python=/code/.venv/bin/python
harness=scripts/container_smoke.py
security=(--platform linux/amd64 --network none --read-only --cap-drop ALL
    --security-opt no-new-privileges --tmpfs /tmp:rw,noexec,nodev,nosuid,size=64m,uid=10001,gid=10001,mode=0700)
api=(-e KUBERNETES_SERVICE_HOST=10.90.1.1 -e KUBERNETES_SERVICE_PORT_HTTPS=443)
docker run --rm -i "${security[@]}" "${api[@]}" "$image" "$python" -I - inventory < "$harness"

# Verify in-cluster mode fails closed without explicit Google OIDC configuration.
if docker run --rm "${security[@]}" "${api[@]}" -e K8S_AGENT_BACKEND=in-cluster "$image"; then
    echo "Expected in-cluster startup without auth config to fail closed" >&2
    exit 1
fi

evidence=$(docker volume create)
projection=$(docker volume create)
logs="type=volume,src=$evidence,dst=/code/evidence,volume-nocopy"
credentials="type=volume,src=$projection,dst=/var/run/ai-proj-k8s/api,volume-nocopy"
seed_projection() {
    # Only this isolated fixture writer owns the two test volumes.
    docker run --rm -i "${security[@]}" --user 0:10001 --mount "$logs" --mount "$credentials" \
        "$image" "$python" -I - seed "$1" < "$harness"
}
seed_projection 1
container=$(docker run -d "${security[@]}" "$image")
docker exec -i "$container" "$python" -I - local "$version" < "$harness"
docker rm -f "$container" >/dev/null
container=""
secure_auth=(
    -e K8S_AGENT_AUTH_MODE=google-oidc
    -e K8S_AGENT_OIDC_AUDIENCE=fixture-client.apps.googleusercontent.com
    -e 'K8S_AGENT_OPERATOR_POLICY={"https://accounts.google.com|100000000000000000001":"investigator"}'
)
container=$(docker run -d "${security[@]}" "${api[@]}" -e K8S_AGENT_BACKEND=in-cluster "${secure_auth[@]}" \
    --mount "$logs,readonly" --mount "$credentials,readonly" "$image")
docker exec -i "$container" "$python" -I - runtime "$version" < "$harness"

# Keep the collector process alive across a simulated kubelet symlink swap.
docker exec -i "$container" "$python" -I - projection < "$harness" &
check_pid=$!
docker exec "$container" sh -ec 'for i in $(seq 30); do test ! -f /tmp/rotate || exit 0; sleep 1; done; exit 1'
seed_projection 2
wait "$check_pid"

docker stop --signal SIGTERM --time 30 "$container" >/dev/null
# Uvicorn may re-raise SIGTERM after the ASGI lifespan has closed.
case $(docker inspect -f '{{.State.ExitCode}}' "$container") in
    0|143) ;;
    *) echo "Unexpected container exit" >&2; exit 1 ;;
esac
docker logs "$container" 2>&1 | grep -F 'Application shutdown complete.'
