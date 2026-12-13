#!/usr/bin/env bash
# Build only from committed Docker inputs. Never send local credentials to Docker.
set -euo pipefail
image="k8s-ai-agent:ci-$$"
git archive HEAD Dockerfile README.md pyproject.toml uv.lock src/k8s_investigator |
    docker build --platform linux/amd64 -t "$image" -
container=$(docker run -d --network none -e UV_OFFLINE=1 -e OTEL_SDK_DISABLED=true "$image")
trap 'docker rm -f "$container" >/dev/null' EXIT
docker exec -i "$container" python - <<'PY'
import json
import time
from urllib.error import URLError
from urllib.request import urlopen

for _ in range(60):
    try:
        with urlopen("http://127.0.0.1:8080/openapi.json", timeout=2) as response:
            paths = json.load(response)["paths"]
            assert "post" in paths["/investigate"]
            break
    except (URLError, TimeoutError):
        time.sleep(1)
else:
    raise SystemExit("Container startup timed out")
PY
