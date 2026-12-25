# Hardened NGINX diagnostic workload image

This image provides a controlled, unprivileged NGINX target (`ai-proj-k8s-nginx`) for Kubernetes AI Agent GKE rollout acceptance testing (both healthy and failing rollout revisions).

This phase covers the workload image, its offline validation script and CI check only. Kubernetes workload manifests for this image belong to a separate phase.

## Image contract

- **Dockerfile**: [Dockerfile](../deployment/kubernetes/workloads/nginx-rollout/image/Dockerfile)
- **Build ignore allowlist**: [.dockerignore](../deployment/kubernetes/workloads/nginx-rollout/image/.dockerignore)
- **Validation script**: [ci_nginx_workload.sh](../scripts/ci_nginx_workload.sh)
- **Verified upstream base**: `ghcr.io/nginx/nginx-unprivileged:1.30.9-alpine-slim@sha256:68069c02fe0c6c463c156022a2f082488504adef547c2423e94e01e1d92646fd`
- **Local exploratory tag**: `ai-proj-k8s-nginx:1.30.9-alpine-slim-r1`

Key requirements preserved by the Dockerfile:

- Upgrades packages with `apk --no-cache upgrade` using only the base image's configured Alpine stable repositories. Never mix Alpine release branches.
- Restores non-root runtime user `101:101` (`USER 101:101`) after package upgrades.
- Preserves the upstream entrypoint (`/docker-entrypoint.sh`), default command (`nginx -g "daemon off;"`) and port `8080`.
- Sets OCI metadata labels including `org.opencontainers.image.source`, `org.opencontainers.image.revision`, `org.opencontainers.image.base.name` and `org.opencontainers.image.base.digest`.
- Restricts the Docker build context to `deployment/kubernetes/workloads/nginx-rollout/image` with an allowlist `.dockerignore` containing only `!Dockerfile`. No application code or credentials enter the build context.
- Follows `ai-proj` naming conventions.

> [!NOTE]
> Running `apk --no-cache upgrade` fetches the latest security updates available in the configured Alpine stable repositories at build time. Rebuilding the same Git commit and base digest can therefore produce a different resulting image digest. Always record and pin the exact pushed `@sha256:` digest before deploying to GKE.

## Offline validation and CI

Run from the repository root with Docker BuildKit and Linux amd64 support:

```bash
# Validate uncommitted local edits under the workload image directory
bash scripts/ci_nginx_workload.sh --worktree

# Validate committed HEAD inputs (same mode used by CI)
bash scripts/ci_nginx_workload.sh
```

The script:

1. Probes `.dockerignore` rules using empty synthetic files and confirms only `Dockerfile` enters the build context.
2. Builds the image for `linux/amd64` with `VCS_REF` set to the Git revision and resolves the immutable built image ID.
3. Verifies platform (`linux/amd64`), `USER 101:101`, upstream entrypoint and default command, exposed port `8080/tcp` and OCI labels.
4. Exercises both scenarios against the **same built image ID** under these runtime restrictions (with no `--user` override, no host ports and no host credentials):
   - `--network none`
   - `--read-only`
   - `--cap-drop ALL`
   - `--security-opt no-new-privileges`
   - `--tmpfs /tmp:rw,noexec,nodev,nosuid,size=32m,uid=101,gid=101,mode=0700`
   - `--memory 128m`
   - `--cpus 0.5`
5. **Healthy scenario**: starts the original command, polls `http://127.0.0.1:8080/` for HTTP 200 and `Welcome to nginx!`, verifies effective UID/GID `101:101`, PID 1 restrictions (`CapEff=0`, `NoNewPrivs=1`), writable `/tmp` with all required `tmpfs` mount options (`rw`, `noexec`, `nodev`, `nosuid`, `uid=101`, `gid=101`, `mode=0700`, 32 MiB) and kernel-enforced read-only `/etc/nginx`, validates `nginx -t` and stops gracefully with `SIGQUIT` (expecting exit code `0` and no OOM).
6. **Controlled failure scenario**: overrides startup arguments with:
   `nginx -g 'daemon off;' -c /etc/nginx/ai-proj-nginx-rollout-missing.conf`
   Requires exit code `1`, `OOMKilled=false`, the expected missing configuration file `[emerg]` error (allowing NGINX's paired timestamped and `nginx:`-prefixed lines for that exact error), and rejects any other `[emerg]`/`[alert]`/`[crit]` entry or unrelated runtime, permission or filesystem failure. Benign `info:` lines emitted by upstream entrypoint scripts are ignored during error screening.
7. Cleans up only its own uniquely named disposable containers, image tag and temporary directory on success, failure and interruption (`EXIT`, `INT`, `TERM`).

CI runs this script in an independent `nginx-workload` job in [.github/workflows/ci.yml](../.github/workflows/ci.yml) using read-only repository contents access, SHA-pinned checkout without persisted credentials, and no cloud authentication, registry publication, deployment permissions or mandatory authenticated Docker Scout steps.

## Historical Docker Scout results

Operator-provided scan results recorded during exploratory evaluation:

| Image variant | Critical | High |
| --- | ---: | ---: |
| Original NGINX Alpine | 36 | 109 |
| NGINX Unprivileged Alpine | 1 | 13 |
| NGINX Unprivileged Alpine Slim | 1 | 3 |
| Patched NGINX Unprivileged Alpine Slim | 0 | 3 |

Remaining reported CVEs on the patched image:

- `CVE-2026-140044`
- `CVE-2026-124747`
- `CVE-2026-107891`

Observed installed packages:

- `busybox 1.37.0-r35`
- `musl 1.2.6-r3`

Alpine 3.24 security records indicate distribution fixes in:

- `busybox 1.37.0-r32`
- `busybox 1.37.0-r35`
- `musl 1.2.6-r3`

Reference: <https://secdb.alpinelinux.org/v3.24/main.json>

### Vendor backports, scanner findings and risk acceptance

- **Vendor backports**: Distribution maintainers often backport targeted security fixes into existing package versions and record fixed package revisions in distribution security databases such as Alpine `secdb`.
- **Scanner findings**: Automated vulnerability scanners may continue to report CVEs after a vendor fix is installed because of upstream version matching heuristics, database lag or incomplete advisory mapping.
- **Formal risk acceptance**: Neither a clean `apk upgrade` nor an Alpine `secdb` entry suppresses scanner findings, proves zero vulnerabilities or substitutes for formal operator risk acceptance. Do not suppress findings in CI or documentation, and do not claim zero vulnerabilities. Re-scan rebuilt images and track remaining findings under operator review.
- **Licensing and attestation considerations**: Existing licensing and attestation findings from scanning remain documented considerations for operator review prior to formal publication or compliance sign-off (including reviewing package license obligations and deciding whether to attach SBOM or provenance attestations).

## Operator build, scan and publish commands (after merge)

Run from a clean checkout of reviewed `main` in an operator-controlled shell with Docker and keyless GCP authentication. Do not run publication from CI or unreviewed branches.

```bash
set -euo pipefail
project=agent-k8s-management-516108
region=europe-west2
registry=ai-proj-k8s-dev-registry
repo="${region}-docker.pkg.dev/${project}/${registry}/ai-proj-k8s-nginx"
revision="$(git rev-parse HEAD)"
short_sha="$(git rev-parse --short=12 HEAD)"
tag="1.30.9-alpine-slim-${short_sha}"
local_image="ai-proj-k8s-nginx:${tag}"
remote_image="${repo}:${tag}"

# 1. Validate committed inputs locally against both runtime scenarios.
bash scripts/ci_nginx_workload.sh

# 2. Build the candidate image for publication.
docker build --platform linux/amd64 \
  --build-arg "VCS_REF=${revision}" \
  -t "${local_image}" \
  deployment/kubernetes/workloads/nginx-rollout/image

# 3. Inspect vulnerabilities, licensing and attestation status (operator review).
docker scout quickview "${local_image}"
docker scout cves "${local_image}"

# 4. Authenticate to Artifact Registry and publish after approval.
gcloud auth configure-docker "${region}-docker.pkg.dev" --quiet
docker tag "${local_image}" "${remote_image}"
docker push "${remote_image}"

# 5. Record the immutable digest for future Kubernetes workload manifests.
docker buildx imagetools inspect "${remote_image}" --format '{{json .Manifest.Digest}}'
```
