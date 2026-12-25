# Hardened unprivileged NGINX diagnostic workload image for ai-proj rollout acceptance testing.
# Package upgrades use the base image's configured Alpine stable repositories only; never mix
# Alpine release branches. Rebuilds can produce a different image digest as security updates
# land in those repositories, so record and pin the exact built digest for deployment.
# Upstream entrypoint (/docker-entrypoint.sh), default command (nginx -g "daemon off;") and
# port 8080 are preserved unchanged.
FROM ghcr.io/nginx/nginx-unprivileged:1.30.9-alpine-slim@sha256:68069c02fe0c6c463c156022a2f082488504adef547c2423e94e01e1d92646fd

ARG VCS_REF=unknown

LABEL org.opencontainers.image.title="ai-proj-k8s-nginx" \
      org.opencontainers.image.description="Hardened unprivileged NGINX diagnostic workload image for ai-proj Kubernetes rollout acceptance testing" \
      org.opencontainers.image.source="https://github.com/eodgeorge/k8s-ai-agent" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.base.name="ghcr.io/nginx/nginx-unprivileged:1.30.9-alpine-slim" \
      org.opencontainers.image.base.digest="sha256:68069c02fe0c6c463c156022a2f082488504adef547c2423e94e01e1d92646fd"

USER 0:0

RUN apk --no-cache upgrade

USER 101:101
