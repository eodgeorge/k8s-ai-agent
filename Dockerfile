# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS python-base

FROM python-base AS builder
COPY --from=ghcr.io/astral-sh/uv:0.13.10@sha256:a3ea1357342c1a4bf9a0c53a3deb1b55379aefa037338d8113d5771efa01774f /uv /usr/local/bin/uv
WORKDIR /code
ENV UV_PYTHON_DOWNLOADS=never
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-install-project

# Keep the editable install at the same path for ADK discovery and isolated MCP.
COPY src/k8s_investigator/ ./src/k8s_investigator/
RUN uv sync --locked --no-dev && uv pip check \
    && find /code/src /code/.venv ! -type l -perm /022 -exec chmod go-w {} +

FROM python-base AS runtime
RUN test -s /etc/ssl/certs/ca-certificates.crt \
    && python -m pip uninstall --yes pip \
    && groupadd --gid 10001 investigator \
    && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /tmp \
        --shell /usr/sbin/nologin investigator \
    && mkdir -p /code/evidence

WORKDIR /code
COPY --from=builder /code/.venv /code/.venv
COPY --from=builder /code/src /code/src

ARG AGENT_VERSION=0.0.0
ENV AGENT_VERSION=${AGENT_VERSION} \
    HOME=/tmp TMPDIR=/tmp \
    PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 \
    OTEL_SDK_DISABLED=true

USER 10001:10001
EXPOSE 8080
CMD ["/code/.venv/bin/python", "-m", "uvicorn", "k8s_investigator.fast_api_app:app", "--host", "0.0.0.0", "--port", "8080", "--no-access-log", "--no-proxy-headers"]
