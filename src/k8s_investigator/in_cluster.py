"""Fixed dev Kubernetes API transport. No kubeconfig, cloud client or discovery."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import re
import ssl
import stat
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import aiohttp

from k8s_investigator.kubernetes import (
    COMMAND_SECONDS,
    LOG_BYTES,
    NAMESPACE,
    CollectionError,
    DiagnosticError,
    Diagnostics,
    _name,
    collect,
)

IDENTITY = "system:serviceaccount:ai-proj-k8s-dev:ai-proj-k8s-dev-investigator"
MOUNT = Path("/var/run/ai-proj-k8s/api")
# First Service address in the reviewed dev secondary range 10.90.1.0/24.
SERVICE_IP = "10.90.1.1"
REVIEW = "/apis/authentication.k8s.io/v1/selfsubjectreviews"
RESOURCES = {
    "pods": ("v1", "Pod"),
    "events": ("v1", "Event"),
    "replicasets.apps": ("apps/v1", "ReplicaSet"),
    "deployments.apps": ("apps/v1", "Deployment"),
}
MAX_ITEMS = 200
MAX_JSON = 524288
MAX_REQUESTS = 20
COLLECTION_SECONDS = 30


def _projected_file(directory: int, name: str, limit: int) -> bytes:
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid not in (0, os.getuid())
            or info.st_mode & 0o037
            or info.st_size > limit
        ):
            raise ValueError
        data = stream.read(limit + 1)
        if not data or len(data) > limit:
            raise ValueError
        return data


def _credentials() -> tuple[str, ssl.SSLContext]:
    """Pin one kubelet AtomicWriter generation for one short collection."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        mount = os.open(MOUNT, flags)
        try:
            generation = os.readlink("..data", dir_fd=mount)
            if not re.fullmatch(r"\.\.[0-9][0-9_.-]+", generation):
                raise ValueError
            for name in ("token", "ca.crt"):
                if os.readlink(name, dir_fd=mount) != f"..data/{name}":
                    raise ValueError
            directory = os.open(generation, flags, dir_fd=mount)
            try:
                token = _projected_file(directory, "token", 16384).decode("ascii")
                ca = _projected_file(directory, "ca.crt", 65536).decode("ascii")
            finally:
                os.close(directory)
        finally:
            os.close(mount)
        if not re.fullmatch(r"[\w-]+\.[\w-]+\.[\w-]+", token, re.ASCII):
            raise ValueError
        body = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        now = time.time()
        if (
            claims["sub"] != IDENTITY
            or type(claims["exp"]) is not int
            or type(claims["iat"]) is not int
            or not claims["iat"] <= now < claims["exp"] <= claims["iat"] + 3600
        ):
            raise ValueError
        # Do not load system roots, ambient CA files or SSLKEYLOGFILE.
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls.load_verify_locations(cadata=ca)
        if not tls.get_ca_certs():
            raise ValueError
        return token, tls
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        raise CollectionError(
            "Projected Kubernetes credentials are missing, invalid or expired."
        ) from None


async def _one_attempt(request, handler):
    """Prevent aiohttp's transparent GET retry on a disconnected connection."""
    try:
        return await handler(request)
    except aiohttp.ClientSSLError:
        raise
    except (aiohttp.ClientOSError, aiohttp.ServerDisconnectedError):
        raise DiagnosticError("Kubernetes connection failed.") from None


class InCluster(Diagnostics):
    """Single verified credential snapshot and request budget per investigation."""

    def __init__(self, runner: asyncio.Runner):
        if (
            os.getenv("KUBERNETES_SERVICE_HOST") != SERVICE_IP
            or os.getenv("KUBERNETES_SERVICE_PORT_HTTPS") != "443"
            or os.getenv("KUBERNETES_SERVICE_PORT", "443") != "443"
        ):
            raise CollectionError("Invalid Kubernetes API Service configuration.")
        self.deadline = time.monotonic() + COLLECTION_SECONDS
        self.remaining = MAX_REQUESTS
        self.runner = runner
        self._token, self._tls = _credentials()
        review = self._json(REVIEW)
        if (
            review.get("apiVersion") != "authentication.k8s.io/v1"
            or review.get("kind") != "SelfSubjectReview"
            or review.get("status", {}).get("userInfo", {}).get("username") != IDENTITY
        ):
            raise CollectionError(
                "The Kubernetes API did not confirm the investigator identity."
            )

    async def _fetch(self, path: str, params: dict[str, str], limit: int) -> bytes:
        review = path == REVIEW
        timeout = min(COMMAND_SECONDS, self.deadline - time.monotonic())
        if timeout <= 0 or self.remaining <= 0:
            raise CollectionError("Kubernetes collection budget exhausted.")
        self.remaining -= 1
        try:
            async with (
                asyncio.timeout(timeout),
                aiohttp.ClientSession(
                    trust_env=False,
                    auto_decompress=False,
                    cookie_jar=aiohttp.DummyCookieJar(),
                    middlewares=(_one_attempt,),
                    headers={
                        "Authorization": f"Bearer {self._token}",
                        "Accept-Encoding": "identity",
                    },
                ) as client,
                client.request(
                    "POST" if review else "GET",
                    f"https://{SERVICE_IP}{path}",
                    ssl=self._tls,
                    allow_redirects=False,
                    params=params,
                    json={
                        "kind": "SelfSubjectReview",
                        "apiVersion": "authentication.k8s.io/v1",
                    }
                    if review
                    else None,
                ) as response,
            ):
                if response.status in (401, 403) or 300 <= response.status < 400:
                    raise CollectionError("Kubernetes access denied or redirected.")
                if response.status not in ((200, 201) if review else (200,)):
                    raise DiagnosticError("Kubernetes evidence unavailable.")
                if response.headers.get("Content-Encoding", "identity") != "identity":
                    raise DiagnosticError("Unexpected Kubernetes response encoding.")
                data = bytearray()
                async for chunk in response.content.iter_chunked(8192):
                    if len(data) + len(chunk) > limit:
                        raise DiagnosticError(
                            "Kubernetes response exceeded its byte limit."
                        )
                    data.extend(chunk)
                return bytes(data)
        except TimeoutError:
            raise DiagnosticError("Kubernetes request timed out.") from None
        except (aiohttp.ClientSSLError, ssl.SSLError):
            raise CollectionError("Kubernetes TLS verification failed.") from None
        except (aiohttp.ClientError, OSError, ValueError):
            raise DiagnosticError("Kubernetes HTTPS request failed.") from None

    def _json(self, path: str, **params: str) -> dict[str, Any]:
        data = self.runner.run(self._fetch(path, params, MAX_JSON))
        try:
            obj = json.loads(data)
            if not isinstance(obj, dict):
                raise ValueError
            return obj
        except (ValueError, RecursionError):
            raise DiagnosticError("Invalid Kubernetes JSON response.") from None

    def _read(
        self, resource: str, name: str | None = None, *, selector: str | None = None
    ) -> dict[str, Any]:
        if (
            resource not in RESOURCES
            or (resource == "events" and (name is not None or not selector))
            or (resource != "events" and selector is not None)
        ):
            raise DiagnosticError("Unsupported Kubernetes read.")
        version, kind = RESOURCES[resource]
        prefix = "/api/v1" if version == "v1" else "/apis/apps/v1"
        path = f"{prefix}/namespaces/{NAMESPACE}/{resource.split('.')[0]}"
        if name is not None:
            result = self._json(f"{path}/{_name(name, pod=True)}")
            items = [result]
        else:
            options = {"fieldSelector": selector} if selector else {}
            result = self._json(path, limit=str(MAX_ITEMS), **options)
            items = result.get("items")
            metadata = result.get("metadata")
            if (
                not isinstance(items, list)
                or len(items) > MAX_ITEMS
                or not isinstance(metadata, dict)
                or metadata.get("continue", "") != ""
                or metadata.get("remainingItemCount", 0) != 0
            ):
                raise DiagnosticError(
                    "Incomplete Kubernetes list. The total is unknown."
                )
        if result.get("apiVersion") != version or result.get("kind") != (
            kind if name else kind + "List"
        ):
            raise DiagnosticError("Unexpected Kubernetes response type.")
        seen = set()
        for item in items:
            meta = item["metadata"]
            actual = _name(meta["name"], pod=True)
            if (
                item.get("kind", kind) != kind
                or item.get("apiVersion", version) != version
                or meta.get("namespace") != NAMESPACE
                or actual in seen
                or (name and meta["name"] != name)
                or not re.fullmatch(r"[0-9a-fA-F-]{36}", meta["uid"])
            ):
                raise DiagnosticError("Unexpected Kubernetes resource identity.")
            seen.add(actual)
            if kind == "Pod":
                status = item["status"]
                if status["phase"] not in (
                    "Running",
                    "Pending",
                    "Succeeded",
                    "Failed",
                    "Unknown",
                ):
                    raise DiagnosticError("Invalid Pod phase.")
                if status["phase"] == "Running" and not status.get("containerStatuses"):
                    raise DiagnosticError("Incomplete running Pod status.")
                for group in (
                    "containerStatuses",
                    "initContainerStatuses",
                    "ephemeralContainerStatuses",
                ):
                    for container in status.get(group, []):
                        if (
                            type(container["restartCount"]) is not int
                            or container["restartCount"] < 0
                            or type(container["ready"]) is not bool
                            or not isinstance(container["state"], dict)
                        ):
                            raise DiagnosticError("Invalid container status.")
            if kind == "Event":
                ref = item["involvedObject"]
                if (
                    ref.get("namespace") != NAMESPACE
                    or ref.get("kind") != "Pod"
                    or selector
                    != f"involvedObject.kind=Pod,involvedObject.name={ref['name']},involvedObject.uid={ref['uid']}"
                ):
                    raise DiagnosticError("Event identity mismatch.")
        return result

    def _logs(self, pod: str, container: str, previous: bool) -> str:
        path = f"/api/v1/namespaces/{NAMESPACE}/pods/{_name(pod, pod=True)}/log"
        params = {
            "container": _name(container),
            "tailLines": "25",
            "limitBytes": str(LOG_BYTES),
            "timestamps": "true",
            "previous": str(previous).lower(),
        }
        return self.runner.run(self._fetch(path, params, LOG_BYTES)).decode(
            errors="replace"
        )


def _snapshot() -> dict[str, Any]:
    with asyncio.Runner() as runner:
        client = InCluster(runner)
        result = collect(
            client, {"context": "in-cluster", "verified_identity": IDENTITY}
        )
        if time.monotonic() >= client.deadline:
            raise CollectionError("Kubernetes collection deadline exceeded.")
        return result


def collect_in_cluster() -> dict[str, Any]:
    """Keep the synchronous ADK tool usable inside an already running event loop."""
    with ThreadPoolExecutor(max_workers=1) as executor:
        return executor.submit(_snapshot).result()
