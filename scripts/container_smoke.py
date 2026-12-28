"""Offline checks streamed into the runtime via stdin, never shipped in the image."""

import asyncio
import base64
import json
import os
import secrets
import shutil
import ssl
import stat
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
from importlib.util import find_spec
from pathlib import Path
from unittest.mock import patch

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from k8s_investigator import in_cluster, kubernetes
from k8s_investigator.evidence import DEFAULT_EVIDENCE_DIR

PYTHON = "/code/.venv/bin/python"
EVIDENCE = Path("/code/evidence")


def seed(generation: str) -> None:
    """Emulate kubelet in a separate fixture container with disposable volumes."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    mount = in_cluster.MOUNT
    if generation == "1":
        (EVIDENCE / "example.log").write_text(
            "restart observed\ntoken=fixture-only\n" + "line\n" * 300
        )
        (EVIDENCE / "link.log").symlink_to("example.log")
        (EVIDENCE / "binary.log").write_bytes(b"binary\x00")
        for name in ("token", "ca.crt"):
            (mount / name).symlink_to(f"..data/{name}")

    directory = mount / f"..2026_12_23.00000000{generation}"
    directory.mkdir()
    now = datetime.now(UTC)
    key = ed25519.Ed25519PrivateKey.generate()
    subject = x509.Name(
        [x509.NameAttribute(x509.NameOID.COMMON_NAME, "fixture.invalid")]
    )
    ca = (
        x509.CertificateBuilder()
        .serial_number(int(generation))
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, None)
    )
    (directory / "ca.crt").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    issued = int(now.timestamp())
    payload = json.dumps(
        {
            "sub": in_cluster.IDENTITY,
            "iat": issued,
            "exp": issued + 1800,
            "generation": generation,
        }
    )
    encoded = base64.urlsafe_b64encode(payload.encode()).decode().rstrip("=")
    (directory / "token").write_text(f"synthetic.{encoded}.fixture")
    for file in directory.iterdir():
        file.chmod(0o440)
    link = mount / "..data_tmp"
    link.symlink_to(directory.name)
    link.replace(mount / "..data")


def inventory() -> None:
    """Run without fixture mounts, so unexpected baked content cannot be hidden."""
    assert sys.executable == PYTHON and sys.flags.isolated
    assert os.getuid() == os.getgid() == 10001
    assert DEFAULT_EVIDENCE_DIR == EVIDENCE and not list(EVIDENCE.iterdir())
    assert not in_cluster.MOUNT.exists()
    assert set(Path("/code").iterdir()) == {
        EVIDENCE,
        Path("/code/src"),
        Path("/code/.venv"),
    }
    assert ssl.create_default_context().get_ca_certs()
    for tool in ("uv", "uvx", "pip", "pip3", "kubectl", "gcloud", "gcc"):
        assert shutil.which(tool) is None
    for package in ("pytest", "ruff", "codespell", "nest_asyncio", "ty", "pip"):
        assert find_spec(package) is None
    for path in Path("/code").rglob("*"):
        info = path.lstat()
        assert info.st_uid == info.st_gid == 0
        if not path.is_symlink():
            assert not info.st_mode & 0o022
        assert not path.name.startswith((".env", "gha-creds-"))
        assert path.name not in {
            "kubeconfig",
            "application_default_credentials.json",
            ".git",
            ".terraform",
            ".adk",
        }
        assert path.suffix not in {".tfstate", ".tfplan", ".sqlite", ".sqlite3"}
    assert kubernetes.backend() == "kind"
    os.environ["K8S_AGENT_BACKEND"] = "in-cluster"
    assert "credentials" in kubernetes.investigate_live_kubernetes()["error"]
    print("Isolated imports, inventory, default KIND and missing projection passed")


def check_server(version: str) -> None:
    """Probe HTTP readiness without invoking the model or a diagnostic tool."""
    assert os.getuid() == os.getgid() == 10001
    status = Path("/proc/1/status").read_text().splitlines()
    assert (
        int(next(line.split()[1] for line in status if line.startswith("CapEff:")), 16)
        == 0
    )
    assert "NoNewPrivs:\t1" in status
    assert Path("/proc/1/cmdline").read_bytes().split(b"\0")[:3] == [
        PYTHON.encode(),
        b"-m",
        b"uvicorn",
    ]
    for path in (
        "/code",
        "/code/src",
        "/code/.venv",
        PYTHON,
        EVIDENCE,
        in_cluster.MOUNT,
    ):
        assert not os.access(path, os.W_OK)
    assert os.access("/tmp", os.W_OK)
    with httpx2.Client(
        base_url="http://127.0.0.1:8080", trust_env=False, timeout=3
    ) as client:
        for _ in range(60):
            try:
                health = client.get("/healthz")
                break
            except httpx2.TransportError:
                time.sleep(1)
        else:
            raise RuntimeError("Container startup timed out")
        assert health.status_code == 200 and health.json() == {"status": "ok"}
        if sys.argv[1] == "local":
            response = client.get("/openapi.json")
            paths = response.raise_for_status().json()["paths"]
            assert "post" in paths["/investigate"] and "post" in paths["/run_sse"]
            assert (
                "k8s_investigator" in client.get("/list-apps").raise_for_status().json()
            )
            card = (
                client.get("/a2a/k8s_investigator/.well-known/agent-card.json")
                .raise_for_status()
                .json()
            )
            assert card["version"] == version == os.environ["AGENT_VERSION"]
            assert client.get("/dev-ui/", follow_redirects=True).status_code == 200
            print("Local KIND FastAPI, ADK UI, discovery and A2A version passed")
            return
        ready = client.get("/readyz")
        assert ready.status_code == 200 and ready.json() == {"status": "ready"}
        unauth = client.post("/investigate", json={"request": "Investigate"})
        assert unauth.status_code == 401
        assert unauth.headers.get("www-authenticate") == "Bearer"
        spoofed = client.post(
            "/investigate",
            json={"request": "Investigate", "user_id": "admin"},
            headers={"X-Forwarded-User": "admin"},
        )
        assert spoofed.status_code == 401
        assert client.get("/investigate").status_code == 405
        for disabled in (
            "/openapi.json",
            "/docs",
            "/redoc",
            "/list-apps",
            "/dev-ui/",
            "/a2a/k8s_investigator/.well-known/agent-card.json",
        ):
            assert client.get(disabled).status_code == 404, disabled
        assert client.post("/run_sse", json={}).status_code == 404
        assert (
            client.post("/apps/k8s_investigator/users/u/sessions", json={}).status_code
            == 404
        )
        assert os.environ["AGENT_VERSION"] == version
    print(
        "PID 1, runtime restrictions, secure Google OIDC surface and route isolation passed"
    )


async def read_fixture(transport) -> None:
    async with Client(transport, read_timeout_seconds=20) as client:
        (tool,) = (await client.list_tools()).tools
        assert tool.name == "read_evidence_file"
        for name in (
            "example.log",
            "../outside",
            "/absolute",
            "binary.log",
            "link.log",
        ):
            result = await client.call_tool(tool.name, {"filename": name})
            data = result.structured_content
            assert not result.is_error and data and "fixture-only" not in str(result)
            if name == "example.log":
                assert data["status"] == "success" and data["truncated"]
                assert data["content"].startswith("restart observed\n[REDACTED]")
            else:
                assert data["status"] == "error"


async def check_mcp() -> None:
    from google.adk.tools.mcp_tool.mcp_session_manager import StdioConnectionParams

    from k8s_investigator.agent import evidence_toolset

    connection = evidence_toolset().connection_params
    assert isinstance(connection, StdioConnectionParams)
    params = connection.server_params
    assert params.command == sys.executable and params.args == [
        "-I",
        "-m",
        "k8s_investigator.mcp_server",
    ]
    await read_fixture(params)
    print("MCP STDIO read-only evidence and screening passed")
    capability = secrets.token_hex(32)
    env = {
        "K8S_MCP_TRANSPORT": "streamable-http",
        "K8S_MCP_TOKEN": capability,
        "HOME": "/tmp",
    }
    url = "http://127.0.0.1:8765/mcp"
    with subprocess.Popen([sys.executable, *params.args], env=env) as worker:
        try:
            async with httpx2.AsyncClient(trust_env=False, timeout=5) as http:
                for _ in range(60):
                    assert worker.poll() is None
                    try:
                        assert (await http.post(url, json={})).status_code == 401
                        break
                    except httpx2.TransportError:
                        await asyncio.sleep(0.5)
                else:
                    raise RuntimeError("Loopback MCP startup timed out")
                http.headers["Authorization"] = f"Bearer {capability}"
                await read_fixture(streamable_http_client(url, http_client=http))
        finally:
            worker.terminate()
            try:
                worker.wait(timeout=10)
            except subprocess.TimeoutExpired:
                worker.kill()
                raise
    print("MCP authenticated loopback and anonymous rejection passed")


def check_projection() -> None:
    """Use the real mounted files and collector, replacing only the API transport."""
    mount = in_cluster.MOUNT
    for name in ("token", "ca.crt"):
        info = (mount / name).stat()
        assert (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == (
            0,
            10001,
            0o440,
        )
    observed = []

    async def synthetic_api(client, path, params, limit):
        if path == in_cluster.REVIEW:
            observed.append(client._token)
            return json.dumps(
                {
                    "apiVersion": "authentication.k8s.io/v1",
                    "kind": "SelfSubjectReview",
                    "status": {"userInfo": {"username": in_cluster.IDENTITY}},
                }
            ).encode()
        assert path == "/api/v1/namespaces/default/pods"
        return b'{"apiVersion":"v1","kind":"PodList","metadata":{},"items":[]}'

    first = os.readlink(mount / "..data")
    with patch.object(in_cluster.InCluster, "_fetch", synthetic_api):
        for attempt in range(2):
            if attempt:
                Path("/tmp/rotate").touch()
                for _ in range(120):
                    if os.readlink(mount / "..data") != first:
                        break
                    time.sleep(0.5)
                else:
                    raise RuntimeError("Synthetic projection did not rotate")
            result = kubernetes.investigate_live_kubernetes()
            assert (
                result["verified_identity"] == in_cluster.IDENTITY
                and result["unhealthy_count"] == 0
            )
    assert len(observed) == 2 and observed[0] != observed[1]
    print("Root-owned group-readable projection and in-process rotation passed")


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "seed":
        seed(sys.argv[2])
    elif mode == "inventory":
        inventory()
    elif mode == "local":
        check_server(sys.argv[2])
    elif mode == "runtime":
        check_server(sys.argv[2])
        asyncio.run(check_mcp())
    elif mode == "projection":
        check_projection()
    else:
        raise SystemExit("Unknown smoke check")
