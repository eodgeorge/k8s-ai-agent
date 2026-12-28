"""Offline ASGI integration tests for Google OIDC authentication and isolation."""

from __future__ import annotations

import base64
import json
import logging
import time
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta

import httpx
import pytest
import pytest_asyncio
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID
from google.auth import transport as google_transport
from google.genai import types
from starlette.authentication import SimpleUser

from k8s_investigator import auth, fast_api_app

BASE_URL = "http://testserver"
AUDIENCE = "987654321098-asgi.apps.googleusercontent.com"
SUB_INV = "200000000000000000001"
SUB_MEM_A = "200000000000000000002"
SUB_MEM_B = "200000000000000000003"
SUB_UNLISTED = "200000000000000000099"
KID = "asgi-kid-1"
POLICY = {
    f"{auth.CANONICAL_GOOGLE_ISSUER}|{SUB_INV}": auth.ROLE_INVESTIGATOR,
    f"{auth.CANONICAL_GOOGLE_ISSUER}|{SUB_MEM_A}": auth.ROLE_MEMORY_OPERATOR,
    f"{auth.CANONICAL_GOOGLE_ISSUER}|{SUB_MEM_B}": auth.ROLE_MEMORY_OPERATOR,
}

COMPLETE_REPORT = """## Incident summary
Workload symptoms observed.
## Affected resources
default/example
## Supporting evidence
The collected status shows a restart.
## Probable root cause
The cause remains uncertain.
## Recommended remediation
Check the startup configuration.
## Missing evidence and uncertainty
Application traffic was not verified."""


def _generate_keypair():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(UTC)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "asgi.invalid")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(private_key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(hours=1))
        .sign(private_key, hashes.SHA256())
    )
    return private_key, cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def _sign(private_key, sub: str, **overrides) -> str:
    def b64(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")

    now = int(time.time())
    claims = {
        "iss": auth.CANONICAL_GOOGLE_ISSUER,
        "aud": AUDIENCE,
        "azp": AUDIENCE,
        "sub": sub,
        "iat": now - 10,
        "exp": now + 3590,
        "email": "never-primary@example.invalid",
    }
    claims.update(overrides)
    header = b64(
        json.dumps(
            {"alg": "RS256", "typ": "JWT", "kid": KID}, separators=(",", ":")
        ).encode()
    )
    payload = b64(json.dumps(claims, separators=(",", ":")).encode())
    sig = private_key.sign(
        f"{header}.{payload}".encode("ascii"), padding.PKCS1v15(), hashes.SHA256()
    )
    return f"{header}.{payload}.{b64(sig)}"


class _Certs(google_transport.Request):
    def __init__(self, cert_pem: str, *, fail: bool = False):
        self._data = json.dumps({KID: cert_pem}).encode("utf-8")
        self._fail = fail

    def __call__(
        self, url, method="GET", body=None, headers=None, timeout=None, **kwargs
    ):
        if self._fail:
            raise auth.AuthUnavailableError("fixture outage")

        class _Resp(google_transport.Response):
            status = 200
            headers = dict.fromkeys(["Cache-Control"], "public, max-age=300")
            data = self._data

        return _Resp()


@pytest.fixture(scope="module")
def rsa_keys():
    priv, cert_pem = _generate_keypair()
    other_priv, _ = _generate_keypair()
    return priv, other_priv, cert_pem


@pytest_asyncio.fixture
async def secure_client(
    monkeypatch, rsa_keys
) -> AsyncIterator[tuple[httpx.AsyncClient, object]]:
    _, _, cert_pem = rsa_keys
    monkeypatch.setenv("K8S_AGENT_BACKEND", "in-cluster")
    monkeypatch.setenv("K8S_AGENT_AUTH_MODE", auth.AUTH_MODE_GOOGLE_OIDC)
    monkeypatch.setenv("K8S_AGENT_OIDC_AUDIENCE", AUDIENCE)
    monkeypatch.setenv("K8S_AGENT_OPERATOR_POLICY", json.dumps(POLICY))

    app = fast_api_app.app
    settings = auth.load_auth_settings()
    verifier = auth.GoogleOidcVerifier(settings, request=_Certs(cert_pem))
    old_settings = getattr(app.state, "auth_settings", None)
    old_verifier = getattr(app.state, "auth_verifier", None)
    old_ready = getattr(app.state, "auth_ready", False)
    async with app.router.lifespan_context(app):
        app.state.auth_settings = settings
        app.state.auth_verifier = verifier
        try:
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url=BASE_URL,
            ) as client:
                yield client, app
        finally:
            app.state.auth_settings = old_settings
            app.state.auth_verifier = old_verifier
            app.state.auth_ready = old_ready


@pytest.mark.asyncio
async def test_health_endpoints_and_disabled_routes(secure_client):
    client, _ = secure_client
    health = await client.get("/healthz")
    assert health.status_code == 200 and health.json() == {"status": "ok"}
    assert health.headers["cache-control"] == "no-store"

    ready = await client.get("/readyz")
    assert ready.status_code == 200 and ready.json() == {"status": "ready"}
    assert ready.headers["cache-control"] == "no-store"

    assert (await client.post("/healthz")).status_code == 405
    assert (await client.get("/investigate")).status_code == 405

    for path in (
        "/openapi.json",
        "/docs",
        "/redoc",
        "/docs/oauth2-redirect",
        "/list-apps",
        "/dev-ui/",
        "/a2a/k8s_investigator/.well-known/agent-card.json",
        "/a2a/k8s_investigator/",
        "/investigate/",
        "/%69nvestigate",
    ):
        resp = await client.get(path)
        assert resp.status_code == 404, f"{path} returned {resp.status_code}"

    for post_path in (
        "/run",
        "/run_sse",
        "/apps/k8s_investigator/users/alice/sessions",
        "/apps/k8s_investigator/users/alice/sessions/s1/artifacts/a1",
        "/a2a/k8s_investigator/",
    ):
        resp = await client.post(post_path, json={})
        assert resp.status_code == 404, f"{post_path} returned {resp.status_code}"


@pytest.mark.asyncio
async def test_websocket_rejected_in_secure_mode(secure_client):
    _, app = secure_client
    sent = []

    async def receive():
        return {"type": "websocket.connect"}

    async def send(message):
        sent.append(message)

    await app(
        {
            "type": "websocket",
            "asgi": {"version": "3.0"},
            "path": "/run_live",
            "headers": [],
        },
        receive,
        send,
    )
    assert sent == [{"type": "websocket.close", "code": 1008}]


@pytest.mark.asyncio
async def test_unauthenticated_and_spoofed_requests_rejected_before_model(
    secure_client, model_script, rsa_keys
):
    _, other_priv, _ = rsa_keys
    priv = rsa_keys[0]
    client, app = secure_client
    model_script["calls"].clear()

    # Even if an upstream mistakenly populates scope["user"], secure mode ignores it.
    async def spoofed_scope(scope, receive, send):
        await app({**scope, "user": SimpleUser("admin")}, receive, send)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=spoofed_scope), base_url=BASE_URL
    ) as spoof_client:
        r = await spoof_client.post(
            "/investigate?user_id=admin",
            json={"request": "Investigate", "user_id": "admin"},
            headers={
                "X-Forwarded-User": "admin",
                "X-Auth-Request-Email": "a@b.invalid",
            },
        )
        assert r.status_code == 401
        assert r.headers["www-authenticate"] == "Bearer"

    for headers in (
        {},
        {"Authorization": "Basic abc"},
        {"Authorization": f"Bearer {_sign(other_priv, SUB_INV)}"},
        {"Authorization": f"Bearer {_sign(priv, SUB_INV, aud='wrong-aud')}"},
        {"Authorization": f"Bearer {_sign(priv, SUB_INV, iss='https://evil.invalid')}"},
        {"Authorization": f"Bearer {_sign(priv, SUB_INV, iat=0, exp=1)}"},
    ):
        resp = await client.post(
            "/investigate", json={"request": "Investigate"}, headers=headers
        )
        assert resp.status_code == 401

    # Valid signature but unlisted subject -> 403
    unlisted = await client.post(
        "/investigate",
        json={"request": "Investigate"},
        headers={"Authorization": f"Bearer {_sign(priv, SUB_UNLISTED)}"},
    )
    assert unlisted.status_code == 403
    assert model_script["calls"] == []


@pytest.mark.asyncio
async def test_auth_outage_returns_503_distinct_from_401(
    secure_client, model_script, rsa_keys
):
    priv, _, cert_pem = rsa_keys
    client, app = secure_client
    model_script["calls"].clear()
    original = app.state.auth_verifier
    settings = app.state.auth_settings
    app.state.auth_verifier = auth.GoogleOidcVerifier(
        settings, request=_Certs(cert_pem, fail=True)
    )
    try:
        resp = await client.post(
            "/investigate",
            json={"request": "Investigate"},
            headers={"Authorization": f"Bearer {_sign(priv, SUB_INV)}"},
        )
        assert resp.status_code == 503
        assert "fixture outage" not in resp.text
        assert model_script["calls"] == []
    finally:
        app.state.auth_verifier = original


@pytest.mark.asyncio
async def test_role_enforcement_memory_isolation_and_no_credential_leak(
    secure_client,
    model_script,
    memory_enabled,
    crash_loop_collector,
    rsa_keys,
    caplog,
    monkeypatch,
):
    priv, _, _ = rsa_keys
    client, app = secure_client
    inv_token = _sign(priv, SUB_INV)
    mem_a = _sign(priv, SUB_MEM_A)
    mem_b = _sign(priv, SUB_MEM_B)

    model_script["calls"].clear()
    caplog.set_level(logging.DEBUG)

    # Investigator denied every memory action BEFORE model or tool execution.
    for action in (
        "remember",
        "agent",
        "OOMKilled",
        "CrashLoopBackOff",
        "ImagePullBackOff",
    ):
        denied = await client.post(
            "/investigate",
            json={"request": "Investigate"},
            headers={
                "Authorization": f"Bearer {inv_token}",
                "X-Investigation-Memory": action,
            },
        )
        assert denied.status_code == 403
    assert model_script["calls"] == []

    # Invalid memory action rejected before model execution.
    bad_action = await client.post(
        "/investigate",
        json={"request": "Investigate"},
        headers={
            "Authorization": f"Bearer {mem_a}",
            "X-Investigation-Memory": "delete-all",
        },
    )
    assert bad_action.status_code == 400
    assert model_script["calls"] == []

    # Duplicate memory header rejected before model execution.
    dup = await client.post(
        "/investigate",
        json={"request": "Investigate"},
        headers=[
            ("Authorization", f"Bearer {mem_a}"),
            ("X-Investigation-Memory", "remember"),
            ("x-investigation-memory", "agent"),
        ],
    )
    assert dup.status_code == 400
    assert model_script["calls"] == []

    # Investigator permitted standalone investigation without memory actions.
    model_script["responses"] = [types.Part.from_text(text=COMPLETE_REPORT)]
    ok = await client.post(
        "/investigate",
        json={"request": "Investigate", "user_id": SUB_MEM_A},
        headers={"Authorization": f"Bearer {inv_token}"},
    )
    assert ok.status_code == 200
    assert "never-primary@example.invalid" not in ok.text
    assert inv_token not in ok.text
    assert inv_token not in model_script["calls"][-1].model_dump_json()
    assert (
        "never-primary@example.invalid"
        not in model_script["calls"][-1].model_dump_json()
    )

    # Memory operator A stores CrashLoopBackOff; B cannot see A's memory.
    from k8s_investigator import in_cluster, kubernetes

    monkeypatch.setattr(
        in_cluster,
        "collect_in_cluster",
        lambda: kubernetes.collect(
            kubernetes.Kubernetes("unused"),
            {"context": "in-cluster", "verified_identity": in_cluster.IDENTITY},
        ),
    )
    model_script["responses"] = [
        types.Part.from_function_call(name="investigate_live_kubernetes", args={}),
        types.Part.from_text(text=COMPLETE_REPORT),
    ]
    remembered = await client.post(
        "/investigate",
        json={"request": "Investigate"},
        headers={
            "Authorization": f"Bearer {mem_a}",
            "X-Investigation-Memory": "remember",
        },
    )
    assert remembered.status_code == 200
    assert remembered.json()["memory_status"] == "stored"

    model_script["responses"] = [types.Part.from_text(text=COMPLETE_REPORT)]
    seen_a = await client.post(
        "/investigate",
        json={"request": "Investigate"},
        headers={
            "Authorization": f"Bearer {mem_a}",
            "X-Investigation-Memory": "CrashLoopBackOff",
        },
    )
    assert seen_a.status_code == 200 and len(seen_a.json()["historical_memory"]) == 1

    model_script["responses"] = [types.Part.from_text(text=COMPLETE_REPORT)]
    seen_b = await client.post(
        "/investigate",
        json={"request": "Investigate", "user_id": SUB_MEM_A},
        headers={
            "Authorization": f"Bearer {mem_b}",
            "X-Investigation-Memory": "CrashLoopBackOff",
        },
    )
    assert seen_b.status_code == 200 and seen_b.json()["historical_memory"] == []

    # Verify sessions were cleaned up and credentials never entered logs.
    runner = app.state.runner
    assert not (
        await runner.session_service.list_sessions(app_name=runner.app_name)
    ).sessions
    for secret in (inv_token, mem_a, mem_b, "never-primary@example.invalid"):
        assert secret not in caplog.text


@pytest.mark.asyncio
async def test_lifespan_fails_closed_on_missing_in_cluster_auth(monkeypatch):
    monkeypatch.setenv("K8S_AGENT_BACKEND", "in-cluster")
    monkeypatch.delenv("K8S_AGENT_AUTH_MODE", raising=False)
    monkeypatch.delenv("K8S_AGENT_OIDC_AUDIENCE", raising=False)
    monkeypatch.delenv("K8S_AGENT_OPERATOR_POLICY", raising=False)
    app = fast_api_app.app
    old_settings = getattr(app.state, "auth_settings", None)
    old_verifier = getattr(app.state, "auth_verifier", None)
    app.state.auth_settings = None
    app.state.auth_verifier = None
    try:
        with pytest.raises(auth.AuthConfigError):
            async with app.router.lifespan_context(app):
                pass
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url=BASE_URL
        ) as client:
            assert (await client.get("/readyz")).status_code == 503
            assert (
                await client.post("/investigate", json={"request": "Investigate"})
            ).status_code == 503
    finally:
        app.state.auth_settings = old_settings
        app.state.auth_verifier = old_verifier


@pytest.mark.asyncio
async def test_startup_policy_and_downstream_scope(
    secure_client, rsa_keys, monkeypatch
):
    from unittest.mock import AsyncMock

    client, app = secure_client
    monkeypatch.setenv("K8S_AGENT_AUTH_MODE", "local-kind")
    monkeypatch.delenv("K8S_AGENT_OPERATOR_POLICY")
    create = AsyncMock(side_effect=AssertionError("Unexpected session"))
    monkeypatch.setattr(app.state.runner.session_service, "create_session", create)
    bearer = "Bearer " + _sign(rsa_keys[0], SUB_INV)
    duplicate = [("Authorization", bearer), ("authorization", bearer)]
    assert (
        await client.post("/investigate", headers=duplicate, json={})
    ).status_code == 401
    assert (
        await client.post(
            "/investigate",
            headers={"Authorization": bearer, "X-Investigation-Memory": "agent"},
            json={},
        )
    ).status_code == 403
    create.assert_not_awaited()
    downstream = AsyncMock()
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/investigate",
        "app": app,
        "headers": [(b"Authorization", bearer.encode())],
    }
    await fast_api_app.OperatorAuthMiddleware(downstream)(
        scope, AsyncMock(), AsyncMock()
    )
    downstream.assert_awaited_once()
    assert downstream.await_args is not None
    forwarded = downstream.await_args.args[0]
    assert forwarded["headers"] == []
    assert forwarded["user"].identity == f"{auth.CANONICAL_GOOGLE_ISSUER}|{SUB_INV}"
