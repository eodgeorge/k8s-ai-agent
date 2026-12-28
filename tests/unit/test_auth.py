"""Offline unit tests for Google OIDC auth, policy, caching, and operator client."""

from __future__ import annotations

import base64
import json
import secrets
import time
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock
from urllib.parse import urlsplit

import pytest
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID
from google.auth import transport as google_transport

from k8s_investigator import auth
from scripts import operator_client

AUDIENCE = "123456789012-fixtureclient.apps.googleusercontent.com"
SUB_INVESTIGATOR = "100000000000000000001"
SUB_MEMORY = "100000000000000000002"
SUB_UNKNOWN = "100000000000000000099"
KID = "fixture-kid-1"
CANON_INV = f"{auth.CANONICAL_GOOGLE_ISSUER}|{SUB_INVESTIGATOR}"
CANON_MEM = f"{auth.CANONICAL_GOOGLE_ISSUER}|{SUB_MEMORY}"


def _generate_keypair():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(UTC)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fixture.invalid")])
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
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    return private_key, cert_pem


def _sign_jwt(
    private_key,
    claims: dict,
    *,
    kid: str = KID,
    alg: str = "RS256",
) -> str:
    def b64(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")

    header_segment = b64(
        json.dumps(
            {"alg": alg, "typ": "JWT", "kid": kid}, separators=(",", ":")
        ).encode()
    )
    payload_segment = b64(json.dumps(claims, separators=(",", ":")).encode())
    signing_input = f"{header_segment}.{payload_segment}".encode("ascii")
    signature = private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return f"{header_segment}.{payload_segment}.{b64(signature)}"


class _StaticCertsRequest(google_transport.Request):
    def __init__(self, certs: dict[str, str]):
        self._payload = json.dumps(certs).encode("utf-8")

    def __call__(
        self, url, method="GET", body=None, headers=None, timeout=None, **kwargs
    ):
        assert url == auth.GOOGLE_OAUTH2_CERTS_URL and method == "GET"

        class _Resp(google_transport.Response):
            status = 200
            headers = dict.fromkeys(["Cache-Control"], "public, max-age=300")
            data = self._payload

        return _Resp()


def _base_claims(sub: str = SUB_INVESTIGATOR, **overrides) -> dict:
    now = int(time.time())
    claims = {
        "iss": auth.CANONICAL_GOOGLE_ISSUER,
        "aud": AUDIENCE,
        "azp": AUDIENCE,
        "sub": sub,
        "iat": now - 10,
        "exp": now + 3590,
        "email": "operator@example.invalid",
    }
    claims.update(overrides)
    return claims


@pytest.fixture(scope="module")
def key_material():
    priv, cert_pem = _generate_keypair()
    other_priv, _ = _generate_keypair()
    return priv, other_priv, cert_pem


def _verifier(cert_pem: str, policy: dict[str, str] | None = None):
    settings = auth.AuthSettings(
        mode=auth.AUTH_MODE_GOOGLE_OIDC,
        audience=AUDIENCE,
        policy=policy
        if policy is not None
        else {
            CANON_INV: auth.ROLE_INVESTIGATOR,
            CANON_MEM: auth.ROLE_MEMORY_OPERATOR,
        },
    )
    return auth.GoogleOidcVerifier(
        settings, request=_StaticCertsRequest({KID: cert_pem})
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("subject", "issuer", "expected_role"),
    [
        (SUB_INVESTIGATOR, "https://accounts.google.com", auth.ROLE_INVESTIGATOR),
        (SUB_INVESTIGATOR, "accounts.google.com", auth.ROLE_INVESTIGATOR),
        (SUB_MEMORY, "https://accounts.google.com", auth.ROLE_MEMORY_OPERATOR),
    ],
)
async def test_valid_operators_authenticate_and_canonicalize(
    key_material, subject, issuer, expected_role
):
    priv, _, cert_pem = key_material
    token = _sign_jwt(priv, _base_claims(sub=subject, iss=issuer))
    principal = await _verifier(cert_pem).authenticate(
        [(b"authorization", f"Bearer {token}".encode("ascii"))]
    )
    assert principal.is_authenticated is True
    assert principal.identity == f"{auth.CANONICAL_GOOGLE_ISSUER}|{subject}"
    assert principal.display_name == principal.identity
    assert "@" not in principal.identity
    assert principal.role == expected_role


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "headers",
    [
        [],
        [(b"authorization", b"")],
        [
            (
                b"authorization",
                b"Basic "
                + base64.b64encode(f"fixture:{secrets.token_hex(12)}".encode()),
            )
        ],
        [(b"authorization", b"bearer a.b.c")],
        [(b"authorization", b"Bearer ")],
        [(b"authorization", b"Bearer  a.b.c")],
        [(b"authorization", b"Bearer a.b")],
        [(b"authorization", b"Bearer a.b.c"), (b"Authorization", b"Bearer d.e.f")],
        [(b"authorization", b"Bearer " + b"a" * (auth.MAX_TOKEN_BYTES + 1) + b".b.c")],
        [(b"authorization", b"Bearer " + b"a" * auth.MAX_AUTH_HEADER_BYTES)],
        [(b"x-forwarded-user", b"admin")],
        [(b"x-auth-request-email", b"operator@example.invalid")],
    ],
)
async def test_rejects_malformed_duplicate_oversized_or_spoofed_headers(
    key_material, headers
):
    _, _, cert_pem = key_material
    with pytest.raises(auth.AuthenticationError):
        auth.extract_bearer_token(headers)
    with pytest.raises(auth.AuthenticationError):
        await _verifier(cert_pem).authenticate(headers)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "claim_overrides",
    [
        {"iss": "https://evil.example"},
        {"iss": "evil.example"},
        {"aud": "other-client.apps.googleusercontent.com"},
        {"azp": "other-client.apps.googleusercontent.com"},
        {"azp": ""},
        {"sub": ""},
        {"sub": "operator@example.invalid"},
        {"sub": "bad|subject"},
        {"sub": "a" * (auth.MAX_SUBJECT_LENGTH + 1)},
        {"exp": 1},
        {"iat": int(time.time()) + 3600, "exp": int(time.time()) + 7200},
        {"nbf": int(time.time()) + 3600},
        {"iat": int(time.time()) - 10, "exp": int(time.time()) + 7200},
    ],
)
async def test_rejects_invalid_token_claims(key_material, claim_overrides):
    priv, _, cert_pem = key_material
    claims = _base_claims(**claim_overrides)
    if claim_overrides.get("exp") == 1:
        claims["iat"] = 0
    token = _sign_jwt(priv, claims)
    with pytest.raises(auth.AuthenticationError):
        await _verifier(cert_pem).authenticate(
            [(b"authorization", f"Bearer {token}".encode("ascii"))]
        )


@pytest.mark.asyncio
async def test_rejects_invalid_signature_and_unknown_subject(key_material):
    priv, other_priv, cert_pem = key_material
    verifier = _verifier(cert_pem)

    bad_sig = _sign_jwt(other_priv, _base_claims())
    with pytest.raises(auth.AuthenticationError):
        await verifier.authenticate(
            [(b"authorization", f"Bearer {bad_sig}".encode("ascii"))]
        )

    unknown = _sign_jwt(priv, _base_claims(sub=SUB_UNKNOWN))
    with pytest.raises(auth.AuthorizationError):
        await verifier.authenticate(
            [(b"authorization", f"Bearer {unknown}".encode("ascii"))]
        )


@pytest.mark.asyncio
async def test_transport_error_is_distinct_unavailable_error(key_material):
    priv, _, _ = key_material

    class _Down(google_transport.Request):
        def __call__(
            self, url, method="GET", body=None, headers=None, timeout=None, **kwargs
        ):
            raise auth.AuthUnavailableError("down")

    settings = auth.AuthSettings(
        mode=auth.AUTH_MODE_GOOGLE_OIDC,
        audience=AUDIENCE,
        policy={CANON_INV: auth.ROLE_INVESTIGATOR},
    )
    verifier = auth.GoogleOidcVerifier(settings, request=_Down())
    token = _sign_jwt(priv, _base_claims())
    with pytest.raises(auth.AuthUnavailableError):
        await verifier.authenticate(
            [(b"authorization", f"Bearer {token}".encode("ascii"))]
        )


def test_load_auth_settings_contracts():
    assert auth.load_auth_settings({}).mode == auth.AUTH_MODE_LOCAL_KIND
    assert (
        auth.load_auth_settings({"K8S_AGENT_BACKEND": "kind"}).mode
        == auth.AUTH_MODE_LOCAL_KIND
    )
    valid_policy = json.dumps({CANON_INV: auth.ROLE_INVESTIGATOR})
    loaded = auth.load_auth_settings(
        {
            "K8S_AGENT_BACKEND": "in-cluster",
            "K8S_AGENT_AUTH_MODE": "google-oidc",
            "K8S_AGENT_OIDC_AUDIENCE": AUDIENCE,
            "K8S_AGENT_OPERATOR_POLICY": valid_policy,
        }
    )
    assert loaded.mode == auth.AUTH_MODE_GOOGLE_OIDC
    assert loaded.audience == AUDIENCE
    assert loaded.policy == {CANON_INV: auth.ROLE_INVESTIGATOR}

    for invalid_env in (
        {"K8S_AGENT_BACKEND": "in-cluster"},
        {"K8S_AGENT_BACKEND": "in-cluster", "K8S_AGENT_AUTH_MODE": "local-kind"},
        {"K8S_AGENT_BACKEND": "invalid"},
        {"K8S_AGENT_AUTH_MODE": "unknown"},
        {
            "K8S_AGENT_AUTH_MODE": "google-oidc",
            "K8S_AGENT_OPERATOR_POLICY": valid_policy,
        },
        {
            "K8S_AGENT_AUTH_MODE": "google-oidc",
            "K8S_AGENT_OIDC_AUDIENCE": AUDIENCE,
        },
        {
            "K8S_AGENT_AUTH_MODE": "google-oidc",
            "K8S_AGENT_OIDC_AUDIENCE": "bad audience*",
            "K8S_AGENT_OPERATOR_POLICY": valid_policy,
        },
        {
            "K8S_AGENT_AUTH_MODE": "google-oidc",
            "K8S_AGENT_OIDC_AUDIENCE": AUDIENCE,
            "K8S_AGENT_OPERATOR_POLICY": "{}",
        },
        {
            "K8S_AGENT_AUTH_MODE": "google-oidc",
            "K8S_AGENT_OIDC_AUDIENCE": AUDIENCE,
            "K8S_AGENT_OPERATOR_POLICY": json.dumps(
                {"operator@example.invalid": auth.ROLE_INVESTIGATOR}
            ),
        },
        {
            "K8S_AGENT_AUTH_MODE": "google-oidc",
            "K8S_AGENT_OIDC_AUDIENCE": AUDIENCE,
            "K8S_AGENT_OPERATOR_POLICY": json.dumps(
                {f"accounts.google.com|{SUB_INVESTIGATOR}": auth.ROLE_INVESTIGATOR}
            ),
        },
        {
            "K8S_AGENT_AUTH_MODE": "google-oidc",
            "K8S_AGENT_OIDC_AUDIENCE": AUDIENCE,
            "K8S_AGENT_OPERATOR_POLICY": json.dumps({CANON_INV: "admin"}),
        },
        {
            "K8S_AGENT_AUTH_MODE": "google-oidc",
            "K8S_AGENT_OIDC_AUDIENCE": AUDIENCE,
            "K8S_AGENT_OPERATOR_POLICY": (
                '{"'
                + CANON_INV
                + '":"investigator","'
                + CANON_INV
                + '":"memory-operator"}'
            ),
        },
    ):
        with pytest.raises(auth.AuthConfigError):
            auth.load_auth_settings(invalid_env)


def test_memory_action_parsing_and_role_checks():
    inv = auth.OperatorPrincipal(
        issuer=auth.CANONICAL_GOOGLE_ISSUER,
        subject=SUB_INVESTIGATOR,
        role=auth.ROLE_INVESTIGATOR,
    )
    mem = auth.OperatorPrincipal(
        issuer=auth.CANONICAL_GOOGLE_ISSUER,
        subject=SUB_MEMORY,
        role=auth.ROLE_MEMORY_OPERATOR,
    )
    assert auth.parse_memory_action([]) is None
    auth.authorize_memory_action(inv, None)
    auth.authorize_memory_action(mem, None)

    for action in (
        "remember",
        "agent",
        "OOMKilled",
        "CrashLoopBackOff",
        "ImagePullBackOff",
    ):
        parsed = auth.parse_memory_action(
            [(b"X-Investigation-Memory", action.encode("ascii"))]
        )
        assert parsed == action
        auth.authorize_memory_action(mem, parsed)
        with pytest.raises(auth.AuthorizationError):
            auth.authorize_memory_action(inv, parsed)

    with pytest.raises(auth.InvalidMemoryActionError):
        auth.parse_memory_action([(b"X-Investigation-Memory", b"unknown")])
    with pytest.raises(auth.InvalidMemoryActionError):
        auth.parse_memory_action(
            [
                (b"X-Investigation-Memory", b"remember"),
                (b"x-investigation-memory", b"agent"),
            ]
        )


def test_caching_certs_request_bounds_and_cooldown(key_material):
    session = Mock(spec=requests.Session)
    response = Mock()
    response.status_code = 200
    response.headers = {"Cache-Control": "public, max-age=120"}
    response.iter_content.return_value = [
        json.dumps({KID: key_material[2]}).encode("utf-8")
    ]
    response.__enter__ = Mock(return_value=response)
    response.__exit__ = Mock(return_value=False)
    session.get.return_value = response

    fetcher = auth.CachingGoogleCertsRequest(session=session, failure_cooldown=30)
    with pytest.raises(auth.AuthUnavailableError):
        fetcher("https://attacker.invalid/certs", "GET")
    session.get.assert_not_called()

    first = fetcher(auth.GOOGLE_OAUTH2_CERTS_URL, "GET")
    second = fetcher(auth.GOOGLE_OAUTH2_CERTS_URL, "GET")
    assert first.status == 200 and first.data == second.data
    session.get.assert_called_once()
    assert session.get.call_args.kwargs["allow_redirects"] is False
    assert session.get.call_args.kwargs["timeout"] == auth.CERT_TIMEOUT_SECONDS

    # Simulate outage and confirm failure cooldown prevents outbound storms.
    failing_session = Mock(spec=requests.Session)
    failing_session.get.side_effect = requests.ConnectionError("network down")
    outage = auth.CachingGoogleCertsRequest(
        session=failing_session, failure_cooldown=60
    )
    for _ in range(3):
        with pytest.raises(auth.AuthUnavailableError):
            outage(auth.GOOGLE_OAUTH2_CERTS_URL, "GET")
    failing_session.get.assert_called_once()


def test_operator_client_validation_and_callback(tmp_path, key_material):
    assert (
        operator_client.validate_target_url("http://127.0.0.1:8000/investigate")
        == "http://127.0.0.1:8000/investigate"
    )
    assert (
        operator_client.validate_target_url("http://[::1]:8080/investigate")
        == "http://[::1]:8080/investigate"
    )
    target = urlsplit(operator_client.DEFAULT_TARGET_URL)
    password = secrets.token_urlsafe(16)
    embedded = target._replace(netloc=f"fixture:{password}@{target.netloc}")
    assert embedded.username == "fixture" and embedded.password == password
    for bad_url in (
        "https://example.invalid/investigate",
        "http://example.invalid:8000/investigate",
        "http://localhost:8000/investigate",
        "http://0.0.0.0:8000/investigate",
        "http://127.0.0.1/investigate",
        "http://127.0.0.1:8000/other",
        embedded.geturl(),
        "http://127.0.0.1:8000/investigate?user=alice",
        "http://127.0.0.1:8000/investigate#frag",
    ):
        with pytest.raises(operator_client.OperatorClientError):
            operator_client.validate_target_url(bad_url)

    assert (
        operator_client.validate_callback_query(
            {"state": ["expected"], "code": ["auth-code"]}, "expected"
        )
        == "auth-code"
    )
    for bad_query in (
        {"code": ["auth-code"]},
        {"state": ["wrong"], "code": ["auth-code"]},
        {"state": ["expected"]},
        {"state": ["expected", "expected"], "code": ["auth-code"]},
        {"state": ["expected"], "code": ["a", "b"]},
        {"state": ["expected"], "error": ["access_denied"]},
    ):
        with pytest.raises(operator_client.OperatorClientError):
            operator_client.validate_callback_query(bad_query, "expected")

    valid_cfg = tmp_path / "client.json"
    valid_cfg.write_text(
        json.dumps(
            {
                "installed": {
                    "client_id": AUDIENCE,
                    "client_secret": "fixture-only",
                    "auth_uri": "https://accounts.google.com/o/oauth2/auth",
                    "token_uri": "https://oauth2.googleapis.com/token",
                }
            }
        )
    )
    cfg, cid = operator_client.load_desktop_client_config(valid_cfg)
    assert "installed" in cfg and cid == AUDIENCE

    web_cfg = tmp_path / "web.json"
    web_cfg.write_text(json.dumps({"web": {"client_id": AUDIENCE}}))
    with pytest.raises(operator_client.OperatorClientError):
        operator_client.load_desktop_client_config(web_cfg)

    link_cfg = tmp_path / "link.json"
    link_cfg.symlink_to(valid_cfg)
    with pytest.raises(operator_client.OperatorClientError):
        operator_client.load_desktop_client_config(link_cfg)

    # Confirm investigation capture never persists bearer tokens or auth headers.
    captured_headers = {}

    class _MockOpener:
        def open(self, req, timeout):
            captured_headers.update(dict(req.header_items()))
            import io

            resp = io.BytesIO(
                json.dumps(
                    {
                        "report": "\n".join(
                            f"{h}\nEvidence."
                            for h in sorted(operator_client.REQUIRED_HEADINGS)
                        ),
                        "live_collected": True,
                        "metadata": {"report_complete": True, "failure_reason": None},
                    }
                ).encode()
            )
            resp.code = 200
            return resp

    secret_token = _sign_jwt(key_material[0], _base_claims())
    original_root = operator_client.RAW_ROOT
    original_opener = operator_client.build_opener
    try:
        operator_client.RAW_ROOT = tmp_path / "reports" / "raw"
        operator_client.build_opener = lambda *args: _MockOpener()
        status = operator_client._capture_investigation(
            "http://127.0.0.1:8000/investigate",
            secret_token,
            "Investigate",
            require_live=True,
            memory_action=None,
        )
    finally:
        operator_client.RAW_ROOT = original_root
        operator_client.build_opener = original_opener

    assert status == 0
    assert captured_headers["Authorization"] == f"Bearer {secret_token}"
    for saved in (tmp_path / "reports" / "raw").rglob("*"):
        if saved.is_file():
            content = saved.read_text(encoding="utf-8")
            assert secret_token not in content
            assert "Authorization" not in content


@pytest.mark.parametrize(
    ("control", "age", "ttl"),
    [
        ("max-age=2", "0", 2),
        ("max-age=90", "89", 1),
        ("max-age=1", "1", 0),
        ("max-age=0", "0", 0),
        ("max-age=5000", "0", 3600),
        ("no-store, max-age=30", "0", 0),
        ("max-age=42, no-cache", "0", 0),
        ("private, max-age=30", "0", 0),
        ("max-age=100, s-maxage=3", "1", 2),
        ("max-age=100,max-age=200", "0", 0),
        ("public", "0", 0),
    ],
)
def test_certificate_freshness(control, age, ttl):
    assert auth._cache_ttl({"Cache-Control": control, "Age": age}) == ttl


def test_certificate_rotation_and_invalid_response(key_material, monkeypatch):
    session = Mock(spec=requests.Session)
    response = Mock(status_code=200, headers={"Cache-Control": "max-age=120"})
    response.__enter__ = Mock(return_value=response)
    response.__exit__ = Mock(return_value=False)
    session.get.return_value = response
    now = [100.0]
    monkeypatch.setattr(auth.time, "monotonic", lambda: now[0])
    fetch = auth.CachingGoogleCertsRequest(session=session)
    url = auth.GOOGLE_OAUTH2_CERTS_URL
    response.iter_content.return_value = [json.dumps({KID: key_material[2]}).encode()]
    fetch(url, key_id=KID)
    fetch(url, key_id="new")
    assert session.get.call_count == 1
    now[0] += 60
    response.iter_content.return_value = [json.dumps({"new": key_material[2]}).encode()]
    assert "new" in json.loads(fetch(url, key_id="new").data)
    assert session.get.call_count == 2
    now[0] += 120
    response.iter_content.return_value = [b'{"bad":"invalid"}']
    for _ in range(2):
        with pytest.raises(auth.AuthUnavailableError):
            fetch(url)
    assert session.get.call_count == response.__exit__.call_count == 3


def test_desktop_pkce_and_pinned_endpoints(tmp_path, monkeypatch, capsys):
    import hashlib
    from urllib.parse import parse_qs, urlsplit

    config = {
        "installed": {
            "client_id": AUDIENCE,
            "client_secret": "synthetic",
            "auth_uri": "https://accounts.google.com/o/oauth2/auth",
            "token_uri": "https://oauth2.googleapis.com/token",
        }
    }
    path = tmp_path / "client.json"
    for key in ("auth_uri", "token_uri"):
        path.write_text(
            json.dumps(
                {"installed": {**config["installed"], key: "https://example.invalid/"}}
            )
        )
        with pytest.raises(operator_client.OperatorClientError):
            operator_client.load_desktop_client_config(path)
    path.write_text(json.dumps(config))
    params = {}

    def browser(url, **kwargs):
        params.update(parse_qs(urlsplit(url).query))
        return True

    monkeypatch.setattr(operator_client.webbrowser, "open", browser)
    server = Mock(server_port=4321)

    def listen(host, port, app, **kwargs):
        assert (host, port) == ("127.0.0.1", 0)

        def callback():
            env = {
                "REQUEST_METHOD": "GET",
                "PATH_INFO": "/",
                "HTTP_HOST": "127.0.0.1:4321",
                "QUERY_STRING": "state=" + params["state"][0] + "&code=fixture",
            }
            app({**env, "HTTP_HOST": "unexpected.invalid"}, Mock())
            assert app.query_string is None
            app(env, Mock())

        server.handle_request.side_effect = callback
        return server

    monkeypatch.setattr(operator_client.wsgiref.simple_server, "make_server", listen)

    def exchange(session, method, url, **kwargs):
        assert method == "POST" and url == config["installed"]["token_uri"]
        assert not session.trust_env and kwargs["timeout"] == 15
        data = kwargs["data"]
        assert data["code"] == "fixture"
        digest = hashlib.sha256(data["code_verifier"].encode()).digest()
        assert params["code_challenge"] == [
            base64.urlsafe_b64encode(digest).decode().rstrip("=")
        ]
        assert params["code_challenge_method"] == ["S256"]
        assert params["redirect_uri"] == ["http://127.0.0.1:4321/"]
        assert params["scope"] == ["openid"] and params["access_type"] == ["online"]
        response = requests.Response()
        response.status_code = 200
        response.request = requests.Request(method, url).prepare()
        response._content = json.dumps(
            {
                "id_token": "fake.id.value",
                "access_token": "offline-only",
                "token_type": "Bearer",
                "expires_in": 3600,
            }
        ).encode()
        return response

    monkeypatch.setattr(requests.Session, "request", exchange)
    assert operator_client.acquire_id_token(path) == ("fake.id.value", AUDIENCE)
    server.server_close.assert_called_once()
    assert not capsys.readouterr().err


def test_long_canonical_memory_identity(monkeypatch):
    import hashlib

    from starlette.requests import Request

    from k8s_investigator.investigation_memory import memory_user

    principal = auth.OperatorPrincipal(
        issuer="accounts.google.com", subject="a" * 255, role=auth.ROLE_MEMORY_OPERATOR
    )
    request = Request({"type": "http", "user": principal})
    digest = hashlib.sha256(principal.identity.encode()).hexdigest()
    monkeypatch.setenv("K8S_AGENT_BACKEND", "kind")
    assert memory_user(request) == digest
    monkeypatch.setenv("K8S_AGENT_BACKEND", "in-cluster")
    assert memory_user(request) == "in-cluster-" + digest


def test_parallel_certificate_fetch_is_shared(key_material):
    from concurrent.futures import ThreadPoolExecutor

    session = Mock(spec=requests.Session)
    response = Mock(status_code=200, headers={"Cache-Control": "max-age=2"})
    response.__enter__ = Mock(return_value=response)
    response.__exit__ = Mock(return_value=False)
    response.iter_content.return_value = [json.dumps({KID: key_material[2]}).encode()]
    session.get.return_value = response
    fetch = auth.CachingGoogleCertsRequest(session=session)
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(fetch, [auth.GOOGLE_OAUTH2_CERTS_URL] * 4))
    assert len(results) == 4 and session.get.call_count == 1
    assert not session.trust_env


@pytest.mark.parametrize("alg", ["none", "HS256", "ES256"])
def test_only_google_rsa_headers_allowed(key_material, alg):
    priv, _, pem = key_material
    with pytest.raises(auth.AuthenticationError):
        _verifier(pem).verify_token_sync(_sign_jwt(priv, _base_claims(), alg=alg))


def test_operator_verifies_audience_and_discards_reflected_credentials(
    monkeypatch, key_material, capsys
):
    import io

    priv, _, pem = key_material
    transport = _StaticCertsRequest({KID: pem})
    monkeypatch.setattr(transport, "close", Mock(), raising=False)
    monkeypatch.setattr(operator_client, "CachingGoogleCertsRequest", lambda: transport)
    token = _sign_jwt(priv, _base_claims())
    assert operator_client.verify_own_principal(token, AUDIENCE) == CANON_INV
    with pytest.raises(operator_client.OperatorClientError):
        operator_client.verify_own_principal(token, "other.apps.googleusercontent.com")

    opener = Mock()
    monkeypatch.setattr(operator_client, "build_opener", lambda *args: opener)
    metadata = {"report_complete": None}
    for reflected in (False, True):
        response = Mock(code=200)
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        result = {
            "report": token
            if reflected
            else "\n".join(operator_client.REQUIRED_HEADINGS),
            "metadata": {"report_complete": True},
            "memory_status": "stored",
        }
        response.read = io.BytesIO(json.dumps(result).encode()).read
        opener.open.return_value = response
        status = operator_client._send_investigation(
            operator_client.DEFAULT_TARGET_URL,
            token,
            "Investigate",
            require_live=False,
            memory_action="remember",
            metadata=metadata,
        )
        assert status == int(reflected)
        assert metadata["memory_status"] == "stored"
    captured = capsys.readouterr()
    assert token not in captured.out + captured.err + str(metadata)
