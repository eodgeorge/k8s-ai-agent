"""Synthetic projected volumes and offline Kubernetes HTTPS transport checks."""

import asyncio
import base64
import json
import ssl
import time
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import aiohttp
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from k8s_investigator import in_cluster as ic
from k8s_investigator import kubernetes as kube

CORE = "/api/v1/namespaces/default"
APPS = "/apis/apps/v1/namespaces/default"
REVIEW = {
    "kind": "SelfSubjectReview",
    "apiVersion": "authentication.k8s.io/v1",
    "status": {"userInfo": {"username": ic.IDENTITY}},
}
EMPTY = {"kind": "PodList", "apiVersion": "v1", "metadata": {}, "items": []}


def certificate():
    """Generate a temporary CA in memory without reading any personal files."""
    key = ed25519.Ed25519PrivateKey.generate()
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "fixture.invalid")])
    now = datetime.now(UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, None)
        .public_bytes(serialization.Encoding.PEM)
    )


def rotate(root, number, **updates):
    generation = root / f"..2026_12_20.12345678{number}"
    generation.mkdir()
    now = int(time.time())
    claims = {
        "sub": ic.IDENTITY,
        "iat": now - 1,
        "exp": now + 900,
        "generation": number,
        **updates,
    }
    body = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    token = f"fixture.{body}.synthetic"
    (generation / "token").write_text(token)
    (generation / "ca.crt").write_bytes(certificate())
    for name in ("token", "ca.crt"):
        (generation / name).chmod(0o440)
    link = root / "..data_tmp"
    link.symlink_to(generation.name)
    link.replace(root / "..data")
    return token


@pytest.fixture
def volume(tmp_path, monkeypatch):
    monkeypatch.setenv("K8S_AGENT_BACKEND", "in-cluster")
    monkeypatch.setenv("KUBERNETES_SERVICE_HOST", "10.90.1.1")
    monkeypatch.setenv("KUBERNETES_SERVICE_PORT_HTTPS", "443")
    monkeypatch.setenv("KUBERNETES_SERVICE_PORT", "443")
    monkeypatch.setattr(ic, "MOUNT", tmp_path)
    for name in ("token", "ca.crt"):
        (tmp_path / name).symlink_to(f"..data/{name}")
    rotate(tmp_path, 1)
    monkeypatch.setattr(
        kube, "_restricted_config", lambda: pytest.fail("KIND fallback")
    )
    return tmp_path


@pytest.fixture
def api(volume, monkeypatch):
    """Replace all HTTPS exchanges while retaining real TLS context construction."""
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid")
    monkeypatch.setenv("SSL_CERT_FILE", "/invalid")
    replies = {ic.REVIEW: REVIEW, CORE + "/pods": EMPTY}
    calls = []

    @asynccontextmanager
    async def request(
        session, method, url, *, ssl: ssl.SSLContext, allow_redirects, params, json
    ):
        assert not session.trust_env and not allow_redirects
        assert ssl.check_hostname and ssl.verify_mode == 2
        assert len(ssl.get_ca_certs()) == 1
        assert (
            session.headers["Authorization"]
            == "Bearer " + (volume / "token").read_text()
        )
        assert url.startswith("https://10.90.1.1/")
        path = url.removeprefix("https://10.90.1.1")
        calls.append((method, path, params))
        if path == ic.REVIEW:
            assert method == "POST" and json == {
                "kind": "SelfSubjectReview",
                "apiVersion": "authentication.k8s.io/v1",
            }
        else:
            assert method == "GET" and json is None
        assert path in replies
        value = replies[path]
        if isinstance(value, Exception):
            raise value
        status = value if isinstance(value, int) else 200

        async def chunks(size):
            assert status == 200, "Error response body was read"
            if value == "slow":
                await asyncio.sleep(1)
            data = value if isinstance(value, bytes) else encode(value)
            for i in range(0, len(data), size):
                yield data[i : i + size]

        yield SimpleNamespace(
            status=status, headers={}, content=SimpleNamespace(iter_chunked=chunks)
        )

    def encode(obj):
        return json.dumps(obj).encode()

    monkeypatch.setattr(aiohttp.ClientSession, "request", request)
    return replies, calls


@pytest.mark.parametrize("mode", [None, "kind", "KIND", "", "in-cluster ", "other"])
def test_selection(volume, monkeypatch, mode):
    """Being inside a Pod never enables the in-cluster backend implicitly."""
    if mode is None:
        monkeypatch.delenv("K8S_AGENT_BACKEND")
    else:
        monkeypatch.setenv("K8S_AGENT_BACKEND", mode)
    monkeypatch.setattr(
        ic, "_credentials", lambda: pytest.fail("unexpected in-cluster attempt")
    )

    def missing():
        raise kube.DiagnosticError("KIND selected")

    monkeypatch.setattr(kube, "_restricted_config", missing)
    error = kube.investigate_live_kubernetes()["error"]
    assert (
        "KIND selected" if mode in (None, "kind") else "Invalid K8S_AGENT_BACKEND"
    ) in error


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("HOST", None),
        ("HOST", "127.0.0.1"),
        ("HOST", "10.90.1.2"),
        ("HOST", "metadata.google.internal"),
        ("HOST", "10.90.1.1/other"),
        ("PORT_HTTPS", None),
        ("PORT_HTTPS", "0443"),
        ("PORT", "80"),
    ],
)
def test_endpoint(api, monkeypatch, key, value):
    key = "KUBERNETES_SERVICE_" + key
    if value is None:
        monkeypatch.delenv(key)
    else:
        monkeypatch.setenv(key, value)
    assert "configuration" in kube.investigate_live_kubernetes()["error"]
    assert not api[1]


@pytest.mark.parametrize(
    "case",
    [
        "missing",
        "token",
        "ca",
        "escape",
        "generation",
        "permissions",
        "expired",
        "lifetime",
        "subject",
    ],
)
def test_projection(api, volume, case, caplog):
    if case == "missing":
        (volume / "ca.crt").unlink()
    elif case in ("token", "ca"):
        file = volume / ("token" if case == "token" else "ca.crt")
        file.chmod(0o600)
        file.write_text("private-invalid-data")
    elif case == "escape":
        file = volume / "token"
        file.unlink()
        file.symlink_to("../escape")
    elif case == "generation":
        (volume / "..data").unlink()
        (volume / "..data").symlink_to("/outside")
    elif case == "permissions":
        (volume / "token").chmod(0o644)
    elif case == "expired":
        rotate(volume, 2, exp=1)
    elif case == "lifetime":
        rotate(volume, 2, exp=int(time.time()) + 7200)
    else:
        rotate(volume, 2, sub="system:anonymous")
    error = kube.investigate_live_kubernetes()["error"]
    assert "credentials" in error and not api[1]
    assert "private-invalid-data" not in error + caplog.text


def test_rotation(api, volume, caplog):
    for number in (2, 3):
        marker = rotate(volume, number)
        result = kube.investigate_live_kubernetes()
        assert result == {
            "context": "in-cluster",
            "namespace": "default",
            "verified_identity": ic.IDENTITY,
            "findings": [],
            "unhealthy_count": 0,
            "pods_omitted": 0,
        }
        assert marker not in str(result) + caplog.text
    assert (
        api[1]
        == [("POST", ic.REVIEW, {}), ("GET", CORE + "/pods", {"limit": "200"})] * 2
    )


@pytest.mark.parametrize(
    "response",
    [
        {},
        {"username": "system:anonymous"},
        {"username": kube.IDENTITY},
        401,
        403,
        302,
        ssl.SSLError("private-body"),
    ],
)
def test_identity(api, response, caplog):
    replies, calls = api
    replies[ic.REVIEW] = (
        {**REVIEW, "status": {"userInfo": response}}
        if isinstance(response, dict)
        else response
    )
    result = kube.investigate_live_kubernetes()
    assert "error" in result and len(calls) == 1
    assert "private-body" not in str(result) + caplog.text


@pytest.mark.parametrize(
    "bad",
    [
        401,
        403,
        307,
        500,
        b"x" * (ic.MAX_JSON + 1),
        b"{",
        b"[]",
        {**EMPTY, "metadata": {"continue": "opaque"}},
        {**EMPTY, "metadata": {"remainingItemCount": 1}},
        {**EMPTY, "items": [{}]},
        {**EMPTY, "items": [{}] * 201},
        {**EMPTY, "kind": "SecretList"},
        {**EMPTY, "items": None},
        TimeoutError("private-body"),
    ],
)
def test_listing_never_false_healthy(api, bad, caplog):
    api[0][CORE + "/pods"] = bad
    result = kube.investigate_live_kubernetes()
    assert set(result) == {"error"} and len(api[1]) == 2
    assert "private-body" not in str(result) + caplog.text


def test_deadlines_and_request_count(api, monkeypatch):
    replies, calls = api
    replies[CORE + "/pods"] = "slow"
    monkeypatch.setattr(ic, "COMMAND_SECONDS", 0.05)
    assert "timed out" in kube.investigate_live_kubernetes()["error"]
    monkeypatch.setattr(ic, "MAX_REQUESTS", 1)
    assert "budget" in kube.investigate_live_kubernetes()["error"]
    assert len(calls) == 3
    monkeypatch.setattr(ic, "COLLECTION_SECONDS", 0)
    assert "budget" in kube.investigate_live_kubernetes()["error"]
    assert len(calls) == 3


def test_no_ambient_requests(api):
    with asyncio.Runner() as runner:
        client = ic.InCluster(runner)
        for resource in (
            "secrets",
            "configmaps",
            "pods/exec",
            "../pods",
            "nodes",
            "events",
        ):
            with pytest.raises(kube.DiagnosticError):
                client._read(resource)
        with pytest.raises(kube.DiagnosticError):
            client._read("pods", "../other")
        for resource in ("replicasets", "deployments"):
            kind = "ReplicaSet" if resource == "replicasets" else "Deployment"
            api[0][APPS + "/" + resource] = {
                **EMPTY,
                "kind": kind + "List",
                "apiVersion": "apps/v1",
            }
            assert client._read(resource + ".apps")["items"] == []
    assert len(api[1]) == 3


def workload(kind, name, uid, parent=None):
    meta = {"namespace": "default", "name": name, "uid": uid * 36}
    if parent:
        meta["ownerReferences"] = [
            {
                "kind": parent["kind"],
                "apiVersion": "apps/v1",
                "controller": True,
                "uid": parent["metadata"]["uid"],
                "name": parent["metadata"]["name"],
            }
        ]
    return {
        "apiVersion": "v1" if kind == "Pod" else "apps/v1",
        "kind": kind,
        "metadata": meta,
    }


def pod(name, uid, owner=None):
    return {
        **workload("Pod", name, uid, owner),
        "status": {
            "phase": "Running",
            "containerStatuses": [
                {
                    "name": c,
                    "ready": False,
                    "restartCount": 2,
                    "state": {"waiting": {"reason": "CrashLoopBackOff"}},
                    "lastState": {"terminated": {"reason": "Error", "exitCode": 1}},
                }
                for c in ("app", "side", "third")
            ],
        },
    }


def test_equivalent_rollout_and_sampling(api, monkeypatch):
    """Compare the real projections with equivalent kubectl and REST payloads."""
    replies, calls = api
    deployment = workload("Deployment", "web", "a")
    affected = workload("ReplicaSet", "web-new", "b", deployment)
    old = workload("ReplicaSet", "web-old", "c", deployment)
    for obj, rev in [(deployment, 2), (affected, 2), (old, 1)]:
        obj["metadata"]["annotations"] = {kube.REVISION: str(rev)}
        obj["spec"] = {
            "template": {
                "spec": {
                    "containers": [
                        {
                            "name": "app",
                            "image": f"app:{rev}",
                            "args": [f"hidden-{rev}"],
                        }
                    ]
                }
            }
        }
    pods = [pod("a", "d"), pod("b", "e", affected), pod("c", "f")]
    replies[CORE + "/pods"] = {**EMPTY, "items": pods}
    replies[APPS + "/deployments/web"] = deployment
    replies[APPS + "/replicasets/web-new"] = affected
    replies[APPS + "/replicasets"] = {
        **EMPTY,
        "apiVersion": "apps/v1",
        "kind": "ReplicaSetList",
        "items": [old, affected],
    }
    replies[CORE + "/events"] = {**EMPTY, "kind": "EventList"}
    raw = b"startup failed\npassword=hidden-credential\n"
    for item in pods[:2]:
        path = CORE + "/pods/" + item["metadata"]["name"]
        replies[path] = item
        replies[path + "/log"] = raw
    snapshot = kube.investigate_live_kubernetes()
    assert snapshot["unhealthy_count"] == 3 and snapshot["pods_omitted"] == 1
    assert snapshot["verified_identity"] == ic.IDENTITY
    assert len(calls) == 17
    logs = [params for _, path, params in calls if path.endswith("/log")]
    assert len(logs) == 8
    assert {p["previous"] for p in logs} == {"true", "false"}
    assert all(p["tailLines"] == "25" and p["limitBytes"] == "1800" for p in logs)
    assert all(f["status"]["containers_omitted"] == 1 for f in snapshot["findings"])
    rollout = snapshot["findings"][1]["ownership"]
    assert rollout["affected_revision"] == rollout["desired_revision"] == 2
    assert rollout["previous_available_revision"] == 1
    assert rollout["desired_vs_previous"]["changes"][0]["changed_fields"] == [
        "image",
        "args",
    ]
    assert "hidden-" not in str(snapshot) and "[REDACTED]" in str(snapshot)

    def kubectl(self, *args, limit):
        if args[0] == "auth":
            return json.dumps({"status": {"userInfo": {"username": kube.IDENTITY}}})
        if args[0] == "logs":
            return raw.decode()
        resource = args[1]
        base = APPS if resource.endswith(".apps") else CORE
        path = base + "/" + ("pods" if resource == "pod" else resource.split(".")[0])
        if args[2] != "--chunk-size=0":
            path += "/" + args[2]
        return json.dumps(replies[path])

    monkeypatch.setenv("K8S_AGENT_BACKEND", "kind")
    monkeypatch.setattr(kube, "_restricted_config", lambda: b"synthetic")
    monkeypatch.setattr(kube.shutil, "which", lambda *a, **kw: "fixture")
    monkeypatch.setattr(kube.Kubernetes, "_run", kubectl)
    kind = kube.investigate_live_kubernetes()
    assert kind.pop("context") == kube.CONTEXT
    snapshot.pop("context")
    snapshot.pop("verified_identity")
    assert kind == snapshot


def test_optional_failures_and_event_identity(api):
    replies, calls = api
    obj = pod("a", "a")
    replies[CORE + "/pods"] = {**EMPTY, "items": [obj]}
    replies[CORE + "/pods/a"] = obj
    replies[CORE + "/pods/a/log"] = b"x" * (ic.LOG_BYTES + 1)
    event = {
        "metadata": {"name": "a.event", "namespace": "default", "uid": "e" * 36},
        "involvedObject": {"kind": "Pod", **obj["metadata"]},
        "message": "authorization: hidden-value",
    }
    replies[CORE + "/events"] = {**EMPTY, "kind": "EventList", "items": [event]}
    result = kube.investigate_live_kubernetes()["findings"][0]
    assert result["events"]["events"][0]["message"] == "[REDACTED]"
    assert calls[3][2]["fieldSelector"].endswith("involvedObject.uid=" + "a" * 36)
    assert "error" in result["status"]["containers"][0]["current_logs"]
    event["involvedObject"]["uid"] = "f" * 36
    assert "error" in kube.investigate_live_kubernetes()["findings"][0]["events"]
    replies[CORE + "/pods/a/log"] = 403
    assert set(kube.investigate_live_kubernetes()) == {"error"}


@pytest.mark.asyncio
async def test_disconnect_not_retried():
    attempts = []

    async def disconnect(request):
        attempts.append(request)
        raise aiohttp.ServerDisconnectedError()

    with pytest.raises(kube.DiagnosticError):
        await ic._one_attempt(None, disconnect)
    assert len(attempts) == 1


def test_late_certificate_error_invalidates_entire_snapshot(api, caplog):
    replies, calls = api
    obj = pod("sample", "a")
    replies[CORE + "/pods"] = {**EMPTY, "items": [obj]}
    replies[CORE + "/pods/sample"] = obj
    replies[CORE + "/events"] = ssl.SSLCertVerificationError("private-tls-details")
    result = kube.investigate_live_kubernetes()
    assert result == {"error": "Kubernetes TLS verification failed."}
    assert len(calls) == 4
    assert "private-tls-details" not in caplog.text


@pytest.mark.parametrize("case", ["duplicate", "namespace", "status", "phase", "type"])
def test_invalid_pod_list_item_rejects_entire_snapshot(api, case):
    obj = pod("sample", "a")
    items = [obj]
    if case == "duplicate":
        items.append(obj)
    elif case == "namespace":
        obj["metadata"]["namespace"] = "kube-system"
    elif case == "phase":
        obj["status"]["phase"] = "other"
    elif case == "type":
        obj["kind"] = "Secret"
    else:
        obj["status"]["containerStatuses"] = []
    api[0][CORE + "/pods"] = {**EMPTY, "items": items}
    assert set(kube.investigate_live_kubernetes()) == {"error"}
    assert len(api[1]) == 2
