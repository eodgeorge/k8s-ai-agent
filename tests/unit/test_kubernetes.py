"""Security and resource bounds for the live Kubernetes adapter."""

import base64
import json
import sys
import time
from pathlib import Path

import pytest

from k8s_investigator import kubernetes as kube


@pytest.fixture
def restricted(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Create the private config shape with a mock short-lived service token."""
    endpoint = "https://127.0.0.1:49221"
    body = (
        base64.urlsafe_b64encode(
            json.dumps({"sub": kube.IDENTITY, "exp": int(time.time()) + 1800}).encode()
        )
        .decode()
        .rstrip("=")
    )
    config = kube.kubeconfig(
        endpoint,
        base64.b64encode(b"-----BEGIN CERTIFICATE-----\n").decode(),
        f"header.{body}.signature",
    )
    target = tmp_path / "config"
    target.write_text(json.dumps(config))
    target.chmod(0o600)
    monkeypatch.setenv("K8S_AGENT_KUBECONFIG", str(target))
    monkeypatch.setenv("K8S_AGENT_API_SERVER", endpoint)
    monkeypatch.setenv("KUBECONFIG", "/operator/admin")
    return target


def test_fixed_cluster_namespace_and_no_ambient_config(
    restricted, tmp_path, monkeypatch
):
    """All diagnostics use the validated snapshot and a stripped environment."""
    calls = []

    def fake_run(self, *args, limit):
        calls.append(args)
        return json.dumps({"status": {"userInfo": {"username": kube.IDENTITY}}})

    monkeypatch.setattr(kube.Kubernetes, "_run", fake_run)
    monkeypatch.setattr(kube.shutil, "which", lambda *a, **kw: "/usr/bin/kubectl")
    directory = tmp_path / "snapshot"
    directory.mkdir(mode=0o700)
    client = kube.Kubernetes(str(directory))
    assert calls == [("auth", "whoami", "-o", "json")]
    assert client.command[1:4] == [
        f"--kubeconfig={directory}/config",
        "--context=kind-k8s-ai-agent-vs",
        "--namespace=default",
    ]
    assert "KUBECONFIG" not in client.environment
    assert (directory / "config").read_bytes() == restricted.read_bytes()
    assert (directory / "config").stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize(
    "change",
    [
        "context",
        "namespace",
        "server",
        "exec",
        "permissions",
        "symlink",
        "missing",
        "expired",
        "admin-token",
    ],
)
def test_invalid_credentials_are_rejected_before_kubectl(
    restricted, monkeypatch, change
):
    """Reject mismatched scope, alternate credential providers and unsafe config files."""
    config = json.loads(restricted.read_bytes())
    if change == "context":
        config["current-context"] = "other"
    elif change == "namespace":
        config["contexts"][0]["context"]["namespace"] = "kube-system"
    elif change == "server":
        config["clusters"][0]["cluster"]["server"] = "https://127.0.0.1:9999"
    elif change == "exec":
        config["users"][0]["user"]["exec"] = {"command": "malicious"}
    elif change == "permissions":
        restricted.chmod(0o644)
    elif change == "symlink":
        link = restricted.with_name("link")
        link.symlink_to(restricted)
        monkeypatch.setenv("K8S_AGENT_KUBECONFIG", str(link))
    elif change == "missing":
        monkeypatch.delenv("K8S_AGENT_KUBECONFIG")
    else:
        claims = {"sub": kube.IDENTITY, "exp": int(time.time()) - 10}
        if change == "admin-token":
            claims = {"sub": "kubernetes-admin", "exp": int(time.time()) + 1800}
        body = (
            base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
        )
        config["users"][0]["user"]["token"] = f"header.{body}.signature"
    restricted.write_text(json.dumps(config))

    def forbidden(*args, **kwargs):
        pytest.fail("Unvalidated credentials reached kubectl")

    monkeypatch.setattr(kube.Kubernetes, "_run", forbidden)
    assert "credentials" in kube.investigate_live_kubernetes()["error"]


def test_wrong_identity_prevents_workload_access(restricted, monkeypatch):
    """A wrong identity from the API blocks every workload read."""

    def run(self, *args, limit):
        assert args[:2] == ("auth", "whoami")
        return '{"status":{"userInfo":{"username":"kubernetes-admin"}}}'

    monkeypatch.setattr(kube.shutil, "which", lambda *a, **kw: "/usr/bin/kubectl")
    monkeypatch.setattr(kube.Kubernetes, "_run", run)
    assert "did not confirm" in kube.investigate_live_kubernetes()["error"]


@pytest.mark.parametrize(
    "name", ["--namespace=kube-system", "a;id", "a/secret", "a\nget", "a..b", "a" * 254]
)
def test_injection_rejected_before_execution(name, monkeypatch):
    """Invalid pod or container values never reach the command layer."""

    def forbidden(*args, **kwargs):
        pytest.fail("Invalid name reached kubectl")

    monkeypatch.setattr(kube.Kubernetes, "_run", forbidden)
    client = object.__new__(kube.Kubernetes)
    with pytest.raises(kube.DiagnosticError, match="Invalid Kubernetes"):
        client.get_pod_status(name)
    with pytest.raises(kube.DiagnosticError, match="Invalid Kubernetes"):
        client.get_pod_logs("pod", name, previous=False)
    with pytest.raises(kube.DiagnosticError, match="Invalid pod UID"):
        client.get_pod_events("pod", "x,involvedObject.name=other")


def test_subprocess_limits_and_safe_failure(monkeypatch):
    """Exercise actual process failures using local Python as a kubectl stand-in."""
    client = object.__new__(kube.Kubernetes)
    client.command = [sys.executable, "-c"]
    client.environment = {}
    with pytest.raises(kube.DiagnosticError, match="output limit"):
        client._run("print('x' * 10000)", limit=32)
    with pytest.raises(kube.DiagnosticError, match="permissions"):
        client._run("import sys; sys.stderr.write('sensitive'); sys.exit(1)", limit=32)
    monkeypatch.setattr(kube, "COMMAND_SECONDS", 0.15)
    with pytest.raises(kube.DiagnosticError, match="timed out"):
        client._run("import time; time.sleep(10)", limit=32)


def test_filtering_and_no_sensitive_pod_projection():
    """Keep diagnostic fields and remove known credentials and arbitrary pod spec."""
    # Exercise PEM block redaction with a body that cannot decode as a key.
    pem_label = "PRIVATE KEY"
    invalid_pem = (
        f"-----BEGIN {pem_label}-----\nnot a key body!\n-----END {pem_label}-----"
    )
    # The placeholder userinfo targets a reserved, non-resolving domain.
    userinfo = "fixture-user:fixture-value"
    invalid_dsn = f"postgres://{userinfo}@database.invalid"
    text = (
        "Database connection refused\nAuthorization: Bearer abc\n"
        f"{invalid_pem}\nx\x1b\n{invalid_dsn}"
    )
    assert kube.filter_text(text).splitlines() == [
        "Database connection refused",
        "[REDACTED]",
        "[REDACTED]",
        "x",
        "[REDACTED]",
    ]
    pod = {
        "metadata": {"namespace": "default", "name": "app", "uid": "id"},
        "spec": {"nodeName": "worker", "containers": [{"env": [{"value": "private"}]}]},
    }
    assert "private" not in json.dumps(kube._pod_status(pod))
    pod["metadata"]["namespace"] = "kube-system"
    with pytest.raises(kube.DiagnosticError, match="permitted namespace"):
        kube._pod_status(pod)


def test_owner_uid_mismatch_stops_rollout_lookup(monkeypatch):
    """A recreated controller name cannot be attributed to an affected pod."""
    client = object.__new__(kube.Kubernetes)
    owner = {
        "name": "rs",
        "uid": "a" * 36,
        "kind": "ReplicaSet",
        "api_version": "apps/v1",
    }

    def wrong_owner(self, *args):
        assert args == ("get", "replicasets.apps", "rs", "-o", "json")
        return {
            "kind": "ReplicaSet",
            "apiVersion": "apps/v1",
            "metadata": {"name": "rs", "namespace": "default", "uid": "b" * 36},
        }

    monkeypatch.setattr(kube.Kubernetes, "_json", wrong_owner)
    with pytest.raises(kube.DiagnosticError, match="identity mismatch"):
        client.get_rollout(owner)


def test_affected_revision_can_differ_from_desired_with_unavailable_history(
    monkeypatch,
):
    """Keep verified ownership and distinct revision numbers when history is unavailable."""
    client = object.__new__(kube.Kubernetes)
    owner = {
        "name": "rs",
        "uid": "a" * 36,
        "kind": "ReplicaSet",
        "api_version": "apps/v1",
    }
    rs = {
        "metadata": {
            "annotations": {kube.REVISION: "2"},
            "ownerReferences": [
                {
                    "name": "nginx",
                    "uid": "b" * 36,
                    "kind": "Deployment",
                    "apiVersion": "apps/v1",
                    "controller": True,
                }
            ],
        }
    }
    deployment = {"metadata": {"annotations": {kube.REVISION: "3"}}, "spec": {}}

    def history_denied(self, *args):
        raise kube.DiagnosticError("ReplicaSet list is unavailable.")

    monkeypatch.setattr(
        kube.Kubernetes,
        "_get_owner",
        lambda self, resource, ref: (
            rs if resource == "replicasets.apps" else deployment
        ),
    )
    monkeypatch.setattr(kube.Kubernetes, "_json", history_denied)
    result = client.get_rollout(owner)
    assert result["kind"] == "deployment_managed"
    assert result["affected_revision"] == 2
    assert result["desired_revision"] == 3
    assert "unavailable" in result["history"]
    assert "previous_available_revision" not in result


def test_template_comparison_never_exposes_startup_config_values():
    """Change flags cover startup fields without disclosing values or annotations."""

    def template(value):
        return {
            "metadata": {"annotations": {"custom": value}},
            "spec": {
                "template": {
                    "spec": {
                        "containers": [
                            {
                                "name": "api",
                                "image": "repo/api:1",
                                "command": [value],
                                "env": [{"name": "VAR", "value": value}],
                                "startupProbe": {"exec": {"command": [value]}},
                            }
                        ]
                    },
                }
            },
        }

    result = kube._template_changes(template("unapproved-a"), template("unapproved-b"))
    assert result["changes"][0]["changed_fields"] == ["command", "startupProbe", "env"]
    assert "unapproved" not in json.dumps(result)
