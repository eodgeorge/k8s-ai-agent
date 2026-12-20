"""Offline contract for the GKE identity and its cross-namespace read grant."""

import os
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
DEPLOYMENT = ROOT / "deployment"
KUBERNETES = DEPLOYMENT / "kubernetes"
OVERLAYS = KUBERNETES / "overlays"
PROJECT = "agent-k8s-management-516108"
NS = "ai-proj-k8s-dev"
SA = f"{NS}-investigator"
ROLE = f"{NS}-diagnostics-reader"
RUNTIME = f"{NS}-runtime@{PROJECT}.iam.gserviceaccount.com"
RBAC = "rbac.authorization.k8s.io"


def render(directory: Path):
    """Render locally without loading operator Kubernetes configuration."""
    result = subprocess.run(
        ["kubectl", "kustomize", directory],
        env={**os.environ, "KUBECONFIG": os.devnull},
        text=True,
        capture_output=True,
        check=True,
        timeout=30,
    )
    return list(yaml.safe_load_all(result.stdout))


@pytest.fixture(scope="module")
def rendered():
    return render(OVERLAYS / "dev")


def test_reusable_base(rendered):
    """Only common metadata, read rules and the token safeguard belong here."""
    base = KUBERNETES / "base"
    config = yaml.safe_load((base / "kustomization.yaml").read_text())
    assert sorted(config["resources"]) == ["role.yaml", "service-account.yaml"]
    docs = render(base)
    assert len(docs) == 2
    shared = {doc["kind"]: doc for doc in docs}
    assert shared.keys() == {"ServiceAccount", "Role"}
    assert shared["ServiceAccount"]["automountServiceAccountToken"] is False
    for kind, name in (
        ("ServiceAccount", "investigator"),
        ("Role", "diagnostics-reader"),
    ):
        doc = shared[kind]
        assert doc["metadata"] == {
            "name": name,
            "labels": {
                "app.kubernetes.io/name": "k8s-ai-agent",
                "app.kubernetes.io/component": "investigator",
                "app.kubernetes.io/managed-by": "kustomize",
                "project": "ai-proj",
            },
        }
        dev = next(item for item in rendered if item["kind"] == kind)
        assert {k: v for k, v in doc.items() if k != "metadata"} == {
            k: v for k, v in dev.items() if k != "metadata"
        }
    for path in base.glob("*.yaml"):
        text = path.read_text()
        for forbidden in (
            PROJECT,
            "iam.gserviceaccount.com",
            "ai-proj-k8s-",
            "overlays/",
        ):
            assert forbidden not in text


def test_overlay_layout():
    dev = OVERLAYS / "dev"
    config = yaml.safe_load((dev / "kustomization.yaml").read_text())
    assert "namespace" not in config
    assert set(config["resources"]) == {
        "../../base",
        "namespace.yaml",
        "role-binding.yaml",
    }
    paths = {patch["path"] for patch in config["patches"]}
    assert paths == {
        "patches/service-account-patch.yaml",
        "patches/role-name-namespace.yaml",
    }
    assert paths == {str(p.relative_to(dev)) for p in (dev / "patches").iterdir()}


@pytest.mark.parametrize("environment", ["staging", "production"])
def test_inactive_overlay(environment):
    """Do not render an inactive environment or silently accept extra files."""
    overlay = OVERLAYS / environment
    patches = overlay / "patches"
    placeholder = patches / ".gitkeep"
    assert list(overlay.iterdir()) == [patches]
    assert list(patches.iterdir()) == [placeholder]
    assert placeholder.read_bytes() == b""


def check_contract(documents):
    """Reject extra objects, credentials, subjects and even single-verb drift."""
    resources = {doc["kind"]: doc for doc in documents}
    assert len(documents) == len(resources) == 4
    expected = {
        "Namespace": ("v1", NS, None),
        "ServiceAccount": ("v1", SA, NS),
        "Role": (f"{RBAC}/v1", ROLE, "default"),
        "RoleBinding": (f"{RBAC}/v1", f"{NS}-investigator-read", "default"),
    }
    assert resources.keys() == expected.keys()
    for kind, (version, name, namespace) in expected.items():
        doc = resources[kind]
        assert doc["apiVersion"] == version
        metadata = doc["metadata"]
        assert metadata["name"] == name
        assert metadata.get("namespace") == namespace
        assert metadata["labels"] == {
            "app.kubernetes.io/name": "k8s-ai-agent",
            "app.kubernetes.io/instance": NS,
            "app.kubernetes.io/component": "investigator",
            "app.kubernetes.io/managed-by": "kustomize",
            "project": "ai-proj",
            "environment": "dev",
        }
    account = resources["ServiceAccount"]
    assert set(account) == {
        "apiVersion",
        "kind",
        "metadata",
        "automountServiceAccountToken",
    }
    assert account["automountServiceAccountToken"] is False
    assert account["metadata"]["annotations"] == {
        "iam.gke.io/gcp-service-account": RUNTIME
    }
    binding = resources["RoleBinding"]
    assert binding["subjects"] == [
        {"kind": "ServiceAccount", "name": SA, "namespace": NS}
    ]
    assert binding["roleRef"] == {"apiGroup": RBAC, "kind": "Role", "name": ROLE}

    rules = resources["Role"]["rules"]
    assert all(set(rule) == {"apiGroups", "resources", "verbs"} for rule in rules)
    assert {
        (group, resource, verb)
        for rule in rules
        for group in rule["apiGroups"]
        for resource in rule["resources"]
        for verb in rule["verbs"]
    } == {
        ("", "pods", "get"),
        ("", "pods", "list"),
        ("", "pods/log", "get"),
        ("", "events", "list"),
        ("apps", "deployments", "get"),
        ("apps", "deployments", "list"),
        ("apps", "replicasets", "get"),
        ("apps", "replicasets", "list"),
    }


def test_rendered_identity(rendered):
    check_contract(rendered)
    kind = ROOT / "infra/kubernetes/investigator-rbac.yaml"
    account, role, binding = yaml.safe_load_all(kind.read_text())
    assert account["automountServiceAccountToken"] is False
    assert account["metadata"] == {"name": "k8s-investigator", "namespace": "default"}
    assert binding["subjects"] == [{"kind": "ServiceAccount", **account["metadata"]}]
    assert role["rules"] == next(
        doc["rules"] for doc in rendered if doc["kind"] == "Role"
    )


def test_terraform_trust_contract(rendered):
    """Compare with the exact identities asserted by Terraform's mocked plan."""
    account = next(
        doc["metadata"] for doc in rendered if doc["kind"] == "ServiceAccount"
    )
    cluster = DEPLOYMENT / "cluster"
    plan_test = (cluster / "cluster.tftest.hcl").read_text()
    subject = f"{account['namespace']}/{account['name']}"
    runtime = account["annotations"]["iam.gke.io/gcp-service-account"]
    assert runtime.endswith(f"@{PROJECT}.iam.gserviceaccount.com")
    assert f'"{PROJECT}"' in (cluster / "versions.tf").read_text()
    assert (
        f'data.google_service_account.runtime.account_id == "{runtime.split("@")[0]}"'
        in plan_test
    )
    assert (
        f'workload.member == "serviceAccount:${{local.project}}.svc.id.goog[{subject}]"'
        in plan_test
    )
    assert (
        "workload.service_account_id == data.google_service_account.runtime.name"
        in plan_test
    )
    assert 'workload.role == "roles/iam.workloadIdentityUser"' in plan_test


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("apiGroups", "*"),
        ("resources", "*"),
        ("verbs", "*"),
        ("verbs", "watch"),
        ("verbs", "patch"),
        ("resources", "secrets"),
        ("resources", "configmaps"),
        ("resources", "pods/exec"),
        ("resources", "nodes"),
    ],
)
def test_reject_expanded_rules(rendered, field, value):
    docs = deepcopy(rendered)
    role = next(doc for doc in docs if doc["kind"] == "Role")
    role["rules"][0][field].append(value)
    with pytest.raises(AssertionError):
        check_contract(docs)


@pytest.mark.parametrize(
    "change",
    [
        "cluster",
        "subject",
        "target",
        "extra",
        "token",
        "node",
        "relocate",
        "duplicate",
        "missing",
        "role_ref",
    ],
)
def test_reject_identity_drift(rendered, change):
    docs = deepcopy(rendered)
    objects = {doc["kind"]: doc for doc in docs}
    binding = objects["RoleBinding"]
    if change == "cluster":
        binding["kind"] = "ClusterRoleBinding"
        binding["roleRef"]["kind"] = "ClusterRole"
    elif change == "subject":
        binding["subjects"][0]["namespace"] = "default"
    elif change == "target":
        binding["metadata"]["namespace"] = "kube-system"
    elif change == "relocate":
        for kind in ("Role", "RoleBinding"):
            objects[kind]["metadata"]["namespace"] = NS
    elif change == "duplicate":
        docs.append(deepcopy(objects["Role"]))
    elif change == "missing":
        docs.remove(objects["Namespace"])
    elif change == "role_ref":
        binding["roleRef"]["name"] = "other-reader"
    elif change == "extra":
        docs.append({"kind": "Secret"})
    elif change == "token":
        objects["ServiceAccount"]["automountServiceAccountToken"] = True
    else:
        objects["ServiceAccount"]["metadata"]["annotations"][
            "iam.gke.io/gcp-service-account"
        ] = RUNTIME.replace("-runtime@", "-nodes@")
    with pytest.raises(AssertionError):
        check_contract(docs)
