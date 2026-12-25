"""Offline contract for the controlled NGINX diagnostic workload Kustomize manifests."""

import os
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
AGENT_KUBERNETES = ROOT / "deployment/kubernetes"
WORKLOAD_ROOT = AGENT_KUBERNETES / "workloads/nginx-rollout"
BASE_DIR = WORKLOAD_ROOT / "base"
OVERLAYS_DIR = WORKLOAD_ROOT / "overlays"
HEALTHY_DIR = OVERLAYS_DIR / "dev-healthy"
FAILING_DIR = OVERLAYS_DIR / "dev-failing"
DOC = ROOT / "docs/nginx_diagnostic_workloads.md"

EXPECTED_NAME = "ai-proj-k8s-dev-nginx-rollout"
EXPECTED_NAMESPACE = "default"
EXPECTED_IMAGE_REPO = (
    "europe-west2-docker.pkg.dev/"
    "agent-k8s-management-516108/"
    "ai-proj-k8s-dev-registry/"
    "ai-proj-k8s-nginx"
)
EXPECTED_DIGEST = (
    "sha256:b0c4499f9ab59357ab9f18bfcec720dd99be1d54dbcbb9c901fb701f329d79f9"
)
EXPECTED_IMAGE = f"{EXPECTED_IMAGE_REPO}@{EXPECTED_DIGEST}"
EXPECTED_FAILING_ARGS = [
    "nginx",
    "-g",
    "daemon off;",
    "-c",
    "/etc/nginx/ai-proj-nginx-rollout-missing.conf",
]
EXPECTED_SELECTOR_LABELS = {
    "app.kubernetes.io/name": "nginx-rollout",
    "app.kubernetes.io/component": "diagnostic-workload",
}
EXPECTED_DEV_LABELS = {
    "app.kubernetes.io/name": "nginx-rollout",
    "app.kubernetes.io/instance": EXPECTED_NAME,
    "app.kubernetes.io/component": "diagnostic-workload",
    "app.kubernetes.io/managed-by": "kustomize",
    "project": "ai-proj",
    "environment": "dev",
}


def render(directory: Path) -> list[dict]:
    """Render locally with kubectl kustomize without loading host credentials."""
    result = subprocess.run(
        ["kubectl", "kustomize", directory],
        env={**os.environ, "KUBECONFIG": os.devnull},
        text=True,
        capture_output=True,
        check=True,
        timeout=30,
    )
    return [doc for doc in yaml.safe_load_all(result.stdout) if doc is not None]


@pytest.fixture(scope="module")
def healthy_docs() -> list[dict]:
    return render(HEALTHY_DIR)


@pytest.fixture(scope="module")
def failing_docs() -> list[dict]:
    return render(FAILING_DIR)


def test_layout_and_agent_independence() -> None:
    """Keep diagnostic workloads isolated from agent manifests and prod environments."""
    assert sorted(p.name for p in OVERLAYS_DIR.iterdir()) == [
        "dev-failing",
        "dev-healthy",
    ]
    assert list((HEALTHY_DIR / "patches").iterdir()) == [
        HEALTHY_DIR / "patches/.gitkeep"
    ]
    assert (HEALTHY_DIR / "patches/.gitkeep").read_bytes() == b""
    assert list((FAILING_DIR / "patches").iterdir()) == [
        FAILING_DIR / "patches/missing-config.yaml"
    ]
    assert (WORKLOAD_ROOT / "image/Dockerfile").is_file()

    for path in (
        AGENT_KUBERNETES / "base/kustomization.yaml",
        AGENT_KUBERNETES / "overlays/dev/kustomization.yaml",
    ):
        text = path.read_text(encoding="utf-8")
        assert "workloads" not in text
        assert "nginx-rollout" not in text

    for path in (BASE_DIR / "deployment.yaml", BASE_DIR / "kustomization.yaml"):
        text = path.read_text(encoding="utf-8")
        for forbidden in (
            "agent-k8s-management-516108",
            "europe-west2-docker.pkg.dev",
            "ai-proj-k8s-dev",
            "sha256:",
            "overlays/",
            "demo",
        ):
            assert forbidden not in text.lower()


def test_deploy_nginx_image_env_matches_when_present() -> None:
    """Fail if an operator-supplied DEPLOY_NGINX_IMAGE disagrees with pinned digest."""
    supplied = os.getenv("DEPLOY_NGINX_IMAGE")
    if supplied:
        assert supplied == EXPECTED_IMAGE


def test_base_renders_single_neutral_deployment() -> None:
    """Render an environment-neutral base Deployment without registry pin or args."""
    docs = render(BASE_DIR)
    assert len(docs) == 1
    deployment = docs[0]
    assert deployment["apiVersion"] == "apps/v1"
    assert deployment["kind"] == "Deployment"
    assert deployment["metadata"]["name"] == "nginx-rollout"
    assert "namespace" not in deployment["metadata"]
    container = deployment["spec"]["template"]["spec"]["containers"][0]
    assert container["image"] == "ai-proj-k8s-nginx"
    assert "command" not in container
    assert "args" not in container


def _check_common_contract(docs: list[dict]) -> dict:
    assert len(docs) == 1
    doc = docs[0]
    assert doc["apiVersion"] == "apps/v1"
    assert doc["kind"] == "Deployment"

    metadata = doc["metadata"]
    assert metadata["name"] == EXPECTED_NAME
    assert metadata["namespace"] == EXPECTED_NAMESPACE
    assert metadata["labels"] == EXPECTED_DEV_LABELS

    spec = doc["spec"]
    assert spec["replicas"] == 1
    assert spec["revisionHistoryLimit"] == 2
    assert spec["progressDeadlineSeconds"] == 60
    assert spec["strategy"] == {
        "type": "RollingUpdate",
        "rollingUpdate": {"maxUnavailable": 0, "maxSurge": 1},
    }
    assert spec["selector"]["matchLabels"] == EXPECTED_SELECTOR_LABELS

    template = spec["template"]
    assert template["metadata"]["labels"] == EXPECTED_DEV_LABELS
    assert EXPECTED_SELECTOR_LABELS.items() <= template["metadata"]["labels"].items()

    pod_spec = template["spec"]
    assert pod_spec["automountServiceAccountToken"] is False
    assert "serviceAccountName" not in pod_spec
    assert "serviceAccount" not in pod_spec
    assert pod_spec["securityContext"] == {
        "runAsNonRoot": True,
        "runAsUser": 101,
        "runAsGroup": 101,
        "fsGroup": 101,
        "seccompProfile": {"type": "RuntimeDefault"},
    }
    assert pod_spec["volumes"] == [
        {"name": "tmp", "emptyDir": {"medium": "Memory", "sizeLimit": "32Mi"}}
    ]

    containers = pod_spec["containers"]
    assert len(containers) == 1
    container = containers[0]
    assert container["name"] == "nginx"
    assert container["image"] == EXPECTED_IMAGE
    assert "command" not in container
    assert container["ports"] == [
        {"name": "http", "containerPort": 8080, "protocol": "TCP"}
    ]
    probe = container["readinessProbe"]
    assert probe["httpGet"] == {"path": "/", "port": "http"}
    assert probe["initialDelaySeconds"] > 0
    assert probe["periodSeconds"] > 0
    assert probe["timeoutSeconds"] > 0
    assert probe["failureThreshold"] >= 1
    assert probe["successThreshold"] == 1
    assert container["resources"] == {
        "requests": {"cpu": "50m", "memory": "32Mi"},
        "limits": {"cpu": "500m", "memory": "128Mi"},
    }
    assert container["securityContext"] == {
        "allowPrivilegeEscalation": False,
        "readOnlyRootFilesystem": True,
        "capabilities": {"drop": ["ALL"]},
    }
    assert container["volumeMounts"] == [{"name": "tmp", "mountPath": "/tmp"}]
    return doc


def test_healthy_and_failing_contracts(
    healthy_docs: list[dict], failing_docs: list[dict]
) -> None:
    """Verify exact contract for both overlays and isolate args as the sole difference."""
    healthy = _check_common_contract(healthy_docs)
    failing = _check_common_contract(failing_docs)

    healthy_container = healthy["spec"]["template"]["spec"]["containers"][0]
    failing_container = failing["spec"]["template"]["spec"]["containers"][0]
    assert "args" not in healthy_container
    assert failing_container["args"] == EXPECTED_FAILING_ARGS

    normalized_failing = deepcopy(failing)
    del normalized_failing["spec"]["template"]["spec"]["containers"][0]["args"]
    assert normalized_failing == healthy


def test_no_demo_terminology_in_manifests_or_docs() -> None:
    """Preserve ai-proj professional naming across manifests and documentation."""
    files = [
        BASE_DIR / "deployment.yaml",
        BASE_DIR / "kustomization.yaml",
        HEALTHY_DIR / "kustomization.yaml",
        FAILING_DIR / "kustomization.yaml",
        FAILING_DIR / "patches/missing-config.yaml",
        DOC,
    ]
    for path in files:
        assert "demo" not in path.read_text(encoding="utf-8").lower()
