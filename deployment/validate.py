"""Check locked, backend-free Terraform roots and mocked creation inventories."""

import json
import os
import re
import subprocess
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parent
EXPECTED = {
    "state-bootstrap": {
        "google_project_service": 1,
        "google_storage_bucket": 1,
        "google_storage_bucket_iam_member": 1,
    },
    "foundation": {
        "google_project_service": 10,
        "google_service_account": 2,
        "google_artifact_registry_repository": 1,
        "google_artifact_registry_repository_iam_member": 1,
        "google_project_iam_custom_role": 2,
        "google_project_iam_member": 3,
    },
    "cluster": {
        "google_compute_network": 1,
        "google_compute_subnetwork": 1,
        "google_container_cluster": 1,
        "google_container_node_pool": 1,
        "google_service_account_iam_member": 1,
    },
}


def check_boundaries(root: str, changes: list[dict]) -> None:
    """Check static backend coordinates and supported Google resource labels."""
    if root != "state-bootstrap":
        config = (ROOT / root / "backend.tf").read_text()
        if not re.fullmatch(
            r'terraform\s*{\s*backend "gcs"\s*{\s*'
            r'bucket\s*=\s*"ai-proj-k8s-dev-tfstate-334624550260"\s*'
            rf'prefix\s*=\s*"ai-proj-k8s-dev/{root}"\s*}}\s*}}\s*',
            config,
        ):
            raise SystemExit(f"Unexpected {root} backend")
    labels = {
        "project": "ai-proj",
        "workload": "k8s-ai-agent",
        "environment": "dev",
        "managed_by": "terraform",
        "lifecycle": "ephemeral" if root == "cluster" else "persistent",
    }
    for change in changes:
        after = change["change"]["after"]
        kind = change["type"]
        if kind in {"google_storage_bucket", "google_artifact_registry_repository"}:
            actual = [after["labels"]]
        elif kind in {"google_container_cluster", "google_container_node_pool"}:
            actual = [after["node_config"][0]["resource_labels"]]
            if kind == "google_container_cluster":
                actual.append(after["resource_labels"])
        else:
            continue
        if any(value != labels for value in actual):
            raise SystemExit(f"Unexpected labels on {change['address']}")


def check_teardown(changes: list[dict]) -> None:
    """Exercise the operator guard with synthetic prior state from the mock plan."""
    project = "agent-k8s-management-516108"
    resources = []
    for change in changes:
        before = change["change"]["after"].copy()
        if change["type"] == "google_service_account_iam_member":
            before["service_account_id"] = before["service_account_id"].replace(
                "fixture-project", project
            )
        else:
            before["project"] = project
        resources.append(
            {
                "address": change["address"],
                "mode": "managed",
                "change": {"actions": ["delete"], "before": before},
            }
        )

    def check(expected: int, environment: str = "dev") -> None:
        plan = {
            "variables": {"environment": {"value": environment}},
            "resource_changes": resources,
        }
        result = subprocess.run(
            ["jq", "-e", "-f", ROOT / "cluster/destroy.jq"],
            input=json.dumps(plan),
            text=True,
            stdout=subprocess.DEVNULL,
        )
        if result.returncode != expected:
            raise SystemExit("Unexpected teardown guard result")

    check(0)
    check(1, "prod")
    resources.append(dict(resources[0], address="google_storage_bucket.state"))
    check(1)
    resources.pop()
    for resource in resources:
        before = resource["change"]["before"]
        field = "member" if "member" in before else "name"
        original = before[field]
        before[field] = "unexpected"
        check(1)
        before[field] = original


def validate(root: str, directory: str) -> None:
    """Discard provider metadata and test output without using operator state."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("TF_CLI_ARGS")}
    env.update(TF_DATA_DIR=directory, CHECKPOINT_DISABLE="1")
    command = ["terraform", f"-chdir={ROOT / root}"]
    subprocess.run(
        [*command, "init", "-backend=false", "-lockfile=readonly", "-input=false"],
        check=True,
        env=env,
    )
    subprocess.run([*command, "validate"], check=True, env=env)
    result = subprocess.run(
        [*command, "test", "-json", "-verbose"],
        capture_output=True,
        text=True,
        env=env,
    )
    checked = False
    for line in result.stdout.splitlines():
        event = json.loads(line)
        if event["type"] in {"diagnostic", "test_summary"}:
            print(event["@message"])
        if event["type"] != "test_plan" or event.get("@testrun") in {
            "reject_public_access",
            "reject_other_environment",
        }:
            continue
        changes = event["test_plan"]["resource_changes"]
        inventory = Counter(change["type"] for change in changes)
        if inventory != EXPECTED[root] or any(
            change["change"]["actions"] != ["create"] for change in changes
        ):
            raise SystemExit(f"Unexpected {root} plan inventory {inventory}")
        check_boundaries(root, changes)
        if root == "cluster":
            check_teardown(changes)
        checked = True
        print(f"{root} mock plan creates {inventory.total()} resources")
    if result.returncode or not checked:
        raise SystemExit(result.stderr or f"Missing or failed {root} test plan")


if __name__ == "__main__":
    subprocess.run(["terraform", "fmt", "-check", "-recursive", ROOT], check=True)
    for name in EXPECTED:
        with TemporaryDirectory(prefix="ai-proj-terraform-") as scratch:
            validate(name, scratch)
