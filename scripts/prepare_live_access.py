"""Issue and verify a short-lived kubeconfig after the operator applies RBAC."""

import json
import os
import subprocess
import sys
from pathlib import Path

from k8s_investigator.kubernetes import (
    ACCOUNT,
    CONTEXT,
    ENDPOINT,
    IDENTITY,
    NAMESPACE,
    kubeconfig,
)


def prepare(destination: Path) -> None:
    """Create a mode-0600 token-only file and verify its effective permissions."""
    if (
        not destination.is_absolute()
        or destination.resolve().is_relative_to(Path(__file__).resolve().parents[1])
        or destination.parent.stat().st_mode & 0o077
    ):
        raise ValueError(
            "Use an absolute destination in a private directory outside the repository."
        )
    admin = [
        "kubectl",
        f"--context={CONTEXT}",
        f"--namespace={NAMESPACE}",
        "--request-timeout=5s",
    ]

    def cluster_value(field: str) -> str:
        return subprocess.check_output(
            [
                *admin,
                "config",
                "view",
                "--raw",
                "--minify",
                "--flatten",
                "-o",
                f"jsonpath={{.clusters[0].cluster.{field}}}",
            ],
            text=True,
            timeout=8,
            stderr=subprocess.DEVNULL,
        ).strip()

    endpoint = cluster_value("server")
    ca = cluster_value("certificate-authority-data")
    if not ENDPOINT.fullmatch(endpoint) or not ca:
        raise ValueError("Expected a loopback Kind TLS endpoint with embedded CA data.")
    token = subprocess.check_output(
        [*admin, "create", "token", ACCOUNT, "--duration=30m"],
        text=True,
        timeout=8,
        stderr=subprocess.DEVNULL,
    ).strip()
    # Exclusive creation prevents overwrites and symlink following.
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w") as output:
            json.dump(kubeconfig(endpoint, ca, token), output)
        restricted = [
            "kubectl",
            f"--kubeconfig={destination}",
            f"--context={CONTEXT}",
            f"--namespace={NAMESPACE}",
            "--request-timeout=5s",
            f"--cache-dir={destination.parent}/cache",
        ]
        environment = {
            "HOME": str(destination.parent),
            "PATH": os.environ["PATH"],
            "LANG": "C",
        }
        identity = subprocess.check_output(
            [*restricted, "auth", "whoami", "-o", "json"],
            text=True,
            timeout=8,
            stderr=subprocess.DEVNULL,
            env=environment,
        )
        if json.loads(identity)["status"]["userInfo"]["username"] != IDENTITY:
            raise ValueError("Restricted service account identity check failed.")
        checks = [
            (True, ["get", "pods"]),
            (True, ["list", "pods"]),
            (True, ["get", "pods", "--subresource=log"]),
            (True, ["list", "events"]),
            (True, ["get", "deployments.apps"]),
            (True, ["list", "deployments.apps"]),
            (True, ["get", "replicasets.apps"]),
            (True, ["list", "replicasets.apps"]),
            (False, ["list", "deployments.apps", "--all-namespaces"]),
            (False, ["list", "replicasets.apps", "--namespace=kube-system"]),
            (False, ["get", "secrets"]),
            (False, ["list", "secrets"]),
            (False, ["watch", "secrets"]),
            (False, ["create", "pods", "--subresource=exec"]),
            (False, ["list", "pods", "--all-namespaces"]),
            (False, ["list", "pods", "--namespace=kube-system"]),
        ]
        checks.extend(
            (False, [verb, resource])
            for resource in ("pods", "deployments.apps", "replicasets.apps")
            for verb in (
                "create",
                "update",
                "patch",
                "delete",
                "deletecollection",
            )
        )
        for allowed, arguments in checks:
            response = subprocess.run(
                [*restricted, "auth", "can-i", *arguments],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
                env=environment,
            )
            expected = (0, "yes") if allowed else (1, "no")
            if (response.returncode, response.stdout.strip()) != expected:
                raise ValueError(
                    "Effective permission check failed for " + " ".join(arguments)
                )
    except BaseException:
        destination.unlink()
        raise
    # Stdout is intentionally just the non-secret endpoint for shell assignment.
    print(endpoint)


if __name__ == "__main__":
    try:
        prepare(Path(sys.argv[1]))
    except (
        ValueError,
        IndexError,
        KeyError,
        OSError,
        subprocess.SubprocessError,
    ) as exc:
        message = (
            str(exc)
            if type(exc) is ValueError
            else "Restricted credential setup failed."
        )
        print(message, file=sys.stderr)
        sys.exit(1)
