"""Verify restricted access checks and private investigation capture locally."""

import io
import json
import subprocess
from pathlib import Path
from urllib.error import HTTPError

import pytest
import yaml

from scripts import live_acceptance, prepare_live_access


@pytest.mark.parametrize("http_status", [200, 422, 502])
def test_capture(tmp_path, monkeypatch, capsys, http_status):
    """Preserve the report, metadata and process status on all HTTP outcomes."""
    monkeypatch.setattr(live_acceptance, "RAW_ROOT", tmp_path / "reports" / "raw")
    headings = (
        "Incident summary",
        "Affected resources",
        "Supporting evidence",
        "Probable root cause",
        "Recommended remediation",
        "Missing evidence and uncertainty",
    )
    failed = http_status != 200
    report = (
        "## Incident summary\nPartial."
        if failed
        else "\n".join(f"## {heading}\nObserved evidence." for heading in headings)
    )
    metadata = {
        "model": "gemini-3.8-flash",
        "model_call_count": 2,
        "completion_reason": "MAX_TOKENS" if http_status == 422 else None,
        "report_complete": not failed,
        "failure_reason": "Fixture failure reason." if failed else None,
    }

    class MockOpener:
        def open(self, request, timeout):
            assert json.loads(request.data)["require_live"] is True
            response = io.BytesIO(
                json.dumps(
                    {
                        "report": report,
                        "live_collected": True,
                        "metadata": metadata,
                    }
                ).encode()
            )
            if failed:
                raise HTTPError(request.full_url, http_status, "failure", {}, response)
            response.code = http_status
            return response

    monkeypatch.setattr(live_acceptance, "build_opener", lambda handler: MockOpener())
    status = live_acceptance.main()
    (directory,) = live_acceptance.RAW_ROOT.iterdir()
    assert directory.name.startswith("live-") and directory.stat().st_mode & 0o077 == 0
    assert status == int(failed)
    assert (directory / "exit-status").read_text() == f"{status}\n"
    assert (directory / "investigation.md").read_text() == report + "\n"
    captured = json.loads((directory / "metadata.json").read_text())
    assert captured["http_status"] == http_status
    assert all(captured[key] == value for key, value in metadata.items())
    errors = (directory / "stderr.log").read_text()
    assert (f"HTTP {http_status}" in errors) == failed
    assert ("Fixture failure reason." in errors) == failed
    assert str(directory / "investigation.md") in capsys.readouterr().out


def test_capture_connection_error_and_interruption(tmp_path, monkeypatch):
    """An unavailable API or local interruption still produces a capture."""
    from urllib.error import URLError

    monkeypatch.setattr(live_acceptance, "RAW_ROOT", tmp_path / "reports" / "raw")
    for exc, status in (
        (URLError("private endpoint info"), 1),
        (KeyboardInterrupt(), 130),
    ):

        class MockOpener:
            def open(self, request, timeout, error=exc):
                raise error

        monkeypatch.setattr(
            live_acceptance, "build_opener", lambda handler: MockOpener()
        )
        assert live_acceptance.main() == status

    captures = [
        json.loads((path / "metadata.json").read_text())
        for path in live_acceptance.RAW_ROOT.iterdir()
    ]
    assert len(captures) == 2
    assert all(
        item["model_call_count"] is None and item["failure_reason"] for item in captures
    )
    assert {
        p.joinpath("exit-status").read_text()
        for p in live_acceptance.RAW_ROOT.iterdir()
    } == {
        "1\n",
        "130\n",
    }


def test_git_excludes_raw_capture():
    """Raw report children are ignored while reviewed reports remain eligible."""
    result = subprocess.run(
        [
            "git",
            "check-ignore",
            "--no-index",
            "reports/raw/live-probe/investigation.md",
            "reports/reviewed-probe.md",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
    assert result.stdout.splitlines() == ["reports/raw/live-probe/investigation.md"]


@pytest.mark.parametrize("unexpected_grant", [False, True])
def test_prepare_checks_apps_get_list_and_denied_permissions(
    tmp_path, monkeypatch, unexpected_grant
):
    """A permission mismatch aborts and discards the generated kubeconfig."""

    def output(args, **kwargs):
        if "whoami" in args:
            return json.dumps(
                {"status": {"userInfo": {"username": prepare_live_access.IDENTITY}}}
            )
        if "token" in args:
            return "mock-token"
        return "https://127.0.0.1:1234" if ".server}" in args[-1] else "mock-ca"

    calls = []

    def run(args, **kwargs):
        check = args[args.index("can-i") + 1 :]
        calls.append(check)
        grant = (
            check[0] in ("get", "list")
            and len(check) == 2
            and check[1]
            in (
                "pods",
                "events",
                "deployments.apps",
                "replicasets.apps",
            )
        )
        grant |= check == ["get", "pods", "--subresource=log"]
        grant |= unexpected_grant and check == ["patch", "deployments.apps"]
        return subprocess.CompletedProcess(
            args, 0 if grant else 1, "yes\n" if grant else "no\n"
        )

    monkeypatch.setattr(prepare_live_access.subprocess, "check_output", output)
    monkeypatch.setattr(prepare_live_access.subprocess, "run", run)
    destination = tmp_path / "config.json"
    tmp_path.chmod(0o700)
    if unexpected_grant:
        with pytest.raises(ValueError, match=r"patch deployments.apps"):
            prepare_live_access.prepare(destination)
        assert not destination.exists()
    else:
        prepare_live_access.prepare(destination)
        assert destination.stat().st_mode & 0o777 == 0o600
        assert ["delete", "replicasets.apps"] in calls
    for resource in ("deployments.apps", "replicasets.apps"):
        for verb in ("get", "list"):
            assert [verb, resource] in calls
    assert ["get", "secrets"] in calls
    assert ["create", "pods", "--subresource=exec"] in calls


def test_rbac_manifest_is_only_namespace_scoped_reads():
    """Assert the exact effective rule shape declared by the committed Role."""
    path = Path("infra/kubernetes/investigator-rbac.yaml")
    account, role, binding = yaml.safe_load_all(path.read_text())
    assert {item["metadata"]["namespace"] for item in (account, role, binding)} == {
        "default"
    }
    assert [item["kind"] for item in (account, role, binding)] == [
        "ServiceAccount",
        "Role",
        "RoleBinding",
    ]
    assert binding["roleRef"]["kind"] == "Role"
    assert role["rules"] == [
        {"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list"]},
        {"apiGroups": [""], "resources": ["pods/log"], "verbs": ["get"]},
        {"apiGroups": [""], "resources": ["events"], "verbs": ["list"]},
        {
            "apiGroups": ["apps"],
            "resources": ["deployments", "replicasets"],
            "verbs": ["get", "list"],
        },
    ]


def test_nginx_rollout_manifests_preserve_rolling_update_contract():
    """The two test revisions keep the same identity with only image and args changing."""
    root = Path("infra/kubernetes")
    healthy, failing = [
        yaml.safe_load((root / f"nginx-{revision}.yaml").read_text())
        for revision in ("healthy", "failing")
    ]
    assert healthy["metadata"] == failing["metadata"]
    assert healthy["metadata"]["name"] == "ai-proj-nginx-rollout"
    spec = healthy["spec"]
    assert (
        spec["selector"]["matchLabels"]
        == spec["template"]["metadata"]["labels"]
        == {
            "app": "ai-proj-nginx-rollout",
        }
    )
    assert spec["replicas"] == 1
    assert spec["revisionHistoryLimit"] >= 2
    assert spec["strategy"] == {
        "type": "RollingUpdate",
        "rollingUpdate": {"maxUnavailable": 0, "maxSurge": 1},
    }
    old, new = [
        deployment["spec"]["template"]["spec"]["containers"][0]
        for deployment in (healthy, failing)
    ]
    assert ":1.28.0-alpine@sha256:" in old.pop("image")
    assert ":1.28.1-alpine@sha256:" in new.pop("image")
    assert new.pop("args")[-2:] == [
        "-c",
        "/etc/nginx/ai-proj-nginx-rollout-missing.conf",
    ]
    assert healthy == failing
