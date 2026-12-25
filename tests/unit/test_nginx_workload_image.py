"""Verify the hardened NGINX workload image, validation script and CI wiring."""

import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
IMAGE_DIR = REPO_ROOT / "deployment/kubernetes/workloads/nginx-rollout/image"
DOCKERFILE = IMAGE_DIR / "Dockerfile"
DOCKERIGNORE = IMAGE_DIR / ".dockerignore"
VALIDATION_SCRIPT = REPO_ROOT / "scripts/ci_nginx_workload.sh"
WORKFLOW = REPO_ROOT / ".github/workflows/ci.yml"
DOC = REPO_ROOT / "docs/nginx_workload_image.md"
BASE_IMAGE = (
    "ghcr.io/nginx/nginx-unprivileged:1.30.9-alpine-slim"
    "@sha256:68069c02fe0c6c463c156022a2f082488504adef547c2423e94e01e1d92646fd"
)
BASE_DIGEST = "sha256:68069c02fe0c6c463c156022a2f082488504adef547c2423e94e01e1d92646fd"
MISSING_CONF = "/etc/nginx/ai-proj-nginx-rollout-missing.conf"
MISSING_ERROR = (
    f'nginx: [emerg] open() "{MISSING_CONF}" failed (2: No such file or directory)'
)


def _instructions(dockerfile_text: str) -> list[str]:
    """Return logical Dockerfile instructions with comments and blank lines removed."""
    lines: list[str] = []
    current = ""
    for raw_line in dockerfile_text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.endswith("\\"):
            current += stripped[:-1] + " "
        else:
            lines.append((current + stripped).strip())
            current = ""
    if current:
        lines.append(current.strip())
    return lines


def test_dockerfile_contract() -> None:
    """Pin upstream digest, upgrade via stable repos, restore non-root and label."""
    text = DOCKERFILE.read_text(encoding="utf-8")
    instructions = _instructions(text)

    assert instructions[0] == f"FROM {BASE_IMAGE}"
    assert "USER 0:0" in instructions
    assert "RUN apk --no-cache upgrade" in instructions
    assert instructions[-1] == "USER 101:101"
    assert (
        instructions.index("USER 0:0")
        < instructions.index("RUN apk --no-cache upgrade")
        < instructions.index("USER 101:101")
    )

    for forbidden_prefix in ("ENTRYPOINT ", "CMD ", "COPY ", "ADD "):
        assert not any(line.startswith(forbidden_prefix) for line in instructions)

    lowered = text.lower()
    assert "demo" not in lowered
    run_instructions = "\n".join(
        line.lower() for line in instructions if line.startswith("RUN ")
    )
    for forbidden_repo in ("edge", "testing", "/etc/apk/repositories", "apk add"):
        assert forbidden_repo not in run_instructions

    assert (
        'org.opencontainers.image.source="https://github.com/eodgeorge/k8s-ai-agent"'
        in text
    )
    assert 'org.opencontainers.image.revision="${VCS_REF}"' in text
    assert BASE_DIGEST in text


def test_dockerignore_allows_only_dockerfile() -> None:
    """Restrict the build context so no app code or credentials can enter."""
    rules = [
        line.strip()
        for line in DOCKERIGNORE.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert rules == ["**", "!Dockerfile"]


def test_validation_script_syntax_and_static_contract() -> None:
    """Keep syntax valid, runtime restrictions complete and global cleanups absent."""
    syntax = subprocess.run(
        ["bash", "-n", str(VALIDATION_SCRIPT)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert syntax.returncode == 0, syntax.stderr

    text = VALIDATION_SCRIPT.read_text(encoding="utf-8")
    code = "\n".join(
        line for line in text.splitlines() if not line.lstrip().startswith("#")
    )
    for required in (
        "--platform linux/amd64",
        "--network none",
        "--read-only",
        "--cap-drop ALL",
        "--security-opt no-new-privileges",
        "--tmpfs /tmp:rw,noexec,nodev,nosuid,size=32m,uid=101,gid=101,mode=0700",
        "--memory 128m",
        "--cpus 0.5",
        "--signal SIGQUIT",
        MISSING_CONF,
        "trap cleanup EXIT",
        "trap 'exit 130' INT",
        "trap 'exit 143' TERM",
        '"$image_id"',
    ):
        assert required in code

    for forbidden in (
        "--user",
        "--publish",
        "--mount",
        "--volume",
        "docker system prune",
        "docker image prune",
        "docker container prune",
        "docker push",
        "docker login",
        "docker scout",
    ):
        assert forbidden not in code
    logical_code = re.sub(r"\\\n\s*", " ", code)
    docker_calls = re.findall(
        r"\bdocker\s+(?:run|exec)\b(.*?)(?:\"\$image_id\"|\"\$healthy_container\"|\"\$failing_container\")",
        logical_code,
    )
    assert len(docker_calls) >= 2
    for options in docker_calls:
        assert not re.search(r"\s-(?:u|p|P|v)\b", options)

    assert "demo" not in text.lower()


def test_validation_script_rejects_unknown_arguments() -> None:
    """Fail fast with usage exit code 2 for unsupported options."""
    result = subprocess.run(
        ["bash", str(VALIDATION_SCRIPT), "--invalid"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 2
    assert "Usage:" in result.stderr


def _init_temp_git_repo(tmp_path: Path) -> tuple[Path, str]:
    """Create an isolated clean Git repository containing only the workload image inputs."""
    repo = tmp_path / "repo"
    target_dir = repo / "deployment/kubernetes/workloads/nginx-rollout/image"
    target_dir.mkdir(parents=True)
    shutil.copy2(DOCKERFILE, target_dir / "Dockerfile")
    shutil.copy2(DOCKERIGNORE, target_dir / ".dockerignore")

    git_env = os.environ.copy()
    git_env["GIT_AUTHOR_NAME"] = "Test User"
    git_env["GIT_AUTHOR_EMAIL"] = "test@example.invalid"
    git_env["GIT_COMMITTER_NAME"] = "Test User"
    git_env["GIT_COMMITTER_EMAIL"] = "test@example.invalid"

    for args in (
        ["git", "init", "-q"],
        ["git", "add", "deployment/kubernetes/workloads/nginx-rollout/image"],
        ["git", "commit", "-q", "-m", "Add workload image inputs"],
    ):
        subprocess.run(args, cwd=repo, env=git_env, check=True)

    head_sha = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=repo, text=True
    ).strip()
    return repo, head_sha


def _install_fake_docker(tmp_path: Path, scenario: str) -> tuple[Path, Path, Path]:
    """Install a fake docker CLI recording calls and reproducing build VCS_REF."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log_file = tmp_path / "docker-calls.log"
    vcs_ref_file = tmp_path / "vcs-ref"
    docker_shim = bin_dir / "docker"
    docker_shim.write_text(
        """#!/usr/bin/env bash
set -euo pipefail
printf '%s\\n' "$*" >> "$FAKE_DOCKER_LOG"
scenario="$FAKE_DOCKER_SCENARIO"
cmd="${1:-}"
shift || true

case "$cmd" in
    build)
        dest=""
        expect_build_arg=0
        for arg in "$@"; do
            if [[ $expect_build_arg -eq 1 ]]; then
                if [[ "$arg" == VCS_REF=* ]]; then
                    printf '%s' "${arg#VCS_REF=}" > "$FAKE_DOCKER_VCS_REF_FILE"
                fi
                expect_build_arg=0
                continue
            fi
            case "$arg" in
                --build-arg) expect_build_arg=1 ;;
                --build-arg=VCS_REF=*)
                    printf '%s' "${arg#--build-arg=VCS_REF=}" > "$FAKE_DOCKER_VCS_REF_FILE"
                    ;;
                type=local,dest=*) dest="${arg#type=local,dest=}" ;;
            esac
        done
        if [[ -n "$dest" ]]; then
            mkdir -p "$dest"
            touch "$dest/Dockerfile"
            if [[ "$scenario" == "ignore_leak" ]]; then
                touch "$dest/.env"
            fi
        fi
        exit 0
        ;;
    image)
        sub="${1:-}"
        shift || true
        if [[ "$sub" == "inspect" ]]; then
            fmt="$2"
            if [[ "$fmt" == "{{.Id}}" ]]; then
                echo "sha256:1111111111111111111111111111111111111111111111111111111111111111"
            else
                if [[ ! -s "$FAKE_DOCKER_VCS_REF_FILE" ]]; then
                    echo "Fake docker did not capture VCS_REF during build" >&2
                    exit 1
                fi
                rev="$(cat "$FAKE_DOCKER_VCS_REF_FILE")"
                if [[ "$scenario" == "bad_revision_label" ]]; then
                    rev="${rev}-mismatch"
                fi
                user="101:101"
                if [[ "$scenario" == "bad_user_meta" ]]; then user="0:0"; fi
                echo "linux/amd64|${user}|/docker-entrypoint.sh;|nginx;-g;daemon off;;|8080/tcp;|https://github.com/eodgeorge/k8s-ai-agent|${rev}|sha256:68069c02fe0c6c463c156022a2f082488504adef547c2423e94e01e1d92646fd"
            fi
        fi
        exit 0
        ;;
    run)
        is_detached=0
        for arg in "$@"; do
            if [[ "$arg" == "-d" ]]; then is_detached=1; fi
        done
        if [[ $is_detached -eq 1 ]]; then
            exit 0
        fi
        case "$scenario" in
            fail_exit_2) exit 2 ;;
            fail_perm|fail_ro_error|fail_info_ok|happy) exit 1 ;;
            *) exit 1 ;;
        esac
        ;;
    inspect)
        fmt="$2"
        target="$3"
        case "$fmt" in
            "{{.State.Running}}") echo "true" ;;
            "{{.State.ExitCode}}|{{.State.OOMKilled}}")
                if [[ "$target" == *healthy* ]]; then
                    if [[ "$scenario" == "healthy_bad_exit" ]]; then
                        echo "137|false"
                    else
                        echo "0|false"
                    fi
                else
                    if [[ "$scenario" == "fail_exit_2" ]]; then
                        echo "2|false"
                    else
                        echo "1|false"
                    fi
                fi
                ;;
        esac
        exit 0
        ;;
    exec)
        payload="$*"
        if [[ "$payload" == *"id -u"* ]]; then
            if [[ "$scenario" == "healthy_bad_uid" ]]; then
                echo "0:0"
            else
                echo "101:101"
            fi
        elif [[ "$payload" == *"/proc/1/status"* ]]; then
            printf 'Uid:\\t101\\t101\\t101\\t101\\n'
            printf 'Gid:\\t101\\t101\\t101\\t101\\n'
            printf 'CapEff:\\t0000000000000000\\n'
            printf 'NoNewPrivs:\\t1\\n'
        elif [[ "$payload" == *"nginx -t"* ]]; then
            echo "nginx: the configuration file /etc/nginx/nginx.conf syntax is ok"
            echo "nginx: configuration file /etc/nginx/nginx.conf test is successful"
        elif [[ "$payload" == *"Welcome to nginx!"* ]]; then
            if [[ "$scenario" == "healthy_bad_http" ]]; then
                exit 1
            fi
        fi
        exit 0
        ;;
    stop|rm)
        exit 0
        ;;
    logs)
        target="$1"
        if [[ "$target" == *healthy* ]]; then
            echo "10-listen-on-ipv6-by-default.sh: info: can not modify /etc/nginx/conf.d/default.conf (read-only file system?)"
            exit 0
        fi
        case "$scenario" in
            fail_info_ok|happy)
                echo "10-listen-on-ipv6-by-default.sh: info: can not modify /etc/nginx/conf.d/default.conf (read-only file system?)"
                echo '2026/12/25 01:43:29 [emerg] 1#1: open() "/etc/nginx/ai-proj-nginx-rollout-missing.conf" failed (2: No such file or directory)'
                echo 'nginx: [emerg] open() "/etc/nginx/ai-proj-nginx-rollout-missing.conf" failed (2: No such file or directory)'
                ;;
            fail_perm)
                echo 'nginx: [emerg] open() "/etc/nginx/ai-proj-nginx-rollout-missing.conf" failed (13: Permission denied)'
                ;;
            fail_ro_error)
                echo 'nginx: [emerg] open() "/etc/nginx/ai-proj-nginx-rollout-missing.conf" failed (2: No such file or directory)'
                echo 'nginx: [emerg] mkdir() "/tmp/client_temp" failed (30: Read-only file system)'
                ;;
            fail_exit_2)
                echo 'nginx: [emerg] open() "/etc/nginx/ai-proj-nginx-rollout-missing.conf" failed (2: No such file or directory)'
                ;;
        esac
        exit 0
        ;;
    *)
        echo "Unexpected docker command: $cmd" >&2
        exit 99
        ;;
esac
""",
        encoding="utf-8",
    )
    docker_shim.chmod(docker_shim.stat().st_mode | stat.S_IXUSR)
    return bin_dir, log_file, vcs_ref_file


def _run_with_fake_docker(
    tmp_path: Path,
    scenario: str,
    *,
    cwd: Path,
    mode_args: tuple[str, ...] = ("--worktree",),
) -> tuple[subprocess.CompletedProcess[str], str, str]:
    bin_dir, log_file, vcs_ref_file = _install_fake_docker(tmp_path, scenario)
    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}:{env['PATH']}"
    env["FAKE_DOCKER_LOG"] = str(log_file)
    env["FAKE_DOCKER_SCENARIO"] = scenario
    env["FAKE_DOCKER_VCS_REF_FILE"] = str(vcs_ref_file)
    result = subprocess.run(
        ["bash", str(VALIDATION_SCRIPT), *mode_args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    calls = log_file.read_text(encoding="utf-8") if log_file.exists() else ""
    recorded_vcs_ref = (
        vcs_ref_file.read_text(encoding="utf-8") if vcs_ref_file.exists() else ""
    )
    return result, calls, recorded_vcs_ref


def test_validation_script_happy_path_and_cleanup(tmp_path: Path) -> None:
    """Both scenarios reuse the built image ID and clean up only disposable targets."""
    repo, head_sha = _init_temp_git_repo(tmp_path)
    result, calls, recorded_vcs_ref = _run_with_fake_docker(tmp_path, "happy", cwd=repo)
    assert result.returncode == 0, result.stderr
    assert recorded_vcs_ref == head_sha
    assert "Healthy scenario passed" in result.stdout
    assert "Controlled failure scenario passed" in result.stdout

    run_lines = [line for line in calls.splitlines() if line.startswith("run ")]
    assert len(run_lines) == 2
    image_id = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
    for line in run_lines:
        assert image_id in line
        assert "--user" not in line
        assert "--network none" in line
        assert "--read-only" in line
        assert "--cap-drop ALL" in line
        assert "--security-opt no-new-privileges" in line
        assert "--memory 128m" in line
        assert "--cpus 0.5" in line
        assert (
            "--tmpfs /tmp:rw,noexec,nodev,nosuid,size=32m,uid=101,gid=101,mode=0700"
            in line
        )

    assert MISSING_CONF in run_lines[1]
    assert "rm -f ai-proj-k8s-nginx-healthy-" in calls
    assert "rm -f ai-proj-k8s-nginx-failing-" in calls
    assert "image rm ai-proj-k8s-nginx:ci-" in calls


@pytest.mark.parametrize(
    ("mode_args", "mutation", "expect_worktree_suffix"),
    [
        ((), "clean", False),
        (("--worktree",), "clean", False),
        (("--worktree",), "modified", True),
        (("--worktree",), "untracked", True),
        ((), "modified", False),
    ],
)
def test_validation_script_vcs_ref_contract(
    tmp_path: Path,
    mode_args: tuple[str, ...],
    mutation: str,
    expect_worktree_suffix: bool,
) -> None:
    """Pass exact HEAD for clean or archived inputs and -worktree for dirty worktrees."""
    repo, head_sha = _init_temp_git_repo(tmp_path)
    image_dir = repo / "deployment/kubernetes/workloads/nginx-rollout/image"
    if mutation == "modified":
        dockerfile = image_dir / "Dockerfile"
        dockerfile.write_text(
            dockerfile.read_text(encoding="utf-8") + "\n# local edit\n",
            encoding="utf-8",
        )
    elif mutation == "untracked":
        (image_dir / "local-note.txt").write_text("untracked\n", encoding="utf-8")

    expected_vcs_ref = f"{head_sha}-worktree" if expect_worktree_suffix else head_sha
    result, calls, recorded_vcs_ref = _run_with_fake_docker(
        tmp_path, "happy", cwd=repo, mode_args=mode_args
    )
    assert result.returncode == 0, result.stderr
    assert recorded_vcs_ref == expected_vcs_ref
    assert f"--build-arg VCS_REF={expected_vcs_ref}" in calls


@pytest.mark.parametrize(
    ("scenario", "expected_message"),
    [
        ("ignore_leak", ".env"),
        ("bad_user_meta", "Unexpected image USER: 0:0"),
        ("bad_revision_label", "Unexpected OCI revision label"),
        ("healthy_bad_uid", "Unexpected effective UID:GID"),
        ("healthy_bad_exit", "Unexpected healthy container shutdown state: 137|false"),
        ("fail_exit_2", "Unexpected controlled failure result"),
        ("fail_perm", "Missing expected NGINX configuration error"),
        ("fail_ro_error", "Unexpected NGINX critical/emerg error"),
    ],
)
def test_validation_script_rejects_failures(
    tmp_path: Path, scenario: str, expected_message: str
) -> None:
    """Reject build-context leaks, bad metadata, wrong errors and unexpected exits."""
    repo, _ = _init_temp_git_repo(tmp_path)
    result, calls, _ = _run_with_fake_docker(tmp_path, scenario, cwd=repo)
    assert result.returncode != 0
    assert expected_message in result.stdout + result.stderr
    assert "image rm ai-proj-k8s-nginx:ci-" in calls or scenario == "ignore_leak"


def test_ci_workflow_adds_independent_nginx_job() -> None:
    """Keep existing CI jobs, minimal permissions and pinned actions without cloud auth."""
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    assert workflow["permissions"] == {"contents": "read"}
    jobs = workflow["jobs"]
    assert {"validate", "container", "nginx-workload"} <= set(jobs)

    job = jobs["nginx-workload"]
    assert "needs" not in job
    assert "permissions" not in job
    checkout_step = job["steps"][0]
    assert re.fullmatch(r"actions/checkout@[0-9a-f]{40}", checkout_step["uses"])
    assert checkout_step["with"] == {"persist-credentials": False}
    assert job["steps"][1]["run"] == "bash scripts/ci_nginx_workload.sh"

    job_text = yaml.safe_dump(job).lower()
    for forbidden in (
        "id-token",
        "google-github-actions",
        "scout",
        "push",
        "gcloud",
        "deploy",
    ):
        assert forbidden not in job_text


def test_documentation_records_security_findings_and_caveats() -> None:
    """Preserve historical Scout counts, CVEs, Alpine secdb note and risk distinction."""
    text = DOC.read_text(encoding="utf-8")
    for required in (
        BASE_IMAGE,
        "ai-proj-k8s-nginx:1.30.9-alpine-slim-r1",
        "| Original NGINX Alpine | 36 | 109 |",
        "| NGINX Unprivileged Alpine | 1 | 13 |",
        "| NGINX Unprivileged Alpine Slim | 1 | 3 |",
        "| Patched NGINX Unprivileged Alpine Slim | 0 | 3 |",
        "CVE-2026-140044",
        "CVE-2026-124747",
        "CVE-2026-107891",
        "busybox 1.37.0-r35",
        "busybox 1.37.0-r32",
        "musl 1.2.6-r3",
        "https://secdb.alpinelinux.org/v3.24/main.json",
        "Vendor backports",
        "Scanner findings",
        "Formal risk acceptance",
        "Licensing and attestation",
        "different resulting image digest",
        "do not claim zero vulnerabilities",
        MISSING_CONF,
    ):
        assert required in text

    assert "demo" not in text.lower()
    assert MISSING_ERROR.startswith("nginx: [emerg]")
