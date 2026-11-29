# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Unit tests for read-only evidence path validation, reading, and tool wrappers."""

from __future__ import annotations

from pathlib import Path

import pytest

from k8s_investigator import evidence, tools


def test_list_and_read_real_evidence_file() -> None:
    """Verify listing and reading the repository's sample evidence log."""
    entries = evidence.list_evidence_entries()
    filenames = [entry.filename for entry in entries]
    assert "crashloop-vs.log" in filenames

    content = evidence.read_evidence_content("crashloop-vs.log")
    assert content.filename == "crashloop-vs.log"
    assert content.truncated is False
    assert "CrashLoopBackOff" in content.content

    prefixed = evidence.read_evidence_content("evidence/crashloop-vs.log")
    assert prefixed.filename == "crashloop-vs.log"
    assert prefixed.content == content.content


def test_list_evidence_entries_ignores_hidden_and_symlinks(tmp_path: Path) -> None:
    """Ensure hidden files and symbolic links are excluded from discovery."""
    ev_dir = tmp_path / "evidence"
    nested = ev_dir / "pod-logs"
    nested.mkdir(parents=True)
    (ev_dir / "a.log").write_text("line 1\n", encoding="utf-8")
    (nested / "b.log").write_text("line 2\n", encoding="utf-8")
    (ev_dir / ".secret.log").write_text("hidden\n", encoding="utf-8")

    outside = tmp_path / "outside.txt"
    outside.write_text("sensitive", encoding="utf-8")
    (ev_dir / "escape.log").symlink_to(outside)

    entries = evidence.list_evidence_entries(evidence_dir=ev_dir)
    assert [entry.filename for entry in entries] == ["a.log", "pod-logs/b.log"]


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "   ",
        "../outside.txt",
        "evidence/../outside.txt",
        "./crashloop.log",
        "/etc/passwd",
        "C:\\Windows\\System32\\drivers\\etc\\hosts",
        "subdir\\file.log",
        "file://etc/passwd",
        "bad\x00name.log",
        "line\nbreak.log",
    ],
)
def test_validate_evidence_path_rejects_unsafe_inputs(
    tmp_path: Path, bad_path: str
) -> None:
    """Reject empty, absolute, traversal, Windows, URI, and control-char paths."""
    ev_dir = tmp_path / "evidence"
    ev_dir.mkdir()
    (tmp_path / "outside.txt").write_text("secret", encoding="utf-8")

    with pytest.raises(evidence.InvalidEvidencePathError):
        evidence.validate_evidence_path(bad_path, evidence_dir=ev_dir)


def test_validate_evidence_path_rejects_symlinks_and_directories(
    tmp_path: Path,
) -> None:
    """Reject symlinks escaping or inside evidence/ and directory targets."""
    ev_dir = tmp_path / "evidence"
    sub_dir = ev_dir / "nested"
    sub_dir.mkdir(parents=True)

    outside = tmp_path / "secret.txt"
    outside.write_text("top secret", encoding="utf-8")
    (ev_dir / "link.log").symlink_to(outside)

    with pytest.raises(evidence.InvalidEvidencePathError):
        evidence.validate_evidence_path("link.log", evidence_dir=ev_dir)

    with pytest.raises(evidence.InvalidEvidencePathError):
        evidence.validate_evidence_path("nested", evidence_dir=ev_dir)


def test_read_evidence_content_missing_and_binary_and_truncation(
    tmp_path: Path,
) -> None:
    """Verify missing files, binary rejection, and line/byte truncation flags."""
    ev_dir = tmp_path / "evidence"
    ev_dir.mkdir()

    with pytest.raises(evidence.EvidenceNotFoundError):
        evidence.read_evidence_content("does-not-exist.log", evidence_dir=ev_dir)

    binary_file = ev_dir / "blob.bin"
    binary_file.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
    with pytest.raises(evidence.EvidenceReadError):
        evidence.read_evidence_content("blob.bin", evidence_dir=ev_dir)

    long_file = ev_dir / "long.log"
    long_file.write_text("\n".join(f"line {i}" for i in range(50)), encoding="utf-8")
    result = evidence.read_evidence_content(
        "long.log", evidence_dir=ev_dir, max_bytes=10_000, max_lines=10
    )
    assert result.truncated is True
    assert result.line_count == 10
    assert result.truncation_reason is not None
    assert "lines limit" in result.truncation_reason


def test_read_evidence_content_invalid_limits(tmp_path: Path) -> None:
    """Reject non-positive max_bytes or max_lines arguments."""
    ev_dir = tmp_path / "evidence"
    ev_dir.mkdir()
    (ev_dir / "a.log").write_text("ok\n", encoding="utf-8")

    with pytest.raises(ValueError):
        evidence.read_evidence_content("a.log", evidence_dir=ev_dir, max_bytes=0)

    with pytest.raises(ValueError):
        evidence.read_evidence_content("a.log", evidence_dir=ev_dir, max_lines=-1)


def test_tool_wrappers_return_structured_dicts() -> None:
    """Verify ADK tool wrappers handle valid reads and catch path errors cleanly."""
    listed = tools.list_evidence_files()
    assert listed["status"] == "success"
    assert listed["file_count"] >= 1

    good_read = tools.read_evidence_file("crashloop-vs.log")
    assert good_read["status"] == "success"
    assert "CrashLoopBackOff" in good_read["content"]

    blocked = tools.read_evidence_file("../infra/kind/cluster.yaml")
    assert blocked["status"] == "error"
    assert blocked["error_type"] == "InvalidEvidencePathError"

    missing = tools.read_evidence_file("missing-file.log")
    assert missing["status"] == "error"
    assert missing["error_type"] == "EvidenceNotFoundError"
