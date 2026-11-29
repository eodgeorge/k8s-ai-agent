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

"""Read-only, path-confined access to local Kubernetes diagnostic evidence files.

This module enforces strict input validation and filesystem confinement so that
diagnostic reads can only target regular text/log files inside the repository's
``evidence/`` directory. Symlinks, directory traversal, absolute paths, and
binary payloads are explicitly rejected.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Final

logger = logging.getLogger(__name__)

PROJECT_ROOT: Final[Path] = Path(__file__).resolve().parents[2]
DEFAULT_EVIDENCE_DIR: Final[Path] = PROJECT_ROOT / "evidence"

MAX_READ_BYTES: Final[int] = 262_144  # 256 KiB cap to protect context and memory.
MAX_READ_LINES: Final[int] = 2_000


class EvidenceError(Exception):
    """Base exception for all evidence discovery, validation, and read errors."""


class InvalidEvidencePathError(EvidenceError):
    """Raised when a requested evidence path fails security or format validation."""


class EvidenceNotFoundError(EvidenceError):
    """Raised when the evidence directory or requested evidence file does not exist."""


class EvidenceReadError(EvidenceError):
    """Raised when an evidence file cannot be read or contains binary data."""


@dataclass(frozen=True)
class EvidenceFileInfo:
    """Metadata describing a single regular file in the evidence directory.

    Attributes:
        filename: Relative POSIX path inside the evidence directory.
        size_bytes: File size on disk in bytes.
        modified_at: Last modification timestamp in ISO-8601 UTC format.
    """

    filename: str
    size_bytes: int
    modified_at: str

    def to_dict(self) -> dict[str, str | int]:
        """Serialize file metadata to a JSON-compatible dictionary."""
        return {
            "filename": self.filename,
            "size_bytes": self.size_bytes,
            "modified_at": self.modified_at,
        }


@dataclass(frozen=True)
class EvidenceFileContent:
    """Validated text content and read metadata for an evidence file.

    Attributes:
        filename: Normalized relative POSIX path inside the evidence directory.
        size_bytes: Total file size on disk in bytes.
        line_count: Number of lines returned in ``content``.
        truncated: Whether content was truncated due to byte or line limits.
        truncation_reason: Human-readable explanation when ``truncated`` is True.
        content: Decoded UTF-8 text content of the evidence file.
    """

    filename: str
    size_bytes: int
    line_count: int
    truncated: bool
    truncation_reason: str | None
    content: str

    def to_dict(self) -> dict[str, str | int | bool | None]:
        """Serialize file content and metadata to a JSON-compatible dictionary."""
        return {
            "filename": self.filename,
            "size_bytes": self.size_bytes,
            "line_count": self.line_count,
            "truncated": self.truncated,
            "truncation_reason": self.truncation_reason,
            "content": self.content,
        }


def resolve_evidence_root(evidence_dir: Path | None = None) -> Path:
    """Resolve and validate the root evidence directory.

    Args:
        evidence_dir: Optional override directory (primarily for testing).
            Defaults to the repository's ``evidence/`` directory.

    Returns:
        The resolved absolute ``Path`` to the evidence directory.

    Raises:
        EvidenceNotFoundError: If the evidence directory does not exist.
        InvalidEvidencePathError: If the path is a symlink or not a directory.
        EvidenceReadError: If filesystem metadata cannot be inspected.
    """
    target_dir = DEFAULT_EVIDENCE_DIR if evidence_dir is None else Path(evidence_dir)
    try:
        if target_dir.is_symlink():
            raise InvalidEvidencePathError(
                "Evidence directory must not be a symbolic link."
            )
        if not target_dir.exists():
            raise EvidenceNotFoundError(
                f"Evidence directory does not exist: {target_dir.name}."
            )
        if not target_dir.is_dir():
            raise InvalidEvidencePathError(
                "Configured evidence path is not a directory."
            )
        return target_dir.resolve(strict=True)
    except EvidenceError:
        raise
    except OSError as exc:
        raise EvidenceReadError(f"Unable to access evidence directory: {exc}") from exc


def _normalize_relative_segments(
    raw_filename: str, resolved_root: Path
) -> PurePosixPath:
    """Validate raw user-supplied filename input and return clean POSIX segments.

    Args:
        raw_filename: Unvalidated path string supplied by a caller or tool call.
        resolved_root: Resolved path to the evidence root directory.

    Returns:
        A normalized relative ``PurePosixPath`` inside the evidence directory.

    Raises:
        InvalidEvidencePathError: If the path is empty, absolute, contains
            traversal segments, backslashes, drive letters, URLs, or control chars.
    """
    if not isinstance(raw_filename, str):
        raise InvalidEvidencePathError("Filename must be a string.")

    cleaned = raw_filename.strip()
    if not cleaned:
        raise InvalidEvidencePathError("Filename must not be empty.")
    if "\x00" in cleaned or any(ord(ch) < 32 for ch in cleaned):
        raise InvalidEvidencePathError(
            "Filename contains invalid control or NUL characters."
        )
    if "://" in cleaned:
        raise InvalidEvidencePathError(
            "URIs are not permitted; provide a local filename."
        )
    if "\\" in cleaned:
        raise InvalidEvidencePathError(
            "Backslashes are not permitted; use relative POSIX paths."
        )
    if cleaned.startswith("/") or (len(cleaned) >= 2 and cleaned[1] == ":"):
        raise InvalidEvidencePathError(
            "Absolute paths and drive letters are not permitted; provide a "
            "path relative to the evidence directory."
        )

    raw_parts = [part for part in cleaned.split("/") if part != ""]
    if not raw_parts:
        raise InvalidEvidencePathError(
            "Filename must reference a file inside evidence/."
        )

    if any(part in (".", "..") for part in raw_parts):
        raise InvalidEvidencePathError(
            "Path traversal segments ('.' or '..') are not permitted."
        )

    # Allow callers/models to pass either 'crashloop-vs.log' or 'evidence/crashloop-vs.log'
    # unless an actual nested 'evidence/evidence' subdirectory exists.
    if (
        len(raw_parts) > 1
        and raw_parts[0] == "evidence"
        and not (resolved_root / "evidence").exists()
    ):
        raw_parts = raw_parts[1:]

    return PurePosixPath(*raw_parts)


def validate_evidence_path(
    filename: str,
    evidence_dir: Path | None = None,
) -> tuple[Path, PurePosixPath]:
    """Validate that ``filename`` refers to a non-symlink regular file in ``evidence/``.

    Args:
        filename: Relative path inside the evidence directory (a leading
            ``evidence/`` prefix is accepted if unambiguous).
        evidence_dir: Optional override directory (primarily for testing).

    Returns:
        Tuple of ``(resolved_file_path, normalized_relative_path)``.

    Raises:
        InvalidEvidencePathError: If the path escapes ``evidence/``, uses
            symlinks, or points to a directory or non-regular file.
        EvidenceNotFoundError: If the evidence directory or file does not exist.
        EvidenceReadError: If filesystem metadata cannot be inspected.
    """
    resolved_root = resolve_evidence_root(evidence_dir)
    relative_path = _normalize_relative_segments(filename, resolved_root)

    # Walk each path component before resolving to reject symlinks explicitly.
    current = resolved_root
    for segment in relative_path.parts:
        current = current / segment
        try:
            if current.is_symlink():
                raise InvalidEvidencePathError(
                    f"Symbolic links are not permitted in evidence paths: '{relative_path}'."
                )
        except OSError as exc:
            raise EvidenceReadError(
                f"Failed to inspect evidence path '{relative_path}': {exc}"
            ) from exc

    try:
        if not current.exists():
            raise EvidenceNotFoundError(
                f"Evidence file '{relative_path}' was not found in the evidence directory."
            )
        if current.is_dir():
            raise InvalidEvidencePathError(
                f"'{relative_path}' is a directory; specify a regular file instead."
            )
        if not current.is_file():
            raise InvalidEvidencePathError(f"'{relative_path}' is not a regular file.")
        resolved_file = current.resolve(strict=True)
        resolved_file.relative_to(resolved_root)
    except EvidenceError:
        raise
    except ValueError as exc:
        raise InvalidEvidencePathError(
            f"Resolved path '{relative_path}' escapes the evidence directory."
        ) from exc
    except OSError as exc:
        raise EvidenceReadError(
            f"Unable to inspect evidence file '{relative_path}': {exc}"
        ) from exc

    return resolved_file, relative_path


def list_evidence_entries(
    evidence_dir: Path | None = None,
) -> list[EvidenceFileInfo]:
    """List regular, non-symlink diagnostic files inside the evidence directory.

    Args:
        evidence_dir: Optional override directory (primarily for testing).

    Returns:
        Sorted list of :class:`EvidenceFileInfo` objects for all readable
        regular files found under the evidence directory.

    Raises:
        EvidenceNotFoundError: If the evidence directory does not exist.
        InvalidEvidencePathError: If the evidence directory path is invalid.
        EvidenceReadError: If the evidence directory cannot be traversed.
    """
    resolved_root = resolve_evidence_root(evidence_dir)
    entries: list[EvidenceFileInfo] = []

    try:
        for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False):
            current_dir = Path(dirpath)
            # Prune symlinked or hidden directories to stay strictly within safe files.
            dirnames[:] = sorted(
                name
                for name in dirnames
                if not name.startswith(".") and not (current_dir / name).is_symlink()
            )
            for name in sorted(filenames):
                if name.startswith("."):
                    continue
                candidate = current_dir / name
                if candidate.is_symlink() or not candidate.is_file():
                    continue
                rel = candidate.resolve(strict=True).relative_to(resolved_root)
                stat = candidate.stat()
                modified = datetime.fromtimestamp(stat.st_mtime, tz=UTC).isoformat()
                entries.append(
                    EvidenceFileInfo(
                        filename=rel.as_posix(),
                        size_bytes=stat.st_size,
                        modified_at=modified,
                    )
                )
    except EvidenceError:
        raise
    except OSError as exc:
        raise EvidenceReadError(f"Failed to list evidence directory: {exc}") from exc

    entries.sort(key=lambda item: item.filename)
    return entries


def read_evidence_content(
    filename: str,
    evidence_dir: Path | None = None,
    *,
    max_bytes: int = MAX_READ_BYTES,
    max_lines: int = MAX_READ_LINES,
) -> EvidenceFileContent:
    """Safely read a diagnostic text/log file strictly from the evidence directory.

    Args:
        filename: Relative path inside the evidence directory.
        evidence_dir: Optional override directory (primarily for testing).
        max_bytes: Maximum number of bytes to read before truncating.
        max_lines: Maximum number of lines to return before truncating.

    Returns:
        :class:`EvidenceFileContent` containing decoded UTF-8 text and metadata.

    Raises:
        ValueError: If ``max_bytes`` or ``max_lines`` is not positive.
        InvalidEvidencePathError: If ``filename`` fails validation or escapes ``evidence/``.
        EvidenceNotFoundError: If the directory or file does not exist.
        EvidenceReadError: If the file cannot be read or appears to be binary.
    """
    if max_bytes <= 0 or max_lines <= 0:
        raise ValueError("max_bytes and max_lines must be positive integers.")

    resolved_file, relative_path = validate_evidence_path(
        filename, evidence_dir=evidence_dir
    )

    try:
        file_size = resolved_file.stat().st_size
        open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(resolved_file, open_flags)
        with os.fdopen(fd, "rb") as handle:
            raw_bytes = handle.read(max_bytes + 1)
    except PermissionError as exc:
        raise EvidenceReadError(
            f"Permission denied reading evidence file '{relative_path}'."
        ) from exc
    except OSError as exc:
        raise EvidenceReadError(
            f"Failed to read evidence file '{relative_path}': {exc}"
        ) from exc

    if b"\x00" in raw_bytes:
        raise EvidenceReadError(
            f"Evidence file '{relative_path}' appears to be binary and cannot be analyzed as text logs."
        )

    truncated_by_bytes = len(raw_bytes) > max_bytes
    if truncated_by_bytes:
        raw_bytes = raw_bytes[:max_bytes]

    text = raw_bytes.decode("utf-8", errors="replace")
    lines = text.splitlines()
    truncated_by_lines = len(lines) > max_lines
    if truncated_by_lines:
        lines = lines[:max_lines]
        text = "\n".join(lines)
    elif truncated_by_bytes and text:
        # Preserve clean text boundaries when truncated mid-stream.
        text = "\n".join(lines)

    truncated = truncated_by_bytes or truncated_by_lines
    reasons: list[str] = []
    if truncated_by_bytes:
        reasons.append(f"exceeded {max_bytes} bytes limit")
    if truncated_by_lines:
        reasons.append(f"exceeded {max_lines} lines limit")
    truncation_reason = "; ".join(reasons) if reasons else None

    if truncated:
        logger.info(
            "Truncated evidence file '%s' (%s).", relative_path, truncation_reason
        )

    return EvidenceFileContent(
        filename=relative_path.as_posix(),
        size_bytes=file_size,
        line_count=len(lines),
        truncated=truncated,
        truncation_reason=truncation_reason,
        content=text,
    )
