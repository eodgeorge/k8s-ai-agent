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

"""Read-only ADK function tools for inspecting local Kubernetes evidence files."""

from __future__ import annotations

import logging
from typing import Any

from k8s_investigator.evidence import (
    EvidenceError,
    list_evidence_entries,
    read_evidence_content,
)
from k8s_investigator.kubernetes import filter_text

logger = logging.getLogger(__name__)


def list_evidence_files() -> dict[str, Any]:
    """List diagnostic log files available inside the project's evidence directory.

    This tool is strictly read-only and only inspects regular files inside the
    repository's ``evidence/`` folder.

    Returns:
        A JSON-serializable dictionary with ``status`` (``"success"`` or
        ``"error"``), ``file_count``, and ``files`` metadata entries.
    """
    try:
        entries = list_evidence_entries()
    except EvidenceError as exc:
        logger.warning("Failed to list evidence files: %s", exc)
        return {
            "status": "error",
            "error_type": type(exc).__name__,
            "message": str(exc),
        }

    return {
        "status": "success",
        "evidence_directory": "evidence",
        "file_count": len(entries),
        "files": [entry.to_dict() for entry in entries[:50]],
        "truncated": len(entries) > 50,
    }


def read_evidence_file(filename: str) -> dict[str, Any]:
    """Read a diagnostic log file from the project's evidence directory.

    This tool is strictly read-only and refuses any path outside the
    repository's ``evidence/`` directory, including path traversal, absolute
    paths, and symbolic links.

    Args:
        filename: Relative path of the log file inside ``evidence/`` (for
            example ``"crashloop-vs.log"`` or ``"evidence/crashloop-vs.log"``).

    Returns:
        A JSON-serializable dictionary containing ``status`` (``"success"`` or
        ``"error"``), file metadata, truncation flags, and log ``content``.
    """
    try:
        evidence = read_evidence_content(filename, max_bytes=12000, max_lines=250)
    except (EvidenceError, ValueError) as exc:
        logger.warning("Rejected or failed evidence read: %s", type(exc).__name__)
        return {
            "status": "error",
            "error_type": type(exc).__name__,
            "message": str(exc),
        }

    return {
        "status": "success",
        **evidence.to_dict(),
        "content": filter_text(evidence.content),
    }
