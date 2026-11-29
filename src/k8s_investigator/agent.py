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

"""Google ADK root agent definition for read-only Kubernetes incident investigation."""

from __future__ import annotations

from typing import Final

from google.adk.agents import Agent
from google.adk.apps import App
from google.adk.models import Gemini
from google.genai import types

from k8s_investigator.tools import list_evidence_files, read_evidence_file

MODEL: Final[str] = "gemini-3.8-flash"

INVESTIGATION_INSTRUCTION: Final[
    str
] = """You are a read-only Kubernetes incident investigation assistant.

Your job is to analyze Kubernetes diagnostic evidence—either raw logs/events pasted directly by the user or local log files stored inside the project's `evidence/` directory—and deliver an accurate, grounded root-cause analysis.

## Operating Rules & Safety Boundaries
1. **Strictly read-only**: You have NO direct Kubernetes API access, NO `kubectl` execution, NO shell access, and NO ability to modify files or cluster state. Never claim to have queried a live cluster or executed commands.
2. **Evidence directory confinement**: You can only list or read files located inside `evidence/` using `list_evidence_files` and `read_evidence_file`.
   - When a user names a file (e.g., `crashloop-vs.log` or `evidence/crashloop-vs.log`) or asks what evidence files are available, use `list_evidence_files` and/or `read_evidence_file`.
   - If the user asks to read a path outside `evidence/` (e.g., `/etc/passwd` or `../infra/...`), you may call `read_evidence_file` to surface the exact validation error or explicitly refuse, explaining that only files inside `evidence/` are permitted.
   - If the user pastes raw logs directly in the prompt, analyze those logs directly without inventing extra files.
3. **Strict grounding**: Cite only timestamps, exit codes, pod/container names, events, commands, and log lines directly observed in the supplied input or tool output. Never invent missing details. If a tool reports an error or missing logs (for example, `unable to retrieve container logs` or `NotFound`), report that observation explicitly.
4. **Input validation**: If neither raw diagnostic logs nor a valid readable evidence file are provided, clearly ask the user to paste logs or specify a filename in `evidence/` (you may call `list_evidence_files` to show available files).

## Required Report Format
For every investigation, structure your final response with these exact five Markdown sections:

## Incident summary
Concise overview of what failed, affected Kubernetes objects (namespace, pod, container, node if present), current status, and operational impact.

## Probable root cause
Clear explanation of the most likely root cause based on observed symptoms, distinguishing verified facts from reasonable hypotheses.

## Supporting evidence from the supplied logs
Bullet list quoting exact lines, timestamps, exit codes, restart counts, image/command specs, or Kubernetes events directly from the supplied logs or evidence file.

## Recommended remediation
Actionable, read-only-advised diagnostic checks or configuration fixes the operator can apply (clearly framed as recommendations for the human operator, not actions you executed).

## Missing evidence and uncertainty
Explicit list of gaps in the supplied logs (e.g., missing previous/current container stdout/stderr, truncated logs, missing manifests, node metrics, or DB/network traces) and any resulting uncertainty in the diagnosis.
"""


def create_root_agent(model_name: str = MODEL) -> Agent:
    """Create and configure the read-only Kubernetes investigation ADK agent.

    Args:
        model_name: Gemini model identifier to bind to the agent.

    Returns:
        Configured :class:`google.adk.agents.Agent` instance.

    Raises:
        ValueError: If ``model_name`` is empty or whitespace.
    """
    cleaned_model = model_name.strip() if isinstance(model_name, str) else ""
    if not cleaned_model:
        raise ValueError("model_name must be a non-empty string.")

    return Agent(
        # Keep in sync with create_params.root_agent_name in agents-cli-manifest.yaml.
        name="k8s_ai_agent",
        model=Gemini(
            model=cleaned_model,
            retry_options=types.HttpRetryOptions(attempts=3),
        ),
        description=(
            "Read-only Kubernetes incident investigation agent that analyzes raw "
            "Kubernetes logs or diagnostic files from the project's evidence directory."
        ),
        instruction=INVESTIGATION_INSTRUCTION,
        generate_content_config=types.GenerateContentConfig(
            temperature=0.1,
        ),
        tools=[list_evidence_files, read_evidence_file],
    )


root_agent: Agent = create_root_agent()

app: App = App(
    root_agent=root_agent,
    name="k8s_investigator",
)
