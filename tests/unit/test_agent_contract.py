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

"""Unit tests verifying the ADK agent configuration and read-only tool contract."""

from __future__ import annotations

import pytest
from google.adk.tools.mcp_tool.mcp_session_manager import StdioConnectionParams
from google.adk.tools.mcp_tool.mcp_toolset import McpToolset
from google.genai import types

from k8s_investigator.agent import MODEL, app, create_root_agent, root_agent
from k8s_investigator.kubernetes import investigate_live_kubernetes
from k8s_investigator.tools import list_evidence_files


def test_agent_and_app_metadata() -> None:
    """Verify app and root agent names match the agents-cli manifest contract."""
    assert app.name == "k8s_investigator"
    assert app.root_agent is root_agent
    assert root_agent.name == "k8s_ai_agent"
    assert MODEL == "gemini-3.8-flash"


def test_agent_tools_are_strictly_read_only() -> None:
    """Ensure only read-only tools are registered."""
    listing, reader, live = root_agent.tools
    assert listing is list_evidence_files
    assert isinstance(reader, McpToolset)
    assert reader.tool_filter == ["read_evidence_file"]
    assert isinstance(reader.connection_params, StdioConnectionParams)
    assert reader.connection_params.server_params.env == {}
    assert live is investigate_live_kubernetes
    assert root_agent.model.retry_options.attempts == 1


def test_agent_instruction_requires_all_six_report_sections() -> None:
    """Ensure the agent instruction specifies all required diagnostic headings."""
    instruction = str(root_agent.instruction)
    required_headings = (
        "Incident summary",
        "Probable root cause",
        "Supporting evidence",
        "Affected resources",
        "Recommended remediation",
        "Missing evidence and uncertainty",
    )
    for heading in required_headings:
        assert heading in instruction


def test_create_root_agent_validates_model_name() -> None:
    """Reject empty or whitespace-only model names."""
    with pytest.raises(ValueError):
        create_root_agent("")
    with pytest.raises(ValueError):
        create_root_agent("   ")


def test_model_generation_config() -> None:
    """Keep Gemini on LOW thinking with a 4096-token allowance and one attempt."""
    config = root_agent.generate_content_config
    assert config is not None
    assert config.max_output_tokens == 4096
    assert config.thinking_config is not None
    assert config.thinking_config.thinking_level == types.ThinkingLevel.LOW
    assert config.thinking_config.thinking_budget is None
    assert config.temperature is None
    assert root_agent.model.retry_options.attempts == 1
