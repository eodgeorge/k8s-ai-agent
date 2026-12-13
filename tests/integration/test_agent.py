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

"""Integration test verifying ADK streaming execution for Kubernetes log analysis."""

from __future__ import annotations

import pytest
from google.adk.agents.run_config import RunConfig, StreamingMode
from google.adk.runners import Runner
from google.adk.sessions import InMemorySessionService
from google.genai import types

from k8s_investigator.agent import root_agent


@pytest.mark.asyncio
async def test_agent_stream(model_script) -> None:
    """Verify the agent streams a diagnostic response for raw Kubernetes logs."""
    session_service = InMemorySessionService()

    session = await session_service.create_session(user_id="test_user", app_name="test")
    runner = Runner(agent=root_agent, session_service=session_service, app_name="test")

    message = types.Content(
        role="user",
        parts=[
            types.Part.from_text(
                text=(
                    "Investigate these raw Kubernetes logs:\n"
                    "Warning  FailedScheduling  pod/api-7c9d  default-scheduler  "
                    "0/3 nodes are available: 3 Insufficient memory."
                )
            )
        ],
    )

    async with runner:
        events = [
            event
            async for event in runner.run_async(
                new_message=message,
                user_id="test_user",
                session_id=session.id,
                run_config=RunConfig(streaming_mode=StreamingMode.SSE),
            )
        ]
    assert len(events) > 0, "Expected at least one message"

    has_text_content = False
    for event in events:
        if (
            event.content
            and event.content.parts
            and any(part.text for part in event.content.parts)
        ):
            has_text_content = True
            break
    assert has_text_content, "Expected at least one message with text content"
    assert len(model_script["calls"]) == 1


@pytest.mark.parametrize(
    ("evidence", "expected_rules"),
    [
        (
            "Pod qa/cache-refresh. Restart count: 4. Owner information omitted.",
            (
                "report ownership as unverified",
                "reliable evidence establishes it has no controller",
                "verified ownership and workload requirements support it",
            ),
        ),
        (
            "Pod lab/image-worker. Last termination: OOMKilled. Memory limit: 512Mi. Back-off observed.",
            (
                "OOMKilled as the recorded termination reason",
                "does not show observed usage",
                "Do not infer termination timing relative to startup",
                "or attribute earlier restarts to the same cause",
                "explicitly name the missing evidence",
                "memory utilisation metrics",
            ),
        ),
    ],
)
@pytest.mark.asyncio
async def test_grounding_rules_reach_model_with_pasted_evidence(
    model_script, evidence, expected_rules
):
    """Check actual ADK model input without using scripted output as proof of behaviour."""
    service = InMemorySessionService()
    session = await service.create_session(user_id="operator", app_name="test")
    runner = Runner(agent=root_agent, session_service=service, app_name="test")
    async with runner:
        async for _ in runner.run_async(
            new_message=types.Content(role="user", parts=[types.Part(text=evidence)]),
            user_id="operator",
            session_id=session.id,
        ):
            pass

    (request,) = model_script["calls"]
    instruction = " ".join(str(request.config.system_instruction).split())
    assert all(rule in instruction for rule in expected_rules)
    assert "## Missing evidence and uncertainty" in instruction
    assert any(
        part.text == evidence for turn in request.contents for part in turn.parts or []
    )
