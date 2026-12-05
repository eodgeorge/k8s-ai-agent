"""Deterministic Gemini transport for all integration tests."""

from collections.abc import AsyncIterator
from typing import Any

import pytest
from google.adk.models import Gemini, LlmRequest, LlmResponse
from google.genai import types


def text_response(text: str) -> types.Part:
    """Return a model text part."""
    return types.Part.from_text(text=text)


@pytest.fixture(autouse=True)
def model_script(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """Replace Gemini generation and record the actual ADK model requests."""
    script: dict[str, Any] = {
        "responses": [text_response("Mock diagnostic report.")],
        "calls": [],
    }

    async def generate(
        self: Gemini,
        llm_request: LlmRequest,
        stream: bool = False,
    ) -> AsyncIterator[LlmResponse]:
        script["calls"].append(llm_request.model_copy(deep=True))
        assert script["responses"], "Unexpected model call"
        result = script["responses"].pop(0)
        if isinstance(result, tuple):
            for event in result:
                if isinstance(event, Exception):
                    raise event
                yield event
            return
        if isinstance(result, Exception):
            raise result
        if isinstance(result, LlmResponse):
            yield result
            return
        parts = result if isinstance(result, list) else [result]
        yield LlmResponse(
            content=types.Content(role="model", parts=parts),
            finish_reason=types.FinishReason.STOP,
        )

    monkeypatch.setattr(Gemini, "generate_content_async", generate)
    return script
