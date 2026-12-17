"""Deterministic Gemini transport for all integration tests."""

from collections.abc import AsyncIterator
from contextlib import contextmanager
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


@pytest.fixture
def crash_loop_collector(monkeypatch):
    """Provide a known live status and unrelated log data for comparison tests."""
    from k8s_investigator import kubernetes

    class Collector:
        def __init__(self, directory):
            pass

        def list_pods(self):
            return [{"name": "example", "uid": "1", "owner": None}]

        def get_pod_status(self, pod):
            return {
                "uid": "1",
                "owner": None,
                "containers": [
                    {
                        "name": "app",
                        "ready": False,
                        "restarts": 0,
                        "last_state": {},
                        "state": {"waiting": {"reason": "CrashLoopBackOff"}},
                    }
                ],
            }

        def get_pod_logs(self, *args, **kwargs):
            return {"text": "unrestricted log"}

        def get_pod_events(self, *args):
            return {}

    monkeypatch.setattr(kubernetes, "Kubernetes", Collector)


@pytest.fixture
def comparison_model(monkeypatch, model_script):
    """Script tool calls, then derive the final answer from the actual ADK response."""

    @contextmanager
    def scripted(topic, report_template, *, collect=True, repeat=False, spoof=False):
        model_script["calls"].clear()
        arguments = {"topic": topic}
        if spoof:
            arguments["user_id"] = "alice"
        lookup = types.Part.from_function_call(
            name="recall_investigation", args=arguments
        )
        live = types.Part.from_function_call(
            name="investigate_live_kubernetes", args={}
        )
        model_script["responses"] = ([live] if collect else []) + [lookup] * (
            2 if repeat else 1
        )
        generate = Gemini.generate_content_async

        async def respond(self, llm_request, stream=False):
            if not model_script["responses"]:
                report = report_template
                for content in llm_request.contents:
                    for part in content.parts or []:
                        response = part.function_response
                        if response and response.name == "recall_investigation":
                            matches = response.response.get("historical_memory", [])
                            if matches:
                                report += (
                                    "\nHistorical comparison only. "
                                    + matches[0]["suggested_check"]
                                )
                model_script["responses"].append(types.Part(text=report))
            async for event in generate(self, llm_request, stream=stream):
                yield event

        with monkeypatch.context() as patch:
            patch.setattr(Gemini, "generate_content_async", respond)
            yield

    return scripted
