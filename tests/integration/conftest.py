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


@pytest.fixture
def mock_memory_bank(monkeypatch):
    """Exercise real ADK fact conversion against a fake scoped platform client."""
    from types import SimpleNamespace
    from unittest.mock import Mock

    import agentplatform

    from k8s_investigator.app_utils import services

    class Bank:
        def __init__(self):
            self.writes = []
            self.reads = []

        async def create(self, *, name, fact, scope, config):
            options = agentplatform.types.MemoryConfig.model_validate(config)
            assert options.wait_for_completion is True
            assert options.http_options.retry_options.attempts == 1
            self.writes.append((name, scope, fact))
            return SimpleNamespace(done=True)

        async def retrieve(self, *, name, scope, similarity_search_params):
            self.reads.append((name, scope, similarity_search_params))

            async def results():
                # Like semantic search, return unrelated facts in the same scope too.
                for resource, owner, fact in self.writes:
                    if resource == name and owner == scope:
                        yield SimpleNamespace(
                            memory=SimpleNamespace(
                                fact=fact, update_time=None, metadata={}
                            )
                        )

            return results()

    bank = Bank()
    client = Mock(
        return_value=SimpleNamespace(
            aio=SimpleNamespace(memory_banks=SimpleNamespace(memories=bank))
        )
    )
    monkeypatch.setattr(agentplatform, "Client", client)
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
    monkeypatch.setenv("K8S_AGENT_MEMORY", "memory-bank")
    monkeypatch.setenv("MEMORY_BANK_PROJECT", "fixture-project")
    monkeypatch.setenv("MEMORY_BANK_LOCATION", "europe-west2")
    monkeypatch.setenv("MEMORY_BANK_ID", "123")
    services.get_memory_service.cache_clear()
    try:
        yield bank, client
    finally:
        services.get_memory_service.cache_clear()


@pytest.fixture
def memory_enabled(monkeypatch, request):
    """Use a fresh process service for each test."""
    from k8s_investigator.app_utils import services

    if getattr(request, "param", None) == "memory-bank":
        request.getfixturevalue("mock_memory_bank")
    else:
        monkeypatch.setenv("K8S_AGENT_MEMORY", "in-memory")
    services.get_memory_service.cache_clear()
    try:
        yield services.get_memory_service()
    finally:
        services.get_memory_service.cache_clear()
