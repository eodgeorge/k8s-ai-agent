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

import contextlib
import functools
import logging
import os
from collections.abc import AsyncIterator
from typing import Any

from a2a.server.tasks import InMemoryTaskStore
from dotenv import load_dotenv
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from google.adk.agents.run_config import RunConfig, StreamingMode
from google.adk.cli.fast_api import get_fast_api_app
from google.adk.runners import Runner
from google.genai import types
from pydantic import BaseModel, Field

from k8s_investigator.app_utils import services
from k8s_investigator.app_utils.a2a import attach_a2a_routes

load_dotenv()
allow_origins = (
    os.getenv("ALLOW_ORIGINS", "").split(",") if os.getenv("ALLOW_ORIGINS") else None
)
otel_to_cloud = False

AGENT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@contextlib.asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    from k8s_investigator.agent import app as adk_app
    from k8s_investigator.agent import root_agent

    runner = Runner(
        app=adk_app,
        session_service=services.get_session_service(),
        artifact_service=services.get_artifact_service(),
        auto_create_session=True,
    )
    async with runner, contextlib.AsyncExitStack() as resources:
        # Construct the private runner only on the first authorized comparison.
        @functools.cache
        def recall_runner() -> Runner:
            from k8s_investigator.investigation_memory import create_recall_runner

            private = create_recall_runner()
            resources.push_async_callback(private.close)
            return private

        app.state.get_recall_runner = recall_runner
        app.state.runner = runner
        app.state.agent_app_name = adk_app.name
        await attach_a2a_routes(
            app,
            agent=root_agent,
            runner=runner,
            task_store=InMemoryTaskStore(),
            rpc_path=f"/a2a/{adk_app.name}",
        )
        yield


app: FastAPI = get_fast_api_app(
    agents_dir=AGENT_DIR,
    web=True,
    artifact_service_uri=services.ARTIFACT_SERVICE_URI,
    allow_origins=allow_origins,
    session_service_uri=services.SESSION_SERVICE_URI,
    trace_to_cloud=False,
    otel_to_cloud=otel_to_cloud,
    lifespan=lifespan,
)
app.title = "k8s-ai-agent"
app.description = "API for interacting with the Agent k8s-ai-agent"


class InvestigationRequest(BaseModel):
    """A bounded standalone operator request."""

    request: str = Field(min_length=1, max_length=12000)
    require_live: bool = False


def _live_result_ok(result: dict[str, Any]) -> bool:
    """Validate the collector's successful envelope, including a zero-pod result."""
    from k8s_investigator.kubernetes import (
        CONTEXT,
        MAX_PODS,
        NAMESPACE,
        CollectionError,
        backend,
    )

    try:
        mode = backend()
    except CollectionError:
        return False
    if mode == "in-cluster":
        from k8s_investigator.in_cluster import IDENTITY

        if result.get("context") != mode or result.get("verified_identity") != IDENTITY:
            return False
    elif result.get("context") != CONTEXT or "verified_identity" in result:
        return False

    count, omitted, findings = (
        result.get("unhealthy_count"),
        result.get("pods_omitted"),
        result.get("findings"),
    )
    return (
        "error" not in result
        and result.get("namespace") == NAMESPACE
        and type(count) is int
        and count >= 0
        and type(omitted) is int
        and omitted >= 0
        and isinstance(findings, list)
        and len(findings) == min(count, MAX_PODS)
        and count == len(findings) + omitted
        and all(
            isinstance(item, dict)
            and isinstance(item.get("pod"), str)
            and bool(item["pod"])
            and isinstance(item.get("status"), dict)
            for item in findings
        )
    )


def _complete_report(report: str) -> bool:
    """Require all report sections with substantive text below each heading."""
    import re

    from k8s_investigator.agent import REPORT_SECTIONS

    sections = re.split(r"(?m)^##[ \t]+([^\n]+)\n?", report)
    populated = {
        heading.strip()
        for heading, body in zip(sections[1::2], sections[2::2], strict=True)
        if body.strip()
    }
    return set(REPORT_SECTIONS) <= populated


@app.post("/investigate")
async def investigate(payload: InvestigationRequest, request: Request) -> JSONResponse:
    """Return the final or partial report with local completion diagnostics."""
    from k8s_investigator.agent import (
        InvestigationRun,
        investigation_run,
        model_call_limit,
    )

    runner = request.app.state.runner
    run = InvestigationRun(limit=model_call_limit())
    user_id = "local-operator"
    comparison = False
    if (
        services.memory_enabled()
        and request.headers.get("X-Investigation-Memory") == "agent"
    ):
        from k8s_investigator.investigation_memory import memory_user

        if principal := memory_user(request):
            comparison = True
            try:
                runner = request.app.state.get_recall_runner()
                user_id = principal
            except Exception:
                logging.getLogger(__name__).warning(
                    "Historical comparison unavailable."
                )
    previous_context = investigation_run.set(run)
    session = None
    report = ""
    draft = ""
    round_number = 0
    final_text = False
    live_collected = live_attempted = False
    findings = []
    failure = None
    status = 200
    try:
        session = await runner.session_service.create_session(
            app_name=runner.app_name,
            user_id=user_id,
        )
        events = runner.run_async(
            user_id=session.user_id,
            session_id=session.id,
            new_message=types.Content(
                role="user",
                parts=[types.Part(text=payload.request)],
            ),
            run_config=RunConfig(streaming_mode=StreamingMode.SSE),
        )
        async with contextlib.aclosing(events):
            async for event in events:
                for result in event.get_function_responses():
                    if result.name == "investigate_live_kubernetes":
                        live_attempted = True
                        collection = result.response or {}
                        if _live_result_ok(collection):
                            live_collected = True
                            findings = collection["findings"]
                if run.stop_reason:
                    break
                if round_number != len(run.calls):
                    round_number = len(run.calls)
                    draft = ""
                    final_text = False
                text = (
                    "".join(
                        part.text or ""
                        for part in (event.content.parts or [])
                        if not part.thought
                    )
                    if event.content
                    else ""
                )
                if event.partial:
                    draft += text
                elif event.is_final_response() and text.strip():
                    # ADK's finalized event is a snapshot of streamed text.
                    report, draft, final_text = text, "", True
                if not event.partial and run.calls and run.calls[-1].failure:
                    # Preserve available text even when the final chunk is an error.
                    if text.strip() and not final_text:
                        draft = text
                    break
    except Exception:
        status, failure = 502, "Investigation model or execution failed."
    finally:
        investigation_run.reset(previous_context)
        if session is not None:
            await runner.session_service.delete_session(
                app_name=runner.app_name,
                user_id=session.user_id,
                session_id=session.id,
            )

    if not final_text and round_number == len(run.calls):
        report = draft or report
    last_call = run.calls[-1] if run.calls else None
    model_failure = last_call.failure if last_call else None
    failure = run.stop_reason or model_failure or failure
    if (
        not failure
        and final_text
        and (last_call is None or last_call.finish_reason != types.FinishReason.STOP)
    ):
        failure = (
            "Model completion was unconfirmed because no STOP reason was reported."
        )
    report_complete = not failure and final_text and _complete_report(report)
    if not failure and not report_complete:
        failure = (
            "The model response ended without a final report."
            if not final_text
            else "The report is missing content in one or more required sections."
        )
    if (
        not failure
        and (payload.require_live or live_attempted or comparison)
        and not live_collected
    ):
        failure = "The live diagnostic tool did not return a valid collection result."
    if failure and status == 200:
        status = 422
    memory = {}
    if not failure and session is not None and services.memory_enabled():
        from k8s_investigator.investigation_memory import requested_memory

        memory = await requested_memory(
            request, runner.app_name, session.id, report, findings
        )
    return JSONResponse(
        status_code=status,
        content={
            **memory,
            "report": report,
            "live_collected": live_collected,
            "metadata": {
                **run.metadata(),
                "live_attempted": live_attempted,
                "live_collected": live_collected,
                "report_complete": report_complete,
                "failure_reason": failure,
            },
        },
    )


# Main execution
if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8000)
