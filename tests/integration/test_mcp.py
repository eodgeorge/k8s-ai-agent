"""Protocol checks against a real evidence worker."""

import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import anyio
import pytest
from google.adk.runners import Runner
from google.adk.sessions import InMemorySessionService
from google.genai import types
from mcp import Client, StdioServerParameters

from k8s_investigator.agent import create_root_agent
from k8s_investigator.evidence import DEFAULT_EVIDENCE_DIR
from k8s_investigator.tools import read_evidence_file


@pytest.mark.asyncio
async def test_stdio_reader() -> None:
    """Verify discovery, structured results, confinement and filtering."""
    params = StdioServerParameters(
        command=sys.executable, args=["-I", "-m", "k8s_investigator.mcp_server"], env={}
    )
    async with Client(params) as client:
        (tool,) = (await client.list_tools()).tools
        assert tool.name == "read_evidence_file"
        assert tool.input_schema["required"] == ["filename"]
        (field,) = tool.input_schema["properties"]
        assert field == "filename"
        assert tool.input_schema["properties"][field]["type"] == "string"

        async def check(filename: str, status: str) -> dict:
            result = await client.call_tool(tool.name, {"filename": filename})
            assert not result.is_error
            expected = read_evidence_file(filename)
            assert expected["status"] == status
            assert result.structured_content == expected
            return expected

        await check("crashloop-vs.log", "success")
        for invalid in ("../outside.log", "/outside.log", "absent-mcp-test.log"):
            await check(invalid, "error")

        with TemporaryDirectory(dir=DEFAULT_EVIDENCE_DIR) as directory:
            folder = Path(directory)
            sample = folder / "sample.log"
            sample.write_text("token=synthetic-marker\n" + "sample line\n" * 300)
            (folder / "binary.log").write_bytes(b"binary\x00data")
            (folder / "link.log").symlink_to(sample)
            data = await check(f"{folder.name}/sample.log", "success")
            assert data["truncated"] and "[REDACTED]" in data["content"]
            assert "synthetic-marker" not in str(data)
            for name in ("binary.log", "link.log"):
                await check(f"{folder.name}/{name}", "error")


@pytest.mark.asyncio
async def test_reader_budget_and_shutdown(model_script, monkeypatch) -> None:
    """Reject traversal, block the second read and reap the real worker."""
    processes = []
    open_process = anyio.open_process
    monkeypatch.setenv("GOOGLE_API_KEY", "synthetic-marker")

    async def track_worker(*args, **kwargs):
        assert "GOOGLE_API_KEY" not in kwargs["env"]
        process = await open_process(*args, **kwargs)
        processes.append(process)
        return process

    monkeypatch.setattr(anyio, "open_process", track_worker)
    model_script["responses"] = [
        [
            types.Part.from_function_call(
                name="read_evidence_file", args={"filename": filename}
            )
            for filename in ("../outside.log", "crashloop-vs.log")
        ],
        types.Part.from_text(text="Evidence unavailable."),
    ]
    service = InMemorySessionService()
    session = await service.create_session(app_name="test", user_id="operator")
    async with Runner(
        agent=create_root_agent(), app_name="test", session_service=service
    ) as runner:
        responses = [
            response.response
            async for event in runner.run_async(
                user_id="operator",
                session_id=session.id,
                new_message=types.Content(
                    role="user", parts=[types.Part(text="Read logs")]
                ),
            )
            for response in event.get_function_responses()
        ]
        assert responses == [
            read_evidence_file("../outside.log"),
            {"error": "Only one diagnostic tool is allowed per model round."},
        ]
        assert len(model_script["calls"]) == 2
        assert processes and all(p.returncode is None for p in processes)
    assert all(p.returncode is not None for p in processes)
