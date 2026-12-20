"""Protocol checks against a real evidence worker."""

import secrets
import socket
import subprocess
import sys
import time
from contextlib import AsyncExitStack
from pathlib import Path
from tempfile import TemporaryDirectory

import anyio
import httpx2
import pytest
from google.adk.runners import Runner
from google.adk.sessions import InMemorySessionService
from google.adk.tools.mcp_tool.mcp_session_manager import StreamableHTTPConnectionParams
from google.genai import types
from mcp import Client, StdioServerParameters
from mcp.client.streamable_http import streamable_http_client

from k8s_investigator.agent import create_root_agent, evidence_toolset
from k8s_investigator.evidence import DEFAULT_EVIDENCE_DIR
from k8s_investigator.mcp_config import HOST, http_endpoint
from k8s_investigator.tools import read_evidence_file


@pytest.fixture
def http_server(monkeypatch, unused_tcp_port):
    """Run the real isolated CLI with only its local transport settings."""
    env = {
        "K8S_MCP_TRANSPORT": "streamable-http",
        "K8S_MCP_PORT": str(unused_tcp_port),
        "K8S_MCP_TOKEN": secrets.token_hex(32),
    }
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    endpoint = http_endpoint()
    assert endpoint
    with subprocess.Popen(
        [sys.executable, "-I", "-m", "k8s_investigator.mcp_server"], env=env
    ) as process:
        try:
            deadline = time.monotonic() + 30
            while True:
                assert process.poll() is None and time.monotonic() < deadline
                try:
                    with socket.create_connection((HOST, endpoint.port), timeout=0.3):
                        break
                except OSError:
                    time.sleep(0.1)
            yield endpoint
        finally:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                raise
    with pytest.raises(OSError):
        socket.create_connection((HOST, endpoint.port), timeout=0.5)


@pytest.fixture(params=["stdio", "streamable-http"])
def transport(request):
    if request.param == "streamable-http":
        return request.getfixturevalue("http_server")
    return None


@pytest.mark.asyncio
async def test_reader(transport) -> None:
    """Verify both protocols against the same direct diagnostic results."""
    async with AsyncExitStack() as stack:
        if transport:
            http = await stack.enter_async_context(
                httpx2.AsyncClient(
                    headers={"Authorization": f"Bearer {transport.token}"},
                    trust_env=False,
                    timeout=5,
                )
            )
            params = streamable_http_client(transport.url, http_client=http)
        else:
            params = StdioServerParameters(
                command=sys.executable,
                args=["-I", "-m", "k8s_investigator.mcp_server"],
                env={},
            )
        client = await stack.enter_async_context(
            Client(params, read_timeout_seconds=30)
        )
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
async def test_reader_budget_and_shutdown(model_script, monkeypatch, transport) -> None:
    """Normalize the first result, block a second read and close the transport."""
    clients = []
    original_init = httpx2.AsyncClient.__init__

    def track_client(self, *args, **kwargs):
        original_init(self, *args, **kwargs)
        clients.append(self)

    if transport:
        monkeypatch.setattr(httpx2.AsyncClient, "__init__", track_client)
        monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
        monkeypatch.setenv("NO_PROXY", "")
    processes = []
    open_process = anyio.open_process
    monkeypatch.setenv("GOOGLE_API_KEY", "synthetic-marker")
    monkeypatch.setenv("K8S_AGENT_BACKEND", "in-cluster")
    monkeypatch.setenv("KUBERNETES_SERVICE_HOST", "10.90.1.1")

    async def track_worker(*args, **kwargs):
        assert "GOOGLE_API_KEY" not in kwargs["env"]
        assert kwargs["env"]["K8S_AGENT_BACKEND"] == "in-cluster"
        assert "KUBERNETES_SERVICE_HOST" not in kwargs["env"]
        process = await open_process(*args, **kwargs)
        processes.append(process)
        return process

    monkeypatch.setattr(anyio, "open_process", track_worker)
    first = "crashloop-vs.log" if transport else "../outside.log"
    model_script["responses"] = [
        [
            types.Part.from_function_call(
                name="read_evidence_file", args={"filename": filename}
            )
            for filename in (first, "crashloop-vs.log")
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
            read_evidence_file(first),
            {"error": "Only one diagnostic tool is allowed per model round."},
        ]
        assert len(model_script["calls"]) == 2
        history = [
            part.function_response.response
            for turn in model_script["calls"][1].contents
            for part in turn.parts or []
            if part.function_response
        ]
        assert history == responses
        if transport:
            assert clients and not processes
            assert transport.token not in str(model_script["calls"])
        else:
            assert processes and all(p.returncode is None for p in processes)
    assert all(client.is_closed for client in clients)
    assert all(p.returncode is not None for p in processes)


def test_http_request_guards(http_server):
    auth = {"Authorization": f"Bearer {http_server.token}"}
    with httpx2.Client(trust_env=False, timeout=5) as client:

        def status(headers):
            return client.post(http_server.url, headers=headers, json={}).status_code

        assert status({}) == 401
        assert status({"Authorization": f"Bearer {secrets.token_hex(32)}"}) == 401
        assert status({**auth, "Origin": "https://example.invalid"}) == 403
        assert status({**auth, "Host": "example.invalid"}) == 421
        assert status({**auth, "Host": "127.0.0.1:1"}) == 421
        assert (
            client.post(
                http_server.url, headers=auth, json={"x": "x" * 16384}
            ).status_code
            == 413
        )


@pytest.mark.asyncio
async def test_http_connection_failure(monkeypatch, unused_tcp_port):
    monkeypatch.setenv("K8S_MCP_TRANSPORT", "streamable-http")
    monkeypatch.setenv("K8S_MCP_PORT", str(unused_tcp_port))
    token = secrets.token_hex(32)
    monkeypatch.setenv("K8S_MCP_TOKEN", token)
    toolset = evidence_toolset()
    params = toolset.connection_params
    assert isinstance(params, StreamableHTTPConnectionParams)
    assert token not in repr(params)
    try:
        with anyio.fail_after(20), pytest.raises(ConnectionError) as exc:
            await toolset.get_tools()
        assert token not in str(exc.value)
    finally:
        await toolset.close()
