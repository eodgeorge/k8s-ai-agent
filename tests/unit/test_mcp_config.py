"""Local transport configuration and credential boundaries."""

import secrets
from unittest.mock import patch

import pytest
from google.adk.tools.mcp_tool.mcp_session_manager import StreamableHTTPConnectionParams
from google.adk.tools.mcp_tool.mcp_toolset import McpToolset

from k8s_investigator.agent import create_root_agent
from k8s_investigator.kubernetes import investigate_live_kubernetes
from k8s_investigator.mcp_config import http_endpoint
from k8s_investigator.mcp_server import LocalVerifier
from k8s_investigator.tools import list_evidence_files


def test_transport_selection(monkeypatch):
    monkeypatch.delenv("K8S_MCP_TRANSPORT", raising=False)
    monkeypatch.delenv("K8S_MCP_PORT", raising=False)
    assert http_endpoint() is None
    monkeypatch.setenv("K8S_MCP_TRANSPORT", "streamable-http")
    token = secrets.token_hex(32)
    monkeypatch.setenv("K8S_MCP_TOKEN", token)
    listing, reader, live = create_root_agent().tools
    assert listing is list_evidence_files and live is investigate_live_kubernetes
    assert isinstance(reader, McpToolset)
    assert reader.tool_filter == ["read_evidence_file"]
    params = reader.connection_params
    assert isinstance(params, StreamableHTTPConnectionParams)
    assert params.url == "http://127.0.0.1:8765/mcp"
    assert token not in repr(http_endpoint())
    monkeypatch.setenv("K8S_MCP_TRANSPORT", "stdio")
    assert http_endpoint() is None
    assert reader.connection_params is params


@pytest.mark.parametrize("transport", ["", "sse", "http", "https://example.invalid"])
def test_invalid_transport(monkeypatch, transport):
    monkeypatch.setenv("K8S_MCP_TRANSPORT", transport)
    with pytest.raises(ValueError, match="K8S_MCP_TRANSPORT"):
        create_root_agent()


@pytest.mark.parametrize(
    "port", ["0", "1023", "65536", "08765", "8765/mcp", "0.0.0.0:8765", " 8765", "-1"]
)
def test_invalid_endpoint(monkeypatch, port):
    monkeypatch.setenv("K8S_MCP_TRANSPORT", "streamable-http")
    monkeypatch.setenv("K8S_MCP_PORT", port)
    with pytest.raises(ValueError, match="K8S_MCP_PORT"):
        http_endpoint()


@pytest.mark.parametrize(
    "token", [None, "", "x" * 64, "a" * 63, "a" * 65, "a" * 64 + "\n"]
)
def test_invalid_token(monkeypatch, token):
    monkeypatch.setenv("K8S_MCP_TRANSPORT", "streamable-http")
    monkeypatch.delenv("K8S_MCP_TOKEN", raising=False)
    if token is not None:
        monkeypatch.setenv("K8S_MCP_TOKEN", token)
    with pytest.raises(ValueError, match="K8S_MCP_TOKEN"):
        http_endpoint()


@pytest.mark.asyncio
async def test_token_expiry():
    token = secrets.token_hex(32)
    verifier = LocalVerifier(token)
    grant = await verifier.verify_token(token)
    assert grant and grant.scopes == ["evidence:read"]
    with patch("time.time", return_value=grant.expires_at):
        assert await verifier.verify_token(token) is None
