"""Serve the bounded evidence reader over STDIO or loopback Streamable HTTP."""

import logging
import secrets
import sys
import time

import uvicorn
from mcp.server import MCPServer
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import AnyHttpUrl

from k8s_investigator.mcp_config import HOST, http_endpoint
from k8s_investigator.tools import read_evidence_file


class LocalVerifier:
    """Accept one operator-provided capability for at most an hour per process."""

    def __init__(self, token: str):
        self._token = token
        self._expires = int(time.time()) + 3600

    async def verify_token(self, token: str) -> AccessToken | None:
        if (
            time.time() >= self._expires
            or not token.isascii()
            or not secrets.compare_digest(token, self._token)
        ):
            return None
        return AccessToken(
            token=token,
            client_id="local-agent",
            scopes=["evidence:read"],
            expires_at=self._expires,
        )


def main() -> None:
    """Register only the bounded reader and reserve stdout for STDIO messages."""
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING, force=True)
    endpoint = http_endpoint()
    server = MCPServer(
        "k8s-evidence",
        log_level="WARNING",
        auth=AuthSettings(
            issuer_url=AnyHttpUrl(endpoint.origin),
            resource_server_url=None,
            required_scopes=["evidence:read"],
        )
        if endpoint
        else None,
        token_verifier=LocalVerifier(endpoint.token) if endpoint else None,
    )
    server.add_tool(read_evidence_file, structured_output=True)
    if endpoint is None:
        server.run(transport="stdio")
        return

    app = server.streamable_http_app(
        stateless_http=True,
        json_response=True,
        max_request_body_size=16384,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=[f"{HOST}:{endpoint.port}"],
            allowed_origins=[endpoint.origin],
        ),
    )
    uvicorn.run(
        app,
        host=HOST,
        port=endpoint.port,
        proxy_headers=False,
        access_log=False,
        log_level="warning",
        ws="none",
        limit_concurrency=16,
        timeout_keep_alive=5,
        timeout_graceful_shutdown=5,
    )


if __name__ == "__main__":
    main()
