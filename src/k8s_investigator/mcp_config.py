"""Select one local transport for the evidence reader."""

import os
import re
from dataclasses import dataclass, field

HOST = "127.0.0.1"


@dataclass(frozen=True)
class HttpEndpoint:
    port: int
    token: str = field(repr=False)

    @property
    def origin(self) -> str:
        return f"http://{HOST}:{self.port}"

    @property
    def url(self) -> str:
        return f"{self.origin}/mcp"


def http_endpoint() -> HttpEndpoint | None:
    """Return None for STDIO. Never accept a caller-supplied hostname or URL."""
    transport = os.getenv("K8S_MCP_TRANSPORT", "stdio")
    if transport == "stdio":
        return None
    if transport != "streamable-http":
        raise ValueError("K8S_MCP_TRANSPORT must be stdio or streamable-http.")
    port = os.getenv("K8S_MCP_PORT", "8765")
    if not re.fullmatch(r"[1-9][0-9]{3,4}", port) or not 1024 <= int(port) <= 65535:
        raise ValueError("K8S_MCP_PORT must be a decimal port from 1024 to 65535.")
    token = os.getenv("K8S_MCP_TOKEN", "")
    if not re.fullmatch(r"[0-9a-f]{64}", token):
        raise ValueError(
            "K8S_MCP_TOKEN requires 32 random bytes encoded as lowercase hex."
        )
    return HttpEndpoint(int(port), token)
