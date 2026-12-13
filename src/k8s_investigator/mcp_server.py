"""Serve the existing historical evidence reader over STDIO."""

import logging
import sys

from mcp.server import MCPServer

from k8s_investigator.tools import read_evidence_file


def main() -> None:
    """Reserve stdout for MCP messages and register only the bounded reader."""
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING, force=True)
    server = MCPServer("k8s-evidence")
    server.add_tool(read_evidence_file, structured_output=True)
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
