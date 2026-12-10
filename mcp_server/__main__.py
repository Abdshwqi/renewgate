"""CLI entrypoint: ``python -m mcp_server``."""

from __future__ import annotations

from mcp_server.server import RenewGateMCPServer


def main() -> None:
    RenewGateMCPServer().serve_stdio()


if __name__ == "__main__":
    main()
