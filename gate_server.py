"""
Production ASGI Entrypoint for F-44 MCP Gate v3.0 (Apache-2.0 Open Core).

Runs via:
    uvicorn gate_server:app --host 0.0.0.0 --port 8010
"""

from __future__ import annotations

from f44.app import create_app

app = create_app()

__all__ = ["app", "create_app"]
