from __future__ import annotations

import sys
from pathlib import Path

import pytest
from mcp import Client, StdioServerParameters

PROJECT_ROOT = Path(__file__).parents[1]


@pytest.mark.asyncio
async def test_stdio_server_lists_tools() -> None:
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "header_replay.server"],
        cwd=PROJECT_ROOT,
    )
    async with Client(params) as client:
        tools = await client.list_tools()
        assert {tool.name for tool in tools.tools} == {
            "scan",
            "simulate_headers",
            "review",
            "security_headers",
            "models",
        }

        result = await client.call_tool("security_headers", {})
        assert result.structured_content is not None
        assert result.structured_content["ok"] is True
        assert any(
            header["name"] == "Content-Security-Policy"
            for header in result.structured_content["headers"]
        )
