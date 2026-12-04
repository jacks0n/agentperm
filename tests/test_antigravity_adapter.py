"""Unit tests for the Google Antigravity adapter."""

from __future__ import annotations

import pytest

from agentperm import AntigravityAdapter, JsonValue, McpToolRequest, RejectedRequest, ToolRequest


def test_antigravity_parses_unambiguous_eager_mcp_tool() -> None:
    request = AntigravityAdapter().parse_event(
        {
            "toolCall": {
                "name": "mcp_miro_search",
                "args": {"query": "architecture"},
            }
        },
        "PreToolUse",
    )
    assert isinstance(request, McpToolRequest)
    assert request.server == "miro"
    assert request.tool == "search"
    assert request.arguments == (("query", "architecture"),)


def test_antigravity_defers_ambiguous_eager_mcp_tool() -> None:
    request = AntigravityAdapter().parse_event(
        {
            "toolCall": {
                "name": "mcp_coderift_open_repository",
                "args": {"path": "/workspace"},
            }
        },
        "PreToolUse",
    )
    assert isinstance(request, ToolRequest)
    assert not isinstance(request, McpToolRequest)
    assert request.tool == "mcp_coderift_open_repository"


@pytest.mark.parametrize("args", [{}, {"CommandLine": ""}, {"CommandLine": "   "}, None])
def test_antigravity_rejects_run_command_without_command_line(args: JsonValue) -> None:
    request = AntigravityAdapter().parse_event(
        {"toolCall": {"name": "run_command", "args": args}},
        "PreToolUse",
    )
    assert isinstance(request, RejectedRequest)
