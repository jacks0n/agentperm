"""Unit tests for the Google Antigravity adapter."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from agentperm import (
    POLICY_FILENAME,
    AgentName,
    AntigravityAdapter,
    JsonValue,
    McpToolRequest,
    RejectedRequest,
    ToolRequest,
)
from agentperm.cli import cmd_check
from tests.json_support import decode_object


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


@pytest.mark.parametrize(
    ("tool", "expected"),
    [("update_steps", "allow"), ("ask_question", "allow"), ("run_command", "force_ask")],
)
def test_broken_policy_only_affects_governed_tools(
    isolated_policy_home: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tool: str,
    expected: str,
) -> None:
    (isolated_policy_home / POLICY_FILENAME).write_text("{broken")
    monkeypatch.setenv("XDG_CACHE_HOME", str(isolated_policy_home))
    monkeypatch.setenv("ZELLIJ_SESSION_NAME", "dev")
    monkeypatch.setenv("ZELLIJ_PANE_ID", "7")
    flag = isolated_policy_home / "agentperm/bypass/dev/7"
    flag.parent.mkdir(parents=True)
    flag.touch()
    payload = {"cwd": str(isolated_policy_home), "toolCall": {"name": tool, "args": {"CommandLine": "ls"}}}
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
    assert cmd_check(AgentName.Auto, "PreToolUse") == 0
    assert decode_object(capsys.readouterr().out)["decision"] == expected
