"""Focused coverage for OpenCode's pre-execution policy bridge."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agentperm import parse_pipeline
from agentperm.adapters.opencode import OpencodeAdapter
from agentperm.domain import (
    CompoundRequest,
    Decision,
    InstallMode,
    Policy,
    RejectedRequest,
    ShellRequest,
    ToolRequest,
)


def test_tool_execute_before_parses_tool_name_and_input() -> None:
    request = OpencodeAdapter().parse_event(
        {
            "cwd": "/workspace",
            "tool_name": "edit",
            "tool_input": {"filePath": "generated/client.ts", "oldString": "old", "newString": "new"},
        },
        "tool.execute.before",
    )

    assert request == ToolRequest(
        "Write",
        (
            ("filePath", "generated/client.ts"),
            ("oldString", "old"),
            ("newString", "new"),
        ),
        cwd=Path("/workspace"),
    )


@pytest.mark.parametrize("tool", ["shell", "bash"])
def test_tool_execute_before_parses_shell_with_cwd(tool: str) -> None:
    request = OpencodeAdapter().parse_event(
        {"cwd": "/workspace", "tool_name": tool, "tool_input": {"command": "rm generated/client.ts"}},
        "tool.execute.before",
    )

    assert isinstance(request, ShellRequest)
    assert request.cwd == Path("/workspace")
    assert request.pipeline.segments[0].argv == ("rm", "generated/client.ts")


def test_tool_execute_before_translates_apply_patch_semantics() -> None:
    request = OpencodeAdapter().parse_event(
        {
            "cwd": "/workspace",
            "tool_name": "apply_patch",
            "tool_input": {
                "patchText": """*** Begin Patch
*** Update File: generated/old.ts
@@
-old
+new
*** Move to: generated/new.ts
*** Add File: generated/manifest.json
+{}
*** End Patch"""
            },
        },
        "tool.execute.before",
    )

    assert isinstance(request, CompoundRequest)
    assert request.requests == (
        ToolRequest("Write", (("file_path", "generated/old.ts"),), cwd=Path("/workspace")),
        ToolRequest("Write", (("file_path", "generated/new.ts"),), cwd=Path("/workspace")),
        ToolRequest("Write", (("file_path", "generated/manifest.json"),), cwd=Path("/workspace")),
    )


def test_legacy_permission_hook_translates_apply_patch_when_patch_text_is_available() -> None:
    request = OpencodeAdapter().parse_event(
        {
            "cwd": "/workspace",
            "permission": {
                "type": "apply_patch",
                "metadata": {
                    "patchText": """*** Begin Patch
*** Delete File: generated/client.ts
*** End Patch"""
                },
            },
        },
        "permission.ask",
    )

    assert isinstance(request, CompoundRequest)
    assert request.requests == (ToolRequest("Write", (("file_path", "generated/client.ts"),), cwd=Path("/workspace")),)


@pytest.mark.parametrize("tool_input", [{}, {"patchText": "not a patch"}])
def test_tool_execute_before_rejects_unparseable_apply_patch(tool_input: dict[str, str]) -> None:
    request = OpencodeAdapter().parse_event(
        {"tool_name": "apply_patch", "tool_input": tool_input},
        "tool.execute.before",
    )

    assert isinstance(request, RejectedRequest)


def test_uninstall_recognizes_the_plugin_from_before_opencode_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    plugin_path = tmp_path / "agentperm.js"
    monkeypatch.setattr(OpencodeAdapter, "plugin_path", plugin_path)
    plugin_path.write_text(
        'spawnSync(bridge, ["check", "--agent", "opencode", "--event", event]);\n'
        "export const AgentBridgePlugin = async (input) => ({});\n"
    )

    assert OpencodeAdapter().uninstall(InstallMode.Direct) == [plugin_path]
    assert not plugin_path.exists()


def test_opencode_import_keeps_shell_patterns_exact(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = tmp_path / "opencode.json"
    config.write_text(json.dumps({"permission": {"shell": {"git status": "allow", "git log *": "allow"}}}))
    monkeypatch.setattr(OpencodeAdapter, "config_path", config)
    policy = Policy(allow=tuple(rule for _, rule in OpencodeAdapter().import_native_rules()))
    commands = ["git status", "git status -s", "git log", "git log -p"]
    decisions = [policy.decide(ShellRequest(parse_pipeline(command))).decision for command in commands]
    assert decisions == [Decision.Allow, Decision.NoOpinion, Decision.Allow, Decision.Allow]
