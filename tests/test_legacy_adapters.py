"""Policy decisions across current and legacy patch envelopes."""

from __future__ import annotations

import pytest

from agentperm import AgentName, CodexAdapter, Decision, JsonObject, NamedTool, Policy
from agentperm.adapters import select_adapter

_PATCH = "*** Begin Patch\n*** Update File: src/a\n*** Move to: private/b\n*** End Patch"
_POLICY = Policy(deny=(NamedTool("Write", "/repo/private/**"),), allow=(NamedTool("Write", "src/**"),))


@pytest.mark.parametrize(
    ("event", "payload"),
    [
        ("PreToolUse", {"tool_name": "apply_patch", "tool_input": {"command": _PATCH}}),
        ("PermissionRequest", {"permission": {"type": "apply_patch", "metadata": {"command": _PATCH}}}),
        ("PermissionRequest", {"permission": {"type": "apply_patch", "metadata": {"paths": ["src/a", "private/b"]}}}),
        ("tool.execute.before", {"tool_name": "apply_patch", "tool_input": {"patchText": _PATCH}}),
        ("permission.ask", {"permission": {"type": "patch", "metadata": {"patchText": _PATCH}}}),
        ("permission.asked", {"permission": {"type": "apply_patch", "metadata": {}}}),
    ],
)
def test_auto_detection_blocks_protected_or_incomplete_patches(event: str, payload: JsonObject) -> None:
    adapter = select_adapter(AgentName.Auto, event, payload)
    request = adapter.parse_event({"cwd": "/repo", **payload}, event)
    assert request is not None
    assert _POLICY.decide(request).decision is Decision.Deny


@pytest.mark.parametrize(
    ("metadata", "expected"),
    [
        ({"paths": ["src/a", "docs/b"]}, Decision.Ask),
        ({"command": "*** Begin Patch\n*** Update File: src/a\n@@\n *** bold ***\n*** End Patch"}, Decision.Allow),
        ({}, Decision.Deny),
        ({"paths": ["src/a", None]}, Decision.Deny),
        ({"paths": ["src/a"] * 1001}, Decision.Deny),
        ({"file_path": "src/a", "move_path": "private/b"}, Decision.Deny),
        ({"file_path": "src/a\0b"}, Decision.Deny),
        ({"command": "*** Begin Patch\n*** Add File: src/a\n+x\n*** End Patch", "paths": ["src/a"]}, Decision.Deny),
    ],
)
def test_codex_legacy_patch_requires_complete_targets(metadata: JsonObject, expected: Decision) -> None:
    request = CodexAdapter().parse_event(
        {"cwd": "/repo", "permission": {"type": "apply_patch", "metadata": metadata}}, "PermissionRequest"
    )
    assert request is not None
    assert _POLICY.decide(request).decision is expected
