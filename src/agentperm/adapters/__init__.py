"""Public adapter registry and automatic adapter selection."""

from __future__ import annotations

from ..domain import AgentName, JsonObject, agent_tool_names
from .antigravity import AntigravityAdapter
from .base import AgentAdapter
from .claude import ClaudeAdapter
from .codex import CodexAdapter
from .gemini import GeminiAdapter
from .kiro import KiroAdapter
from .opencode import OpencodeAdapter
from .pi import PiAdapter

_GEMINI_TOOL_NAMES = agent_tool_names(AgentName.Gemini)
_KIRO_TOOL_NAMES = agent_tool_names(AgentName.Kiro)
_CODEX_ONLY_TOOL_NAMES = (agent_tool_names(AgentName.Codex) - agent_tool_names(AgentName.Claude)) | {"apply_patch"}

ADAPTERS: dict[AgentName, AgentAdapter] = {
    AgentName.Claude: ClaudeAdapter(),
    AgentName.Codex: CodexAdapter(),
    AgentName.Opencode: OpencodeAdapter(),
    AgentName.Gemini: GeminiAdapter(),
    AgentName.Kiro: KiroAdapter(),
    AgentName.Antigravity: AntigravityAdapter(),
    AgentName.Pi: PiAdapter(),
}


def select_adapter(agent: AgentName, event: str, payload: JsonObject) -> AgentAdapter:
    if agent is not AgentName.Auto:
        return ADAPTERS[agent]
    if isinstance(payload.get("toolCall"), dict):
        return ADAPTERS[AgentName.Antigravity]
    # Kiro's hook event names are lower camel case. Prefer this unambiguous
    # signal before inspecting tool names shared with Gemini (for example
    # ``glob`` and ``web_fetch``). Shared names resolve identically either way.
    if event in ("preToolUse", "postToolUse"):
        return ADAPTERS[AgentName.Kiro]
    if event in ("BeforeTool", "AfterTool"):
        return ADAPTERS[AgentName.Gemini]
    if event == "tool_call":
        return ADAPTERS[AgentName.Pi]
    if event in ("permission.ask", "permission.asked", "tool.execute.before"):
        return ADAPTERS[AgentName.Opencode]
    if event == "PermissionRequest" and isinstance(payload.get("permission"), dict):
        return ADAPTERS[AgentName.Codex]
    tool_name = payload.get("tool_name")
    if isinstance(tool_name, str) and tool_name in _GEMINI_TOOL_NAMES:
        return ADAPTERS[AgentName.Gemini]
    if isinstance(tool_name, str) and tool_name in _KIRO_TOOL_NAMES:
        return ADAPTERS[AgentName.Kiro]
    if isinstance(tool_name, str) and tool_name in _CODEX_ONLY_TOOL_NAMES:
        return ADAPTERS[AgentName.Codex]
    return ADAPTERS[AgentName.Claude]


__all__ = [
    "ADAPTERS",
    "AgentAdapter",
    "AntigravityAdapter",
    "ClaudeAdapter",
    "CodexAdapter",
    "GeminiAdapter",
    "KiroAdapter",
    "OpencodeAdapter",
    "PiAdapter",
    "select_adapter",
]
