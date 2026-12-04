"""Google Antigravity PreToolUse hooks."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from ..domain import (
    AgentName,
    Decision,
    InstallMode,
    JsonObject,
    McpToolRequest,
    RejectedRequest,
    Request,
    ShellRequest,
    Verdict,
    tool_arguments,
    tool_request,
)
from ..fileio import read_json
from ..shell import parse_pipeline
from .base import AgentAdapter, merge_nested_hooks, strip_nested_hooks

_HOOKS_PATH = ".gemini/config/hooks.json"
_GROUP = "agentperm"


class AntigravityAdapter(AgentAdapter):
    name = AgentName.Antigravity

    def parse_event(self, payload: JsonObject, event_name: str) -> Request | None:
        if event_name != "PreToolUse":
            return None
        call = payload.get("toolCall")
        if not isinstance(call, dict) or not isinstance(name := call.get("name"), str):
            return None
        args = call.get("args")
        cwd_value = payload.get("cwd")
        cwd = Path(cwd_value) if isinstance(cwd_value, str) else None
        if name == "run_command":
            command = args.get("CommandLine") if isinstance(args, dict) else None
            if not isinstance(command, str) or not command.strip():
                return RejectedRequest("Antigravity run_command has no CommandLine")
            return ShellRequest(parse_pipeline(command), cwd=cwd)
        if name == "call_mcp_tool" and isinstance(args, dict):
            server, tool = args.get("ServerName"), args.get("ToolName")
            if isinstance(server, str) and server and isinstance(tool, str) and tool:
                return McpToolRequest(server, tool, tool_arguments(args.get("Arguments")), cwd)
        if name.startswith("mcp_"):
            server, separator, tool = name[4:].partition("_")
            # shortcut: eager names with ambiguous separators defer to the host until the hook exposes the identity.
            if server and separator and tool and "_" not in tool:
                return McpToolRequest(server, tool, tool_arguments(args), cwd)
        return tool_request(self.name, name, args, cwd)

    def write_verdict(self, verdict: Verdict, event_name: str) -> int:
        decision = {
            Decision.Allow: "auto_approve",
            Decision.Deny: "deny",
            Decision.Ask: "force_ask",
            Decision.NoOpinion: "allow",
        }[verdict.decision]
        output = {"decision": decision}
        if verdict.decision is not Decision.NoOpinion:
            output["reason"] = verdict.rationale
        json.dump(output, sys.stdout)
        return 0

    def install(self, mode: InstallMode, *, dry_run: bool = False) -> list[Path]:
        path = Path.home() / _HOOKS_PATH
        touched = merge_nested_hooks(
            path,
            add=[("PreToolUse", "*")],
            strip=[],
            agent_name=self.name.value,
            dry_run=dry_run,
            section=_GROUP,
        )
        if _group_disabled(path):
            print(
                f"warning: {path} has {_GROUP}.enabled = false; Antigravity will skip agentperm hooks until enabled",
                file=sys.stderr,
            )
        return touched

    def uninstall(self, mode: InstallMode, *, dry_run: bool = False) -> list[Path]:
        return strip_nested_hooks(Path.home() / _HOOKS_PATH, events=["PreToolUse"], dry_run=dry_run, section=_GROUP)


def _group_disabled(path: Path) -> bool:
    if not path.exists():
        return False
    group = read_json(path).get(_GROUP)
    return isinstance(group, dict) and group.get("enabled") is False
