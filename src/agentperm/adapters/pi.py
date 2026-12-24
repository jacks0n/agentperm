"""Pi adapter."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import ClassVar

from ..config import ENV_PI_CODING_AGENT_DIR, PI_AGENT_DIR, PI_EXTENSION_RELPATH
from ..domain import (
    AgentName,
    Decision,
    InstallMode,
    JsonObject,
    McpToolRequest,
    Request,
    ShellRequest,
    Verdict,
    powershell_request,
    tool_arguments,
    tool_request,
)
from ..errors import PolicyError
from ..fileio import atomic_write
from ..shell import parse_pipeline
from .base import AgentAdapter, resolve_bridge_command
from .claude import claude_mcp_identity
from .plugin_bridge import PLUGIN_MARKER, plugin_source

_LEGACY_OWNERSHIP_MARKER = '"--agent", "pi"'

# Pi has no permission prompts of its own, so the extension supplies the host
# fallback for a verdict without an opinion: read-only tools run, others prompt.
_PI_EXTENSION = """
const UNPROMPTED_TOOLS = new Set(["read", "grep", "find", "ls"]);

function describe(toolName, input) {
  if (typeof input?.command === "string") return input.command;
  if (typeof input?.path === "string") return `${toolName} ${input.path}`;
  return `${toolName} ${(JSON.stringify(input ?? {}) ?? "").slice(0, 500)}`;
}

export default function agentpermExtension(pi) {
  pi.on("tool_call", async (event, ctx) => {
    let decision;
    try {
      decision = await checkPolicy("tool_call", {
        cwd: ctx.cwd,
        tool_name: event.toolName,
        tool_input: event.input,
      });
    } catch (error) {
      return { block: true, reason: error.message };
    }
    const status = decision.status ?? (UNPROMPTED_TOOLS.has(event.toolName) ? "allow" : "ask");
    if (status === "allow") return undefined;
    if (status === "deny") return { block: true, reason: decision.reason || "Blocked by agentperm policy" };
    if (!ctx.hasUI) return { block: true, reason: "agentperm: approval required, but pi has no UI" };
    const reason = decision.reason ? `\\n\\n${decision.reason}` : "";
    const allowed = await ctx.ui.confirm(`Allow ${event.toolName}?`, describe(event.toolName, event.input) + reason);
    return allowed ? undefined : { block: true, reason: "Denied by user" };
  });
}
"""


def _is_owned_extension(text: str) -> bool:
    return PLUGIN_MARKER in text or _LEGACY_OWNERSHIP_MARKER in text


class PiAdapter(AgentAdapter):
    name = AgentName.Pi
    # Tests and embedders may override this. ``None`` follows Pi's runtime
    # agent-dir selection, including its supported PI_CODING_AGENT_DIR override.
    extension_path: ClassVar[Path | None] = None

    def _extension_path(self) -> Path:
        if self.extension_path is not None:
            return self.extension_path
        configured = os.environ.get(ENV_PI_CODING_AGENT_DIR)
        agent_dir = Path(configured).expanduser() if configured else Path.home() / PI_AGENT_DIR
        return agent_dir / PI_EXTENSION_RELPATH

    def parse_event(self, payload: JsonObject, event_name: str) -> Request | None:
        tool_name = payload.get("tool_name")
        if not isinstance(tool_name, str):
            return None
        cwd_raw = payload.get("cwd")
        cwd = Path(cwd_raw) if isinstance(cwd_raw, str) else None
        tool_input = payload.get("tool_input")
        if tool_name == "bash":
            command = tool_input.get("command") if isinstance(tool_input, dict) else None
            return ShellRequest(parse_pipeline(command if isinstance(command, str) else ""), cwd=cwd)
        if tool_name == "powershell":
            return powershell_request(cwd)
        identity = claude_mcp_identity(tool_name)
        if identity is not None:
            return McpToolRequest(*identity, tool_arguments(tool_input), cwd)
        return tool_request(AgentName.Pi, tool_name, tool_input, cwd)

    def write_verdict(self, verdict: Verdict, event_name: str) -> int:
        if verdict.decision is Decision.NoOpinion:
            json.dump({}, sys.stdout)
            return 0
        json.dump({"status": verdict.decision.value, "reason": verdict.rationale}, sys.stdout)
        return 0

    def install(self, mode: InstallMode, *, dry_run: bool = False) -> list[Path]:
        """Always writes the global pi extension regardless of ``mode``; pi has no hook config."""
        target = self._extension_path()
        contents = plugin_source(AgentName.Pi, resolve_bridge_command(), _PI_EXTENSION)
        if target.exists():
            existing = target.read_text()
            if existing == contents:
                return []
            if not _is_owned_extension(existing):
                raise PolicyError(f"{target} does not look like the agentperm extension; refusing to overwrite")
        if not dry_run:
            atomic_write(target, contents)
        return [target]

    def uninstall(self, mode: InstallMode, *, dry_run: bool = False) -> list[Path]:
        target = self._extension_path()
        if not target.exists():
            return []
        if not _is_owned_extension(target.read_text()):
            print(
                f"warning: {target} does not look like the agentperm extension; leaving it in place",
                file=sys.stderr,
            )
            return []
        if not dry_run:
            target.unlink()
        return [target]
