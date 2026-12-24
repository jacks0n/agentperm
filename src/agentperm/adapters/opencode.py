"""OpenCode adapter."""

from __future__ import annotations

import json
import re
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import ClassVar

from ..config import OPENCODE_CONFIG_PATH, OPENCODE_PLUGIN_PATH
from ..domain import (
    AgentName,
    BashCommand,
    Decision,
    InstallMode,
    JsonObject,
    McpToolRequest,
    NamedTool,
    Request,
    Rule,
    ShellRequest,
    Verdict,
    native_tool,
    tool_arguments,
    tool_request,
)
from ..domain.tools import SHELL_TOOLS
from ..fileio import atomic_write, read_json
from ..shell import parse_pipeline
from .apply_patch import parse_apply_patch_request
from .base import AgentAdapter, resolve_bridge_command
from .plugin_bridge import PLUGIN_MARKER, plugin_source

# What the plugin exported before it supported OpenCode 2.
_LEGACY_PLUGIN_EXPORT = "AgentBridgePlugin"

# OpenCode 2 calls ``setup`` and OpenCode 1 calls ``server``; each ignores the other.
_OPENCODE_PLUGIN = r"""
import { homedir } from "node:os";
import { join, resolve } from "node:path";

const SHELL_TOOLS = new Set(["shell", "bash"]);
// Tools whose OpenCode 2 permission action differs from their name.
const PERMISSION_ACTIONS = { write: "edit", patch: "edit" };
// Finished calls are forgotten at once; this only bounds those interrupted before they finish.
const MAX_CHECKED_CALLS = 1000;

// OpenCode expands a leading "~" in tool arguments.
function resolvePath(directory, path) {
  return path === "~" || path.startsWith("~/") ? join(homedir(), path.slice(1)) : resolve(directory, path);
}

const toolPrefix = (server) => server.replace(/[^a-zA-Z0-9_-]/g, "_");

function checkTool(directory, { server, name }, tool, input, env) {
  const workdir = SHELL_TOOLS.has(tool) && typeof input?.workdir === "string" ? input.workdir : "";
  return checkPolicy("tool.execute.before", {
    cwd: resolvePath(directory, workdir),
    tool_name: tool,
    tool_input: input,
    mcp_server: server,
    mcp_tool: name,
  }, env);
}

function throwIfDenied(verdict) {
  if (verdict.status === "deny") throw new Error(verdict.reason || "Blocked by agentperm policy");
}

// What a permission request covers when that is not simply the input of the call it belongs to.
function requestedInput(directory, event, checked) {
  // Code Mode runs many MCP calls and fetches under one call ID, and a fetch can be redirected.
  if (event.metadata?.input !== undefined) return event.metadata.input;
  if (event.action === "webfetch") return event.metadata;
  // OpenCode reads a similarly named file when the requested one is missing.
  if (event.action === "read" && checked) {
    const path = resolvePath(directory, event.resources[0]);
    if (path !== resolvePath(directory, checked.input.path)) return { ...checked.input, path };
  }
  return undefined;
}

function isRedirect(event, checked) {
  if (event.action !== "webfetch") return false;
  return event.metadata?.redirectedFrom !== undefined || (checked && event.metadata?.url !== checked.input.url);
}

// OpenCode requests no permission for these, not even when they redirect output.
function onlyChangesDirectory(command) {
  const code = command.replace(/"[^"]*"|'[^']*'|\\[^]/g, "_").replace(/(^|\s)#.*$/gm, "");
  const parts = code.split(/&&|\|\||[;\n]/).filter((part) => part.trim());
  return parts.every((part) => /^\s*(cd|chdir|popd|pushd)(\s|$)/.test(part));
}

async function setup(ctx) {
  // This process serves sessions from every pane, so the pane that started it must not bypass them all.
  const { ZELLIJ_PANE_ID, ...env } = process.env;
  const checkedCalls = new Map();
  const callKey = (call, action) => JSON.stringify([call.messageID, call.id, action]);
  const toolKey = (event) => callKey(event, PERMISSION_ACTIONS[event.tool] ?? event.tool);
  const check = async (tool, input) => {
    const [tools, { data: servers }] = await Promise.all([ctx.tool.list(), ctx.mcp.list()]);
    const { name, options } = tools.find(({ id }) => id === tool) ?? {};
    const owners = servers.map((server) => server.name).filter((server) => toolPrefix(server) === options?.namespace);
    if (owners.length > 1) {
      throw new Error(`agentperm: OpenCode cannot tell these MCP servers apart, so rename one: ${owners.join(", ")}`);
    }
    return checkTool(ctx.location.directory, { server: owners[0], name }, tool, input, env);
  };

  await ctx.tool.hook("execute.before", async (event) => {
    const verdict = await check(event.tool, event.input);
    throwIfDenied(verdict);
    checkedCalls.set(toolKey(event), { input: event.input, verdict });
    if (checkedCalls.size > MAX_CHECKED_CALLS) checkedCalls.delete(checkedCalls.keys().next().value);
    if (verdict.status === "ask" && event.tool === "shell" && onlyChangesDirectory(event.input.command)) {
      const { sessionID, agent, messageID, id } = event;
      const source = { type: "tool", messageID, id };
      await ctx.permission.assert({ sessionID, agent, action: "shell", resources: [event.input.command], source });
    }
  });

  await ctx.tool.hook("execute.after", async (event) => {
    checkedCalls.delete(toolKey(event));
  });

  // Runs after OpenCode's own rules, unless they deny, and before it prompts.
  await ctx.permission.hook("evaluate", async (event) => {
    if (event.effect === "deny" || event.source?.type !== "tool") return;
    const checked = checkedCalls.get(callKey(event.source, event.action));
    const input = requestedInput(ctx.location.directory, event, checked);
    const isChecked = input === undefined || JSON.stringify(input) === JSON.stringify(checked?.input);
    const verdict = isChecked ? checked?.verdict : await check(event.action, input);
    if (!verdict?.status) return;
    event.effect = verdict.status;
    if (verdict.status !== "allow") event.message = verdict.reason;
    // OpenCode never prompts for a redirect: it only stops one that is denied.
    if (verdict.status === "ask" && isRedirect(event, checked)) {
      event.effect = "deny";
      event.message = `${verdict.reason}. A redirect cannot ask for approval, so fetch ${input.url} directly.`;
    }
  });
}

// OpenCode 1 has no working hook to allow or ask, so its own permissions decide everything but Deny.
async function server({ directory }) {
  let servers = [];
  // OpenCode 1 does not say which server a tool belongs to, so assume the longest name that fits.
  const mcpServer = (tool) =>
    servers
      .filter((server) => tool.startsWith(`${toolPrefix(server)}_`))
      .sort((left, right) => right.length - left.length)[0];
  return {
    config: async (config) => {
      servers = Object.keys(config.mcp ?? {});
    },
    "tool.execute.before": async (call, output) => {
      throwIfDenied(await checkTool(directory, { server: mcpServer(call.tool) }, call.tool, output.args));
    },
  };
}

export default { id: "agentperm", setup, server };
"""


def _is_owned_plugin(text: str) -> bool:
    return PLUGIN_MARKER in text or (_LEGACY_PLUGIN_EXPORT in text and '"--agent", "opencode"' in text)


class OpencodeAdapter(AgentAdapter):
    name = AgentName.Opencode
    config_path: ClassVar[Path] = Path.home() / OPENCODE_CONFIG_PATH
    plugin_path: ClassVar[Path] = Path.home() / OPENCODE_PLUGIN_PATH

    def import_native_rules(self) -> Iterator[tuple[Decision, Rule]]:
        for path in (self.config_path, self.config_path.with_suffix(".jsonc")):
            if not path.exists():
                continue
            data = read_json(path)
            permissions = data.get("permission")
            if not isinstance(permissions, dict):
                continue
            for tool_name, raw_rules in permissions.items():
                if isinstance(raw_rules, str):
                    rule = _opencode_rule(tool_name, "*")
                    if rule is None:
                        continue
                    decision = _opencode_decision(raw_rules)
                    if decision is not None:
                        yield decision, rule
                    continue
                if not isinstance(raw_rules, dict):
                    continue
                for pattern, action in raw_rules.items():
                    if not isinstance(action, str):
                        continue
                    decision = _opencode_decision(action)
                    if decision is None:
                        continue
                    rule = _opencode_rule(tool_name, pattern)
                    if rule is not None:
                        yield decision, rule

    def parse_event(self, payload: JsonObject, event_name: str) -> Request | None:
        if event_name == "tool.execute.before":
            tool_name = payload.get("tool_name")
            if not isinstance(tool_name, str):
                return None
            tool_input_raw = payload.get("tool_input")
            tool_input: JsonObject = tool_input_raw if isinstance(tool_input_raw, dict) else {}
            cwd_raw = payload.get("cwd")
            cwd = Path(cwd_raw) if isinstance(cwd_raw, str) else None
            if tool_name in SHELL_TOOLS[AgentName.Opencode]:
                command = tool_input.get("command")
                return ShellRequest(
                    parse_pipeline(command if isinstance(command, str) else ""),
                    cwd=cwd,
                )
            if tool_name in _OPENCODE_PATCH_TOOLS:
                patch = tool_input.get("patchText")
                return parse_apply_patch_request(patch if isinstance(patch, str) else "", cwd)
            mcp_request = _opencode_mcp_request(payload, tool_name, tool_arguments(tool_input), cwd)
            if mcp_request is not None:
                return mcp_request
            return tool_request(AgentName.Opencode, tool_name, tool_input, cwd)

        permission = payload.get("permission")
        if not isinstance(permission, dict):
            return None
        permission_type = permission.get("type")
        metadata_raw = permission.get("metadata")
        metadata: JsonObject = metadata_raw if isinstance(metadata_raw, dict) else permission
        cwd_raw = payload.get("cwd")
        cwd = Path(cwd_raw) if isinstance(cwd_raw, str) else None
        if permission_type == "bash":
            command = metadata.get("command")
            return ShellRequest(parse_pipeline(command if isinstance(command, str) else ""), cwd=cwd)
        if permission_type in _OPENCODE_PATCH_TOOLS:
            patch = metadata.get("patchText")
            if isinstance(patch, str):
                return parse_apply_patch_request(patch, cwd)
        if isinstance(permission_type, str):
            mcp_request = _opencode_mcp_request(payload, permission_type, tool_arguments(metadata), cwd)
            if mcp_request is not None:
                return mcp_request
            return tool_request(AgentName.Opencode, permission_type, metadata, cwd)
        return None

    def write_verdict(self, verdict: Verdict, event_name: str) -> int:
        if verdict.decision is Decision.NoOpinion:
            json.dump({}, sys.stdout)
            return 0
        json.dump({"status": verdict.decision.value, "reason": verdict.rationale}, sys.stdout)
        return 0

    def install(self, mode: InstallMode, *, dry_run: bool = False) -> list[Path]:
        """Always writes the OpenCode plugin shim regardless of ``mode``.

        rulesync has no schema for OpenCode's permission hooks, so the plugin is
        always installed directly.
        """
        contents = plugin_source(AgentName.Opencode, resolve_bridge_command(), _OPENCODE_PLUGIN)
        if self.plugin_path.exists() and self.plugin_path.read_text() == contents:
            return []
        if not dry_run:
            atomic_write(self.plugin_path, contents)
        return [self.plugin_path]

    def uninstall(self, mode: InstallMode, *, dry_run: bool = False) -> list[Path]:
        """Delete the plugin shim, but only when it is recognizably ours.

        Exact-template matching would be too brittle (the file embeds an
        absolute path and changes across versions), so match on the plugin's
        own identifiers instead. Anything else stays put with a warning.
        """
        if not self.plugin_path.exists():
            return []
        if not _is_owned_plugin(self.plugin_path.read_text()):
            print(
                f"warning: {self.plugin_path} does not look like the agentperm plugin; leaving it in place",
                file=sys.stderr,
            )
            return []
        if not dry_run:
            self.plugin_path.unlink()
        return [self.plugin_path]


def _opencode_rule(tool: str, pattern: str) -> Rule | None:
    if tool in SHELL_TOOLS[AgentName.Opencode]:
        if pattern == "*":
            return BashCommand(("**",), trailing_wildcard=True)
        tokens = tuple(pattern.split())
        if tokens[-1:] == ("*",):
            return BashCommand(tokens[:-1], trailing_wildcard=True)
        return BashCommand(tokens, trailing_wildcard=False)
    native = native_tool(AgentName.Opencode, tool)
    if native is None:
        return None
    return NamedTool(native.capability, None if pattern == "*" else pattern)


# ``patch`` is the pre-1.1 name of ``apply_patch``; both carry the patch in ``patchText``.
_OPENCODE_PATCH_TOOLS = frozenset({"apply_patch", "patch"})


def _opencode_mcp_request(
    payload: JsonObject,
    tool_name: str,
    arguments: tuple[tuple[str, str], ...],
    cwd: Path | None,
) -> McpToolRequest | None:
    server = payload.get("mcp_server")
    if not isinstance(server, str) or not server:
        return None
    sanitized = re.sub(r"[^A-Za-z0-9_-]", "_", server)
    prefix = f"{sanitized}_"
    if not tool_name.startswith(prefix) or len(tool_name) == len(prefix):
        return None
    # The ID replaces punctuation, so prefer the tool's own name where OpenCode provides it.
    original_name = payload.get("mcp_tool")
    name = original_name if isinstance(original_name, str) and original_name else tool_name[len(prefix) :]
    return McpToolRequest(server, name, arguments, cwd)


def _opencode_decision(action: str) -> Decision | None:
    return {"allow": Decision.Allow, "ask": Decision.Ask, "deny": Decision.Deny}.get(action)
