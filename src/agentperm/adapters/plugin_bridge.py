"""JavaScript shared by the plugins agentperm installs inside OpenCode and pi."""

from __future__ import annotations

import json

from ..config import HOOK_TIMEOUTS
from ..domain import AgentName

PLUGIN_MARKER = "// Managed by agentperm"

# The check must not block: OpenCode serves every session from one process.
# Bridge failures (missing binary, crash, timeout, bad JSON) throw, so callers fail closed.
_BRIDGE_SOURCE = """
const VALID_STATUSES = new Set(["allow", "ask", "deny"]);

function runBridge(event, payload, env) {
  return new Promise((resolve, reject) => {
    const child = execFile(
      bridge,
      ["check", "--agent", AGENT, "--event", event],
      { env, timeout: TIMEOUT_MS, killSignal: "SIGKILL" },
      (error, stdout) => (error ? reject(error) : resolve(stdout)),
    );
    child.stdin.on("error", () => {});
    child.stdin.end(JSON.stringify({ hook_event_name: event, ...payload }));
  });
}

function isVerdict(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  if (Object.keys(value).length === 0) return true;
  return VALID_STATUSES.has(value.status) && (value.reason === undefined || typeof value.reason === "string");
}

// Returns { status, reason }, or {} when the policy has no opinion.
async function checkPolicy(event, payload, env = process.env) {
  let verdict;
  try {
    verdict = JSON.parse(await runBridge(event, payload, env));
  } catch (error) {
    const cause = error.killed ? "timed out" : (error.code ?? error.message);
    throw new Error(`agentperm: policy check failed (${cause})`);
  }
  if (!isVerdict(verdict)) throw new Error("agentperm: policy check returned an invalid verdict");
  return verdict;
}
"""


def plugin_source(agent: AgentName, bridge: str, body: str) -> str:
    """Return a complete plugin: the policy check for ``agent`` followed by its host-specific ``body``.

    ``bridge`` is JSON-quoted so a path containing backslashes or quotes stays a valid JS string.
    """
    return (
        f"{PLUGIN_MARKER}\n"
        'import { execFile } from "node:child_process";\n\n'
        f"const bridge = {json.dumps(bridge)};\n"
        f"const AGENT = {json.dumps(agent.value)};\n"
        f"const TIMEOUT_MS = {HOOK_TIMEOUTS[agent]};\n"
        f"{_BRIDGE_SOURCE}{body}"
    )
