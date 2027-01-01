# Adapter notes

Each agent has its own hook protocol, payload shape, and verdict envelope. The adapters in
`src/agentperm/adapters/` translate between them and agentperm's uniform `Request` / `Verdict`
types. For the user-facing comparison, start with the [capability matrix](capabilities.md); this
document is the wire-level contract for maintainers.

## Claude Code

**Hook:** `PreToolUse` in `~/.claude/settings.json`, matcher `*`. In rulesync mode, the same entry is merged into `claudecode.hooks.preToolUse` of `~/.rulesync/hooks.json`. `install` also strips any agentperm entry from `permissionRequest` — Claude doesn't fire that event, but older configs sometimes contain a stale entry there. `uninstall` strips both events from whichever config it finds them in.

**Payload shape:**
```json
{
  "session_id": "...",
  "transcript_path": "...",
  "cwd": "/path/to/cwd",
  "permission_mode": "default" | "plan" | "acceptEdits" | "bypassPermissions",
  "hook_event_name": "PreToolUse",
  "tool_name": "Bash",
  "tool_input": { "command": "..." },
  "tool_use_id": "..."
}
```

**Verdict envelope:**
```json
{
  "hookSpecificOutput": {
    "hookEventName": "PreToolUse",
    "permissionDecision": "allow" | "ask" | "deny",
    "permissionDecisionReason": "<rationale>"
  }
}
```

`NoOpinion` emits an empty `{}` and Claude falls back to its native permission flow (which honors `~/.claude/settings.json` `permissions.allow / ask / deny`).

### Bypass mode

Claude Code's `permission_mode == "bypassPermissions"` means the user has turned permission checks off. agentperm defers entirely: it emits `NoOpinion` (an empty `{}`) for **every** decision — `Ask`, `Allow`, and `Deny` alike — and lets Claude's native bypass proceed. agentperm does not second-guess an explicit bypass. (Claude still fires `PreToolUse` hooks in bypass; returning `{}` is how agentperm stays out of the way.) The MCP-bypass `updatedInput` below is still attached on the way out. If you want `deny` rules to keep biting, use pane bypass instead of Claude's bypass.

### MCP bypass propagation

When Claude Code calls an MCP tool (e.g. `mcp__codex__codex`) in bypass mode, agentperm uses `updatedInput` to inject `"approval-policy": "never"` into the tool input. This causes the downstream agent (Codex) to run in full-auto mode — its `PermissionRequest` hooks don't fire, so agentperm doesn't prompt. `PreToolUse` hooks still fire, so Deny rules still apply. See [architecture — MCP bypass propagation](architecture.md#mcp-bypass-propagation).

### Concatenation, not merging

Claude Code concatenates hooks across user (`~/.claude/settings.json`), project (`<repo>/.claude/settings.json`), and local (`<repo>/.claude/settings.local.json`) scopes. If the hook is registered at user scope and a stale entry survives at project scope, **both will fire**. `install` and `uninstall` remove agentperm entries from the files they write to, but they can't reach into other scopes. If you have stale entries from an older install, edit those settings files manually or delete the entries.

## Codex CLI

**Hooks:** `PreToolUse` and `PermissionRequest`, both with matcher `.*`, in `~/.codex/hooks.json`. In rulesync mode, both events are merged into `codexcli.hooks.{preToolUse,permissionRequest}` of `~/.rulesync/hooks.json` with the same matcher.

Codex requires `[features].hooks = true` in `~/.codex/config.toml`. `install` sets this automatically in direct mode; in rulesync mode, it's rulesync's responsibility — agentperm does not touch `config.toml`. `uninstall` strips the hook entries but leaves the feature flag: it is inert without entries, and other tools may rely on it.

### Two events, two roles

- **`PreToolUse`:** fires before hook-capable tools, including Bash and `apply_patch`. agentperm only emits a verdict here if the decision is `Deny` — this is the fast-path for hard denies. Allow / Ask / NoOpinion fall through to Codex's normal permission flow. Code-mode nested tools traverse the same registry and hook boundary, so a nested `apply_patch` is checked before execution too.
- **`PermissionRequest`:** fires when Codex would otherwise prompt the user. Here agentperm can emit `allow` (silently approve) or `deny` (silently reject); other decisions fall through to the prompt.

This split mirrors Codex's design: `PreToolUse` is for vetoes, `PermissionRequest` is for approvals.
Under Codex full-auto/YOLO (`approval_policy=never`), `PermissionRequest` is skipped and the hook
payload reports `permission_mode: "bypassPermissions"`, but `PreToolUse` still runs and Agentperm
continues to enforce hard denies. The similarly named Claude mode has deliberately different semantics.

### Per-command working directories

Codex execution tools can honor a per-call `workdir`, but current `PreToolUse` and
`PermissionRequest` payloads report the turn/session directory as top-level `cwd` and reduce Bash
`tool_input` to `{ "command": ... }`. Agentperm therefore cannot see the effective execution
directory. If Codex starts in `/code` and runs `just check` with `workdir: "/code/project"`,
Agentperm loads shell policy through `/code`, not `/code/project`; a rule that exists only in
`/code/project/.agent-permissions.jsonc` cannot approve or deny that shell request.

Structured file operations with absolute target paths remain target-aware: Agentperm discovers
policy from each target's ancestry. Relative file targets still resolve from the reported hook cwd.
The limitation also affects shell reads and mutations whenever their applicable policy exists only
beneath the effective workdir.

The upstream gaps are tracked for
[`PreToolUse`](https://github.com/openai/codex/issues/32360) and
[`PermissionRequest`](https://github.com/openai/codex/issues/48064). Until Codex supplies a stable,
host-resolved execution directory, start Codex in the repository whose shell policy should apply.
An upstream change that makes top-level `cwd` the effective execution directory will work without
an Agentperm change. An additive field such as the proposed `tool_cwd` or a nested execution-context
`cwd` will require Agentperm to adopt that field before repository policy discovery can use it.

### Pass-through to other PermissionRequest integrations

Codex starts separate matching synchronous handlers for one event concurrently. Consequently, an
integration that needs to observe whether a human prompt remains cannot run as a separate
`PermissionRequest` handler. Configure it after Agentperm with `--passthrough`:

```sh
agentperm check --agent codex --event PermissionRequest \
  --passthrough notification-tool hook --agent codex PermissionRequest
```

Agentperm returns immediately for allow or deny. For ask, no opinion, or input it cannot interpret,
it invokes the remaining command directly (without a shell), sends the exact original hook input to
its stdin, and relays stdout, stderr and exit status unchanged. Agentperm does not identify or import
the downstream tool. In RuleSync mode, keep the composed command as the single entry in
`codexcli.hooks.permissionRequest` in `~/.rulesync/hooks.json`, rather than editing the generated
Codex file.

**`PermissionRequest` payload (Codex CLI 0.128+):**
```json
{
  "session_id": "...",
  "turn_id": "...",
  "transcript_path": "...",
  "cwd": "/path/to/cwd",
  "hook_event_name": "PermissionRequest",
  "model": "...",
  "permission_mode": "default" | "bypassPermissions",
  "tool_name": "Bash" | "apply_patch" | "mcp__...",
  "tool_input": { "command": "..." }
}
```

The shape mirrors Claude's `PreToolUse`. The legacy `{"permission": {"type": ..., "metadata": {"command": ...}}}` envelope from earlier Codex builds is still parsed for back-compat.

**Allow envelope:**
```json
{ "hookSpecificOutput": { "hookEventName": "PermissionRequest", "decision": { "behavior": "allow" } } }
```

**Deny envelope:**
```json
{ "hookSpecificOutput": { "hookEventName": "PermissionRequest", "decision": { "behavior": "deny", "message": "<rationale>" } } }
```

### Native rules import

Codex's allow-list lives in `.rules` files using a `prefix_rule(pattern=[...], decision="allow|prompt|forbidden")` DSL. `import` reads `~/.codex/rules/*.rules` and converts each `prefix_rule` into a `BashCommand` rule.

## OpenCode

**Plugin:** `~/.config/opencode/plugins/agentperm.js`, for OpenCode 2 and for OpenCode 1.18.29 or
newer. It is tested with 2.2.7; older 2.x releases lack some of the permission events described
below. It shells out to the Python binary, whose absolute path is resolved at install time so GUI
launches with a sparse `PATH` still find it. It is always installed directly: rulesync has no schema
for OpenCode's permission hooks. `uninstall` deletes the file only when it is recognizably
agentperm's own; anything else stays put with a warning. OpenCode loads plugins at startup, and
skips one that fails to load without telling you.

One file serves both versions: OpenCode 2 calls the default export's `setup`, OpenCode 1 its `server`.

| | OpenCode 2 | OpenCode 1 |
|---|---|---|
| Every tool call, before it runs | `execute.before`: throws on Deny | `tool.execute.before`: throws on Deny |
| Allow and Ask | `evaluate`: sets the permission effect | not enforced |

OpenCode 1 never calls its `permission.ask` hook, so there its own permissions decide everything
that agentperm does not deny.

Both versions fail closed: when the policy check crashes, times out, or returns an invalid verdict,
the tool is blocked with an `agentperm:` reason.

**OpenCode 2 details**

- `execute.before` also covers subagents and the MCP calls that Code Mode makes inside `execute`.
- `evaluate` runs after OpenCode's own rules and before any prompt. It overrides `allow`, `ask` and
  saved "Always allow" approvals, but a native `deny` is final. It describes a shell command only as
  separate parts, so the plugin applies the verdict it reached on the whole command.
- MCP calls and web fetches are judged by the input in the permission request, because Code Mode runs
  many under one call ID and a fetch can be redirected. OpenCode cannot prompt for a redirect, so
  Ask blocks it.
- A read is judged again when OpenCode opens a similarly named file because the requested one is
  missing.
- OpenCode requests no permission for a shell command that only changes directory, so the plugin
  requests it when the policy says Ask. Early 2.0 releases have no API for that and block it.
- An MCP tool's server and name come from OpenCode's tool list. Tools of servers whose names differ
  only in punctuation are blocked, because OpenCode cannot tell them apart. OpenCode 1 has no list,
  so there the longest configured server name that matches the tool's prefix is assumed.
- `external_directory` requests are left to OpenCode.
- A shell call's `workdir` selects the policy, as it does the directory the command runs in.
- `opencode run` has nobody to ask, so OpenCode rejects Ask.
- [Pane bypass](cli.md#pane-bypass) does not apply. One background process serves the sessions of
  every pane, so it cannot tell which pane a request came from.

**Pre-execution payload (synthetic — assembled by the plugin):**
```json
{
  "cwd": "<directory>",
  "hook_event_name": "tool.execute.before",
  "tool_name": "shell" | "bash" | "edit" | "write" | "patch" | "<tool>",
  "tool_input": { "command": "...", "path": "...", "patchText": "..." },
  "mcp_server": "<configured server name, for MCP tools>",
  "mcp_tool": "<the server's own name for the tool, from OpenCode 2>"
}
```

**Verdict envelope:**
```json
{ "status": "allow" | "ask" | "deny", "reason": "<rationale>" }
```

`NoOpinion` emits `{}` and the plugin leaves OpenCode's decision untouched. OpenCode 2 allows every
tool unless its own `permissions` say otherwise, so a command no rule matches runs without a prompt.
To be asked about those instead, set OpenCode's own default in `~/.config/opencode/opencode.json`:

```json
{ "permission": { "bash": "ask", "edit": "ask" } }
```

Commands agentperm allows still run without a prompt, and Deny still blocks. OpenCode's `--auto`
(`--yolo`) approves every Ask, but never a Deny.

### Tool name canonicalization

OpenCode's tool ids and permission keys (`read`, `grep`, `edit`, …) resolve to [capabilities](capabilities.md#tool-capabilities) both when importing native rules and when parsing hook payloads. The plugin also records configured MCP server names so an underscore-qualified OpenCode tool can be separated without guessing at underscores in the server name. The policy file uses one canonical naming convention across all adapters.

## Pi

**Extension:** `~/.pi/agent/extensions/agentperm.ts` (or `$PI_CODING_AGENT_DIR/extensions/agentperm.ts`
when `PI_CODING_AGENT_DIR` is set). Pi has no hook config or permission prompts;
its TypeScript extensions run inside the agent. agentperm installs a small global extension that
shells out to the Python binary from pi's `tool_call` event, regardless of mode. Like OpenCode, the
bridge path is resolved at install time, and both `install` and `uninstall` check extension ownership
so a user-authored `agentperm.ts` is never overwritten or deleted.

**Payload (synthetic — assembled by the extension):**
```json
{
  "cwd": "<ctx.cwd>",
  "hook_event_name": "tool_call",
  "tool_name": "bash" | "read" | "edit" | "write" | "grep" | "find" | "ls" | "mcp__<server>__<tool>" | "<tool>",
  "tool_input": { "command": "...", "path": "..." }
}
```

**Verdict envelope:** `{ "status": "allow" | "ask" | "deny", "reason": "<rationale>" }`, or `{}`
for NoOpinion. The extension blocks Deny, shows pi's confirm dialog for Ask, and blocks Ask when pi
runs without a UI (print, JSON, or RPC mode). Because pi has no native flow to fall back to, the
extension supplies one for NoOpinion: `read`, `grep`, `find`, and `ls` run, every other tool asks.
User `!` commands are not agent tool calls and are not checked.

Pi names MCP tools `mcp__<server>__<tool>` after replacing every character other than letters,
digits, and `_` in the server name with `_`, so a server named `dev-radius` reaches policy as
`dev_radius`.

## Antigravity

`agentperm install` writes the `agentperm` hook group to `~/.gemini/config/hooks.json` for the
Antigravity app, CLI, and IDE. `PreToolUse` checks shell commands, file reads and writes, web
searches, and MCP calls with an identifiable server and tool. Eager MCP names with multiple
underscores and host-only tools without a policy capability (such as `update_steps` or
`ask_question`) defer directly to Antigravity without loading policy files. Default lazy-loaded
MCP calls supply the server and tool separately and support underscores in either name.

Agentperm maps Allow to `auto_approve` (which honors explicit Antigravity rules), Ask to
`force_ask`, Deny to `deny`, and NoOpinion to `allow` (which delegates to Antigravity).
[Google Antigravity hook reference](https://antigravity.google/docs/hooks#pretooluse)

## Gemini CLI

**Hook:** `BeforeTool` in `~/.gemini/settings.json`, matcher `.*`, timeout `30000` ms. In rulesync mode, the entry is merged into `geminicli.hooks.preToolUse` of `~/.rulesync/hooks.json` (rulesync maps `preToolUse` → Gemini's `BeforeTool` event when it materialises per-tool configs); the embedded hook command still uses `--event BeforeTool` since that's what Gemini fires at runtime. Gemini's hook timeout is in milliseconds, unlike Claude/Codex which use seconds. `uninstall` strips the `BeforeTool` entry.

**Payload shape:**
```json
{
  "session_id": "...",
  "tool_name": "run_shell_command" | "read_file" | ...,
  "tool_input": { "command": "..." },
  "hook_event_name": "BeforeTool"
}
```

**Verdict envelope:**
```json
{ "decision": "allow" | "deny", "reason": "<rationale>" }
```

`BeforeTool` cannot prompt the user — it only allows or denies. agentperm maps `Ask` to `deny` with a `"approval required: ..."` reason so the user sees why the tool was blocked. `NoOpinion` emits `{}` and Gemini falls back to its native flow.

`import` is not yet implemented for Gemini.

## Kiro CLI / IDE

**Hook:** `PreToolUse`. `install` merges an embedded hook into every existing custom agent configuration in both the active global profile and the current Git workspace. It does not create `agents/kiro_default.json`: Kiro's built-in default agent is held in memory and cannot be edited. Current Kiro and the IDE are covered by the global standalone hook `~/.kiro/hooks/agentperm.json`. If `KIRO_HOME` is set, global locations are resolved beneath that directory. Rerun `install` after creating a new custom agent. `uninstall` strips the embedded entries from every custom-agent file and deletes the standalone hook file unless it holds hooks that aren't agentperm's.

**Payload shape:**
```json
{
  "hook_event_name": "preToolUse",
  "cwd": "/path/to/cwd",
  "session_id": "...",
  "tool_name": "shell",
  "tool_input": { "command": "..." }
}
```

**Verdict protocol:** Agentperm exits 0 and emits Kiro's structured `PreToolUse` envelope for
`Allow`, `Ask`, or `Deny`, including the rationale. `NoOpinion` emits an empty `{}` so Kiro's native
permission handling takes over.

A shell event with no string `tool_input.command` becomes an unparseable Shell request. Its Ask
verdict is therefore emitted as a structured Ask instead of silently treating the event as an
empty operation.

### Tool name canonicalization

Kiro's CLI tools, their legacy aliases (`fs_read`, `execute_bash`, …), and the IDE's tools
(`str_replace`, `list_directory`, …) resolve to [capabilities](capabilities.md#tool-capabilities)
or to Shell requests; `@server/tool` becomes the canonical `{server, tool}` MCP identity.

### Native rules import

`import` reads the active Kiro profile's `agents/*.json` (`$KIRO_HOME/agents` when set, otherwise `~/.kiro/agents`) and extracts:

- **`allowedTools`** — exact names and losslessly representable trailing-`*` prefix patterns become capability or MCP allow rules. Shell aliases, tools without a capability, and Kiro-only suffix/`?` wildcard forms are skipped rather than imported with different semantics.
- **`toolsSettings.shell.allowedCommands`** — each simple pattern becomes a `BashCommand` allow rule.
- **`toolsSettings.shell.deniedCommands`** — each simple pattern becomes a `BashCommand` deny rule.

## MCP tool canonicalization

Every adapter decodes its host's MCP spelling into a shared `{server, tool}` request. Policy never
contains a host-native spelling:

| Host | Native example | Canonical rule |
|---|---|---|
| Claude Code | `mcp__coderift__find_symbol` | `MCP(coderift.find_symbol)` |
| Codex CLI | `coderift.find_symbol` or its hook-qualified form | `MCP(coderift.find_symbol)` |
| OpenCode | `coderift_find_symbol` plus configured-server metadata | `MCP(coderift.find_symbol)` |
| Gemini CLI | `mcp_coderift_find_symbol` | `MCP(coderift.find_symbol)` |
| Kiro | `@coderift/find_symbol` | `MCP(coderift.find_symbol)` |
| Pi | `mcp__coderift__find_symbol` | `MCP(coderift.find_symbol)` |

`MCP(coderift.*)`, arbitrary `*` placement, `{a,b}` alternatives, and escaped pattern characters
therefore behave identically across hosts. Adapter-specific parsing remains inside each adapter.

Native-rule import uses the same boundary where it is unambiguous: Claude
`mcp__server__tool` entries and Kiro `@server/tool` entries become canonical `MCP(server.tool)`
rules. Codex has no MCP permission entries in its imported `.rules` format, Gemini import is not
implemented, and OpenCode's flattened permission keys are not converted during import because they
cannot be separated safely without runtime server metadata. OpenCode runtime enforcement is fully
supported by the config-aware plugin shim.

Kiro uses regex patterns for commands (anchored with `\A`/`\z`). `import` converts simple prefix patterns (e.g. `git status`, `git push.*`) but skips entries with complex regex metacharacters like alternation or character classes.

### Hook file format (v3 + IDE)

The standalone hook file at `~/.kiro/hooks/agentperm.json`:

```json
{
  "version": "v1",
  "hooks": [
    {
      "name": "agentperm",
      "trigger": "PreToolUse",
      "matcher": ".*",
      "action": {
        "type": "command",
        "command": "/path/to/agentperm check --agent kiro --event preToolUse"
      },
      "timeout": 30,
      "enabled": true
    }
  ]
}
```

Custom Kiro CLI agents also receive an embedded `hooks.preToolUse` entry with the glob matcher `"*"`. Both global agents in `$KIRO_HOME/agents` and project agents in the current Git workspace's `.kiro/agents` directory are updated. Project-scope standalone hooks can be placed at `.kiro/hooks/agentperm.json` in a workspace root.

## Semantic file-operation translation

The shared table in `src/agentperm/domain/tools.py` maps ordinary file mutations to `Write`.
Codex and OpenCode parse `apply_patch` separately, including OpenCode's older `patch` name.
Every target requires a `Write` decision, including both ends of a move. Legacy Codex permission
metadata can supply a patch command or explicit paths. Mixed or incomplete targets are denied.
OpenCode requires `patchText` in both current and legacy hooks.

The CLI attaches the hook cwd to every child request, resolves each target, and loads the target's
ancestor policies. Relative rule patterns use each root policy's directory rather than the agent
cwd. Scoped matching normalizes traversal and resolves existing symlinks. An apply-patch payload
with an invalid envelope, unknown marker, empty path, invalid move, or no operation becomes
`RejectedRequest` and denies. See
[Capabilities: tool capabilities](capabilities.md#tool-capabilities) for the full mapping.

## Adapter contract

If you want to add a new agent, the contract is in `AgentAdapter`:

```python
class AgentAdapter(ABC):
    name: ClassVar[AgentName]
    def install(self, mode: InstallMode, *, dry_run: bool = False) -> list[Path]: ...
    def uninstall(self, mode: InstallMode, *, dry_run: bool = False) -> list[Path]: ...
    def import_native_rules(self) -> Iterator[tuple[Decision, Rule]]: ...
    def parse_event(self, payload: JsonObject, event_name: str) -> Request | None: ...
    def write_verdict(self, verdict: Verdict, event_name: str) -> int: ...
```

`install` wires agentperm into the agent's hook config under the requested `mode` (Rulesync or Direct) and returns the list of paths it touched (empty if already up to date); `uninstall` is its inverse and must remove exactly what `install` wrote. `parse_event` translates the agent's payload into a `Request`. `write_verdict` serializes a `Verdict` into the agent's expected native envelope and returns a process exit code. `import_native_rules` is optional.

Adapter decisions, hook contracts and installation lifecycles are covered in the corresponding
`tests/test_adapter_decisions.py`, `tests/test_hook_contracts.py`, `tests/test_hook_installation.py`
and `tests/test_hook_uninstallation.py` suites.

---

Back to the [docs index](README.md).
