# Capability matrix

agentperm exposes one policy language, but host hook APIs are not identical. This page states the
actual coverage and enforcement behavior so “supported” never implies false parity.

**Legend:** ✓ fully represented by the current adapter · ◐ supported with the limitation shown · —
not available from that host or adapter.

## Policy coverage

| Capability | Claude Code | Codex CLI | OpenCode | Gemini CLI | Kiro | Antigravity | Pi |
|---|---:|---:|---:|---:|---:|---:| ---: |
| Structural Shell rules | ✓ `Bash` | ◐ `Bash`; per-call workdir unavailable to hooks | ✓ `shell` / `bash` | ✓ shell tools | ✓ shell aliases | ✓ `run_command` | ✓ `bash` |
| [Tool capabilities](#tool-capabilities) | ✓ | ◐ Codex text reads use its shell | ✓ | ✓ | ✓ CLI and IDE | ✓ | ✓ |
| Canonical `MCP(server.tool)` rules | ✓ | ✓ | ✓ config-aware shim | ✓ | ✓ | ◐ lazy calls + single-`_` eager names | ✓ `mcp__server__tool` |
| Scoped `Read` | ✓ | ◐ `view_image` and pre-0.129 file tools | ✓ | ✓ | ✓ | ✓ | ✓ |
| Semantic `Write` | ✓ | ✓ patch add/update/delete/move | ✓ | ✓ | ✓ | ✓ | ✓ |
| Multi-file/move aggregation | — native calls are individual | ✓ | ✓ for patchText | — native calls are individual | — native call has one path | — native calls are individual | — native calls are individual |
| `Python(readonly)` for shell calls | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Semantic SQL captures in Shell/Python | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Layered policy precedence | ✓ shared engine | ✓ shared engine | ✓ shared engine | ✓ shared engine | ✓ shared engine | ✓ shared engine | ✓ shared engine |
| Native-policy import | ✓ | ✓ | ✓ | — | ✓ | — | — no native policy |
| Direct installation | ✓ | ✓ | ✓ plugin | ✓ | ✓ | ✓ | ✓ extension |
| Rulesync installation | ✓ | ✓ | — plugin remains direct | ✓ | ◐ mode ignored; direct hooks | ◐ mode ignored; direct hooks | — extension remains direct |

“All tools” means every tool event the host sends to the installed hook. It does not include actions
that bypass the host hook system.

Layered precedence means every Deny remains effective, while the nearest matching Ask/Allow wins;
inside one file, Ask precedes Allow.

Codex can execute a shell command in a per-call `workdir` while reporting only the turn/session cwd
to hooks. Shell rules still match the command, but directory policy discovery cannot use the
effective execution directory. See [Codex per-command working directories](adapters.md#per-command-working-directories).

`Python(readonly)` is syntax-aware: it parses literal inline Python with the standard-library AST.
SQL captures use SQLGlot plus explicit dialect policy and fail closed on opaque syntax. See
[Semantic SQL policies](sql-policy.md).

## Enforcement behavior

| Behavior | Claude Code | Codex CLI | OpenCode | Gemini CLI | Kiro | Antigravity | Pi |
|---|---|---|---|---|---|---| --- |
| Hook stage | PreToolUse | PreToolUse + PermissionRequest | before each tool + permission decision; OpenCode 1 before each tool only | BeforeTool | PreToolUse | PreToolUse | `tool_call` extension |
| Allow | explicit pre-approval | emitted at PermissionRequest | permission hook approves; pre-hook is deny-only | explicit allow | exit 0 / host proceeds | `auto_approve` (honors explicit Antigravity rules) | tool runs |
| Ask | native prompt | falls through to native prompt | falls through to native prompt | host API cannot request approval; blocks with an approval-required reason | structured ask | `force_ask` | extension confirm dialog; blocks without UI |
| Deny | pre-execution block | PreToolUse veto; PermissionRequest also denies | pre-execution exception; permission hook also denies | pre-execution block | structured deny | `deny` | pre-execution block |
| No opinion | native flow | native flow | native flow | native flow | exit 0 / native flow | `allow` (delegates to Antigravity) | read-only tools run; others use the extension confirm dialog |
| Recognized malformed operation | generic payload defers | unparseable patch denies | unparseable patch or failed policy check denies | generic payload defers | missing shell command asks/blocks | missing `CommandLine` denies | generic payload defers |
| Host bypass | Claude `bypassPermissions` makes agentperm defer entirely | full-auto skips prompts; PreToolUse Deny preserved | none in payload | none in payload | none in payload | none in payload | none in payload |
| Pane bypass | Ask/NoOpinion → Allow; Deny preserved | same | not supported | same | same | same | same |

Gemini cannot preserve the interactive distinction between Ask and Deny through its current
pre-tool hook contract. Kiro receives distinct structured permission decisions and rationales.

## Tool capabilities

Policies name capabilities, never native tool spellings. Each adapter resolves every native tool
below, including names from older host releases, before a rule is matched. Unmapped tools
such as `update_steps` and `ask_question` defer to the host without loading policy files, even
with pane bypass enabled. The `"*"` rule matches only mapped capabilities. See
`src/agentperm/domain/tools.py` for native names and `adapters/apply_patch.py` for patches.

| Capability | Claude Code | Codex CLI | Gemini CLI | OpenCode | Kiro | Antigravity | Pi |
|---|---|---|---|---|---|---| --- |
| `Read` | `Read`, `NotebookRead`, `Glob`, `Grep`, `LS` | `view_image`, `read_file`, `list_dir`, `grep_files` | `read_file`, `read_many_files`, `list_directory`, `glob`, `grep_search`, `search_file_content` | `read`, `list`, `glob`, `grep` | `read`, `fs_read`, `fsRead`, `glob`, `grep`, `read_file`, `readFile`, `read_files`, `readMultipleFiles`, `read_code`, `readCode`, `list_directory`, `listDirectory`, `file_search`, `fileSearch`, `grep_search`, `grepSearch` | `read_file` | `read`, `ls`, `find`, `grep` |
| `Write` | `Write`, `Edit`, `MultiEdit`, `NotebookEdit` | `apply_patch` | `write_file`, `replace` | `edit`, `write`, `multiedit`, `apply_patch`, `patch` | `write`, `fs_write`, `fsWrite`, `fs_append`, `fsAppend`, `str_replace`, `strReplace`, `edit_code`, `editCode`, `semantic_rename`, `smart_relocate`, `delete_file`, `deleteFile` | `write_file`, `edit_file` | `edit`, `write` |
| `WebFetch` | `WebFetch` | — | `web_fetch` | `webfetch` | `web_fetch`, `webFetch` | — | — |
| `WebSearch` | `WebSearch` | — hosted, not hooked | `google_web_search` | `websearch` | `web_search`, `webSearch`, `remote_web_search` | `search_web` | — |
| `Skill` | `Skill` | — | `activate_skill` | `skill` | — | — | — |
| `AWS` / `Code` / `Knowledge` | — | — | — | — | `aws`, `use_aws`, `useAws` / `code` / `knowledge` | — | — |
| Shell rules | `Bash` | `Bash` | `run_shell_command` | `shell`, `bash` | `shell`, `execute_bash`, `execute_cmd`, `executeBash`, `executeCmd`, `run_command`, `runCommand` | `run_command` | `bash` |

PowerShell (Claude `PowerShell`, Kiro `execute_pwsh`/`executePwsh`, Pi `powershell`) is never analysed as a POSIX
shell command: it always asks. Since 0.129 Codex performs textual file reads, listing, and search
through `exec_command`; `view_image` remains a native `Read` tool. Shell commands remain `Shell`
requests regardless of the programs or paths they contain; `Read` rules govern only structured
native file tools.

Scoped rules match each tool's own target: its path fields, the listed directory (`src/*`), the
searched tree (`src/**`, or the working directory), or a glob's pattern beneath its root. Any
native operation that creates, overwrites, edits, deletes, or moves a file is a `Write` on that
path, and a patch move is a `Write` on both the source and the destination.

Multi-file patches become one compound request. Every child is evaluated and the strictest verdict
wins. A malformed patch that claims to mutate files but cannot be translated becomes a rejected
request and is denied. File paths are resolved from the hook cwd, normalized through `.` and `..`,
and resolved through existing symlinks. Agentperm discovers policy from every target's ancestry;
relative scoped rules match from the directory containing their root policy.

These capabilities cover native file tools, not filesystem access performed by arbitrary shell
commands. Shell redirects are governed separately by `shell.redirection`; programs that read or
write files must be constrained by their Shell rules or an external sandbox.

## Installation and import details

- Claude, Codex, and Gemini support direct or Rulesync hook configuration.
- OpenCode always uses `~/.config/opencode/plugins/agentperm.js` because Rulesync has no matching
  plugin schema.
- Kiro installs its custom-agent and standalone hooks directly regardless of selected mode.
- Antigravity installs its global hook directly in both modes.
- Pi always uses the global extension `~/.pi/agent/extensions/agentperm.ts` (or `$PI_CODING_AGENT_DIR/extensions/agentperm.ts`); pi has no hook config.
- Import is additive and writes only the global agentperm policy. Native files remain unchanged.

Exact payloads and response envelopes are in [adapter notes](adapters.md). Operational paths are in
the [CLI reference](cli.md).
