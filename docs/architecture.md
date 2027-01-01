# Architecture

## Premise

Every coding agent (Claude Code, Codex, OpenCode, Gemini CLI, Kiro, Antigravity, Pi) has its own permission system.
Their grammars and hook contracts differ, and command-string matching does not provide one reusable
decision across compound shell syntax. agentperm centralizes that decision without pretending the
hosts have identical enforcement capabilities; those differences are listed in the
[capability matrix](capabilities.md).

agentperm replaces those configs with one policy file plus a small adapter per agent. Each adapter knows how to install a hook into its agent and how to parse the agent's hook payload into a uniform `Request`. Decision-making and shell parsing live in one place.

## Domain model

The system is built from a small set of sum-typed domain objects defined in
`src/agentperm/domain/` and re-exported from `agentperm`.

### Decision

```python
class Decision(StrEnum):
    Allow = "allow"
    Ask = "ask"
    Deny = "deny"
    NoOpinion = "no-opinion"
```

A `Verdict` is a `Decision` plus a human-readable rationale. `NoOpinion` means "the policy doesn't speak to this" — the adapter delegates to the host or its fallback permission flow.

Aggregation strictness is `Deny > Ask > Allow > NoOpinion`; this combines segments or compound
children after policy-layer precedence has selected each child verdict.

### Request

```python
class Request: ...
@dataclass(frozen=True) class ShellRequest(Request): pipeline: Pipeline; cwd: Path | None
@dataclass(frozen=True) class ToolRequest(Request): tool: str; arguments: ToolArguments; cwd: Path | None; host_only: bool
@dataclass(frozen=True) class McpToolRequest(Request): server: str; tool: str; arguments: ToolArguments; cwd: Path | None
@dataclass(frozen=True) class CompoundRequest(Request): requests: tuple[Request, ...]
@dataclass(frozen=True) class RejectedRequest(Request): rationale: str
```

Adapters translate hook payloads into semantic requests. A `ShellRequest` carries a parsed
`Pipeline`. A `ToolRequest` carries a capability such as `Write` or `WebFetch`. Adapters mark
unmapped native names as `host_only` so even a custom tool named `Read` can defer to its host.
These requests return `NoOpinion` without policy discovery or pane bypass. An `McpToolRequest`
carries the server and tool identity separately.

A `CompoundRequest` represents several effects of one operation. The CLI attaches the hook cwd
to each path-bearing child before evaluation. A `RejectedRequest` denies an unsafe mutation
without loading policy files.

### Rule

```python
class Rule(ABC): ...
@dataclass(frozen=True) class BashCommand(Rule): prefix: tuple[str, ...]
@dataclass(frozen=True) class BashOption(Rule): commands, options, rationale
@dataclass(frozen=True) class ShellPattern(Rule): raw, path, flags, value_flags, ...
@dataclass(frozen=True) class NamedTool(Rule): pattern: str
@dataclass(frozen=True) class McpToolRule(Rule): server_pattern: str; tool_pattern: str
```

`ShellPattern` is the recommended matcher for new shell rules: it matches an ordered operand path
and normalizes flags independently of their position. `BashCommand` remains the legacy positional
matcher used by existing policies and several native import adapters. `BashOption` matches a shell
command invoked with a selected option. `NamedTool` matches ordinary tools by name with an optional
trailing `*` wildcard. `McpToolRule` matches the canonical server and tool identity after each host
adapter has decoded its own MCP name.

### Policy

`Policy` is `(deny, ask, allow)` plus feature-specific policy objects. Runtime discovery preserves
each root policy as a layer with its directory anchor and included sources. Shell and pathless
requests use cwd ancestry. Structured file tools use each target's ancestry. Relative path rules are
matched from the layer anchor, while included fragments inherit their root layer's anchor. Deny
rules union into a non-overridable floor. Ask and Allow retain layer order: the nearest layer is
evaluated first, with Ask before Allow within that layer. A project Allow can therefore whitelist a
global Ask, while no Allow can bypass any Deny. Python call decisions use the same model;
redirection values use the nearest configured value.

Application-wide filenames, defaults, hook timeouts, caches, and analysis resource budgets live in
`src/agentperm/config.py`; parser and protocol semantics remain with their owning modules.

The local machine API is a versioned JSON boundary over the same rule types, canonical serializer,
policy discovery, validation, and explanation services used by the human CLI. It exposes typed
verdicts and opaque policy-source identities; clients transport rule values as arbitrary JSON and
do not implement the policy schema. Rule families publish conservative effect metadata from the
domain type itself, so a new type does not require a parallel API registry. Protocol-major changes
are explicit, while additive result fields can evolve without requiring clients to understand the
policy schema.

Reviewable edits use a backend-issued, expiring plan. `policy.plan` resolves opaque target IDs,
splices canonical rule values into JSON5 without rewriting untouched comments or formatting,
validates the prospective documents, and stores their exact before/after bytes privately.
`policy.apply` compare-and-swaps those reviewed bytes and returns a one-use undo plan;
`policy.undo` restores the originals only if the applied files are still unchanged.

## Decision flow

```
agent hook payload
       │
       ▼
adapter.parse_event   →  Request | None
       │
       ▼
target-aware policy discovery for governed requests → policy.decide(request)
       │
       ▼  (per-segment or per-child)
aggregate(verdicts)   →  Verdict
       │
       ▼
coerce_for_permission_mode  (defers entirely under Claude bypass → NoOpinion)
       │
       ▼
coerce_for_pane_bypass      (suppresses Ask + NoOpinion under per-pane bypass)
       │
       ▼
adapter.write_verdict (agent-specific JSON envelope)
```

### Aggregation

For a compound like `cat foo | head -60`, agentperm produces a `Verdict` per segment and aggregates:

- **Strictest wins.** `Deny` from any segment beats everything.
- **Allow + NoOpinion → Ask.** If at least one segment is allowed but another is unrecognized, the result escalates to `Ask`. This is the rule that prevents "I have a rule for `cat`" from silently allowing `cat foo | unknown_command`.
- **All Allow → Allow.** Every segment matched an allow rule.
- **All NoOpinion → NoOpinion.** No rule speaks; the host's native flow takes over.

`CompoundRequest` uses the same aggregation for semantic file operations, including
Allow + NoOpinion → Ask. `RejectedRequest` always denies because a claimed mutation that cannot be
translated cannot be scoped safely. An explicit Deny from any readable layer or target still wins
if another policy fails to load. Otherwise discovery raises `PolicyError` and the hook asks.

### Semantic file mutations

Adapters translate native mutation vocabulary at the boundary so policy evaluation never needs to
know whether a host called an operation `replace`, `NotebookEdit`, or `apply_patch`. Every direct
create, overwrite, or edit becomes `ToolRequest("Write", arguments, cwd)`. A patch is parsed by the
shared `adapters/apply_patch.py` translator into a `CompoundRequest` with one `Write` per target:
add, update, and delete each contribute their path; a move contributes its source and destination.

Only the patch envelope and complete target list are relevant to permissions; the host remains
responsible for validating and applying hunks. Unknown structural markers and incomplete operations
produce `RejectedRequest`, preventing a new patch dialect from silently bypassing scoped rules. The
[capability matrix](capabilities.md#tool-capabilities) records the exact host mappings.

### Redirect policy

Redirects are evaluated independently of argv:

| Redirect form | Default verdict |
|---|---|
| `2>&1`, `1>&2` (fd duplication) | `NoOpinion` |
| `2>/dev/null`, `2>>/dev/null` | `NoOpinion` (configurable) |
| `>file`, `>>file`, `&>file` | `Ask` (configurable) |
| `<file` | `NoOpinion` |

File-write verdicts are configurable via `shell.redirection` (`stdoutToFile`, `appendToFile`). `allowPaths` adds directory-level exceptions: if a redirect target resolves (through symlinks) to a path under an `allowPaths` entry, the redirect evaluates as `allow` regardless of the configured default. Paths are set globally on `shell.redirection.allowPaths` and per-rule via the rule-as-key dict form (`{"Shell(cmd)": {"allowPaths": [...]}}`). When evaluating, `allowPaths` from all matching allow rules are combined with the global list.

### Bypass — agentperm defers (Claude-specific)

Claude Code's hook payload includes `permission_mode`. When the user is in `bypassPermissions` mode they've explicitly turned permission checks off — so agentperm gets out of the way entirely:

```python
def coerce_for_permission_mode(verdict, payload, agent):
    if agent is AgentName.Claude and payload.get("permission_mode") == "bypassPermissions":
        return Verdict(Decision.NoOpinion, "bypass: deferring to host")
    return verdict
```

Claude fires `PreToolUse` hooks even in bypass mode, but agentperm returns `NoOpinion` (an empty `{}` envelope) for *everything* — `Ask`, `Allow`, even `Deny` — and lets Claude's native bypass proceed. agentperm does not second-guess a user who has explicitly chosen "skip all permissions." (The Claude write path still attaches any MCP-bypass `updatedInput`, so bypass still propagates to a downstream Codex MCP tool — see below.) If you want `deny` rules to keep biting, don't enable Claude's bypass; use [pane bypass](#pane-bypass-zellij), which *does* preserve `Deny`.

Codex uses the same payload string for `approval_policy=never`, but with different semantics: it
skips interactive `PermissionRequest` hooks while continuing to run `PreToolUse`. Agentperm therefore
does not apply Claude's coercion to Codex, and hard denies still block in full-auto/YOLO mode. Current
Codex routes code-mode nested tools through the same registry and `PreToolUse` boundary.

### MCP bypass propagation

When Claude Code is in bypass mode and calls a Codex MCP tool (`mcp__codex__*`), the downstream Codex agent's own hooks don't know about Claude Code's bypass state — their payloads carry `"permission_mode": "default"`. agentperm solves this with Claude Code's `updatedInput` hook mechanism: when a PreToolUse hook fires for an `mcp__codex__*` tool in bypass mode, agentperm injects `"approval-policy": "never"` into the tool input. Codex then runs in full-auto mode, so its `PermissionRequest` hooks never fire. `PreToolUse` hooks still fire, so Deny rules still bite for any command the parser can read.

The injection is scoped to `mcp__codex__*` because `approval-policy` is Codex's input contract; other MCP servers don't honour it, so widening the prefix would inject a meaningless key into unrelated tool calls.

```python
def _mcp_bypass_input(payload):
    if payload.get("permission_mode") != "bypassPermissions":
        return None
    tool_name = payload.get("tool_name")
    if not isinstance(tool_name, str) or not tool_name.startswith("mcp__codex__"):
        return None
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        return None
    return {**tool_input, "approval-policy": "never"}
```

This requires no configuration — it activates automatically when the hook detects bypass mode on a Codex MCP tool call.

### Pane bypass (zellij)

For users running an agent inside a [zellij](https://zellij.dev) pane, a separate coercion suppresses prompts on a per-pane basis — independent of the host agent's own bypass flag (if any). The toggle lives in a [WASM plugin](../zellij-plugin/README.md); `agentperm` only reads the flag.

```python
def coerce_for_pane_bypass(verdict, env):
    if verdict.decision not in (Decision.Ask, Decision.NoOpinion):
        return verdict, None
    pane_id = env.get("ZELLIJ_PANE_ID")
    session = env.get("ZELLIJ_SESSION_NAME")
    if not pane_id or not session:
        return verdict, None
    # ...path-traversal sanitization, dir-safety check elided...
    if not (agentperm_bypass_dir(env) / session / pane_id).exists():
        return verdict, None
    coerced = Verdict(Decision.Allow, f"pane bypass: {verdict.rationale}")
    return coerced, Coercion(by="zellij_pane_bypass", ...)
```

Differences from Claude bypass:

- **`Deny` still bites.** Pane bypass is agentperm's own "skip prompts for this pane" toggle, so it suppresses `Ask`/`NoOpinion` but still enforces your deny list — unlike Claude's bypass, where agentperm defers entirely.
- Coerces both `Ask` *and* `NoOpinion`. Codex falls through to its native prompt on the empty `{}` envelope that `NoOpinion` produces, so leaving it alone would defeat bypass for any unknown command.
- Returns a structured `Coercion` record alongside the verdict, recorded in `$AGENTPERM_TRACE` as a top-level `coercion` field. The original verdict is recoverable.
- Reads from the process environment (`os.environ`) rather than the hook payload — works for any adapter, not just Claude.
- Refuses to honor the flag if the bypass directory is group/world-writable or not owned by the current uid, and sanitizes pane id / session against path traversal.

`Deny` still bites. Full operational details (file path, env vars, TOCTOU) are in [docs/cli.md § Pane bypass](cli.md#pane-bypass).

### Inert command names

A small set of shell builtins / synthetic AST tokens have no possible OS-level side effect — they cannot create, modify, or read files; cannot fork processes; cannot mutate state visible outside the parsing shell. They split into two groups:

```
# synthetic markers — emitted by the parser, never real commands
[  [[                  synthetic from test_command (both collapse to "[")
((                     synthetic from arithmetic compound_statement

# real builtins — actual commands with no OS-level side effect
true  false  :         status setters / no-op
break  continue        loop control in the current shell
read                   binds shell variable from stdin (process-local)
export  unset          variable/function state in the current shell
echo  printf           write to fds; redirects evaluated separately
```

`_match_bash` allows the **synthetic markers** *before* user rules are consulted — they aren't real commands, so a user rule can't meaningfully target them. The **real builtins** are allowed only as a *fallback* when no user rule matches, so an explicit `deny` / `ask` / `allow` rule on one of them (e.g. `deny: Bash(echo:*)`) still takes precedence. Redirect verdicts apply per-segment via `_decide_segment`, so `echo foo > out` correctly surfaces an Ask via the redirect rule, and pipe aggregation still escalates `echo foo | unknown` to Ask.

The contract is "nothing agentperm does should turn an inert shell primitive into a permission prompt." Anything with real side effects — `cd`, `kill`, `eval`, etc. — stays under user rules. Substitutions inside an inert builtin are still extracted and evaluated independently.

## Shell parsing

Shell parsing and `Shell(...)` matching are deliberately separate. A rule is never tested against
the raw command string:

```text
hook command -> Tree-sitter Bash -> executable segments -> argv normalization -> per-segment verdict -> strictest wins
```

This is why a reviewed command remains recognizable when it moves into a pipe or `&&` chain, is
wrapped in `bash -lc` or `zsh -c`, uses another safe ordering for global flags, or spells a value as
either `--flag value` or `--flag=value`. It is also why an unknown or denied command hidden later in the
same shell program cannot inherit the first command's allow verdict. The exact argv normalization
and matching rules are specified in [Shell pattern DSL](pattern-dsl.md#5-matching-semantics).

Shell parsing lives in one function: `parse_pipeline(command: str) -> Pipeline`. It hands the string to Tree-sitter's Bash grammar and walks the AST to extract `Segment(argv, redirects)` tuples. The parser handles:

- **Pipes:** `a | b` → two segments
- **Sequences:** `a; b`, `a && b`, `a || b` → multiple segments, each evaluated independently
- **Conditionals:** `if … then … elif … else … fi` → condition + each branch's commands
- **Loops:** `for`, `select`, `while`, `until` → body commands plus the `while`/`until` condition
- **Case:** `case x in p) … ;; esac` → each case-item's body
- **Brace groups & subshells:** `{ … ; }` and `( … )` → recurse into the body
- **Negation:** `! cmd` → recurses into the wrapped command
- **Function definitions:** `foo() { … }` → body recursed at definition time so policy applies even before `foo` is invoked
- **Test / arithmetic:** `[ … ]`, `[[ … ]]`, `(( … ))` → collapsed to synthetic inert segments (`("[",)` / `("((",)`); see "Inert command names" below
- **Declarations:** `export FOO=bar`, `local`, `declare`, `readonly`, `typeset` → yielded as a normal segment with the keyword as argv[0] so `Bash(export:*)` rules match
- **Redirects:** `>`, `>>`, `<`, `2>`, `2>&1`, `&>`, `>|`, `&>>`, `<&` — captured as `Redirect(fd, op, target, is_fd_dup)`. A process/command-substitution target (`> $(…)`, `< <(…)`) is decomposed: the inner command becomes its own segment, and a write to a runtime-computed name still asks. `<<EOF` heredocs and `<<<` herestrings are dropped (input-only, no file write); substitutions inside them are still extracted
- **Environment prefixes:** `FOO=bar ls -la` — Tree-sitter marks `FOO=bar` as a `variable_assignment` and `_build_segment` skips it
- **Shell `-c` wrappers:** `bash`, `sh`, and `zsh` are recognized by basename, including absolute paths. A statically visible inner program is recursively parsed with the same Bash-compatible grammar and replaces the wrapper; unsupported shell-specific syntax asks. `-c` must end its bundle and may follow no-argument short-flag clusters drawn from `efilmnpstuvx` (`zsh -lc`, `bash -l -c`, `zsh -i -x -c`); later operands remain shell positional parameters rather than inner-command arguments. Ambiguous long or argument-taking options (`bash --norc -c`, `bash -o emacs -c`, `zsh -ocorrect`) and runtime-selected programs (`bash -c "$CMD"`) return `Ask` in normal mode
- **Exec-prefix wrappers:** `command`, `exec`, `nohup`, `setsid`, `env`, `nice`, `time` are decomposed to their inner command (`env -i FOO=bar git status` → `git status`) so a rule on the real command applies. Wrappers with leading positionals or arg-taking options we don't model (`timeout`, `sudo`, `xargs`, `nice -n N`, …) are left intact and `Ask` in normal mode — an explicit `Bash(<wrapper>:*)` rule still allow-lists them
- **Path-prefixed commands:** `/usr/bin/ls` matches a `Bash(ls:*)` rule via basename

- **Command/process substitutions:** `rm $(cat allowed)`, `cat <(sort file)` — inner commands are recursively extracted as separate segments and evaluated against the policy independently. The substitution-containing argument is dropped from the outer command's argv (its runtime value is unknowable). If all segments (outer command + inner commands) are allowed, the pipeline is allowed; if any inner command is unrecognized or denied, the aggregate verdict escalates accordingly

It refuses to parse:

- **Anything Tree-sitter reports as a shell syntax error:** parse errors → `parseable=False` → `Ask` (in normal mode)

## Limitations

agentperm primarily analyzes shell *command structure*. `Python(readonly)` adds deliberately shallow
AST inspection for literal `python -c` and Python heredoc source, but it does not prove the behavior of
called functions or inspect other interpreted languages:

- **SQL captures:** SQLGlot is isolated behind `agentperm.sql.parser`; the SQL domain and policy engine
  never depend on parser AST types. Captures originate in Shell/Python rules, the application service
  parses once per dialect/document pair, and the resulting effects/references are matched by ordinary
  deny/ask/allow precedence. Opaque parser fallbacks and dynamic source ask. Database-side behavior
  such as triggers, view definitions, grants, and function bodies remains outside the proof boundary.

- **Other interpreters and unsupported Python forms:** `perl -e "…"`, `ruby -e`, `node -e`, `awk 'prog'`, `python -m`, scripts, and interactive stdin remain argv-only. Inline Python is inspected only when an allow-side `Python(readonly)` rule is present.
- **Unrecognized executor prefixes:** the decomposed/​recognized wrapper lists (`command`, `env`, `timeout`, …) are not exhaustive. An executor not on either list (`busybox rm …`, `find . -exec rm …`) is treated as an ordinary command and returns `NoOpinion`.

`NoOpinion` defers to the host agent. Claude's explicit **bypass** makes agentperm defer entirely,
while pane bypass converts Ask/NoOpinion to Allow but preserves Deny. Codex full-auto also preserves
`PreToolUse` denies. In normal mode, an unrecognized executor returns `NoOpinion` (host decides)
while a *recognized-but-undecomposable* wrapper returns `Ask`. Treat shell rules and
`Python(readonly)` as intent classification, not a security sandbox, and don't rely on any bypass
mode as a boundary against a command crafted to evade analysis.

## Why Tree-sitter Bash

The first version of agentperm used a regex-based shell parser. It had real bugs:

- `2>&1` parsed as "write to file `1`" → false positive on file-write detection
- `cat foo 2>&1 | head -60` got the redirect attached to the wrong segment
- `bash -c "ls -la"` was unrecognized
- `FOO=bar ls` matched `FOO=bar` as the command name

Tree-sitter Bash is a maintained Bash grammar. It eliminates the regex parser's shell syntax bugs and supports shell constructs such as `for` loops. agentperm interfaces with it only inside `parse_pipeline` and the parser helpers — domain code never sees raw Tree-sitter `Node` values.

## Module layout

```
src/agentperm/
├── __init__.py           Re-export shim — all public names importable from `agentperm`
├── domain/
│   ├── model.py          Core Decision, Verdict, Rule and Request value objects
│   ├── paths.py          Tool target resolution and path glob matching
│   ├── tools.py          Native tool mappings
│   ├── mcp.py            Canonical MCP request and rule value objects
│   └── evaluation.py     Policy decision and precedence engine
├── shell.py              Tree-sitter Bash → Pipeline (parse_pipeline, segment extraction)
├── shell_tokens.py       Typed Tree-sitter token boundary
├── shell_words.py        Shell word and substitution analysis
├── shell_redirection.py  Redirect classification
├── shellpattern.py       Shell(...) DSL parser + matcher
├── pythoncode.py         Shallow AST analysis for inline Python (Python(readonly))
├── python_local_values.py  Provenance for safe mutations of fresh local containers
├── command_arguments.py  Typed argparse namespace
├── hook_passthrough.py   Transparent unresolved-hook relay
├── json_boundary.py      Checked JSON/JSONC decoding
├── sql/                  SQL domain, document adapters, SQLGlot boundary, policy service
│   ├── python_adapters.py  Library-specific Python-to-SQL unwrapping
│   ├── python_analysis.py  Python SQL capture orchestration and policy evaluation
│   └── python_capture.py   Bounded static SQL-source resolution
├── rules.py              Rule parsing: string/dict → Rule objects
├── mcppattern.py         MCP identity pattern parsing and matching
├── policy.py             Policy file I/O (load, save, merge)
├── policy_includes.py    Include validation and glob expansion
├── scoped_policy.py      Target-aware policy discovery and decisions
├── cli.py                CLI entry point (install, uninstall, import, init, validate, why, check, edit)
├── validate.py           Policy linting (`agentperm validate`)
├── templates/            Bundled rule templates (`agentperm init`)
├── errors.py             PolicyError exception
├── fileio.py             read_json, atomic_write
└── adapters/
    ├── __init__.py       Adapter registry + select_adapter dispatch
    ├── base.py           AgentAdapter ABC + shared hook-config helpers
    ├── apply_patch.py    Shared Codex and OpenCode patch translation
    ├── antigravity.py    Google Antigravity adapter
    ├── claude.py          Claude Code adapter
    ├── codex.py           Codex CLI adapter
    ├── opencode.py        OpenCode adapter
    ├── pi.py              Pi adapter
    ├── gemini.py          Gemini CLI adapter
    └── kiro.py            Kiro CLI / IDE adapter
```

## Type safety

The codebase runs under `basedpyright` strict mode with explicit `Any` and unknown types rejected.
JSON values are typed as `JsonValue` (a recursive union of scalars, lists and mappings).
`tree-sitter-bash`, SQLGlot, TOML and JSON inputs are narrowed at dedicated seams, so domain code
downstream sees only typed values.

---

Back to the [docs index](README.md).
