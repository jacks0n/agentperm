"""Policy file I/O: load, save, merge."""

from __future__ import annotations

import json
import os
import subprocess
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field, replace
from importlib import resources
from pathlib import Path

from .config import DEFAULT_TEMPLATES as DEFAULT_TEMPLATES
from .config import POLICY_VERSION, TEMPLATE_SUFFIX
from .domain import (
    POLICY_FILENAME,
    Decision,
    JsonObject,
    JsonValue,
    Policy,
    PythonCallPolicy,
    RedirectionPolicy,
    Rule,
    ShellPattern,
)
from .errors import PolicyError
from .fileio import atomic_write
from .json_boundary import decode_jsonc
from .policy_includes import expand_include, include_patterns
from .rules import parse_rule

_REDIRECT_DECISION_VALUES = frozenset({Decision.Allow.value, Decision.Ask.value, Decision.Deny.value})


@dataclass(frozen=True)
class PolicyFile:
    """Round-trips ``.agent-permissions.jsonc`` data, preserving fields we don't model."""

    policy: Policy
    raw: JsonObject = field(default_factory=dict)


@dataclass(frozen=True)
class PolicyLayer:
    """One discovered root policy, its include sources, and path-matching anchor."""

    root: Path
    anchor: Path
    sources: tuple[Path, ...]
    policy: Policy


def load_policy_file(path: Path) -> PolicyFile:
    """Load one policy document without following its ``include`` entries."""
    try:
        return parse_policy_text(path.read_text(), str(path))
    except (OSError, UnicodeDecodeError) as error:
        raise PolicyError(f"{path}: unreadable ({error})") from error


def load_policy_layer(path: Path) -> PolicyFile:
    """Load ``path`` and all recursive includes as one logical policy layer.

    Included documents are applied in declaration order, with glob matches in
    lexical order, followed by the including document. Permission lists union
    within the layer, so splitting a file never changes Ask/Allow precedence.
    """
    sources = _load_policy_sources(path)
    return PolicyFile(
        policy=_combine_same_layer(tuple(source.policy for _, source in sources)),
        raw=sources[-1][1].raw,
    )


def resolve_policy_paths(path: Path) -> tuple[Path, ...]:
    """Every document contributing to ``path``, includes first and root last."""
    return tuple(source_path for source_path, _ in _load_policy_sources(path))


def _load_policy_sources(path: Path) -> tuple[tuple[Path, PolicyFile], ...]:
    loaded: set[Path] = set()
    active: dict[Path, Path] = {}
    sources: list[tuple[Path, PolicyFile]] = []

    def visit(candidate: Path) -> None:
        source_path = candidate.expanduser().absolute()
        identity = source_path.resolve(strict=True)
        if identity in active:
            start = list(active).index(identity)
            cycle = [*list(active.values())[start:], source_path]
            raise PolicyError("include cycle: " + " -> ".join(str(item) for item in cycle))
        if identity in loaded:
            return
        policy_file = load_policy_file(source_path)

        active[identity] = source_path
        for pattern in include_patterns(policy_file.raw):
            for included in expand_include(pattern, source_path):
                visit(included)
        del active[identity]
        loaded.add(identity)
        sources.append((source_path, policy_file))

    try:
        visit(path)
    except (OSError, RuntimeError, ValueError) as error:
        raise PolicyError(f"{path}: {error}") from error
    return tuple(sources)


def _combine_same_layer(policy_files: tuple[Policy, ...]) -> Policy:
    def union_rules(groups: Iterator[Rule]) -> tuple[Rule, ...]:
        return tuple(dict.fromkeys(groups))

    redirection = RedirectionPolicy()
    python_deny: set[str] = set()
    python_ask: set[str] = set()
    python_allow: set[str] = set()
    for policy in policy_files:
        redirection = redirection.merged_with(policy.redirection)
        python_deny.update(policy.python_calls.deny)
        python_ask.update(policy.python_calls.ask)
        python_allow.update(policy.python_calls.allow)
    return Policy(
        deny=union_rules(rule for policy in policy_files for rule in policy.deny),
        ask=union_rules(rule for policy in policy_files for rule in policy.ask),
        allow=union_rules(rule for policy in policy_files for rule in policy.allow),
        redirection=redirection,
        python_calls=PythonCallPolicy(
            deny=frozenset(python_deny),
            ask=frozenset(python_ask),
            allow=frozenset(python_allow),
        ),
    )


def parse_policy_text(text: str, source: str) -> PolicyFile:
    try:
        data = decode_jsonc(text)
    except Exception as error:
        raise PolicyError(f"{source}: invalid JSON/JSONC ({error})") from error
    if not isinstance(data, dict):
        raise PolicyError(f"{source}: top-level must be an object")
    try:
        include_patterns(data)
    except PolicyError as error:
        raise PolicyError(f"{source}: {error}") from error
    return PolicyFile(policy=_policy_from_dict(data), raw=data)


def _policy_from_dict(data: JsonObject) -> Policy:
    redirection = _redirection_from_dict(data)
    python_calls = _python_calls_from_dict(data)
    permissions = data.get("permissions")
    if not isinstance(permissions, dict):
        return Policy(redirection=redirection, python_calls=python_calls)
    deny = tuple(_rules_from_list(permissions.get("deny")))
    ask = tuple(_rules_from_list(permissions.get("ask")))
    allow = tuple(_rules_from_list(permissions.get("allow")))
    return Policy(deny=deny, ask=ask, allow=allow, redirection=redirection, python_calls=python_calls)


def _python_calls_from_dict(data: JsonObject) -> PythonCallPolicy:
    python = data.get("python")
    if not isinstance(python, dict):
        return PythonCallPolicy()
    calls = python.get("calls")
    if not isinstance(calls, dict):
        return PythonCallPolicy()

    def names(key: str) -> frozenset[str]:
        raw = calls.get(key)
        if raw is None:
            return frozenset()
        if not isinstance(raw, list) or not all(isinstance(item, str) and item.strip() for item in raw):
            raise PolicyError(f"python.calls.{key} must be an array of non-empty strings")
        return frozenset(item.strip() for item in raw if isinstance(item, str))

    return PythonCallPolicy(deny=names("deny"), ask=names("ask"), allow=names("allow"))


def _redirection_from_dict(data: JsonObject) -> RedirectionPolicy:
    shell = data.get("shell")
    if not isinstance(shell, dict):
        return RedirectionPolicy()
    redirection = shell.get("redirection")
    if not isinstance(redirection, dict):
        return RedirectionPolicy()
    allow_paths_raw = redirection.get("allowPaths")
    allow_paths: tuple[str, ...] = ()
    if isinstance(allow_paths_raw, list):
        allow_paths = tuple(p for p in allow_paths_raw if isinstance(p, str) and p)
    return RedirectionPolicy(
        stderr_to_dev_null=_parse_redirect_decision(redirection.get("stderrToDevNull")),
        stdout_to_dev_null=_parse_redirect_decision(redirection.get("stdoutToDevNull")),
        stdout_to_file=_parse_redirect_decision(redirection.get("stdoutToFile")),
        append_to_file=_parse_redirect_decision(redirection.get("appendToFile")),
        allow_paths=allow_paths,
    )


def _parse_redirect_decision(value: JsonValue) -> Decision | None:
    return Decision(value) if isinstance(value, str) and value in _REDIRECT_DECISION_VALUES else None


def _rules_from_list(raw: JsonValue) -> Iterator[Rule]:
    if not isinstance(raw, list):
        return
    for item in raw:
        rule = parse_rule(item)
        if rule is not None:
            yield rule


def save_policy_file(path: Path, policy_file: PolicyFile) -> None:
    raw: JsonObject = dict(policy_file.raw)
    raw.setdefault("version", 1)
    # Aliases (Edit → Write) can make two written rules identical; keep the first-listed one.
    raw["permissions"] = {
        "allow": [r.serialize() for r in dict.fromkeys(policy_file.policy.allow)],
        "ask": [r.serialize() for r in dict.fromkeys(policy_file.policy.ask)],
        "deny": [r.serialize() for r in dict.fromkeys(policy_file.policy.deny)],
    }
    calls = policy_file.policy.python_calls
    python_raw = raw.get("python")
    existing_calls = python_raw.get("calls") if isinstance(python_raw, dict) else None
    if calls.deny or calls.ask or calls.allow or isinstance(existing_calls, dict):
        python: JsonObject = dict(python_raw) if isinstance(python_raw, dict) else {}
        serialized: JsonObject = dict(existing_calls) if isinstance(existing_calls, dict) else {}
        serialized.update(
            {
                "allow": sorted(calls.allow),
                "ask": sorted(calls.ask),
                "deny": sorted(calls.deny),
            }
        )
        python["calls"] = serialized
        raw["python"] = python

    redirect_fields = {
        "stderrToDevNull": policy_file.policy.redirection.stderr_to_dev_null,
        "stdoutToDevNull": policy_file.policy.redirection.stdout_to_dev_null,
        "stdoutToFile": policy_file.policy.redirection.stdout_to_file,
        "appendToFile": policy_file.policy.redirection.append_to_file,
    }
    shell_raw = raw.get("shell")
    existing_redirection = shell_raw.get("redirection") if isinstance(shell_raw, dict) else None
    allow_paths = policy_file.policy.redirection.allow_paths
    has_redirection = (
        any(value is not None for value in redirect_fields.values())
        or bool(allow_paths)
        or isinstance(existing_redirection, dict)
    )
    if has_redirection:
        shell: JsonObject = dict(shell_raw) if isinstance(shell_raw, dict) else {}
        redirection: JsonObject = dict(existing_redirection) if isinstance(existing_redirection, dict) else {}
        for key, decision in redirect_fields.items():
            if decision is None:
                redirection.pop(key, None)
            else:
                redirection[key] = decision.value
        if allow_paths:
            redirection["allowPaths"] = list(allow_paths)
        else:
            redirection.pop("allowPaths", None)
        shell["redirection"] = redirection
        raw["shell"] = shell
    atomic_write(path, json.dumps(raw, indent=2) + "\n")


def _safe_resolve(path: Path) -> Path:
    try:
        return path.resolve()
    except (OSError, RuntimeError, ValueError):
        return Path(os.path.abspath(path))


def _policy_paths(cwd: Path | None, *, resolve_cwd: bool = True) -> tuple[Path, ...]:
    """Policy files in merge order: global, then filesystem root through ``cwd``."""
    global_path = Path.home() / POLICY_FILENAME
    paths = [global_path]
    seen = {_safe_resolve(global_path)}
    if cwd is None:
        return tuple(paths)

    resolved_cwd = _safe_resolve(cwd) if resolve_cwd else Path(os.path.abspath(cwd))
    for directory in reversed((resolved_cwd, *resolved_cwd.parents)):
        candidate = directory / POLICY_FILENAME
        identity = _safe_resolve(candidate)
        if identity in seen:
            continue
        paths.append(candidate)
        seen.add(identity)
    return tuple(paths)


def _policy_file_exists(path: Path) -> bool:
    """Whether ``path`` exists, failing closed on access errors or symlink loops."""
    try:
        path.stat()
    except (FileNotFoundError, NotADirectoryError):
        return False
    except (OSError, ValueError) as error:
        raise PolicyError(f"{path}: {error}") from error
    return True


def existing_policy_paths(cwd: Path | None = None) -> tuple[Path, ...]:
    """The policy files runtime discovery would actually load for ``cwd``, in merge order."""
    return tuple(
        source for path in _policy_paths(cwd) if _policy_file_exists(path) for source in resolve_policy_paths(path)
    )


def discover_policy_layers(
    cwd: Path | None = None, *, preserve_symlinks: bool = False
) -> tuple[tuple[PolicyLayer, ...], PolicyError | None]:
    """Load all readable policy layers along ``cwd``, deferring the first discovery error."""
    layers: list[PolicyLayer] = []
    first_error: PolicyError | None = None
    for path in _policy_paths(cwd, resolve_cwd=not preserve_symlinks):
        try:
            if not _policy_file_exists(path):
                continue
            sources = _load_policy_sources(path)
            anchor = path.parent.resolve(strict=True)
            bound_policy = _bind_runtime_paths(
                _combine_same_layer(tuple(source.policy for _, source in sources)),
                anchor,
            )
        except (PolicyError, OSError, RuntimeError, ValueError) as error:
            if first_error is None:
                first_error = error if isinstance(error, PolicyError) else PolicyError(f"{path}: {error}")
            continue
        layers.append(
            PolicyLayer(
                root=path,
                anchor=anchor,
                sources=tuple(source_path for source_path, _ in sources),
                policy=bound_policy,
            )
        )
    return tuple(layers), first_error


def policy_layers(cwd: Path | None = None, *, preserve_symlinks: bool = False) -> tuple[PolicyLayer, ...]:
    """Load discovered policy roots without discarding their path anchors.

    Included documents form one logical layer and inherit the directory of the
    root policy that included them. ``preserve_symlinks`` keeps the supplied
    target's lexical ancestry for conservative cross-symlink discovery.
    """
    layers, error = discover_policy_layers(cwd, preserve_symlinks=preserve_symlinks)
    if error is not None:
        raise error
    return layers


def _bind_runtime_paths(policy: Policy, anchor: Path) -> Policy:
    """Anchor relative global and per-rule redirect allowlists to their root policy."""

    def bind(path: str) -> str:
        expanded = Path(path).expanduser()
        return str(expanded if expanded.is_absolute() else (anchor / expanded).absolute())

    def bind_rule(rule: Rule) -> Rule:
        if isinstance(rule, ShellPattern) and rule.allow_paths:
            return replace(rule, allow_paths=tuple(bind(path) for path in rule.allow_paths))
        return rule

    redirection = replace(
        policy.redirection,
        allow_paths=tuple(bind(path) for path in policy.redirection.allow_paths),
    )
    return Policy(
        deny=tuple(bind_rule(rule) for rule in policy.deny),
        ask=tuple(bind_rule(rule) for rule in policy.ask),
        allow=tuple(bind_rule(rule) for rule in policy.allow),
        redirection=redirection,
        python_calls=policy.python_calls,
    )


def merged_policy(cwd: Path | None = None, *, local_root: Path | None = None) -> Policy:
    """Merge global policy with every policy from the filesystem root through ``cwd``.

    ``local_root`` is retained as a compatibility alias for callers of the previous
    Git-root-only API. Supplying both names is ambiguous and therefore rejected.
    """
    if cwd is not None and local_root is not None:
        raise TypeError("merged_policy accepts either cwd or local_root, not both")
    search_from = cwd if cwd is not None else local_root
    policy = Policy()
    for layer in policy_layers(search_from):
        policy = policy.merged_with(layer.policy)
    return policy


def git_toplevel(cwd: Path) -> Path | None:
    """The git worktree root containing ``cwd``, or ``None`` if there isn't one."""
    try:
        output = subprocess.check_output(
            ["git", "rev-parse", "--show-toplevel"],
            cwd=str(cwd),
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        return None
    return Path(output) if output else None


def write_default_policy(path: Path) -> None:
    default: JsonObject = {
        "version": POLICY_VERSION,
        "permissions": {
            "allow": [],
            "ask": [],
            "deny": [],
        },
    }
    atomic_write(path, json.dumps(default, indent=2) + "\n")


# -----------------------------------------------------------------------------
# Bundled rule templates (`agentperm init`)
# -----------------------------------------------------------------------------

_DECISION_KEYS: tuple[tuple[Decision, str], ...] = (
    (Decision.Allow, "allow"),
    (Decision.Ask, "ask"),
    (Decision.Deny, "deny"),
)


@dataclass(frozen=True)
class Template:
    """One bundled rule template: a named policy fragment shipped with the package."""

    name: str
    description: str
    file: PolicyFile


def _template_description(text: str) -> str:
    first_line = text.split("\n", 1)[0].strip()
    return first_line.removeprefix("//").strip() if first_line.startswith("//") else ""


def available_templates() -> tuple[tuple[str, str], ...]:
    """``(name, description)`` for every bundled template, sorted by name."""
    entries: list[tuple[str, str]] = []
    for resource in resources.files("agentperm").joinpath("templates").iterdir():
        if not resource.name.endswith(TEMPLATE_SUFFIX):
            continue
        name = resource.name.removesuffix(TEMPLATE_SUFFIX)
        entries.append((name, _template_description(resource.read_text())))
    return tuple(sorted(entries))


def load_template(name: str) -> Template:
    resource = resources.files("agentperm").joinpath("templates").joinpath(name + TEMPLATE_SUFFIX)
    try:
        text = resource.read_text()
    except OSError as error:
        raise PolicyError(
            f"unknown template {name!r} — `agentperm init --list` shows the available templates"
        ) from error
    return Template(
        name=name,
        description=_template_description(text),
        file=parse_policy_text(text, f"template {name}"),
    )


def render_templates(templates: Sequence[Template]) -> str:
    """A fresh policy file combining ``templates``, rules grouped under comment headers."""
    grouped: dict[Decision, list[tuple[str, list[JsonValue]]]] = {d: [] for d, _ in _DECISION_KEYS}
    seen: set[str] = set()
    for template in templates:
        permissions_raw = template.file.raw.get("permissions")
        permissions = permissions_raw if isinstance(permissions_raw, dict) else {}
        for decision, key in _DECISION_KEYS:
            raw_list = permissions.get(key)
            entries: list[JsonValue] = []
            for entry in raw_list if isinstance(raw_list, list) else []:
                identity = json.dumps(entry, sort_keys=True)
                if identity in seen:
                    continue
                seen.add(identity)
                entries.append(entry)
            if entries:
                grouped[decision].append((template.name, entries))
    names = " ".join(template.name for template in templates)
    lines: list[str] = [
        f"// Created by `agentperm init {names}`.",
        "// Edit freely; rerun `agentperm init <template>` to merge more templates in.",
        "// Template docs: https://github.com/jacks0n/agentperm/tree/main/src/agentperm/templates",
        "{",
        f'  "version": {POLICY_VERSION},',
        '  "permissions": {',
    ]
    for index, (decision, key) in enumerate(_DECISION_KEYS):
        closing = "]" if index == len(_DECISION_KEYS) - 1 else "],"
        lines.append(f'    "{key}": [')
        lines.extend(_rule_lines(grouped[decision], indent="      "))
        lines.append(f"    {closing}")
    redirection = _merged_template_redirection(templates)
    if redirection:
        lines.append("  },")
        dumped = json.dumps({"redirection": redirection}, indent=2).splitlines()
        lines.append('  "shell": {')
        lines.extend(f"  {line}" for line in dumped[1:])
    else:
        lines.append("  }")
    lines.append("}")
    return "\n".join(lines) + "\n"


def _rule_lines(groups: list[tuple[str, list[JsonValue]]], indent: str) -> list[str]:
    lines: list[str] = []
    total = sum(len(entries) for _, entries in groups)
    emitted = 0
    for name, entries in groups:
        lines.append(f"{indent}// --- {name} ---")
        for entry in entries:
            emitted += 1
            comma = "," if emitted < total else ""
            dumped = json.dumps(entry, indent=2).splitlines()
            lines.extend(f"{indent}{line}" for line in dumped[:-1])
            lines.append(f"{indent}{dumped[-1]}{comma}")
    return lines


def _merged_template_redirection(templates: Sequence[Template]) -> JsonObject:
    """Union of the templates' redirection settings: first value per key wins, allowPaths union."""
    merged: JsonObject = {}
    paths: list[JsonValue] = []
    for template in templates:
        shell = template.file.raw.get("shell")
        redirection = shell.get("redirection") if isinstance(shell, dict) else None
        if not isinstance(redirection, dict):
            continue
        for key, value in redirection.items():
            if key == "allowPaths":
                if isinstance(value, list):
                    paths.extend(p for p in value if isinstance(p, str) and p not in paths)
            else:
                merged.setdefault(key, value)
    if paths:
        merged["allowPaths"] = paths
    return merged


@dataclass(frozen=True)
class TemplateMerge:
    """Result of merging templates into an existing policy file."""

    file: PolicyFile
    added: tuple[tuple[Decision, Rule, str], ...]
    redirection_changed: bool


def merge_templates_into(existing: PolicyFile, templates: Sequence[Template]) -> TemplateMerge:
    """``existing`` plus every template rule it doesn't already contain.

    Rules union like ``agentperm import``: present rules are left alone, new ones
    append. Redirection settings only fill gaps — a decision the existing file
    already takes is never overridden — and ``allowPaths`` union.
    """
    seen: set[tuple[Decision, Rule]] = set(existing.policy.all_rules())
    added: list[tuple[Decision, Rule, str]] = []
    new_rules: dict[Decision, list[Rule]] = {d: [] for d, _ in _DECISION_KEYS}
    for template in templates:
        for decision, rule in template.file.policy.all_rules():
            key = (decision, rule)
            if key in seen:
                continue
            seen.add(key)
            new_rules[decision].append(rule)
            added.append((decision, rule, template.name))
    redirection = existing.policy.redirection
    for template in templates:
        redirection = _fill_missing_redirection(redirection, template.file.policy.redirection)
    policy = Policy(
        deny=existing.policy.deny + tuple(new_rules[Decision.Deny]),
        ask=existing.policy.ask + tuple(new_rules[Decision.Ask]),
        allow=existing.policy.allow + tuple(new_rules[Decision.Allow]),
        redirection=redirection,
        python_calls=existing.policy.python_calls,
    )
    return TemplateMerge(
        file=PolicyFile(policy=policy, raw=existing.raw),
        added=tuple(added),
        redirection_changed=redirection != existing.policy.redirection,
    )


def _fill_missing_redirection(base: RedirectionPolicy, incoming: RedirectionPolicy) -> RedirectionPolicy:
    extra_paths = tuple(p for p in incoming.allow_paths if p not in base.allow_paths)
    return RedirectionPolicy(
        stderr_to_dev_null=(
            base.stderr_to_dev_null if base.stderr_to_dev_null is not None else incoming.stderr_to_dev_null
        ),
        stdout_to_dev_null=(
            base.stdout_to_dev_null if base.stdout_to_dev_null is not None else incoming.stdout_to_dev_null
        ),
        stdout_to_file=base.stdout_to_file if base.stdout_to_file is not None else incoming.stdout_to_file,
        append_to_file=base.append_to_file if base.append_to_file is not None else incoming.append_to_file,
        allow_paths=base.allow_paths + extra_paths,
    )
