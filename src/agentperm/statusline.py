"""Compact status line renderer for agent TUIs (such as Antigravity CLI)."""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

from .domain import JsonObject, narrow_json
from .errors import PolicyError
from .json_boundary import decode_json
from .pane_bypass import active_pane_bypass

_DIM = "\033[2m"
_BOLD_RED = "\033[1;31m"
_GREEN = "\033[32m"
_YELLOW = "\033[33m"
_CYAN = "\033[36m"
_RESET = "\033[0m"
_MAX_ANCESTOR_HOPS = 6


def _parse_payload(raw_stdin: str) -> JsonObject:
    if not raw_stdin.strip():
        return {}
    try:
        decoded = decode_json(raw_stdin)
        narrowed = narrow_json(decoded)
    except (json.JSONDecodeError, PolicyError):
        return {}
    return narrowed if isinstance(narrowed, dict) else {}


def _ancestor_commands(start_pid: int) -> tuple[str, ...]:
    """Walk parent PIDs using ``ps`` to inspect the hosting CLI's launch arguments."""
    commands: list[str] = []
    pid = start_pid
    seen: set[int] = set()
    for _ in range(_MAX_ANCESTOR_HOPS):
        if pid <= 1 or pid in seen:
            break
        seen.add(pid)
        try:
            proc = subprocess.run(
                ["ps", "-o", "ppid=,args=", "-p", str(pid)],
                capture_output=True,
                text=True,
                timeout=1.0,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            break
        if proc.returncode != 0:
            break
        line = proc.stdout.strip()
        if not line:
            break
        parts = line.split(None, 1)
        if len(parts) < 2:
            break
        try:
            parent_pid = int(parts[0])
        except ValueError:
            break
        commands.append(parts[1])
        pid = parent_pid
    return tuple(commands)


def _has_skip_permissions(ancestor_commands: Sequence[str]) -> bool:
    """True when an ancestor ``agy`` process was launched with ``--dangerously-skip-permissions``."""
    for command in ancestor_commands:
        try:
            tokens = shlex.split(command, posix=True)
        except ValueError:
            tokens = command.split()
        if not tokens:
            continue
        if Path(tokens[0]).name != "agy":
            continue
        if "--dangerously-skip-permissions" in tokens[1:]:
            return True
    return False


def _format_mode(mode: str, *, sandbox_enabled: bool) -> str:
    color = {
        "default": _GREEN,
        "accept-edits": _YELLOW,
        "auto": _YELLOW,
        "plan": _CYAN,
    }.get(mode, _CYAN)
    suffix = f" {_DIM}(sandbox){_RESET}" if sandbox_enabled else ""
    return f"{color}{mode}{_RESET}{suffix}"


def render_statusline(
    raw_stdin: str,
    env: Mapping[str, str],
    *,
    ancestor_commands: Sequence[str] | None = None,
) -> str:
    """Render one ANSI status line combining agent mode and agentperm bypass state."""
    payload = _parse_payload(raw_stdin)
    cycle_mode = payload.get("cycle_mode")
    mode = cycle_mode if isinstance(cycle_mode, str) and cycle_mode else "default"
    sandbox = payload.get("sandbox")
    sandbox_enabled = isinstance(sandbox, dict) and sandbox.get("enabled") is True

    ancestors = ancestor_commands if ancestor_commands is not None else _ancestor_commands(os.getppid())
    if _has_skip_permissions(ancestors):
        perm_badge = f"{_BOLD_RED}SKIP-PERMS (LOCKED){_RESET}"
    elif active_pane_bypass(env) is not None:
        perm_badge = f"{_BOLD_RED}BYPASS{_RESET}"
    else:
        perm_badge = f"{_GREEN}guarded{_RESET}"

    mode_text = _format_mode(mode, sandbox_enabled=sandbox_enabled)
    return f"{_DIM}mode:{_RESET} {mode_text} {_DIM}· agentperm:{_RESET} {perm_badge}"


def cmd_statusline() -> int:
    raw = sys.stdin.read() if not sys.stdin.isatty() else ""
    print(render_statusline(raw, os.environ))
    return 0
