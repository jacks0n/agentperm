"""Tests for the ``agentperm statusline`` subcommand and renderer."""

from __future__ import annotations

import io
import json
import re
import sys
from pathlib import Path

import pytest

import agentperm.statusline as statusline_module
from agentperm import main
from agentperm.pane_bypass import agentperm_bypass_dir
from agentperm.statusline import render_statusline

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def _plain(rendered: str) -> str:
    return _ANSI_RE.sub("", rendered)


def _pane_env(tmp_path: Path, *, pane: str = "7", session: str = "work") -> dict[str, str]:
    return {
        "HOME": str(tmp_path),
        "XDG_CACHE_HOME": str(tmp_path / "cache"),
        "ZELLIJ_SESSION_NAME": session,
        "ZELLIJ_PANE_ID": pane,
    }


def _enable_pane_bypass(env: dict[str, str]) -> Path:
    flag = agentperm_bypass_dir(env) / env["ZELLIJ_SESSION_NAME"] / env["ZELLIJ_PANE_ID"]
    flag.parent.mkdir(parents=True, exist_ok=True)
    flag.write_text("")
    return flag


def test_default_mode_and_guarded_state(tmp_path: Path) -> None:
    rendered = render_statusline("{}", _pane_env(tmp_path), ancestor_commands=("/Users/x/.local/bin/agy",))
    assert _plain(rendered) == "mode: default · agentperm: guarded"


@pytest.mark.parametrize("mode", ["accept-edits", "auto", "plan"])
def test_renders_cycle_mode_and_sandbox(tmp_path: Path, mode: str) -> None:
    payload = json.dumps({"cycle_mode": mode, "sandbox": {"enabled": True}})
    rendered = render_statusline(payload, _pane_env(tmp_path), ancestor_commands=())
    assert _plain(rendered) == f"mode: {mode} (sandbox) · agentperm: guarded"


def test_zellij_pane_bypass_shows_bypass_for_active_pane_only(tmp_path: Path) -> None:
    env_a = _pane_env(tmp_path, pane="1")
    env_b = _pane_env(tmp_path, pane="2")
    _enable_pane_bypass(env_a)

    assert _plain(render_statusline("{}", env_a, ancestor_commands=())) == "mode: default · agentperm: BYPASS"
    assert _plain(render_statusline("{}", env_b, ancestor_commands=())) == "mode: default · agentperm: guarded"


def test_unsafe_bypass_directory_is_ignored(tmp_path: Path) -> None:
    env = _pane_env(tmp_path)
    _enable_pane_bypass(env)
    base = agentperm_bypass_dir(env)
    base.chmod(0o777)
    try:
        assert _plain(render_statusline("{}", env, ancestor_commands=())) == "mode: default · agentperm: guarded"
    finally:
        base.chmod(0o755)


def test_detects_locked_skip_permissions_on_ancestor_agy(tmp_path: Path) -> None:
    env = _pane_env(tmp_path)
    ancestors = ("/bin/sh -c agentperm statusline", "/Users/x/.local/bin/agy --dangerously-skip-permissions")
    rendered = render_statusline('{"cycle_mode":"plan"}', env, ancestor_commands=ancestors)
    assert _plain(rendered) == "mode: plan · agentperm: SKIP-PERMS (LOCKED)"


def test_ignores_skip_permissions_on_non_agy_ancestors(tmp_path: Path) -> None:
    env = _pane_env(tmp_path)
    ancestors = ("claude --dangerously-skip-permissions",)
    rendered = render_statusline("{}", env, ancestor_commands=ancestors)
    assert _plain(rendered) == "mode: default · agentperm: guarded"


@pytest.mark.parametrize("raw", ["", "not json", "[]", "null"])
def test_handles_empty_or_malformed_stdin_gracefully(tmp_path: Path, raw: str) -> None:
    rendered = render_statusline(raw, _pane_env(tmp_path), ancestor_commands=())
    assert _plain(rendered) == "mode: default · agentperm: guarded"


def test_cli_statusline_subcommand_reads_stdin(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    env = _pane_env(tmp_path)
    _enable_pane_bypass(env)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    def _no_ancestors(_pid: int) -> tuple[str, ...]:
        return ()

    monkeypatch.setattr(statusline_module, "_ancestor_commands", _no_ancestors)
    monkeypatch.setattr(sys, "stdin", io.StringIO('{"cycle_mode": "auto"}'))

    assert main(["statusline"]) == 0
    assert _plain(capsys.readouterr().out.strip()) == "mode: auto · agentperm: BYPASS"
