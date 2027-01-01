"""CLI tests — `edit` scope/editor handling and `check` project-policy resolution."""

from __future__ import annotations

import io
import json
import subprocess
import sys
from pathlib import Path

import pytest

from agentperm import POLICY_FILENAME, main
from agentperm.domain import JsonObject
from tests.json_support import decode_object

EMPTY_DEFAULT: JsonObject = {"version": 1, "permissions": {"allow": [], "ask": [], "deny": []}}
DENY_RM = '{"version":1,"permissions":{"deny":["Bash(rm:*)"]}}'


def _recording_editor(
    monkeypatch: pytest.MonkeyPatch, *, env_var: str = "VISUAL", prefix_args: str = "", returncode: int = 0
) -> list[list[str]]:
    """Intercept ``subprocess.call`` for ``agentperm edit`` and record each launched argv."""
    calls: list[list[str]] = []

    def _fake_call(argv: list[str]) -> int:
        calls.append(argv)
        return returncode

    monkeypatch.setattr(subprocess, "call", _fake_call)
    monkeypatch.delenv("VISUAL", raising=False)
    monkeypatch.delenv("EDITOR", raising=False)
    monkeypatch.setenv(env_var, f"fake-editor {prefix_args}".strip())
    return calls


def _run_check(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], command: str, cwd: Path
) -> JsonObject:
    # Mirrors a real hook: the command's cwd travels in the payload, not the bridge process's cwd.
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": command}, "cwd": str(cwd)})
    monkeypatch.setattr(sys, "stdin", io.StringIO(payload))
    assert main(["check", "--agent", "claude", "--event", "PreToolUse"]) == 0
    out = capsys.readouterr().out.strip()
    return decode_object(out) if out else {}


def _decision(verdict: JsonObject) -> str | None:
    hook = verdict.get("hookSpecificOutput")
    decision = hook.get("permissionDecision") if isinstance(hook, dict) else None
    return decision if isinstance(decision, str) else None


def _run_codex_patch(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    *,
    cwd: Path,
    target: Path,
) -> JsonObject:
    patch = f"*** Begin Patch\n*** Update File: {target}\n@@\n-old\n+new\n*** End Patch"
    payload = json.dumps(
        {
            "tool_name": "apply_patch",
            "tool_input": {"command": patch},
            "cwd": str(cwd),
        }
    )
    monkeypatch.setattr(sys, "stdin", io.StringIO(payload))
    assert main(["check", "--agent", "codex", "--event", "PreToolUse"]) == 0
    out = capsys.readouterr().out.strip()
    return decode_object(out) if out else {}


# --- edit: scope routing ----------------------------------------------------


def test_edit_global_creates_default_and_opens_home_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    home.mkdir()
    calls = _recording_editor(monkeypatch)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.chdir(tmp_path)

    assert main(["edit"]) == 0

    global_file = home / POLICY_FILENAME
    assert json.loads(global_file.read_text()) == EMPTY_DEFAULT  # fresh default content, exactly
    assert calls == [["fake-editor", str(global_file)]]


def test_edit_global_explicit_opens_home_even_inside_repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    home.mkdir()
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".git").mkdir()
    calls = _recording_editor(monkeypatch)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.chdir(repo)

    assert main(["edit", "--global"]) == 0

    assert calls == [["fake-editor", str(home / POLICY_FILENAME)]]
    assert not (repo / POLICY_FILENAME).exists()


def test_edit_local_opens_repo_root_not_cwd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    home.mkdir()
    repo = tmp_path / "repo"
    sub = repo / "pkg" / "nested"
    sub.mkdir(parents=True)
    (repo / ".git").mkdir()
    calls = _recording_editor(monkeypatch)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.chdir(sub)

    assert main(["edit", "--local"]) == 0

    repo_file = repo / POLICY_FILENAME
    assert json.loads(repo_file.read_text()) == EMPTY_DEFAULT
    assert calls == [["fake-editor", str(repo_file)]]
    assert not (sub / POLICY_FILENAME).exists()
    assert not (home / POLICY_FILENAME).exists()


def test_edit_local_outside_git_repo_errors_and_launches_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    loose = tmp_path / "loose"
    loose.mkdir()
    calls = _recording_editor(monkeypatch)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.chdir(loose)

    assert main(["edit", "--local"]) == 2
    assert not (loose / POLICY_FILENAME).exists()  # no stray file
    assert not (home / POLICY_FILENAME).exists()
    assert calls == []  # editor was never launched


# --- edit: file + editor handling ------------------------------------------


def test_edit_does_not_overwrite_existing_policy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    home.mkdir()
    existing = home / POLICY_FILENAME
    original = '{ "version": 1, "permissions": { "allow": ["Read"] } }'
    existing.write_text(original)
    _recording_editor(monkeypatch)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.chdir(tmp_path)

    assert main(["edit"]) == 0
    assert existing.read_text() == original  # byte-for-byte unchanged, not reset to default


def test_edit_propagates_editor_exit_code(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    home.mkdir()
    _recording_editor(monkeypatch, returncode=1)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.chdir(tmp_path)

    assert main(["edit"]) == 1


@pytest.mark.parametrize("env_var", ["VISUAL", "EDITOR"])
def test_edit_handles_editor_command_with_arguments(
    env_var: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    calls = _recording_editor(monkeypatch, env_var=env_var, prefix_args="--wait")  # e.g. "code --wait"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.chdir(tmp_path)

    assert main(["edit"]) == 0  # shlex.split, not a literal "fake-editor --wait" executable

    assert calls == [["fake-editor", "--wait", str(home / POLICY_FILENAME)]]


def test_edit_global_and_local_are_mutually_exclusive() -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(["edit", "--global", "--local"])
    assert exit_info.value.code == 2  # argparse usage error


# --- check: policy discovery ------------------------------------------------


def test_check_applies_target_policy_when_codex_writes_outside_payload_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    source = home / "Code" / "sample-app"
    target_root = home / "Code" / "sample-app-worktrees" / "feature-281"
    target = target_root / "db" / "schema" / "generated.sql"
    source.mkdir(parents=True)
    target.parent.mkdir(parents=True)
    (target_root / POLICY_FILENAME).write_text(
        json.dumps(
            {
                "version": 1,
                "permissions": {
                    "deny": [
                        {
                            "Write(db/schema/generated.sql)": {
                                "reason": "Regenerate the database schema snapshot."
                            }
                        }
                    ]
                },
            }
        )
    )

    verdict = _run_codex_patch(monkeypatch, capsys, cwd=source, target=target)

    hook = verdict.get("hookSpecificOutput")
    assert isinstance(hook, dict)
    assert hook.get("permissionDecision") == "deny"
    assert hook.get("permissionDecisionReason") == "Regenerate the database schema snapshot."


def test_check_uses_payload_cwd_and_reports_malformed_ancestors(
    isolated_policy_home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cwd = isolated_policy_home / "project/src"
    cwd.mkdir(parents=True)
    policy_path = cwd.parent / POLICY_FILENAME
    policy_path.write_text(DENY_RM)
    assert _decision(_run_check(monkeypatch, capsys, "rm foo", cwd)) == "deny"

    policy_path.write_text("{broken")
    verdict = _run_check(monkeypatch, capsys, "cat README.md", cwd)
    assert _decision(verdict) == "ask"
    hook = verdict.get("hookSpecificOutput")
    assert isinstance(hook, dict)
    reason = hook.get("permissionDecisionReason")
    assert isinstance(reason, str)
    assert str(policy_path) in reason


def test_check_applies_python_readonly_ast_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    (home / POLICY_FILENAME).write_text('{"version":1,"permissions":{"allow":["Python(readonly)"]}}')
    monkeypatch.setenv("HOME", str(home))

    readonly = _run_check(
        monkeypatch,
        capsys,
        'python -c "import agentperm; print(len(agentperm.__all__))"',
        cwd=tmp_path,
    )
    mutation = _run_check(
        monkeypatch,
        capsys,
        "python -c \"open('out', 'w')\"",
        cwd=tmp_path,
    )
    assert _decision(readonly) == "allow"
    assert _decision(mutation) == "ask"


def test_check_passes_original_payload_to_passthrough_hook_when_policy_is_unresolved(
    tmp_path: Path,
    isolated_policy_home: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    original = ' {"tool_name":"Bash","tool_input":{"command":"unknown"}}\n'
    monkeypatch.setattr(sys, "stdin", io.StringIO(original))

    rc = main(
        [
            "check",
            "--agent",
            "codex",
            "--event",
            "PermissionRequest",
            "--passthrough",
            sys.executable,
            "-c",
            "import sys; data=sys.stdin.read(); sys.stdout.write(data); "
            "sys.stderr.write('fallback-stderr'); raise SystemExit(7)",
        ]
    )

    captured = capsys.readouterr()
    assert rc == 7
    assert captured.out == original
    assert captured.err == "fallback-stderr"


def test_check_does_not_run_passthrough_hook_for_decisive_policy(
    tmp_path: Path,
    isolated_policy_home: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    (isolated_policy_home / POLICY_FILENAME).write_text(
        '{"version":1,"permissions":{"allow":["Bash(cat:*)"]}}'
    )
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "cat README.md"}})
    monkeypatch.setattr(sys, "stdin", io.StringIO(payload))

    rc = main(
        [
            "check",
            "--agent",
            "codex",
            "--event",
            "PermissionRequest",
            "--passthrough",
            str(tmp_path / "must-not-run"),
        ]
    )

    assert rc == 0
    assert "allow" in capsys.readouterr().out


def test_check_rejects_empty_passthrough_command() -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(["check", "--agent", "codex", "--event", "PermissionRequest", "--passthrough"])
    assert exit_info.value.code == 2


# --- why: human-readable decision explanations --------------------------------


def _why_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    workdir = tmp_path / "work"
    workdir.mkdir()
    monkeypatch.chdir(workdir)
    return home


def test_why_explains_each_segment_of_a_compound(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    home = _why_home(tmp_path, monkeypatch)
    (home / POLICY_FILENAME).write_text(
        '{"version":1,"permissions":{"allow":["Shell({cat,head})"],"deny":["Shell(sudo)"]}}'
    )

    assert main(["why", "cat foo | ./deploy.sh"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("ask")
    assert "cat foo  → allow" in out
    assert "./deploy.sh  → no-opinion" in out
    assert str(home / POLICY_FILENAME) in out

    assert main(["why", "sudo ls"]) == 0
    assert capsys.readouterr().out.startswith("deny — deny by rule")


def test_why_with_no_policy_files_points_at_init(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _why_home(tmp_path, monkeypatch)
    assert main(["why", "ls"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("no-opinion")
    assert "agentperm init" in out


def test_why_broken_policy_exits_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    home = _why_home(tmp_path, monkeypatch)
    (home / POLICY_FILENAME).write_text("not jsonc")
    assert main(["why", "ls"]) == 2
    assert "policy load failed" in capsys.readouterr().err
