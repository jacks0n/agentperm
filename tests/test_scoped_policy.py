"""Behavioral tests for target discovery and config-relative path rules."""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path

import pytest

from agentperm import (
    POLICY_FILENAME,
    CompoundRequest,
    Decision,
    NamedTool,
    PiAdapter,
    Policy,
    PolicyError,
    RejectedRequest,
    ShellRequest,
    ToolRequest,
    parse_pipeline,
)
from agentperm.scoped_policy import decide_with_discovered_policy


def _write_policy(
    root: Path,
    *,
    deny: Sequence[object] = (),
    allow: Sequence[object] = (),
    include: Sequence[str] = (),
) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / POLICY_FILENAME).write_text(
        json.dumps(
            {
                "version": 1,
                "include": include,
                "permissions": {"deny": deny, "allow": allow},
            }
        )
    )


def _write_request(target: Path, cwd: Path) -> ToolRequest:
    return ToolRequest("Write", (("file_path", str(target)),), cwd=cwd)


def test_shell_request_is_not_reinterpreted_as_a_scoped_read(isolated_policy_home: Path) -> None:
    home = isolated_policy_home
    project = home / "project"
    _write_policy(project, deny=["Read(secret/**)"], allow=["Shell(grep *)"])
    request = ShellRequest(
        parse_pipeline(f"grep -E '{'x' * 256}' secret/key.txt"),
        cwd=project,
    )

    verdict = decide_with_discovered_policy(request, project)

    assert verdict.decision is Decision.Allow


def test_parent_policy_double_star_covers_child_worktree(isolated_policy_home: Path) -> None:
    home = isolated_policy_home
    worktrees = home / "Code" / "sample-app-worktrees"
    target = worktrees / "feature-281" / "db" / "schema" / "generated.sql"
    cwd = home / "Code" / "sample-app"
    cwd.mkdir(parents=True)
    target.parent.mkdir(parents=True)
    _write_policy(worktrees, deny=["Write(**/db/schema/generated.sql)"])

    verdict = decide_with_discovered_policy(_write_request(target, cwd), cwd)

    assert verdict.decision is Decision.Deny


def test_relative_rule_does_not_gain_implicit_child_worktree_scope(isolated_policy_home: Path) -> None:
    home = isolated_policy_home
    worktrees = home / "Code" / "sample-app-worktrees"
    target = worktrees / "feature-281" / "db" / "schema" / "generated.sql"
    target.parent.mkdir(parents=True)
    _write_policy(worktrees, deny=["Write(db/schema/generated.sql)"])

    verdict = decide_with_discovered_policy(_write_request(target, home), home)

    assert verdict.decision is Decision.NoOpinion


def test_included_fragment_uses_including_root_anchor(isolated_policy_home: Path) -> None:
    home = isolated_policy_home
    fragment = home / ".agent-permissions.d" / "default.jsonc"
    fragment.parent.mkdir(parents=True)
    fragment.write_text('{"permissions":{"deny":["Write(foo/bar)"]}}')
    _write_policy(home, include=[".agent-permissions.d/default.jsonc"])
    cwd = home / "Code" / "project"
    target = home / "foo" / "bar"

    verdict = decide_with_discovered_policy(_write_request(target, cwd), cwd)

    assert verdict.decision is Decision.Deny


@pytest.mark.parametrize("rule", ["~", "{home}", "."])
@pytest.mark.parametrize("target", ["~", "{home}", "."])
def test_home_paths_match_however_they_are_written(
    rule: str, target: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(home))
    _write_policy(home, deny=[f"Write({rule.format(home=home)}/generated/**)"])
    request = ToolRequest("Write", (("file_path", f"{target.format(home=home)}/generated/client.py"),), cwd=home)
    assert decide_with_discovered_policy(request, home).decision is Decision.Deny


def test_only_a_bare_tilde_means_home(tmp_path: Path) -> None:
    _write_policy(tmp_path, deny=["Write(~root/**)"])
    request = ToolRequest("Write", (("file_path", "~root/a.txt"),), cwd=tmp_path)
    assert decide_with_discovered_policy(request, tmp_path).decision is Decision.Deny
    request = _write_request(tmp_path / "~root/a.txt", tmp_path)
    assert decide_with_discovered_policy(request, tmp_path).decision is Decision.Deny


def test_global_relative_and_absolute_patterns_have_explicit_scopes(isolated_policy_home: Path) -> None:
    home = isolated_policy_home
    outside = home.parent / "outside" / "generated" / "client.py"
    inside = home / "Code" / "project" / "generated" / "client.py"
    directly_inside = home / "generated" / "client.py"
    _write_policy(home, deny=["Write(**/generated/**)", f"Write({outside.parent.as_posix()}/**)"])

    assert decide_with_discovered_policy(_write_request(inside, home), home).decision is Decision.Deny
    assert decide_with_discovered_policy(_write_request(directly_inside, home), home).decision is Decision.Deny
    assert decide_with_discovered_policy(_write_request(outside, home), home).decision is Decision.Deny


def test_relative_redirect_allow_path_uses_policy_anchor(isolated_policy_home: Path) -> None:
    home = isolated_policy_home
    parent = home / "Code"
    project = parent / "project"
    project.mkdir(parents=True)
    (parent / POLICY_FILENAME).write_text(
        json.dumps(
            {
                "version": 1,
                "shell": {"redirection": {"allowPaths": ["scratch"]}},
            }
        )
    )
    request = ShellRequest(parse_pipeline(f"echo ok > {parent / 'scratch' / 'out.txt'}"), cwd=project)

    verdict = decide_with_discovered_policy(request, project)

    assert verdict.decision is Decision.Allow


def test_same_relative_rule_in_different_layers_keeps_each_anchor(isolated_policy_home: Path) -> None:
    home = isolated_policy_home
    parent = home / "Code"
    project = parent / "project"
    target = project / "generated" / "client.py"
    _write_policy(parent, allow=["Write(generated/**)"])
    _write_policy(project, deny=["Write(generated/**)"])

    verdict = decide_with_discovered_policy(_write_request(target, project), project)

    assert verdict.decision is Decision.Deny


def test_compound_write_uses_strictest_target_policy(isolated_policy_home: Path) -> None:
    home = isolated_policy_home
    project = home / "Code" / "project"
    denied = project / "generated" / "client.py"
    allowed = project / "src" / "client.py"
    _write_policy(project, deny=["Write(generated/**)"], allow=["Write(src/**)"])
    request = CompoundRequest((_write_request(allowed, project), _write_request(denied, project)))

    verdict = decide_with_discovered_policy(request, project)

    assert verdict.decision is Decision.Deny


def test_symlink_target_consults_lexical_and_resolved_ancestry(isolated_policy_home: Path) -> None:
    home = isolated_policy_home
    project = home / "Code" / "project"
    external = home / "external"
    project.mkdir(parents=True)
    external.mkdir(parents=True)
    (project / "link").symlink_to(external, target_is_directory=True)
    _write_policy(project, deny=["Write(link/**)"])
    _write_policy(external, deny=["Write(protected.txt)"])

    lexical = project / "link" / "protected.txt"
    verdict = decide_with_discovered_policy(_write_request(lexical, project), project)

    assert verdict.decision is Decision.Deny


def test_only_governed_requests_need_policy_discovery(isolated_policy_home: Path) -> None:
    home = isolated_policy_home
    (home / POLICY_FILENAME).write_text("{broken")
    unmapped = PiAdapter().parse_event({"tool_name": "Read", "tool_input": {"path": "x"}}, "tool_call")
    assert unmapped is not None
    for request in (unmapped, ToolRequest("update_steps")):
        assert Policy(deny=(NamedTool("*"),)).decide(request).decision is Decision.NoOpinion
        assert decide_with_discovered_policy(request, home).decision is Decision.NoOpinion
    assert decide_with_discovered_policy(RejectedRequest("bad patch"), home).decision is Decision.Deny
    with pytest.raises(PolicyError):
        decide_with_discovered_policy(_write_request(home / "file", home), home)


@pytest.mark.parametrize(
    ("deny_at", "deny"),
    [("shared", "Write"), ("protected", "Write(out/file)"), ("app", "Write({home}/protected/out/**)")],
)
def test_symlink_parent_traversal_checks_both_possible_destinations(
    isolated_policy_home: Path, deny_at: str, deny: str
) -> None:
    home = isolated_policy_home
    app = home / "app"
    app.mkdir()
    (home / "shared/sub").mkdir(parents=True)
    (home / "protected/out").mkdir(parents=True)
    (app / "link").symlink_to(home / "shared/sub")
    (app / "out").symlink_to(home / "protected/out")
    _write_policy(home, allow=["Write"])
    _write_policy(home / deny_at, deny=[deny.format(home=home)])
    request = _write_request(Path("link/../out/file"), app)
    assert decide_with_discovered_policy(request, app).decision is Decision.Deny
    direct = Policy(deny=(NamedTool("Write", str(home / "protected/out/**")),), allow=(NamedTool("Write"),))
    assert direct.decide(request).decision is Decision.Deny


def test_partial_allow_across_symlink_ancestries_requires_approval(isolated_policy_home: Path) -> None:
    home = isolated_policy_home
    (home / "shared/sub").mkdir(parents=True)
    (home / "link").symlink_to(home / "shared/sub")
    _write_policy(home, allow=["Write(shared/**)"])
    assert decide_with_discovered_policy(_write_request(Path("link/../x"), home), home).decision is Decision.Ask


@pytest.mark.parametrize("broken", [b"{broken", b"\xff", b'{"include":null}', None])
def test_discovery_error_cannot_override_an_explicit_deny(isolated_policy_home: Path, broken: bytes | None) -> None:
    home = isolated_policy_home
    _write_policy(home, deny=["Write(blocked)", "Shell(git push)"], allow=["Write"])
    child = home / "child"
    child.mkdir()
    policy = child / POLICY_FILENAME
    if broken is None:
        policy.symlink_to(policy)
    else:
        policy.write_bytes(broken)
    unknown = _write_request(child / "file", home)
    denied = _write_request(home / "blocked", home)
    assert decide_with_discovered_policy(CompoundRequest((unknown, denied)), home).decision is Decision.Deny
    assert decide_with_discovered_policy(ShellRequest(parse_pipeline("git push")), child).decision is Decision.Deny
    with pytest.raises(PolicyError):
        decide_with_discovered_policy(unknown, home)


def test_unresolvable_targets_never_inherit_broad_allow(tmp_path: Path) -> None:
    loop = tmp_path / "loop"
    loop.symlink_to(loop)
    policy = Policy(allow=(NamedTool("Write"),), deny=(NamedTool("Write", "loop/blocked"),))
    assert policy.decide(_write_request(loop / "blocked", tmp_path)).decision is Decision.Deny
    for target in (loop / "other", Path("bad\0name")):
        assert policy.decide(_write_request(target, tmp_path)).decision is Decision.Ask
    assert policy.decide(ToolRequest("Write", (("path", str(loop)),))).decision is Decision.Ask


def test_symlink_to_policy_free_external_directory_requires_approval(isolated_policy_home: Path) -> None:
    project = isolated_policy_home / "project"
    _write_policy(project, allow=["Write"])
    (project / "ext").symlink_to(isolated_policy_home)
    request = _write_request(project / "ext/file", project)
    assert decide_with_discovered_policy(request, project).decision is Decision.Ask
