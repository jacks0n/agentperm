"""Policy decision tests — strictness, aggregation, rule matching, bypass coercion."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agentperm import (
    POLICY_FILENAME,
    BashCommand,
    Decision,
    NamedTool,
    Policy,
    PolicyError,
    ShellRequest,
    ToolRequest,
    existing_policy_paths,
    load_policy_layer,
    merged_policy,
    parse_pipeline,
    resolve_policy_paths,
)
from tests.policy_support import decide as _decide

# ---- Policy merging -------------------------------------------------------


def test_merged_policies_union_rules_without_duplicates() -> None:
    a = Policy(allow=(BashCommand(("ls",)), BashCommand(("cat",))))
    b = Policy(allow=(BashCommand(("ls",)), BashCommand(("rg",))))
    merged = a.merged_with(b)
    prefixes = {r.prefix for r in merged.allow if isinstance(r, BashCommand)}
    assert prefixes == {("ls",), ("cat",), ("rg",)}


def test_policy_layer_recursively_merges_globs_in_lexical_order(tmp_path: Path) -> None:
    parts = tmp_path / "parts"
    nested = parts / "nested"
    nested.mkdir(parents=True)
    (nested / "tools.jsonc").write_text('{"permissions":{"allow":["Shell(git push origin)"]}}')
    (parts / "10-base.jsonc").write_text(
        """{
            "include": ["nested/*.jsonc"],
            "permissions": {"allow": ["Read"]},
            "shell": {"redirection": {"stdoutToFile": "deny"}}
        }"""
    )
    (parts / "20-prompts.jsonc").write_text(
        """{
            "permissions": {"ask": ["Shell(git push)"]},
            "shell": {"redirection": {"stdoutToFile": "ask"}}
        }"""
    )
    root = tmp_path / POLICY_FILENAME
    root.write_text(
        """{
            "version": 1,
            "include": ["parts/**/*.jsonc"],
            "shell": {"redirection": {"stdoutToFile": "allow"}}
        }"""
    )

    assert resolve_policy_paths(root) == (
        nested / "tools.jsonc",
        parts / "10-base.jsonc",
        parts / "20-prompts.jsonc",
        root,
    )
    policy = load_policy_layer(root).policy
    assert policy.decide(ShellRequest(parse_pipeline("git push origin main"))).decision is Decision.Ask
    assert policy.decide(ToolRequest("Read")).decision is Decision.Allow
    assert policy.redirection.stdout_to_file is Decision.Allow


def test_policy_layer_deduplicates_files_matched_by_overlapping_globs(tmp_path: Path) -> None:
    parts = tmp_path / "parts"
    parts.mkdir()
    shared = parts / "shared.jsonc"
    shared.write_text('{"permissions":{"allow":["Read"]}}')
    root = tmp_path / POLICY_FILENAME
    root.write_text('{"include":["parts/*.jsonc","parts/shared.jsonc"]}')

    assert resolve_policy_paths(root) == (shared, root)
    assert load_policy_layer(root).policy.allow == (NamedTool("Read"),)


def test_optional_includes_keep_existing_rules(tmp_path: Path) -> None:
    project = tmp_path / "project[1]"
    parts = project / "parts"
    parts.mkdir(parents=True)
    fragment = parts / "deny.jsonc"
    fragment.write_text('{"permissions":{"deny":["Write"]}}')
    root = project / POLICY_FILENAME
    root.write_text('{"include":["missing","missing/*.jsonc","parts","parts/*.local","parts/*.jsonc/"]}')

    assert resolve_policy_paths(root) == (fragment, root)
    assert load_policy_layer(root).policy.decide(ToolRequest("Write")).decision is Decision.Deny


@pytest.mark.parametrize("value", [None, "file", [""], [1], ["bad\0name"], ["~agentperm_unknown_user_xyz/x"]])
def test_invalid_includes_fail_closed(tmp_path: Path, value: object) -> None:
    root = tmp_path / POLICY_FILENAME
    root.write_text(json.dumps({"include": value}))
    with pytest.raises(PolicyError, match="include"):
        load_policy_layer(root)


@pytest.mark.parametrize(
    ("pattern", "blocked"),
    [
        ("parts", "parts"),
        ("parts/rules", "parts"),
        ("parts/*", "parts"),
        ("parts/**", "parts"),
        ("parts/rules", "parts/rules"),
        ("parts/**/rules", "parts/rules"),
    ],
)
def test_unreadable_include_fails_closed(tmp_path: Path, pattern: str, blocked: str) -> None:
    (tmp_path / "parts").mkdir()
    (tmp_path / "parts/rules").write_text('{"permissions":{"deny":["Write"]}}')
    root = tmp_path / POLICY_FILENAME
    root.write_text(json.dumps({"include": [pattern]}))
    (tmp_path / blocked).chmod(0o400 if pattern == "parts/**" else 0)
    with pytest.raises(PolicyError):
        load_policy_layer(root)


def test_policy_layer_preserves_lexical_order_across_symlink_aliases(tmp_path: Path) -> None:
    parts = tmp_path / "parts"
    sub = parts / "z" / "sub"
    sub.mkdir(parents=True)
    (sub / "base.jsonc").write_text('{"shell":{"redirection":{"stdoutToFile":"deny"}}}')
    (parts / "a").symlink_to(parts / "z", target_is_directory=True)
    (parts / "m.jsonc").write_text('{"shell":{"redirection":{"stdoutToFile":"allow"}}}')
    root = tmp_path / POLICY_FILENAME
    root.write_text('{"include":["parts/**/*.jsonc"]}')

    # ``parts/a/sub/base.jsonc`` sorts before ``parts/m.jsonc``; ``parts/z/sub/base.jsonc``
    # resolves to the same file and is skipped after lexical ordering, so ``m.jsonc`` wins.
    assert load_policy_layer(root).policy.redirection.stdout_to_file is Decision.Allow


def test_policy_layer_ignores_cyclic_directory_symlink_aliases(tmp_path: Path) -> None:
    parts = tmp_path / "parts"
    sub = parts / "b"
    sub.mkdir(parents=True)
    (sub / "base.jsonc").write_text('{"shell":{"redirection":{"stdoutToFile":"allow"}}}')
    (parts / "a").symlink_to(parts, target_is_directory=True)
    (parts / "m.jsonc").write_text('{"shell":{"redirection":{"stdoutToFile":"deny"}}}')
    root = tmp_path / POLICY_FILENAME
    root.write_text('{"include":["parts/**/*.jsonc"]}')

    # Cyclic alias ``parts/a -> parts`` must not pull ``m.jsonc`` ahead of ``b/base.jsonc``.
    assert load_policy_layer(root).policy.redirection.stdout_to_file is Decision.Deny


def test_recursive_glob_skips_unrelated_loop_but_rejects_unreadable_matches(tmp_path: Path) -> None:
    parts = tmp_path / "parts"
    parts.mkdir()
    (parts / "loop").symlink_to("loop")
    rules = parts / "rules.jsonc"
    rules.write_text("{}")
    root = tmp_path / POLICY_FILENAME
    root.write_text('{"include":["parts/**/*.jsonc"]}')
    assert resolve_policy_paths(root) == (rules, root)

    (parts / "bad.jsonc").symlink_to("bad.jsonc")
    with pytest.raises(PolicyError):
        resolve_policy_paths(root)


def test_recursive_glob_does_not_skip_overlong_symlink_chains(tmp_path: Path) -> None:
    parts = tmp_path / "parts"
    parts.mkdir()
    (tmp_path / "50").mkdir()
    for i in range(50):
        (tmp_path / str(i)).symlink_to(str(i + 1))
    (parts / "alias").symlink_to(tmp_path / "0")
    root = tmp_path / POLICY_FILENAME
    root.write_text('{"include":["parts/**/*.jsonc"]}')
    with pytest.raises(PolicyError):
        load_policy_layer(root)


def test_policy_layer_rejects_recursive_include_cycle(tmp_path: Path) -> None:
    first = tmp_path / "first.jsonc"
    second = tmp_path / "second.jsonc"
    first.write_text('{"include":["second.jsonc"]}')
    second.write_text('{"include":["first.jsonc"]}')

    with pytest.raises(PolicyError, match=r"include cycle:.*first\.jsonc.*second\.jsonc.*first\.jsonc"):
        load_policy_layer(first)


def test_more_specific_allow_overrides_ancestor_ask() -> None:
    global_policy = Policy(ask=(BashCommand(("git", "push")),))
    project_policy = Policy(allow=(BashCommand(("git", "push", "origin")),))

    verdict = _decide(global_policy.merged_with(project_policy), "git push origin main")

    assert verdict.decision is Decision.Allow


def test_more_specific_ask_overrides_ancestor_allow() -> None:
    global_policy = Policy(allow=(BashCommand(("git", "push")),))
    project_policy = Policy(ask=(BashCommand(("git", "push", "origin")),))

    verdict = _decide(global_policy.merged_with(project_policy), "git push origin main")

    assert verdict.decision is Decision.Ask


def test_ancestor_deny_cannot_be_overridden_by_more_specific_allow() -> None:
    global_policy = Policy(deny=(BashCommand(("git", "push")),))
    project_policy = Policy(allow=(BashCommand(("git", "push", "origin")),))

    verdict = _decide(global_policy.merged_with(project_policy), "git push origin main")

    assert verdict.decision is Decision.Deny


def test_ask_still_overrides_allow_within_one_policy_file() -> None:
    policy = Policy(
        ask=(BashCommand(("git", "push")),),
        allow=(BashCommand(("git", "push", "origin")),),
    )

    assert _decide(policy, "git push origin main").decision is Decision.Ask


def test_merged_policy_loads_global_and_all_ancestors_with_nearest_overrides(
    isolated_policy_home: Path,
) -> None:
    home = isolated_policy_home
    project = home / "project"
    cwd = project / "src"
    cwd.mkdir(parents=True)
    (home / POLICY_FILENAME).write_text(
        '{"permissions":{"allow":["Shell(cat)"]},"python":{"calls":{"allow":["package.read"]}},'
        '"shell":{"redirection":{"stdoutToFile":"deny","allowPaths":["/global"]}}}'
    )
    (project / POLICY_FILENAME).write_text(
        '{"permissions":{"ask":["Shell(curl)"],"deny":["Shell(rm)"]},"python":{"calls":{"ask":["package.inspect"]}},'
        '"shell":{"redirection":{"appendToFile":"deny","allowPaths":["/project"]}}}'
    )
    (cwd / POLICY_FILENAME).write_text(
        '{"permissions":{"allow":["Shell(curl https://approved.example)"]},"python":{"calls":{"deny":["package.delete"]}},'
        '"shell":{"redirection":{"stdoutToFile":"allow","allowPaths":["/cwd"]}}}'
    )

    assert existing_policy_paths(cwd) == tuple(path / POLICY_FILENAME for path in (home, project, cwd))
    policy = merged_policy(cwd=cwd)
    assert _decide(policy, "cat x").decision is Decision.Allow
    assert _decide(policy, "rm x").decision is Decision.Deny
    assert _decide(policy, "curl example.com").decision is Decision.Ask
    assert _decide(policy, "curl https://approved.example").decision is Decision.Allow
    assert policy.redirection.stdout_to_file is Decision.Allow
    assert policy.redirection.append_to_file is Decision.Deny
    assert policy.redirection.allow_paths == ("/global", "/project", "/cwd")
    assert policy.python_calls.allow == {"package.read"}
    assert policy.python_calls.ask == {"package.inspect"}
    assert policy.python_calls.deny == {"package.delete"}


def test_merged_policy_accepts_legacy_local_root_keyword(tmp_path: Path) -> None:
    (tmp_path / POLICY_FILENAME).write_text('{"permissions":{"deny":["Shell(rm)"]}}')
    assert _decide(merged_policy(local_root=tmp_path), "rm x").decision is Decision.Deny


def test_merged_policy_rejects_cwd_and_legacy_local_root_together() -> None:
    with pytest.raises(TypeError, match="either cwd or local_root"):
        merged_policy(cwd=Path("/workspace"), local_root=Path("/workspace"))
