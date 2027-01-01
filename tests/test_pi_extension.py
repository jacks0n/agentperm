"""The installed pi extension, executed by Node against a stub pi runtime and the real bridge."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import agentperm.adapters.pi
from agentperm import AgentName, InstallMode, JsonObject, PiAdapter, PolicyError
from agentperm.adapters import select_adapter
from agentperm.config import HOOK_TIMEOUTS
from tests.json_support import decode_object, json_at

AGENTPERM = Path(sys.executable).with_name("agentperm")
FIXTURES = Path(__file__).parent / "fixtures" / "hook_contracts"

# Registers the extension against a stub pi, fires one tool_call, prints the outcome.
_DRIVER = """
const [extensionPath, eventJson, hasUI, confirm] = process.argv.slice(1);
const { default: extension } = await import(extensionPath);
let handler;
extension({ on: (name, fn) => { if (name === "tool_call") handler = fn; } });
const prompts = [];
const ui = { confirm: async (title) => { prompts.push(title); return confirm === "true"; } };
const ctx = { cwd: "/agentperm-black-box/workspace", hasUI: hasUI === "true", ui };
const result = await handler(JSON.parse(eventJson), ctx);
console.log(JSON.stringify({ result: result ?? null, prompts }));
"""


def _run_driver(
    extension: Path,
    event: dict[str, object],
    *,
    home: Path,
    has_ui: bool = True,
    confirm: bool = False,
) -> JsonObject:
    env = {**os.environ, "HOME": str(home.resolve()), "AGENTPERM_TRACE": "", "ZELLIJ_PANE_ID": ""}
    completed = subprocess.run(
        [
            "node",
            "--input-type=module",
            "-e",
            _DRIVER,
            str(extension),
            json.dumps(event),
            str(has_ui).lower(),
            str(confirm).lower(),
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
        env=env,
    )
    return decode_object(completed.stdout)


def _installed_module(
    fake_home: Path,
    monkeypatch: pytest.MonkeyPatch,
    bridge: str,
    *,
    timeout_ms: int = 30_000,
) -> Path:
    monkeypatch.setattr(agentperm.adapters.pi, "resolve_bridge_command", lambda: bridge)
    monkeypatch.setitem(HOOK_TIMEOUTS, AgentName.Pi, timeout_ms)
    path = fake_home / ".pi/agent/extensions/agentperm.ts"
    PiAdapter().install(InstallMode.Direct)
    # Node 22 strips types only behind a flag; the extension is plain JavaScript.
    module = path.with_suffix(".mjs")
    shutil.copy(path, module)
    return module


@pytest.fixture
def real_pi_home(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path_factory.mktemp("pi")
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
    monkeypatch.setattr(PiAdapter, "extension_path", home / ".pi/agent/extensions/agentperm.ts")
    return home


@pytest.fixture
def extension(real_pi_home: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(agentperm.adapters.pi, "resolve_bridge_command", lambda: str(AGENTPERM))
    path = real_pi_home / ".pi/agent/extensions/agentperm.ts"
    assert PiAdapter().install(InstallMode.Rulesync) == [path]
    assert PiAdapter().install(InstallMode.Direct) == []
    module = path.with_suffix(".mjs")
    shutil.copy(path, module)
    return module


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
@pytest.mark.parametrize(
    ("policy", "tool", "tool_input", "has_ui", "confirm", "blocked", "prompted"),
    [
        ("allow", "bash", {"command": "echo hi"}, True, False, False, False),
        ("allow", "read", {"path": "a.py"}, True, False, False, False),  # no opinion, read-only
        ("allow", "bash", {"command": "rm -rf build"}, True, False, True, True),  # no opinion prompts
        ("ask", "bash", {"command": "echo hi"}, True, True, False, True),
        ("ask", "bash", {"command": "echo hi"}, False, True, True, False),  # no UI fails closed
        ("deny", "bash", {"command": "echo hi"}, True, True, True, False),
    ],
)
def test_extension_enforces_policy_in_pi(
    extension: Path,
    policy: str,
    tool: str,
    tool_input: dict[str, str],
    *,
    has_ui: bool,
    confirm: bool,
    blocked: bool,
    prompted: bool,
) -> None:
    outcome = _run_driver(
        extension,
        {"toolName": tool, "input": tool_input},
        home=FIXTURES / policy,
        has_ui=has_ui,
        confirm=confirm,
    )
    result = json_at(outcome, "result")
    assert (result is not None and json_at(result, "block") is True) == blocked
    assert bool(json_at(outcome, "prompts")) == prompted


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_extension_prompts_safely_when_tool_input_is_missing(extension: Path) -> None:
    outcome = _run_driver(extension, {"toolName": "custom_tool"}, home=FIXTURES / "allow", has_ui=True, confirm=True)
    assert json_at(outcome, "result") is None
    assert bool(json_at(outcome, "prompts")) is True


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
@pytest.mark.parametrize(
    ("scenario", "script", "timeout_ms"),
    [
        ("missing", None, 5_000),
        ("crash", "exit 2", 5_000),
        ("empty", "exit 0", 5_000),
        ("bad_json", "printf '{not json'", 5_000),
        ("unexpected_object", 'printf \'{"error":"boom"}\'', 5_000),
        ("invalid_status", 'printf \'{"status":"unknown"}\'', 5_000),
        ("non_string_reason", 'printf \'{"status":"allow","reason":42}\'', 5_000),
        ("timeout", "sleep 2", 100),
    ],
)
def test_extension_fails_closed_for_read_when_bridge_fails(
    real_pi_home: Path,
    monkeypatch: pytest.MonkeyPatch,
    scenario: str,
    script: str | None,
    timeout_ms: int,
) -> None:
    if script is None:
        bridge = str(real_pi_home / "nonexistent-agentperm")
    else:
        stub = real_pi_home / f"stub-{scenario}"
        stub.write_text(f"#!/bin/sh\n{script}\n")
        stub.chmod(0o755)
        bridge = str(stub)
    module = _installed_module(real_pi_home, monkeypatch, bridge, timeout_ms=timeout_ms)
    outcome = _run_driver(module, {"toolName": "read", "input": {"path": ".env"}}, home=FIXTURES / "allow")
    result = json_at(outcome, "result")
    assert result is not None and json_at(result, "block") is True
    assert bool(json_at(outcome, "prompts")) is False


def test_install_and_uninstall_preserve_foreign_extension(fake_home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = fake_home / ".pi/agent/extensions/agentperm.ts"
    PiAdapter().install(InstallMode.Direct)
    assert PiAdapter().uninstall(InstallMode.Direct) == [path]
    assert not path.exists()

    foreign = "export default function () {}\n"
    path.write_text(foreign)
    with pytest.raises(PolicyError, match="refusing to overwrite"):
        PiAdapter().install(InstallMode.Direct)
    assert path.read_text() == foreign

    assert PiAdapter().uninstall(InstallMode.Direct) == []
    assert path.exists()
    assert "does not look like the agentperm extension" in capsys.readouterr().err


def test_install_and_uninstall_respect_pi_coding_agent_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    custom_dir = tmp_path / "custom-pi-agent"
    monkeypatch.setattr(PiAdapter, "extension_path", None)
    monkeypatch.setenv("PI_CODING_AGENT_DIR", str(custom_dir))
    expected = custom_dir / "extensions/agentperm.ts"

    assert PiAdapter().install(InstallMode.Direct) == [expected]
    assert expected.exists()
    assert PiAdapter().uninstall(InstallMode.Direct) == [expected]
    assert not expected.exists()


def test_auto_detection_prefers_the_pi_event_over_shared_tool_names() -> None:
    payload: JsonObject = {"hook_event_name": "tool_call", "tool_name": "read", "tool_input": {"path": "a"}}
    assert isinstance(select_adapter(AgentName.Auto, "tool_call", payload), PiAdapter)
