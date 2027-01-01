"""The installed OpenCode plugin, executed by Node against stub hosts and the real bridge.

Event shapes are those OpenCode 2.2.7 sends to its tool and permission hooks.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path

import pytest

import agentperm.adapters.opencode
from agentperm import AgentName, InstallMode, JsonObject, OpencodeAdapter
from agentperm.config import HOOK_TIMEOUTS
from tests.json_support import array_at, decode_object, object_at, text_at

AGENTPERM = Path(sys.executable).with_name("agentperm")
CALL = {"messageID": "msg_1", "id": "call_1"}
SOURCE = {"type": "tool", **CALL}

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")

# Loads the plugin as OpenCode 2 or 1 does, then fires each [hook, event, output] step in order.
_DRIVER = """
const [pluginPath, version, directory, stepsJson] = process.argv.slice(1);
const { default: plugin } = await import(pluginPath);
const servers = ["my", "my srv", "twin.a", "twin_a"];
// Tool IDs are "<namespace>_<name>", so the server "my" owns an ID that looks like one of "my srv".
const tools = [
  ...["get", "send", "drop", "books.list"].map((name) => ["my_srv", name]),
  ...[["my", "srv_status"], ["my", "other"], ["twin_a", "get"]],
].map(([namespace, name]) => ({ id: `${namespace}_${name.replace(".", "_")}`, name, options: { namespace } }));
let hooks = {};
if (version === "v2") {
  const hook = async (name, callback) => { hooks[name] = callback; };
  await plugin.setup({
    location: { directory },
    mcp: { list: async () => ({ location: { directory }, data: servers.map((name) => ({ name })) }) },
    tool: { hook, list: async () => tools },
    permission: {
      hook,
      assert: async (request) => {
        const event = { ...request, effect: "allow" };
        await hooks.evaluate(event);
        if (event.effect !== "allow") throw new Error(`${event.effect}: ${event.message}`);
      },
    },
  });
} else {
  hooks = await plugin.server({ directory });
  await hooks.config({ mcp: Object.fromEntries(servers.map((name) => [name, {}])) });
}
const outcomes = [];
for (const [name, event, output] of JSON.parse(stepsJson)) {
  try {
    await hooks[name](event, output);
    outcomes.push({ event, output });
  } catch (error) {
    outcomes.push({ blocked: error.message });
  }
}
console.log(JSON.stringify({ outcomes }));
"""

Step = tuple[str, Mapping[str, object]] | tuple[str, Mapping[str, object], Mapping[str, object]]
BLOCKED = "blocked"


class Host:
    """One OpenCode process with the plugin installed and a policy in its home directory."""

    def __init__(self, home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.home = home.resolve()
        self.workspace = self.home / "workspace"
        self.workspace.mkdir()
        self.env = {"HOME": str(self.home), "AGENTPERM_TRACE": "", "XDG_CACHE_HOME": "", "ZELLIJ_PANE_ID": ""}
        self._monkeypatch = monkeypatch
        self.install(str(AGENTPERM))
        self.policy(self.home)

    def install(self, bridge: str) -> None:
        self._monkeypatch.setattr(agentperm.adapters.opencode, "resolve_bridge_command", lambda: bridge)
        (plugin,) = OpencodeAdapter().install(InstallMode.Direct)
        self._module = plugin.with_suffix(".mjs")
        shutil.copy(plugin, self._module)

    def policy(self, directory: Path, **permissions: list[str]) -> None:
        path = directory / ".agent-permissions.jsonc"
        path.write_text(json.dumps({"version": 1, "permissions": permissions}))

    def run(self, *steps: Step, version: str = "v2") -> list[JsonObject]:
        """Fire each step and return the event it left behind, or why it was blocked."""
        completed = subprocess.run(
            [
                *("node", "--input-type=module", "-e", _DRIVER),
                *(str(self._module), version, str(self.workspace), json.dumps(steps)),
            ],
            capture_output=True,
            text=True,
            check=True,
            timeout=20,
            env={**os.environ, **self.env},
        )
        outcomes = array_at(decode_object(completed.stdout), "outcomes")
        return [object_at(outcome) for outcome in outcomes]

    def effects(self, *steps: Step) -> list[object]:
        """What OpenCode 2 does after each step: block the tool, or carry on with an effect."""
        return [
            BLOCKED if "blocked" in outcome else object_at(outcome, "event").get("effect")
            for outcome in self.run(*steps)
        ]


@pytest.fixture
def host(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> Host:
    home = tmp_path_factory.mktemp("opencode")
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
    monkeypatch.setattr(OpencodeAdapter, "plugin_path", home / ".config/opencode/plugins/agentperm.js")
    return Host(home, monkeypatch)


def _before(tool: str, tool_input: object) -> Step:
    return "execute.before", {"tool": tool, "input": tool_input, "sessionID": "ses_1", "agent": "build", **CALL}


def _after(tool: str) -> Step:
    return "execute.after", {"tool": tool, "status": "completed", "sessionID": "ses_1", "agent": "build", **CALL}


def _evaluate(action: str, resource: str, *, effect: str = "allow", **fields: object) -> Step:
    event = {"sessionID": "ses_1", "agent": "build", "action": action, "resources": [resource], "source": SOURCE}
    return "evaluate", {**event, "effect": effect, **fields}


def test_shell_verdict_covers_the_whole_command(host: Host) -> None:
    host.policy(host.home, allow=["Shell(echo)"], ask=["Shell(git push)"], deny=["Shell(rm)"])
    assert host.effects(
        # OpenCode asks about each part of a compound command; the policy judges all of it.
        _before("shell", {"command": "echo one && rm two"}),
        _before("shell", {"command": "echo one"}),
        _evaluate("shell", "echo one", effect="ask"),
        _before("shell", {"command": "echo one && git push"}),
        _evaluate("shell", "echo one"),
    ) == [BLOCKED, None, "allow", None, "ask"]


def test_file_verdicts_apply_to_opencode_permission_actions(host: Host) -> None:
    host.policy(host.workspace, allow=["Write", "Skill"], ask=["Read(secrets/**)"], deny=["Write(generated/**)"])
    patch = "*** Begin Patch\n*** Add File: {}\n+x\n*** End Patch"
    assert host.effects(
        _before("write", {"path": str(host.workspace / "generated/a.ts"), "content": "x"}),
        _before("patch", {"patchText": patch.format("src/a.ts") + "\n*** Bogus"}),
        _before("write", {"path": "src/a.ts", "content": "x"}),
        _evaluate("edit", "src/a.ts", effect="ask"),
        _before("patch", {"patchText": patch.format("src/a.ts")}),
        _evaluate("edit", "src/a.ts", effect="ask"),
        _before("read", {"path": str(host.workspace / "secrets/key")}),
        _evaluate("read", "secrets/key"),
        _before("skill", {"id": "demo"}),
        _evaluate("skill", "demo", effect="ask"),
        # OpenCode expands "~" in every file argument.
        _before("write", {"path": "~/workspace/generated/a.ts", "content": "x"}),
        _before("patch", {"patchText": patch.format("~/workspace/generated/a.ts")}),
        _before("read", {"path": "~/workspace/secrets/key"}),
        _evaluate("read", "secrets/key"),
    ) == [BLOCKED, BLOCKED, None, "allow", None, "allow", None, "ask", None, "allow", BLOCKED, BLOCKED, None, "ask"]


def test_changing_directory_can_need_approval(host: Host) -> None:
    """OpenCode requests no permission for a command that only changes directory, so the plugin does."""
    host.policy(host.home, allow=["Shell(pwd)"], ask=["Shell(cd)"])
    outcomes = host.run(
        _before("shell", {"command": "cd src"}),
        _before("shell", {"command": "cd src;\n"}),
        _before("shell", {"command": "# go there; now\ncd 'a;b' && cd c\\;d # done; next"}),
        _before("shell", {"command": "cd src && pwd"}),
        _evaluate("shell", "pwd"),
    )
    assert [text_at(outcome, "blocked")[:5] for outcome in outcomes[:3]] == ["ask: "] * 3
    assert [object_at(outcome, "event").get("effect") for outcome in outcomes[3:]] == [None, "ask"]


def test_opencode_keeps_decisions_the_policy_does_not_make(host: Host) -> None:
    host.policy(host.home, allow=["Shell(echo)"])
    assert host.effects(
        _before("shell", {"command": "make"}),
        _evaluate("shell", "make"),
        _evaluate("shell", "make", effect="ask"),
        _before("shell", {"command": "echo hi"}),
        # The same call also asks to leave the project, which the shell rule does not cover.
        _evaluate("external_directory", "/elsewhere/*", effect="ask"),
        _evaluate("shell", "echo hi", effect="deny"),
        _evaluate("shell", "echo hi", effect="ask", source=None),
    ) == [None, "allow", "ask", None, "ask", "deny", "ask"]


def test_code_mode_mcp_calls_are_judged_individually(host: Host) -> None:
    host.policy(host.home, allow=["MCP(my srv.get*)"], ask=["MCP(my srv.send)"], deny=["MCP(my srv.drop)", "MCP(my.*)"])
    assert host.effects(
        # Calls nested in ``execute`` share its call ID and can run at the same time.
        _before("execute", {"code": "..."}),
        _before("my_srv_get", {"q": "1"}),
        _before("my_srv_send", {"q": "1"}),
        _before("my_srv_drop", {"q": "1"}),
        _before("my_other", {"q": "1"}),
        _before("my_srv_status", {"q": "1"}),
        _evaluate("my_srv_send", "*", metadata={"input": {"q": "1"}}),
        _evaluate("my_srv_get", "*", effect="ask", metadata={"input": {"q": "1"}}),
    ) == [None, None, None, BLOCKED, BLOCKED, BLOCKED, "ask", "allow"]


def test_mcp_tools_are_judged_by_their_original_name(host: Host) -> None:
    host.policy(host.home, deny=["MCP(my srv.books.list)"])
    renamed, ambiguous = host.run(_before("my_srv_books_list", {}), _before("twin_a_get", {}))
    assert "books.list" in text_at(renamed, "blocked")
    assert "twin.a, twin_a" in text_at(ambiguous, "blocked")


def test_redirected_fetches_are_judged_by_their_destination(host: Host) -> None:
    host.policy(
        host.home,
        allow=["WebFetch(domain:good.dev)"],
        ask=["WebFetch(domain:careful.dev)"],
        deny=["WebFetch(domain:evil.dev)"],
    )
    good, careful, evil = ({"url": f"https://{name}.dev/", "format": "text"} for name in ("good", "careful", "evil"))
    outcomes = host.run(
        _before("webfetch", good),
        _evaluate("webfetch", good["url"], effect="ask", metadata=good),
        _evaluate("webfetch", evil["url"], metadata=evil),
        # OpenCode cannot prompt for a redirect, so one that needs approval is blocked.
        _evaluate("webfetch", careful["url"], metadata=careful),
        _after("webfetch"),
        # Code Mode's own fetch has no tool call.
        _before("execute", {"code": "..."}),
        _evaluate("webfetch", careful["url"], metadata={"method": "GET", **careful}),
        _evaluate("webfetch", careful["url"], metadata={**careful, "redirectedFrom": good["url"]}),
    )
    assert [object_at(outcome, "event").get("effect") for outcome in outcomes] == [
        None,
        "allow",
        "deny",
        "deny",
        None,
        None,
        "ask",
        "deny",
    ]
    assert all("careful.dev" in text_at(outcomes[index], "event", "message") for index in (3, 7))


def test_reads_are_judged_by_the_file_opencode_opens(host: Host) -> None:
    """OpenCode reads a similarly named file when the requested one is missing."""
    host.policy(host.workspace, allow=["Read(shots/**)"], ask=["Read(shots/a\u202fb.png)"])
    assert host.effects(
        _before("read", {"path": str(host.workspace / "shots/a b.png")}),
        _evaluate("read", "shots/a b.png", effect="ask"),
        _evaluate("read", "shots/a\u202fb.png"),
    ) == [None, "allow", "ask"]


def test_finished_calls_are_forgotten(host: Host) -> None:
    host.policy(host.home, ask=["Shell(make)"])
    assert host.effects(
        _before("shell", {"command": "make"}),
        _evaluate("shell", "make"),
        _after("shell"),
        _evaluate("shell", "make"),
    ) == [None, "ask", None, "allow"]


def test_shell_commands_use_the_policy_of_their_working_directory(host: Host) -> None:
    host.policy(host.home, allow=["Shell(echo)"])
    package = host.workspace / "package"
    package.mkdir()
    host.policy(package, deny=["Shell(echo)"])
    assert host.effects(
        _before("shell", {"command": "echo hi"}),
        _before("shell", {"command": "echo hi", "workdir": "package"}),
        _before("shell", {"command": "echo hi", "workdir": str(package)}),
        _before("shell", {"command": "echo hi", "workdir": "~/workspace/package"}),
    ) == [None, BLOCKED, BLOCKED, BLOCKED]


def test_blocked_tools_and_prompts_explain_themselves(host: Host) -> None:
    host.policy(host.home)
    policy = host.home / ".agent-permissions.jsonc"
    rules = {"deny": [{"rule": "Shell(rm)", "reason": "Use trash"}], "ask": [{"rule": "Shell(make)", "reason": "Slow"}]}
    policy.write_text(json.dumps({"version": 1, "permissions": rules}))
    denied, _, asked = host.run(
        _before("shell", {"command": "rm a"}), _before("shell", {"command": "make"}), _evaluate("shell", "make")
    )
    assert "Use trash" in text_at(denied, "blocked")
    assert "Slow" in text_at(asked, "event", "message")


@pytest.mark.parametrize("version", ["v2", "v1"])
@pytest.mark.parametrize(
    ("script", "timeout_ms"),
    [
        (None, 5_000),
        ("exit 2", 5_000),
        ("exit 0", 5_000),
        ("printf '{not json'", 5_000),
        ('printf \'{"error":"boom"}\'', 5_000),
        ("sleep 2", 100),
    ],
    ids=["missing", "crash", "empty", "bad_json", "unexpected_object", "timeout"],
)
def test_tools_are_blocked_when_the_policy_cannot_be_checked(
    host: Host, monkeypatch: pytest.MonkeyPatch, version: str, script: str | None, timeout_ms: int
) -> None:
    bridge = host.home / "bridge"
    if script is not None:
        bridge.write_text(f"#!/bin/sh\n{script}\n")
        bridge.chmod(0o755)
    monkeypatch.setitem(HOOK_TIMEOUTS, AgentName.Opencode, timeout_ms)
    host.install(str(bridge))
    step = _before("read", {"path": ".env"}) if version == "v2" else _v1_before("read", {"filePath": ".env"})
    (outcome,) = host.run(step, version=version)
    assert text_at(outcome, "blocked").startswith("agentperm: ")


def _v1_before(tool: str, arguments: object) -> Step:
    return "tool.execute.before", {"tool": tool}, {"args": arguments}


def test_pane_bypass_never_reaches_other_opencode_2_sessions(host: Host) -> None:
    """One OpenCode 2 process serves every session, with the environment of the pane that started it."""
    host.policy(host.home, ask=["Shell(make)"])
    flag = host.home / ".cache/agentperm/bypass/work/7"
    flag.parent.mkdir(parents=True, mode=0o755)
    flag.touch()
    host.env |= {"ZELLIJ_SESSION_NAME": "work", "ZELLIJ_PANE_ID": "7"}

    assert host.effects(_before("shell", {"command": "make"}), _evaluate("shell", "make")) == [None, "ask"]


def test_opencode_1_blocks_denied_tools(host: Host) -> None:
    """OpenCode 1 has no hook that can allow or ask, so its own permissions decide the rest."""
    host.policy(host.home, allow=["Shell(echo)"], ask=["Shell(make)"], deny=["Shell(rm)", "MCP(my srv.drop)"])
    outcomes = host.run(
        _v1_before("bash", {"command": "rm a"}),
        _v1_before("my_srv_drop", {}),
        _v1_before("bash", {"command": "echo a"}),
        _v1_before("bash", {"command": "make"}),
        version="v1",
    )
    assert ["blocked" in outcome for outcome in outcomes] == [True, True, False, False]
