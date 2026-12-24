"""Per-pane bypass state (zellij plugin writes the flag file; agentperm reads it)."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from . import config
from .domain import Decision, Verdict


@dataclass(frozen=True)
class Coercion:
    """Structured trace metadata for a coerced verdict.

    Captures which mechanism overrode the original decision so the trace log
    records both the policy's actual answer and the override that suppressed it.
    """

    by: str
    pane_id: str | None
    session: str | None
    original: Verdict


def agentperm_bypass_dir(env: Mapping[str, str]) -> Path:
    """Resolve the per-pane bypass cache dir, honoring ``XDG_CACHE_HOME``.

    The plugin (writer) and agentperm (reader) must agree on this path; both
    derive it through this same helper / the same XDG semantics in the plugin.
    """
    home = env.get(config.ENV_HOME, str(Path.home()))
    base = env.get(config.ENV_XDG_CACHE_HOME) or str(Path(home) / config.DEFAULT_CACHE_PATH)
    return Path(base) / config.BYPASS_CACHE_PATH


def _bypass_dir_is_safe(path: Path) -> bool:
    """True iff the bypass dir is missing OR is owned by current uid and not group/world-writable.

    A missing dir is safe: no flag file can exist, so the bypass check is a no-op.
    Refusing a g/o-writable dir means another local user cannot drop a flag file
    that grants themselves silent permission inside our policy mediator.
    On Windows ``os.getuid`` is absent; the uid check is skipped (different security
    model) and we still reject if the mode bits indicate world-writable.
    """
    try:
        st = path.stat()
    except FileNotFoundError:
        return True
    except OSError:
        return False
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        return False
    return not st.st_mode & 0o022


def active_pane_bypass(env: Mapping[str, str]) -> tuple[str, str] | None:
    """Return ``(session, pane_id)`` when the current zellij pane has an active bypass flag."""
    pane_id = env.get(config.ENV_ZELLIJ_PANE_ID)
    session = env.get(config.ENV_ZELLIJ_SESSION_NAME)
    if not pane_id or not session:
        return None
    if any(bad in pane_id or bad in session for bad in ("/", "\\", "..", "\0")):
        return None
    base = agentperm_bypass_dir(env)
    if not _bypass_dir_is_safe(base):
        return None
    if not (base / session / pane_id).exists():
        return None
    return session, pane_id


def coerce_for_pane_bypass(
    verdict: Verdict,
    env: Mapping[str, str],
) -> tuple[Verdict, Coercion | None]:
    """If the current zellij pane has a bypass flag file, suppress Ask/NoOpinion. Deny still bites.

    Pane is identified by ``(ZELLIJ_SESSION_NAME, ZELLIJ_PANE_ID)`` — both inherited
    from the zellij pane the agent runs inside. Flag file:
    ``<agentperm_bypass_dir>/<session>/<pane_id>``. Presence = bypass on.

    ``NoOpinion`` is coerced too: codex's ``PermissionRequest`` adapter falls
    through to ``{}`` on ``NoOpinion`` in ``CodexAdapter.write_verdict``, which causes codex to prompt —
    so the bypass must cover it for "approve everything I haven't denied" to hold.
    """
    if verdict.decision not in (Decision.Ask, Decision.NoOpinion):
        return verdict, None
    active = active_pane_bypass(env)
    if active is None:
        return verdict, None
    session, pane_id = active
    coerced = Verdict(Decision.Allow, f"pane bypass: {verdict.rationale}")
    return coerced, Coercion(
        by="zellij_pane_bypass",
        pane_id=pane_id,
        session=session,
        original=verdict,
    )
