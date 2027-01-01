"""Path resolution and glob matching shared by policy evaluation and discovery."""

from __future__ import annotations

import os
import posixpath
import re
from pathlib import Path


def resolve_target_path(path: Path) -> Path:
    """Permit new targets, but never mistake a resolution error for a missing file."""
    try:
        return path.resolve(strict=True)
    except (FileNotFoundError, NotADirectoryError):
        resolved = path.resolve()
        # A missing component followed by .. can conceal an inaccessible link.
        if resolved != path:
            try:
                return resolved.resolve(strict=True)
            except (FileNotFoundError, NotADirectoryError):
                pass
        return resolved


def target_candidates(value: str, cwd: Path) -> tuple[Path, ...]:
    """Hosts may collapse .. before the filesystem follows symbolic links."""
    joined = cwd / expand_home(value)
    lexical = Path(os.path.abspath(joined))
    return (lexical,) if joined == lexical else (lexical, joined)


def expand_home(path: str) -> str:
    """Expand ``~`` and ``~/...`` as the agents do, leaving a name such as ``~draft`` alone."""
    return posixpath.expanduser(path) if path == "~" or path.startswith("~/") else path


def path_glob_matches(
    pattern: str,
    value: str,
    cwd: Path | None = None,
    *,
    path_base: Path | None = None,
    conservative: bool = False,
) -> bool:
    """Glob match where ``*`` stays within one path segment and ``**`` crosses ``/``.

    The value's ``.``/``..`` segments are normalized first, so a scope can't be escaped via
    traversal (``/repo/src/../secrets`` is matched as ``/repo/secrets``). ``cwd`` resolves a
    relative request value; ``path_base`` anchors a relative policy pattern.
    """
    pattern = expand_home(pattern.replace("\\", "/"))
    value = expand_home(value.replace("\\", "/"))
    regex = _glob_to_regex(posixpath.normpath(pattern))
    root = cwd or path_base
    if root is None and not value.startswith("/"):
        return re.fullmatch(regex, posixpath.normpath(value)) is not None

    def matches(path: Path, base: Path) -> bool:
        absolute = root is None or pattern.startswith("/")
        candidate = path.as_posix() if absolute else posixpath.relpath(path, base)
        return re.fullmatch(regex, candidate) is not None

    base = path_base or root or Path("/")
    targets = target_candidates(value, root or Path("/"))
    if conservative and matches(targets[0], base.absolute()):
        return True

    def matches_resolved(target: Path) -> bool:
        try:
            return matches(target.resolve(), base.resolve())
        except (OSError, RuntimeError, ValueError):
            return False

    # Deny and Ask consider either resolution order. Allow must cover both.
    check = any if conservative else all
    return check(matches_resolved(target) for target in targets)


def _glob_to_regex(pattern: str) -> str:
    out: list[str] = []
    i = 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return "".join(out)
