"""Validate and expand optional policy fragments without suppressing I/O errors."""

from __future__ import annotations

import errno
import fnmatch
import glob
import os
import stat
from collections.abc import Iterator
from pathlib import Path

from .domain import JsonObject
from .errors import PolicyError


def include_patterns(data: JsonObject) -> tuple[str, ...]:
    raw = data.get("include", [])
    if not isinstance(raw, list) or not all(
        isinstance(item, str) and item.strip() and "\0" not in item for item in raw
    ):
        raise PolicyError("include must be an array of non-empty path or glob strings without null bytes")
    return tuple(item for item in raw if isinstance(item, str))


def expand_include(pattern: str, source: Path) -> tuple[Path, ...]:
    """Unlike glob.glob, ignore only missing paths, never inaccessible subtrees."""
    try:
        path = Path(pattern)
        base = source.parent
        parts = path.parts
        if path.is_absolute():
            base, parts = Path(path.anchor), parts[1:]
        elif parts and parts[0].startswith("~"):
            base, parts = Path(parts[0]).expanduser(), parts[1:]
        return tuple(sorted(set(_matches(base, parts)), key=str))
    except (OSError, RuntimeError, ValueError) as error:
        raise PolicyError(f"{source}: unreadable include {pattern!r} ({error})") from error


def _matches(
    path: Path,
    parts: tuple[str, ...],
    ancestors: frozenset[tuple[int, int]] = frozenset(),
    *,
    wildcard_directory: bool = False,
) -> Iterator[Path]:
    # Resolve literal components together. In particular, the declaring directory
    # and the expanded home directory are never interpreted as glob patterns.
    first_glob = next((i for i, part in enumerate(parts) if glob.has_magic(part)), len(parts))
    if first_glob:
        path, parts = path.joinpath(*parts[:first_glob]), parts[first_glob:]
        wildcard_directory = False
    while parts[:2] == ("**", "**"):
        parts = parts[1:]
    try:
        info = path.stat()
    except (FileNotFoundError, NotADirectoryError):
        return
    except OSError as error:
        if wildcard_directory and error.errno == errno.ELOOP:
            # A cyclic alias cannot lead to a directory. A long but finite
            # chain can hide real fragments, so only skip a confirmed loop.
            try:
                os.path.realpath(path, strict=True)
            except OSError as cause:
                if cause.errno == errno.ELOOP:
                    return
        raise

    if stat.S_ISREG(info.st_mode):
        if not parts or (parts == ("**",) and ancestors):
            yield path
        return
    if not stat.S_ISDIR(info.st_mode):
        return
    # Listing an empty directory can succeed without search permission.
    if not os.access(path, os.R_OK | os.X_OK):
        raise PermissionError(f"cannot read or traverse {path}")
    if not parts:
        return

    head, tail = parts[0], parts[1:]
    if head == "**":
        identity = info.st_dev, info.st_ino
        if identity in ancestors:
            return
        if tail:
            yield from _matches(path, tail)
        for child in path.iterdir():
            yield from _matches(child, parts, ancestors | {identity}, wildcard_directory=bool(tail))
    else:
        for child in path.iterdir():
            if fnmatch.fnmatchcase(child.name, head):
                yield from _matches(child, tail, wildcard_directory=bool(tail))
