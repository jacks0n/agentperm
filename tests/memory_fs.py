"""In-memory workspace for the Path operations used by agentperm tests."""

from __future__ import annotations

import errno
import io
import os
import stat
import subprocess
import tempfile
from collections.abc import Generator, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

import pytest

_ROOT = Path("/memfs")


@dataclass
class _Entry:
    mode: int
    data: bytes = b""
    link: Path | None = None


def workspace(monkeypatch: pytest.MonkeyPatch) -> Path:
    """Keep writes in memory, allowing real reads of package resources and fixtures."""
    entries = {_ROOT: _Entry(stat.S_IFDIR | 0o755)}
    cwd = Path.cwd()
    real_realpath, real_stat, real_access = os.path.realpath, Path.stat, os.access
    real_read_bytes, real_iterdir, real_glob = Path.read_bytes, Path.iterdir, Path.glob

    def virtual(path: Path) -> bool:
        return path.absolute().is_relative_to(_ROOT)

    def resolve(path: Path, strict: bool = False, *, follow: bool = True, limit: int = 128) -> Path:
        if not virtual(path):
            return Path(real_realpath(path, strict=strict))
        if "\0" in str(path):
            raise ValueError("embedded null byte")
        parts = list(reversed(path.absolute().relative_to(_ROOT).parts))
        current = _ROOT
        hops = 0
        while parts:
            part = parts.pop()
            parent = entries.get(current)
            if parent and not stat.S_ISDIR(parent.mode):
                raise NotADirectoryError(errno.ENOTDIR, "Not a directory", str(current))
            if parent and not parent.mode & 0o100:
                raise PermissionError(current)
            if part == "..":
                current = current.parent if current != _ROOT else _ROOT
                continue
            child = current / part
            entry = entries.get(child)
            if strict and not entry:
                raise FileNotFoundError(errno.ENOENT, "Missing", str(child))
            if entry and entry.link is not None and (parts or follow):
                hops += 1
                if hops > limit:
                    raise OSError(errno.ELOOP, "Too many symlinks", str(path))
                target = entry.link
                if target.is_absolute():
                    current = _ROOT
                    target = target.relative_to(_ROOT)
                parts.extend(reversed(target.parts))
            else:
                current = child
        return current

    def realpath(path: str | Path, *, strict: bool = False) -> str:
        return str(resolve(Path(path), strict=strict))

    def writable(path: Path) -> Path:
        assert virtual(path), f"unexpected disk write to {path}"
        return resolve(path.parent, strict=True) / path.name

    def info(path: Path, *, follow_symlinks: bool = True) -> os.stat_result:
        if not virtual(path):
            return real_stat(path, follow_symlinks=follow_symlinks)
        entry = entries[resolve(path, strict=True, follow=follow_symlinks, limit=40)]
        return os.stat_result((entry.mode, id(entry), 1, 1, os.getuid(), 0, len(entry.data), 0, 0, 0))

    def exists(path: Path, *, follow_symlinks: bool = True) -> bool:
        try:
            info(path, follow_symlinks=follow_symlinks)
        except OSError:
            return False
        return True

    def is_dir(path: Path) -> bool:
        return exists(path) and stat.S_ISDIR(info(path).st_mode)

    def is_file(path: Path) -> bool:
        return exists(path) and stat.S_ISREG(info(path).st_mode)

    def mkdir(path: Path, mode: int = 0o777, parents: bool = False, exist_ok: bool = False) -> None:
        if parents and not exists(path.parent):
            mkdir(path.parent, parents=True)
        target = writable(path)
        if target in entries:
            if exist_ok and path.is_dir():
                return
            raise FileExistsError(path)
        entries[target] = _Entry(stat.S_IFDIR | (mode & 0o755))

    def access(path: Path | str, mode: int) -> bool:
        if not virtual(Path(path)):
            return real_access(path, mode)
        return exists(Path(path)) and (info(Path(path)).st_mode >> 6) & mode == mode

    def iterdir(path: Path) -> Iterator[Path]:
        if not virtual(path):
            return real_iterdir(path)
        directory = resolve(path, strict=True)
        if not access(directory, os.R_OK):
            raise PermissionError(path)
        return iter([path / p.name for p in entries if p.parent == directory])

    def glob(path: Path, pattern: str) -> Iterator[Path]:
        if not virtual(path):
            return real_glob(path, pattern)
        return (child for child in iterdir(path) if child.match(pattern)) if exists(path) else iter(())

    def read_bytes(path: Path) -> bytes:
        if not virtual(path):
            return real_read_bytes(path)
        entry = entries[resolve(path, strict=True)]
        if not entry.mode & 0o400:
            raise PermissionError(path)
        if stat.S_ISDIR(entry.mode):
            raise IsADirectoryError(path)
        return entry.data

    def read_text(path: Path, encoding: str | None = None, errors: str | None = None) -> str:
        return io.StringIO(read_bytes(path).decode(encoding or "utf-8", errors or "strict"), newline=None).read()

    def write_bytes(path: Path, data: bytes) -> int:
        entries[writable(path)] = _Entry(stat.S_IFREG | 0o644, data)
        return len(data)

    def write_text(path: Path, data: str, encoding: str | None = None) -> int:
        write_bytes(path, data.encode(encoding or "utf-8"))
        return len(data)

    def touch(path: Path, mode: int = 0o666) -> None:
        entries.setdefault(writable(path), _Entry(stat.S_IFREG | mode))

    def chmod(path: Path, mode: int, *, follow_symlinks: bool = True) -> None:
        entry = entries[resolve(writable(path), strict=True, follow=follow_symlinks, limit=40)]
        entry.mode = stat.S_IFMT(entry.mode) | mode

    def symlink_to(path: Path, target: Path | str, **_options: bool) -> None:
        entries[writable(path)] = _Entry(stat.S_IFLNK | 0o777, link=Path(target))

    def unlink(path: Path, missing_ok: bool = False) -> None:
        if entries.pop(writable(path), None) is None and not missing_ok:
            raise FileNotFoundError(path)

    def replace(path: Path, target: Path) -> Path:
        entries[writable(target)] = entries.pop(writable(path))
        return target

    @contextmanager
    def temporary_file(mode: str, *, delete: bool, dir: str) -> Generator[io.StringIO]:
        assert mode == "w" and not delete
        with io.StringIO() as stream:
            path = Path(dir) / f".tmp-{id(stream)}"
            stream.name = str(path)
            yield stream
            write_text(path, stream.getvalue())

    def chdir(path: Path | str) -> None:
        nonlocal cwd
        cwd = resolve(Path(path), strict=True)

    def git_output(cmd: list[str], *, cwd: str, stderr: int, text: bool) -> str:
        assert cmd == ["git", "rev-parse", "--show-toplevel"]
        directory = Path(cwd)
        for parent in (directory, *directory.parents):
            if (parent / ".git").exists():
                return str(parent)
        raise subprocess.CalledProcessError(128, cmd)

    monkeypatch.setattr(os.path, "realpath", realpath)
    monkeypatch.setattr(Path, "resolve", resolve)
    monkeypatch.setattr(Path, "stat", info)
    monkeypatch.setattr(Path, "exists", exists)
    monkeypatch.setattr(Path, "is_dir", is_dir)
    monkeypatch.setattr(Path, "is_file", is_file)
    monkeypatch.setattr(Path, "mkdir", mkdir)
    monkeypatch.setattr(Path, "iterdir", iterdir)
    monkeypatch.setattr(Path, "glob", glob)
    monkeypatch.setattr(Path, "read_bytes", read_bytes)
    monkeypatch.setattr(Path, "read_text", read_text)
    monkeypatch.setattr(Path, "write_bytes", write_bytes)
    monkeypatch.setattr(Path, "write_text", write_text)
    monkeypatch.setattr(Path, "touch", touch)
    monkeypatch.setattr(Path, "symlink_to", symlink_to)
    monkeypatch.setattr(Path, "unlink", unlink)
    monkeypatch.setattr(Path, "replace", replace)
    monkeypatch.setattr(os, "getcwd", lambda: str(cwd))
    monkeypatch.setattr(os, "chdir", chdir)
    monkeypatch.setattr(os, "chmod", chmod)
    monkeypatch.setattr(os, "access", access)
    monkeypatch.setattr(tempfile, "NamedTemporaryFile", temporary_file)
    monkeypatch.setattr(subprocess, "check_output", git_output)
    root = _ROOT / "work"
    root.mkdir()
    return root
