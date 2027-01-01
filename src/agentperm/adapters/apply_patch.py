"""Translate apply-patch payloads into semantic file-mutation requests."""

from __future__ import annotations

from pathlib import Path

from ..config import MAX_TOOL_ARGUMENT_NODES
from ..domain import Capability, CompoundRequest, JsonValue, RejectedRequest, Request, ToolRequest
from ..domain.model import is_path_key

_BEGIN = "*** Begin Patch"
_END = "*** End Patch"
_EOF = "*** End of File"
_ENVIRONMENT = "*** Environment ID: "
_UPDATE = "*** Update File: "
_MOVE = "*** Move to: "
_OPERATIONS = ("*** Add File: ", "*** Delete File: ", _UPDATE, _MOVE)


def _valid_target(path: str) -> bool:
    return (
        bool(path) and path == path.strip() and "\x00" not in path and "\\" not in path and path.splitlines() == [path]
    )


def parse_apply_patch_request(patch: JsonValue, cwd: Path | None = None) -> Request:
    """Extract every mutation target. Leave validation of hunk contents to the host."""
    if not isinstance(patch, str) or "\x00" in patch:
        return RejectedRequest("invalid apply_patch input")
    lines = patch.strip().replace("\r\n", "\n").split("\n")
    if len(lines) < 3 or lines[0].strip() != _BEGIN or lines[-1].strip() != _END:
        return RejectedRequest("apply_patch input is not safely parseable")

    requests: list[Request] = []
    active_update = False
    for line in lines[1:-1]:
        stripped = line.strip()
        if not line.startswith("***"):
            # Ordinary context (including Markdown) may start with a space.
            if stripped in (_BEGIN, _END, _EOF) or stripped.startswith((*_OPERATIONS, _ENVIRONMENT)):
                return RejectedRequest("ambiguous indented apply_patch marker")
            continue
        if line == _EOF or (line.startswith(_ENVIRONMENT) and not requests):
            continue
        if not line.startswith(_OPERATIONS) or (line.startswith(_MOVE) and not active_update):
            return RejectedRequest(f"unexpected apply_patch marker: {line}")
        path = line.partition(": ")[2]
        if not _valid_target(path):
            return RejectedRequest("invalid apply_patch target")
        requests.append(ToolRequest(Capability.Write, (("file_path", path),), cwd))
        active_update = line.startswith(_UPDATE)

    if not requests:
        return RejectedRequest("apply_patch contains no file operations")
    return CompoundRequest(tuple(requests))


def parse_legacy_patch_metadata(metadata: JsonValue, cwd: Path | None) -> Request:
    """Accept a command or a complete list of paths, never a mixture or partial extraction."""
    if not isinstance(metadata, dict) or not metadata:
        return RejectedRequest("missing apply_patch metadata")
    if metadata.keys() == {"command"}:
        return parse_apply_patch_request(metadata["command"], cwd)

    requests: list[ToolRequest] = []
    for key, value in metadata.items():
        paths = value if isinstance(value, list) else [value]
        if not is_path_key(key) or not paths or len(requests) + len(paths) > MAX_TOOL_ARGUMENT_NODES:
            return RejectedRequest("invalid apply_patch metadata")
        for path in paths:
            if not isinstance(path, str) or not _valid_target(path):
                return RejectedRequest("invalid apply_patch target")
            requests.append(ToolRequest(Capability.Write, ((key, path),), cwd))
    return requests[0] if len(requests) == 1 else CompoundRequest(tuple(requests))
