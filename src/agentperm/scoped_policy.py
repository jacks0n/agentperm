"""Target-aware policy discovery for path-bearing tool requests."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from .domain import (
    CompoundRequest,
    Decision,
    Policy,
    RejectedRequest,
    Request,
    ShellRequest,
    ToolArguments,
    ToolRequest,
    Verdict,
    aggregate,
    tool_path_arguments,
)
from .domain.model import is_path_key
from .domain.paths import resolve_target_path, target_candidates
from .errors import PolicyError
from .policy import PolicyLayer, discover_policy_layers, policy_layers


def decide_with_discovered_policy(request: Request, cwd: Path) -> Verdict:
    """Decide a request using cwd policy or each file target's own ancestry."""
    # Defer discovery errors until every target has had a chance to deny.
    # A partial policy must never authorize an operation.
    errors: list[PolicyError] = []

    def layers(path: Path, *, lexical: bool = False) -> tuple[PolicyLayer, ...]:
        found, error = discover_policy_layers(path, preserve_symlinks=lexical)
        if error is not None:
            errors.append(error)
        return found

    def decide(part: Request) -> Verdict:
        if isinstance(part, CompoundRequest):
            return aggregate([decide(child) for child in part.requests])
        if isinstance(part, RejectedRequest) or (isinstance(part, ToolRequest) and not part.governed):
            return Policy().decide(part)
        if isinstance(part, ToolRequest) and (targets := tool_path_arguments(part.arguments)):
            metadata = tuple(arg for arg in part.arguments if not is_path_key(arg[0]))
            return aggregate([decide_target(part, metadata, key, value) for key, value in targets])
        policy = Policy()
        for layer in layers(cwd):
            policy = policy.merged_with(layer.policy)
        return policy.decide(part)

    def decide_target(tool: ToolRequest, metadata: ToolArguments, key: str, value: str) -> Verdict:
        candidates = target_candidates(value, cwd)
        lexical = candidates[0]
        resolved: set[Path] = set()
        verdicts: list[Verdict] = []
        for path in candidates:
            try:
                resolved.add(resolve_target_path(path))
            except (OSError, RuntimeError, ValueError) as error:
                verdicts.append(Verdict(Decision.Ask, f"could not resolve target path: {error}"))

        # A rule found along either ancestry may name the alias or its destination.
        values = [value, *(str(path) for path in sorted(resolved) if path != cwd / value)]
        variants = [replace(tool, arguments=(*metadata, (key, name)), cwd=cwd) for name in values]
        for path in (lexical, *sorted(resolved - {lexical})):
            stack = layers(path, lexical=path == lexical)
            verdicts.extend(_decide_layers(stack, variant) for variant in variants)
        return aggregate(verdicts)

    verdict = decide(request)
    if errors and verdict.decision is not Decision.Deny:
        raise errors[0]
    return verdict


def policy_layers_for_shell_request(_request: ShellRequest, cwd: Path) -> tuple[PolicyLayer, ...]:
    """Every policy layer consulted for a shell request."""
    return policy_layers(cwd=cwd)


def _decide_layers(layers: tuple[PolicyLayer, ...], request: ToolRequest) -> Verdict:
    for layer in layers:
        verdict = Policy(deny=layer.policy.deny).decide(request, path_base=layer.anchor)
        if verdict.decision is Decision.Deny:
            return verdict

    for layer in reversed(layers):
        verdict = Policy(ask=layer.policy.ask, allow=layer.policy.allow).decide(
            request,
            path_base=layer.anchor,
        )
        if verdict.decision is not Decision.NoOpinion:
            return verdict
    return Verdict(Decision.NoOpinion, f"no rule matched {request.tool!r}")
