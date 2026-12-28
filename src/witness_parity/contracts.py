"""Generic invariant and rule contract decorators for witness-parity."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from functools import wraps
from typing import Any, TypeVar

F = TypeVar("F", bound=Callable[..., Any])


class ContractViolation(AssertionError):
    """Raised when a decorated invariant or rule contract fails."""


@dataclass(frozen=True)
class ContractSpec:
    """Metadata attached to a contract-checked callable."""

    kind: str
    rule_id: str
    description: str


def invariant_contract(
    rule_id: str,
    *,
    description: str = "",
    predicate: Callable[[Any], bool] | None = None,
) -> Callable[[F], F]:
    """Attach a fail-closed invariant contract to a verification function."""

    spec = ContractSpec(kind="invariant", rule_id=rule_id, description=description)

    def decorator(fn: F) -> F:
        @wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            result = fn(*args, **kwargs)
            if predicate is not None and not predicate(result):
                raise ContractViolation(f"Invariant contract failed: {rule_id}")
            return result

        wrapper.__contract_spec__ = spec  # type: ignore[attr-defined]
        return wrapper  # type: ignore[return-value]

    return decorator


def rule_contract(
    rule_id: str,
    *,
    description: str = "",
    precondition: Callable[..., bool] | None = None,
) -> Callable[[F], F]:
    """Attach a deterministic rule contract with optional precondition."""

    spec = ContractSpec(kind="rule", rule_id=rule_id, description=description)

    def decorator(fn: F) -> F:
        @wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            if precondition is not None and not precondition(*args, **kwargs):
                raise ContractViolation(f"Rule precondition failed: {rule_id}")
            return fn(*args, **kwargs)

        wrapper.__contract_spec__ = spec  # type: ignore[attr-defined]
        return wrapper  # type: ignore[return-value]

    return decorator


def get_contract_spec(fn: Any) -> ContractSpec | None:
    """Return attached ContractSpec if present."""
    spec = getattr(fn, "__contract_spec__", None)
    return spec if isinstance(spec, ContractSpec) else None
