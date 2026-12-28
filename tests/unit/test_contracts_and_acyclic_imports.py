"""Unit tests for @invariant_contract/@rule_contract, acyclic imports, and CC <= 10."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from witness_parity.contracts import ContractViolation, get_contract_spec, invariant_contract, rule_contract


def _mccabe_complexity(node: ast.AST) -> int:
    branches = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith, ast.ExceptHandler, ast.IfExp)
    score = 1
    for child in ast.walk(node):
        if isinstance(child, branches):
            score += 1
        elif isinstance(child, ast.BoolOp):
            score += max(0, len(child.values) - 1)
    return score


def test_contract_decorators_enforce_invariants() -> None:
    @invariant_contract("INV-TEST", predicate=lambda v: v > 0)
    def pos(x: int) -> int:
        return x

    @rule_contract("RULE-TEST", precondition=lambda x: x >= 0)
    def nonneg(x: int) -> int:
        return x

    assert get_contract_spec(pos) is not None
    assert pos(3) == 3
    with pytest.raises(ContractViolation):
        pos(-1)
    assert nonneg(0) == 0
    with pytest.raises(ContractViolation):
        nonneg(-2)


def test_zero_circular_imports_between_green_and_blue() -> None:
    pkg_dir = Path(__file__).resolve().parents[2] / "src" / "witness_parity"
    bisim_src = (pkg_dir / "pyrs_bisim.py").read_text(encoding="utf-8")
    oracle_src = (pkg_dir / "oracle_sense.py").read_text(encoding="utf-8")
    assert "oracle_sense" not in bisim_src
    assert "pyrs_bisim" not in oracle_src


def test_all_python_functions_mccabe_le_10() -> None:
    pkg_dir = Path(__file__).resolve().parents[2] / "src" / "witness_parity"
    for py_file in sorted(pkg_dir.glob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                cc = _mccabe_complexity(node)
                assert cc <= 10, f"{py_file.name}:{node.name} has CC={cc} > 10"
