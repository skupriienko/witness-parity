"""BLUE Component: O(|AST|) VLSI stuck-at-fault test-oracle sensitivity prover and MSA gauge."""

from __future__ import annotations

import ast
import subprocess  # nosec B404
import sys
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from witness_parity.contracts import invariant_contract
from witness_parity.rust_bridge import call_rust_worker


@dataclass(frozen=True)
class OracleFinding:
    """Classification of a single test function or assertion."""

    file: str
    test_name: str
    lineno: int
    verdict: str
    patterns: list[str]
    helper_depth: int


@dataclass(frozen=True)
class MSAScore:
    """Measurement System Analysis gauge metrics for test-oracle sensitivity."""

    sensitivity_ratio: float
    grr_pct: float
    ndc: int
    verdict: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class OracleScanReport:
    """Aggregated sensitivity report across a test directory."""

    verdict: str
    total_tests: int
    white_count: int
    black_count: int
    msa: MSAScore
    findings: list[OracleFinding]

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "total_tests": self.total_tests,
            "white_count": self.white_count,
            "black_count": self.black_count,
            "msa": self.msa.to_dict(),
            "findings": [asdict(f) for f in self.findings],
        }


@dataclass(frozen=True)
class FlipWitnessResult:
    """Result of single-predicate polarity inversion verification."""

    verified: bool
    flipped_predicate: str
    baseline_passed: bool
    inverted_failed: bool
    timed_out: bool
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _extract_bool_vars(node: ast.AST, out: set[str]) -> None:
    if isinstance(node, ast.Name):
        out.add(node.id)
    elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        _extract_bool_vars(node.operand, out)
    elif isinstance(node, ast.BoolOp):
        for val in node.values:
            _extract_bool_vars(val, out)


def _eval_bool_op(node: ast.BoolOp, env: dict[str, bool]) -> bool | None:
    vals = [_eval_bool_ast(v, env) for v in node.values]
    if any(v is None for v in vals):
        return None
    bools = [bool(v) for v in vals]
    return all(bools) if isinstance(node.op, ast.And) else any(bools)


def _eval_bool_ast(node: ast.AST, env: dict[str, bool]) -> bool | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, bool):
        return node.value
    if isinstance(node, ast.Name) and node.id in env:
        return env[node.id]
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        inner = _eval_bool_ast(node.operand, env)
        return (not inner) if inner is not None else None
    if isinstance(node, ast.BoolOp):
        return _eval_bool_op(node, env)
    return None


def is_boolean_tautology(expr: ast.AST) -> bool:
    """Prove via bounded truth-table whether a Boolean AST is a tautology or contradiction."""
    names: set[str] = set()
    _extract_bool_vars(expr, names)
    if not names or len(names) > 6:
        return False
    ordered = sorted(names)
    results: set[bool] = set()
    for mask in range(1 << len(ordered)):
        env = {name: bool((mask >> idx) & 1) for idx, name in enumerate(ordered)}
        val = _eval_bool_ast(expr, env)
        if val is None:
            return False
        results.add(val)
    return len(results) == 1


def _is_const_tautology(test_node: ast.AST) -> bool:
    if isinstance(test_node, ast.Constant):
        return bool(test_node.value)
    if isinstance(test_node, ast.Compare) and len(test_node.ops) == 1 and len(test_node.comparators) == 1:
        left, right = test_node.left, test_node.comparators[0]
        if isinstance(left, ast.Constant) and isinstance(right, ast.Constant):
            return left.value == right.value
    return False


def _is_self_compare(test_node: ast.AST) -> bool:
    if isinstance(test_node, ast.Compare) and len(test_node.ops) == 1 and len(test_node.comparators) == 1:
        return ast.dump(test_node.left) == ast.dump(test_node.comparators[0])
    return False


def _is_len_ge_zero(test_node: ast.Compare) -> bool:
    op = test_node.ops[0]
    comp = test_node.comparators[0]
    if not (isinstance(op, ast.GtE) and isinstance(comp, ast.Constant) and comp.value == 0):
        return False
    left = test_node.left
    return isinstance(left, ast.Call) and isinstance(left.func, ast.Name) and left.func.id == "len"


def _is_none_or_type_only(test_node: ast.AST) -> tuple[bool, bool, bool]:
    none_only = False
    len_ge_zero = False
    if isinstance(test_node, ast.Compare) and len(test_node.ops) == 1:
        op = test_node.ops[0]
        comp = test_node.comparators[0]
        none_only = isinstance(op, ast.IsNot) and isinstance(comp, ast.Constant) and comp.value is None
        len_ge_zero = _is_len_ge_zero(test_node)
    type_only = (
        isinstance(test_node, ast.Call)
        and isinstance(test_node.func, ast.Name)
        and test_node.func.id == "isinstance"
    )
    return none_only, type_only, len_ge_zero


def _collect_helpers(tree: ast.Module) -> dict[str, ast.FunctionDef]:
    helpers: dict[str, ast.FunctionDef] = {}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and not node.name.startswith("test_"):
            helpers[node.name] = node
    return helpers


def _unroll_assertions(
    fn: ast.FunctionDef,
    helpers: dict[str, ast.FunctionDef],
    depth: int = 0,
    seen: set[str] | None = None,
) -> tuple[list[ast.Assert], int]:
    if depth > 4:
        return [], depth
    visited = set() if seen is None else set(seen)
    visited.add(fn.name)
    asserts: list[ast.Assert] = []
    max_d = depth
    for node in ast.walk(fn):
        if isinstance(node, ast.Assert):
            asserts.append(node)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            callee = helpers.get(node.func.id)
            if callee and callee.name not in visited:
                sub, sub_d = _unroll_assertions(callee, helpers, depth + 1, visited)
                asserts.extend(sub)
                max_d = max(max_d, sub_d)
    return asserts, max_d


def _has_swallowed_except(fn: ast.FunctionDef) -> bool:
    return any(
        isinstance(node, ast.ExceptHandler) and all(isinstance(s, ast.Pass) for s in node.body)
        for node in ast.walk(fn)
    )


def _has_unverified_mock(fn: ast.FunctionDef) -> bool:
    has_mock = any(
        isinstance(node, ast.Name) and node.id in {"Mock", "MagicMock", "patch"}
        for node in ast.walk(fn)
    )
    has_assert = any(
        isinstance(node, ast.Attribute) and node.attr.startswith("assert_called")
        for node in ast.walk(fn)
    )
    return has_mock and not has_assert


def _check_try_and_mock_flags(fn: ast.FunctionDef, flags: dict[str, bool]) -> None:
    if _has_swallowed_except(fn):
        flags["swallowed_except"] = True
    if _has_unverified_mock(fn):
        flags["unverified_mock"] = True
    if any(
        isinstance(node, ast.If) and isinstance(node.test, ast.Constant) and node.test.value is False
        for node in ast.walk(fn)
    ):
        flags["dead_branch_pred"] = True


def _apply_weak_flags(weak_flags: dict[str, bool], flags: dict[str, bool]) -> None:
    if weak_flags["none"]:
        flags["none_only_assert"] = True
    if weak_flags["type"]:
        flags["type_only_assert"] = True
    if weak_flags["len0"]:
        flags["len_ge_zero"] = True


def _check_single_assert(stmt: ast.Assert, flags: dict[str, bool], weak_flags: dict[str, bool]) -> bool:
    t = stmt.test
    if _is_const_tautology(t):
        flags["tautology_const"] = True
        return False
    if is_boolean_tautology(t):
        flags["tautology_bool"] = True
        return False
    if _is_self_compare(t):
        flags["self_compare"] = True
        return False
    n_only, t_only, l_zero = _is_none_or_type_only(t)
    weak_flags["none"] = weak_flags["none"] or n_only
    weak_flags["type"] = weak_flags["type"] or t_only
    weak_flags["len0"] = weak_flags["len0"] or l_zero
    return not (n_only or t_only or l_zero)


def _check_assert_flags(asserts: list[ast.Assert], flags: dict[str, bool]) -> None:
    if not asserts:
        flags["missing_ret_assert"] = True
        return
    strong_count = 0
    weak_flags = {"none": False, "type": False, "len0": False}
    for stmt in asserts:
        if _check_single_assert(stmt, flags, weak_flags):
            strong_count += 1
    if strong_count == 0:
        _apply_weak_flags(weak_flags, flags)


def _classify_flags_fallback(flags: dict[str, bool]) -> tuple[str, list[str]]:
    patterns = [k.upper() for k, v in sorted(flags.items()) if v]
    return ("WHITE" if not patterns else "BLACK"), patterns


def _classify_with_backend(flags: dict[str, bool], *, use_rust: bool) -> tuple[str, list[str]]:
    if use_rust:
        resp = call_rust_worker("classify_oracles_ast", {"flags": flags}, use_rust=True)
        if resp and resp.get("ok") and isinstance(resp.get("verdict"), str):
            return str(resp["verdict"]), [str(p) for p in resp.get("patterns", [])]
    return _classify_flags_fallback(flags)


def compute_msa_score(white_count: int, black_count: int, *, use_rust: bool = True) -> MSAScore:
    """Compute MSA gauge metrics with 1:1 Rust/Python parity."""
    if use_rust:
        resp = call_rust_worker(
            "compute_msa_score",
            {"white_count": white_count, "black_count": black_count},
            use_rust=True,
        )
        if resp and resp.get("ok"):
            return MSAScore(
                sensitivity_ratio=float(resp["sensitivity_ratio"]),
                grr_pct=float(resp["grr_pct"]),
                ndc=int(resp["ndc"]),
                verdict=str(resp["verdict"]),
            )
    total = white_count + black_count
    if total <= 0:
        return MSAScore(0.0, 100.0, 0, "BLACK")
    ratio = white_count / total
    grr_pct = round((1.0 - ratio) * 100.0, 2)
    ndc = max(0, int(ratio * 10.0))
    verdict = "WHITE" if black_count == 0 and white_count > 0 else "BLACK"
    return MSAScore(round(ratio, 4), grr_pct, ndc, verdict)


def _analyze_test_file(path: Path, *, use_rust: bool) -> list[OracleFinding]:
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(path))
    helpers = _collect_helpers(tree)
    findings: list[OracleFinding] = []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name.startswith("test_"):
            asserts, depth = _unroll_assertions(node, helpers, depth=0)
            flags: dict[str, bool] = {}
            _check_try_and_mock_flags(node, flags)
            _check_assert_flags(asserts, flags)
            verdict, patterns = _classify_with_backend(flags, use_rust=use_rust)
            findings.append(OracleFinding(str(path), node.name, node.lineno, verdict, patterns, depth))
    return findings


@invariant_contract(
    "INV-ORACLE-01",
    description="Every test oracle must be flip-sensitive (WHITE) and non-tautological.",
)
def scan_oracles(tests_dir: Path, sut_dir: Path | None = None, *, use_rust: bool = True) -> OracleScanReport:
    """Scan test files for deaf-oracle BLACK patterns and compute MSA score."""
    _ = sut_dir
    findings: list[OracleFinding] = []
    files = [tests_dir] if tests_dir.is_file() else sorted(tests_dir.rglob("test_*.py"))
    for tf in files:
        findings.extend(_analyze_test_file(tf, use_rust=use_rust))
    white = sum(1 for f in findings if f.verdict == "WHITE")
    black = sum(1 for f in findings if f.verdict == "BLACK")
    msa = compute_msa_score(white, black, use_rust=use_rust)
    return OracleScanReport(msa.verdict, len(findings), white, black, msa, findings)


def _invert_first_predicate(source: str) -> tuple[str, str] | None:
    replacements = [(" > ", " <= "), (" < ", " >= "), (" == ", " != "), (" != ", " == ")]
    for old, new in replacements:
        if old in source:
            return source.replace(old, new, 1), f"{old.strip()} -> {new.strip()}"
    return None


def verify_flip(sut_file: Path, test_file: Path, *, timeout: float = 2.0) -> FlipWitnessResult:
    """Verify single-predicate polarity inversion causes a passing test to fail or time out."""
    sut_src = sut_file.read_text(encoding="utf-8")
    inv = _invert_first_predicate(sut_src)
    if inv is None:
        return FlipWitnessResult(False, "none", False, False, False, "no invertible predicate found")
    inverted_src, label = inv
    test_src = test_file.read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        (tmp_dir / sut_file.name).write_text(sut_src, encoding="utf-8")
        (tmp_dir / test_file.name).write_text(test_src, encoding="utf-8")
        runner = tmp_dir / "_flip_runner.py"
        runner.write_text(
            f"import {test_file.stem} as mod\n"
            "for name in dir(mod):\n"
            "    if name.startswith('test_') and callable(getattr(mod, name)):\n"
            "        getattr(mod, name)()\n",
            encoding="utf-8",
        )
        base_proc = subprocess.run(  # nosec B603
            [sys.executable, str(runner)],
            cwd=str(tmp_dir),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            shell=False,
            timeout=max(timeout, 2.0),
            check=False,
        )
        (tmp_dir / sut_file.name).write_text(inverted_src, encoding="utf-8")
        try:
            inv_proc = subprocess.run(  # nosec B603
                [sys.executable, str(runner)],
                cwd=str(tmp_dir),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                shell=False,
                timeout=timeout,
                check=False,
            )
            inv_failed = inv_proc.returncode != 0
            timed_out = False
        except subprocess.TimeoutExpired:
            inv_failed = True
            timed_out = True
    baseline_ok = base_proc.returncode == 0
    return FlipWitnessResult(
        verified=baseline_ok and inv_failed,
        flipped_predicate=label,
        baseline_passed=baseline_ok,
        inverted_failed=inv_failed,
        timed_out=timed_out,
        detail="flip witness verified" if (baseline_ok and inv_failed) else "oracle remained deaf",
    )
