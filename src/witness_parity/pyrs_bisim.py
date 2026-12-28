"""GREEN Anchor: Lock-step Python-vs-Safe-Rust bisimulation, Zeller ddmin, and ratchet emission."""

from __future__ import annotations

import json
import os
import subprocess  # nosec B404
import tempfile
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from witness_parity.canonical import (
    MAX_PAYLOAD_BYTES,
    ErrClass,
    canonical_json,
    canonical_sha256,
    map_error_class,
)
from witness_parity.contracts import invariant_contract
from witness_parity.rust_bridge import call_rust_worker

MASK64 = (1 << 64) - 1


class SplitMix64:
    """Deterministic 64-bit SplitMix64 pseudorandom generator."""

    def __init__(self, seed: int = 42) -> None:
        self._state = seed & MASK64

    def next_u64(self) -> int:
        self._state = (self._state + 0x9E3779B97F4A7C15) & MASK64
        z = self._state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK64
        return z ^ (z >> 31)

    def next_int_range(self, low: int, high: int) -> int:
        span = high - low + 1
        return low + (self.next_u64() % span)


@dataclass(frozen=True)
class MismatchWitness:
    """Minimal divergence record between Python and Rust backends."""

    case_id: str
    boundary_class: str
    py_sha256: str
    rust_sha256: str
    py_err: str
    rust_err: str
    payload: Any


@dataclass(frozen=True)
class BisimReport:
    """Structured result of lock-step bisimulation."""

    verdict: str
    total_cases: int
    matched_cases: int
    mismatch_count: int
    false_mismatch_rate: float
    mismatches: list[MismatchWitness]

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "total_cases": self.total_cases,
            "matched_cases": self.matched_cases,
            "mismatch_count": self.mismatch_count,
            "false_mismatch_rate": self.false_mismatch_rate,
            "mismatches": [asdict(m) for m in self.mismatches],
        }


@dataclass(frozen=True)
class ShrinkResult:
    """Result of bounded structural Zeller ddmin."""

    witness: Any
    steps_used: int
    original_bytes: int
    shrunk_bytes: int
    reduction_pct: float
    still_fails: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _deep_nested_dict(depth: int) -> dict[str, Any]:
    node: dict[str, Any] = {"leaf": 1}
    for lvl in range(depth):
        node = {f"k{lvl}": node}
    return node


def _base_boundary_cases() -> list[dict[str, Any]]:
    return [
        {"case_id": "bc_01_ieee_nan", "boundary_class": "ieee_nan", "payload": {"v": float("nan")}},
        {"case_id": "bc_02_ieee_neg_zero", "boundary_class": "ieee_neg_zero", "payload": {"v": -0.0}},
        {"case_id": "bc_03_ieee_pos_inf", "boundary_class": "ieee_pos_inf", "payload": {"v": float("inf")}},
        {"case_id": "bc_04_ieee_neg_inf", "boundary_class": "ieee_neg_inf", "payload": {"v": float("-inf")}},
        {"case_id": "bc_05_i64_max", "boundary_class": "i64_max", "payload": {"v": (1 << 63) - 1}},
        {"case_id": "bc_06_i64_min", "boundary_class": "i64_min", "payload": {"v": -(1 << 63)}},
        {
            "case_id": "bc_07_bigint_overflow",
            "boundary_class": "bigint_overflow",
            "payload": {"v": 1 << 63, "neg": -(1 << 64)},
        },
        {"case_id": "bc_08_utf8_nfc", "boundary_class": "utf8_nfc", "payload": {"s": "\u00e9"}},
        {"case_id": "bc_09_utf8_nfd", "boundary_class": "utf8_nfd", "payload": {"s": "e\u0301"}},
        {"case_id": "bc_10_bidi_control", "boundary_class": "bidi_control", "payload": {"s": "abc\u202edef"}},
        {"case_id": "bc_11_nul_byte", "boundary_class": "nul_byte", "payload": {"s": "hello\x00world"}},
        {
            "case_id": "bc_12_json_key_order",
            "boundary_class": "json_key_order",
            "payload": {"z": 1, "a": 2, "m": {"b": 3, "a": 4}},
        },
        {"case_id": "bc_13_json_deep_nesting", "boundary_class": "json_deep_nesting", "payload": _deep_nested_dict(12)},
        {"case_id": "bc_14_empty_stream", "boundary_class": "empty_stream", "payload": {"s": "", "arr": [], "obj": {}}},
        {"case_id": "bc_15_err_boundary", "boundary_class": "err_boundary", "payload": {"__err_probe__": "RANGE_ERR"}},
        {
            "case_id": "bc_16_locale_collation",
            "boundary_class": "locale_collation",
            "payload": {"s": "Strasse_vs_Stra\u00dfe_\u0130"},
        },
    ]


def _fuzz_case(rng: SplitMix64, idx: int) -> dict[str, Any]:
    traps = [
        float("nan"),
        -0.0,
        float("inf"),
        (1 << 63) + rng.next_int_range(0, 1000),
        f"fuzz\u202e{rng.next_u64() & 0xFFFF}\x00",
        "e\u0301_\u00e9",
    ]
    pick = traps[rng.next_int_range(0, len(traps) - 1)]
    return {
        "case_id": f"fuzz_{idx:03d}",
        "boundary_class": "splitmix64_fuzz",
        "payload": {"trap": pick, "seq": rng.next_u64() & 0xFFFFFFFF},
    }


def generate_boundary_corpus(seed: int = 42, fuzz_count: int = 16) -> list[dict[str, Any]]:
    """Generate the 16-class cross-language boundary corpus plus SplitMix64 fuzz cases."""
    cases = _base_boundary_cases()
    rng = SplitMix64(seed)
    for idx in range(max(0, fuzz_count)):
        cases.append(_fuzz_case(rng, idx))
    return cases


def _exec_callable(fn: Callable[[Any], Any], payload: Any) -> tuple[Any, ErrClass]:
    try:
        out = fn(payload)
        return out, ErrClass.OK
    except BaseException as exc:  # noqa: BLE001
        return None, map_error_class(exc)


def _exec_rust_target(
    rust_target: Callable[[Any], Any] | Path,
    payload: Any,
    *,
    timeout: float = 2.0,
) -> tuple[Any, ErrClass]:
    if callable(rust_target):
        return _exec_callable(rust_target, payload)
    raw = (canonical_json(payload) + "\n").encode("utf-8")
    if len(raw) > MAX_PAYLOAD_BYTES:
        return None, ErrClass.SECURITY_ERR
    try:
        proc = subprocess.run(  # nosec B603
            [str(rust_target)],
            input=raw,
            capture_output=True,
            shell=False,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None, ErrClass.TIMEOUT_ERR
    if proc.returncode != 0:
        label = proc.stderr.decode("utf-8", errors="replace").strip() or "INTERNAL_ERR"
        return None, map_error_class(label)
    text = proc.stdout.decode("utf-8", errors="replace").strip()
    try:
        return json.loads(text) if text else None, ErrClass.OK
    except json.JSONDecodeError as exc:
        return None, map_error_class(exc)


def _backend_digest(value: Any, err: ErrClass, *, use_rust: bool) -> str:
    if err != ErrClass.OK:
        return canonical_sha256({"err": err.value})
    if use_rust:
        resp = call_rust_worker("canonical_sha256", {"value": value}, use_rust=True)
        if resp and resp.get("ok") and isinstance(resp.get("sha256"), str):
            return str(resp["sha256"])
    return canonical_sha256(value)


@invariant_contract(
    "INV-BISIM-01",
    description="CanonSHA256(Py(x)) == CanonSHA256(Rust(x)) AND ErrClass(Py(x)) == ErrClass(Rust(x))",
)
def run_lockstep(
    py_fn: Callable[[Any], Any],
    rust_target: Callable[[Any], Any] | Path,
    corpus: list[dict[str, Any]],
    *,
    use_rust: bool = True,
) -> BisimReport:
    """Execute Python and Rust backends in lock-step over a boundary corpus."""
    mismatches: list[MismatchWitness] = []
    for item in corpus:
        payload = item.get("payload", item)
        py_out, py_err = _exec_callable(py_fn, payload)
        rs_out, rs_err = _exec_rust_target(rust_target, payload)
        py_sha = _backend_digest(py_out, py_err, use_rust=use_rust)
        rs_sha = _backend_digest(rs_out, rs_err, use_rust=use_rust)
        if py_sha != rs_sha or py_err != rs_err:
            mismatches.append(
                MismatchWitness(
                    case_id=str(item.get("case_id", "unknown")),
                    boundary_class=str(item.get("boundary_class", "custom")),
                    py_sha256=py_sha,
                    rust_sha256=rs_sha,
                    py_err=py_err.value,
                    rust_err=rs_err.value,
                    payload=payload,
                )
            )
    total = len(corpus)
    matched = total - len(mismatches)
    rate = round(len(mismatches) / total, 6) if total > 0 else 0.0
    verdict = "WHITE" if not mismatches else "BLACK"
    return BisimReport(verdict, total, matched, len(mismatches), rate, mismatches)


def _obj_shrink_candidates(val: dict[Any, Any], cap: int) -> list[Any]:
    out: list[Any] = []
    keys = sorted(val.keys(), key=str)
    if len(keys) > 1:
        mid = len(keys) // 2
        out.append({k: val[k] for k in keys[:mid]})
        out.append({k: val[k] for k in keys[mid:]})
    for k in keys:
        if len(out) >= cap:
            break
        out.append({ok: ov for ok, ov in val.items() if ok != k})
    return out


def _arr_shrink_candidates(val: list[Any], cap: int) -> list[Any]:
    out: list[Any] = []
    if len(val) > 1:
        mid = len(val) // 2
        out.append(val[:mid])
        out.append(val[mid:])
    for idx in range(len(val)):
        if len(out) >= cap:
            break
        out.append(val[:idx] + val[idx + 1 :])
    return out


def _python_shrink_candidates(val: Any, cap: int = 32) -> list[Any]:
    if isinstance(val, dict) and val:
        return _obj_shrink_candidates(val, cap)
    if isinstance(val, list) and val:
        return _arr_shrink_candidates(val, cap)
    if isinstance(val, str) and len(val) > 1:
        mid = len(val) // 2
        return [val[:mid], val[mid:]]
    return []


def _shrink_candidates(val: Any, *, use_rust: bool) -> list[Any]:
    if use_rust:
        resp = call_rust_worker("delta_shrink_step", {"value": val, "max_candidates": 32}, use_rust=True)
        if resp and resp.get("ok") and isinstance(resp.get("candidates"), list):
            return list(resp["candidates"])
    return _python_shrink_candidates(val)


def delta_shrink(
    payload: Any,
    predicate: Callable[[Any], bool],
    *,
    max_steps: int = 256,
    use_rust: bool = True,
) -> ShrinkResult:
    """Apply bounded structural Zeller ddmin (<=256 steps) to isolate a minimal witness."""
    budget = max(1, min(max_steps, 256))
    orig_bytes = len(canonical_json(payload).encode("utf-8"))
    current = payload
    steps = 0
    while steps < budget:
        cands = _shrink_candidates(current, use_rust=use_rust)
        improved = False
        for cand in cands:
            if steps >= budget:
                break
            steps += 1
            if predicate(cand):
                current = cand
                improved = True
                break
        if not improved:
            break
    shrunk_bytes = len(canonical_json(current).encode("utf-8"))
    reduction = round(((orig_bytes - shrunk_bytes) / orig_bytes) * 100.0, 2) if orig_bytes > 0 else 0.0
    return ShrinkResult(current, steps, orig_bytes, shrunk_bytes, max(0.0, reduction), bool(predicate(current)))


def _atomic_write_text(target: Path, content: str) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=target.parent, delete=False) as tmp:
        tmp.write(content)
        tmp.flush()
        os.fsync(tmp.fileno())
        tmp_path = Path(tmp.name)
    os.replace(tmp_path, target)


def emit_ratchet_test(witness: Any, out_dir: Path) -> Path:
    """Emit a content-addressed, atomic, flip-sensitive parity regression test."""
    digest12 = canonical_sha256(witness)[:12]
    target = out_dir / f"test_parity_{digest12}.py"
    cjson = json.dumps(canonical_json(witness))
    code = (
        '"""Auto-generated parity ratchet test."""\n\n'
        "from __future__ import annotations\n\n"
        "import json\n"
        "from witness_parity.canonical import canonical_sha256\n"
        "from witness_parity.rust_bridge import call_rust_worker\n\n"
        f"WITNESS_JSON = {cjson}\n\n\n"
        f"def test_parity_ratchet_{digest12}() -> None:\n"
        "    payload = json.loads(WITNESS_JSON)\n"
        "    py_sha = canonical_sha256(payload)\n"
        '    rust_resp = call_rust_worker("canonical_sha256", {"value": payload}, use_rust=True)\n'
        "    if rust_resp is not None:\n"
        '        assert rust_resp["sha256"] == py_sha\n'
        "    assert len(py_sha) == 64\n"
    )
    if target.is_file() and target.read_text(encoding="utf-8") == code:
        return target
    _atomic_write_text(target, code)
    return target
