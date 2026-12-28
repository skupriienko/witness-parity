"""Tier-5 FMEA Poka-Yoke tests (FMEA-340-1..4 and FMEA-339-1..4)."""

from __future__ import annotations

from pathlib import Path

from witness_parity.canonical import ErrClass, canonical_sha256, map_error_class
from witness_parity.oracle_sense import scan_oracles, verify_flip
from witness_parity.pyrs_bisim import delta_shrink, emit_ratchet_test


def test_ieee_nan_neg_zero_inf_distinct_canonical_hashes() -> None:
    hashes = {
        canonical_sha256(float("nan")),
        canonical_sha256(-0.0),
        canonical_sha256(0.0),
        canonical_sha256(float("inf")),
        canonical_sha256(float("-inf")),
    }
    assert len(hashes) == 5


def test_err_class_taxonomy_maps_py_and_rust_bijectively() -> None:
    assert map_error_class(ValueError("x")) == map_error_class("RANGE_ERR") == ErrClass.RANGE_ERR
    assert map_error_class(TypeError("x")) == map_error_class("TYPE_ERR") == ErrClass.TYPE_ERR
    assert map_error_class(TimeoutError()) == map_error_class("TIMEOUT_ERR") == ErrClass.TIMEOUT_ERR
    assert map_error_class(PermissionError()) == map_error_class("SECURITY_ERR") == ErrClass.SECURITY_ERR


def test_ddmin_deep_json_converges_within_256_steps() -> None:
    deep = {f"k{i}": {"nested": list(range(10))} for i in range(25)}
    deep["needle"] = {"fault": True}
    res = delta_shrink(deep, lambda d: isinstance(d, dict) and "needle" in d, max_steps=256)
    assert res.steps_used <= 256
    assert res.still_fails is True
    assert res.witness == {"needle": {"fault": True}}


def test_ratchet_emission_is_idempotent_and_collision_free(tmp_path: Path) -> None:
    p1 = emit_ratchet_test({"v": -0.0}, tmp_path)
    p2 = emit_ratchet_test({"v": -0.0}, tmp_path)
    p3 = emit_ratchet_test({"v": 0.0}, tmp_path)
    assert p1 == p2
    assert p1 != p3
    assert p1.is_file() and p3.is_file()


def test_helper_wrapped_assertion_marked_white_not_deaf(tmp_path: Path) -> None:
    tf = tmp_path / "test_helper_white.py"
    tf.write_text(
        "def assert_non_empty(items):\n"
        "    assert items == [1, 2]\n\n"
        "def test_wrapped():\n"
        "    assert_non_empty([1, 2])\n",
        encoding="utf-8",
    )
    rep = scan_oracles(tf, use_rust=True)
    assert rep.white_count == 1
    assert rep.black_count == 0


def test_boolean_tautology_x_or_not_x_rejected_black(tmp_path: Path) -> None:
    tf = tmp_path / "test_taut.py"
    tf.write_text("def test_bad(x=True):\n    assert x or not x\n", encoding="utf-8")
    rep = scan_oracles(tf, use_rust=True)
    assert rep.black_count == 1
    assert "TAUTOLOGY_BOOL" in rep.findings[0].patterns


def test_inverted_loop_predicate_hits_deterministic_timeout(tmp_path: Path) -> None:
    sut = tmp_path / "sut_mod.py"
    sut.write_text(
        "def count_down(n: int) -> int:\n"
        "    while n > 0:\n"
        "        n -= 1\n"
        "    return n\n",
        encoding="utf-8",
    )
    tf = tmp_path / "test_loop.py"
    tf.write_text(
        "from sut_mod import count_down\n\n"
        "def test_cd():\n"
        "    assert count_down(0) == 0\n",
        encoding="utf-8",
    )
    res = verify_flip(sut, tf, timeout=0.5)
    assert res.verified is True
    assert res.timed_out is True


def test_rust_python_oracle_classification_bit_exact_parity(tmp_path: Path) -> None:
    tf = tmp_path / "test_parity_mix.py"
    tf.write_text(
        "def test_a():\n    assert True\n\n"
        "def test_b():\n    assert 2 + 2 == 4\n",
        encoding="utf-8",
    )
    rust_rep = scan_oracles(tf, use_rust=True).to_dict()
    py_rep = scan_oracles(tf, use_rust=False).to_dict()
    assert rust_rep == py_rep
