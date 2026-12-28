"""Unit tests for pyrs_bisim canonicalizer, 16 boundary classes, ErrClass, and ddmin."""

from __future__ import annotations

from witness_parity.canonical import ErrClass, canonical_sha256, canonicalize_value, map_error_class
from witness_parity.pyrs_bisim import delta_shrink, generate_boundary_corpus, run_lockstep


def test_16_boundary_classes_present() -> None:
    corpus = generate_boundary_corpus(seed=42, fuzz_count=0)
    classes = {c["boundary_class"] for c in corpus}
    assert len(corpus) == 16
    assert "ieee_nan" in classes
    assert "ieee_neg_zero" in classes
    assert "bidi_control" in classes
    assert "nul_byte" in classes


def test_canonical_key_order_and_float_tags() -> None:
    h1 = canonical_sha256({"b": 1, "a": -0.0})
    h2 = canonical_sha256({"a": -0.0, "b": 1})
    h3 = canonical_sha256({"a": 0.0, "b": 1})
    assert h1 == h2
    assert h1 != h3
    assert canonicalize_value(float("nan")) == {"__float__": "NaN"}


def test_err_class_mapping() -> None:
    assert map_error_class(ValueError("bad")) == ErrClass.RANGE_ERR
    assert map_error_class("InvalidInput") == ErrClass.PARSE_ERR
    assert map_error_class(TimeoutError()) == ErrClass.TIMEOUT_ERR
    assert map_error_class(None) == ErrClass.OK


def test_lockstep_identical_vs_divergent() -> None:
    corpus = generate_boundary_corpus(seed=42, fuzz_count=4)
    ok_rep = run_lockstep(lambda x: x, lambda x: x, corpus, use_rust=True)
    assert ok_rep.verdict == "WHITE"
    assert ok_rep.mismatch_count == 0

    bad_rep = run_lockstep(lambda x: x, lambda _x: {"drifted": True}, corpus, use_rust=False)
    assert bad_rep.verdict == "BLACK"
    assert bad_rep.mismatch_count > 0


def test_delta_shrink_reduces_payload() -> None:
    payload = {f"noise_{i}": i for i in range(12)}
    payload["trigger"] = "boom"
    res = delta_shrink(payload, lambda d: isinstance(d, dict) and "trigger" in d, max_steps=256)
    assert res.still_fails is True
    assert res.witness == {"trigger": "boom"}
    assert res.steps_used <= 256
