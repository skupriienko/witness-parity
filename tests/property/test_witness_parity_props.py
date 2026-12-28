"""Property-based tests using Hypothesis."""

from __future__ import annotations

import pytest

from witness_parity.canonical import canonical_sha256
from witness_parity.pyrs_bisim import delta_shrink
from witness_parity.rust_bridge import call_rust_worker

hypothesis = pytest.importorskip("hypothesis")
given = hypothesis.given
st = hypothesis.strategies


@given(st.dictionaries(st.text(min_size=1, max_size=8), st.integers(-1000, 1000), max_size=8))
def test_canonical_sha256_idempotent_and_rust_equal(data: dict[str, int]) -> None:
    py_sha = canonical_sha256(data)
    assert py_sha == canonical_sha256(data)
    resp = call_rust_worker("canonical_sha256", {"value": data}, use_rust=True)
    if resp is not None:
        assert resp["sha256"] == py_sha


@given(st.lists(st.integers(0, 50), min_size=1, max_size=12))
def test_ddmin_witness_remains_failing(items: list[int]) -> None:
    payload = items + [999]
    res = delta_shrink(payload, lambda x: isinstance(x, list) and 999 in x, max_steps=256, use_rust=False)
    assert res.still_fails is True
    assert res.witness == [999]
