"""Deterministic SplitMix64 boundary fuzz tests and >4 MiB payload guard."""

from __future__ import annotations

import pytest

from witness_parity.canonical import MAX_PAYLOAD_BYTES, canonical_sha256
from witness_parity.pyrs_bisim import generate_boundary_corpus, run_lockstep


def test_splitmix64_boundary_fuzz_deterministic() -> None:
    c1 = generate_boundary_corpus(seed=1337, fuzz_count=24)
    c2 = generate_boundary_corpus(seed=1337, fuzz_count=24)
    assert canonical_sha256(c1) == canonical_sha256(c2)
    rep = run_lockstep(lambda x: x, lambda x: x, c1, use_rust=True)
    assert rep.verdict == "WHITE"
    assert rep.mismatch_count == 0


def test_oversized_payload_rejected_over_4mib() -> None:
    huge = "x" * (MAX_PAYLOAD_BYTES + 1024)
    with pytest.raises(ValueError, match="limit"):
        canonical_sha256({"blob": huge})
