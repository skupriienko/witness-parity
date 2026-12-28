"""Unified GREEN<->BLUE pipeline composing lock-step bisimulation and oracle sensitivity."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from witness_parity.contracts import rule_contract
from witness_parity.oracle_sense import OracleScanReport, scan_oracles
from witness_parity.pyrs_bisim import (
    BisimReport,
    delta_shrink,
    emit_ratchet_test,
    generate_boundary_corpus,
    run_lockstep,
)


@dataclass(frozen=True)
class CertifyReport:
    """Unified GREEN<->BLUE certification verdict."""

    verdict: str
    bisim: BisimReport
    oracle_scan: OracleScanReport
    ratchet_paths: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "bisim": self.bisim.to_dict(),
            "oracle_scan": self.oracle_scan.to_dict(),
            "ratchet_paths": self.ratchet_paths,
        }


@rule_contract(
    "RULE-CERTIFY-01",
    description="Certify only when both bisimulation and oracle sensitivity pass WHITE.",
)
def certify_repo(
    py_fn: Callable[[Any], Any],
    rust_target: Callable[[Any], Any] | Path,
    tests_dir: Path,
    sut_dir: Path | None = None,
    *,
    seed: int = 42,
    emit_ratchet_dir: Path | None = None,
    use_rust: bool = True,
) -> CertifyReport:
    """Run 16-class lock-step bisimulation, emit shrunk ratchets, and prove oracle sensitivity."""
    corpus = generate_boundary_corpus(seed=seed, fuzz_count=16)
    bisim = run_lockstep(py_fn, rust_target, corpus, use_rust=use_rust)
    ratchet_paths: list[str] = []
    if bisim.mismatch_count > 0 and emit_ratchet_dir is not None:
        for mismatch in bisim.mismatches:
            shrunk = delta_shrink(
                mismatch.payload,
                lambda cand: run_lockstep(
                    py_fn,
                    rust_target,
                    [{"case_id": "shrink", "boundary_class": "shrink", "payload": cand}],
                    use_rust=use_rust,
                ).mismatch_count
                > 0,
                max_steps=256,
                use_rust=use_rust,
            )
            rpath = emit_ratchet_test(shrunk.witness, emit_ratchet_dir)
            ratchet_paths.append(str(rpath))
    oracle_scan = scan_oracles(tests_dir, sut_dir, use_rust=use_rust)
    verdict = "WHITE" if (bisim.verdict == "WHITE" and oracle_scan.verdict == "WHITE") else "BLACK"
    return CertifyReport(verdict=verdict, bisim=bisim, oracle_scan=oracle_scan, ratchet_paths=ratchet_paths)
