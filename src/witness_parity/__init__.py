"""witness-parity: Differential Python-vs-Safe-Rust Bisimulation & Boolean Test-Oracle Sensitivity Verifier."""

from __future__ import annotations

from witness_parity.canonical import (
    MAX_PAYLOAD_BYTES,
    ErrClass,
    canonical_json,
    canonical_sha256,
    canonicalize_value,
    map_error_class,
)
from witness_parity.contracts import (
    ContractSpec,
    ContractViolation,
    get_contract_spec,
    invariant_contract,
    rule_contract,
)
from witness_parity.oracle_sense import (
    FlipWitnessResult,
    MSAScore,
    OracleFinding,
    OracleScanReport,
    compute_msa_score,
    scan_oracles,
    verify_flip,
)
from witness_parity.pipeline import CertifyReport, certify_repo
from witness_parity.pyrs_bisim import (
    BisimReport,
    MismatchWitness,
    ShrinkResult,
    SplitMix64,
    delta_shrink,
    emit_ratchet_test,
    generate_boundary_corpus,
    run_lockstep,
)

__version__ = "0.1.0"

__all__ = [
    "MAX_PAYLOAD_BYTES",
    "BisimReport",
    "CertifyReport",
    "ContractSpec",
    "ContractViolation",
    "ErrClass",
    "FlipWitnessResult",
    "MSAScore",
    "MismatchWitness",
    "OracleFinding",
    "OracleScanReport",
    "ShrinkResult",
    "SplitMix64",
    "__version__",
    "canonical_json",
    "canonical_sha256",
    "canonicalize_value",
    "certify_repo",
    "compute_msa_score",
    "delta_shrink",
    "emit_ratchet_test",
    "generate_boundary_corpus",
    "get_contract_spec",
    "invariant_contract",
    "map_error_class",
    "rule_contract",
    "run_lockstep",
    "scan_oracles",
    "verify_flip",
]
