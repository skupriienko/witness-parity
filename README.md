# witness-parity

Differential Python-vs-Safe-Rust Bisimulation and Boolean Test-Oracle Sensitivity Verifier.

Zero-dependency Python 3.10+ and Pure Safe Rust (`#![forbid(unsafe_code)]`, 0 external crates) verification suite combining lock-step `CanonSHA256` + `ErrClass` dual-backend bisimulation and bounded structural `ddmin` shrinking with `O(|AST|)` VLSI stuck-at-fault test-oracle sensitivity proving.

## Features

- **Lock-Step Polyglot Bisimulation (`pyrs_bisim`)**: 16-class cross-language boundary corpus (IEEE-754 `NaN`/`-0.0`/`+Inf`/`-Inf`, `i64` limits, bigint overflow, Unicode `NFC`/`NFD`, BiDi controls, `NUL` bytes, JSON key order, deep nesting, empty streams, error taxonomy) plus deterministic `SplitMix64` fuzzing.
- **Bounded Structural `ddmin` + Atomic Ratchets**: Reduces any divergence witness in `<= 256` structural steps and emits content-addressed `test_parity_<sha12>.py` regression tests atomically.
- **Boolean Test-Oracle Sensitivity (`oracle_sense`)**: Detects 16 deaf-oracle `BLACK` patterns (Boolean tautologies `x or not x`, constant self-comparisons, swallowed exceptions, unverified mocks, `None`-only / `type`-only assertions) with helper unrolling (`depth <= 4`), MSA gauge scoring, and isolated single-flip predicate verification.
- **Generic Contracts**: Expose `@invariant_contract` and `@rule_contract` decorators for dual-backend parity and flip-sensitive test-oracle certification.
- **1:1 Rust / Python Fallback**: Every Rust worker operation has an exact `--no-rust` Python fallback.

## Quickstart

```bash
pip install -e .
cargo build --release --manifest-path rust/Cargo.toml
witness-parity doctor --json
witness-parity corpus --seed 42 --json
witness-parity scan-oracles tests/ --sut src/ --json
witness-parity-mcp --self-test
```
