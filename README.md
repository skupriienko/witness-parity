# witness-parity

Differential Python-vs-Safe-Rust Bisimulation and Boolean Test-Oracle Sensitivity Verifier.

## About

`witness-parity` is a zero-dependency Python 3.10+ and Pure Safe Rust (`#![forbid(unsafe_code)]`) verification suite for polyglot behavioral equivalence and test-oracle fault sensitivity.

- **Mathematical Invariants**: Lock-step dual-backend bisimulation (`CanonSHA256(py(x)) == CanonSHA256(rs(x))` and `ErrClass` parity) with bounded structural `ddmin` shrinking (`<= 256` steps), and `O(|AST|)` VLSI stuck-at-fault single-flip Boolean oracle sensitivity.
- **Core Modules**:
  - `GREEN` (`pyrs_bisim`): 16-class boundary corpus, `SplitMix64` differential fuzzer, bounded structural `ddmin` reducer, and atomic `test_parity_<sha12>.py` regression ratchets.
  - `BLUE` (`oracle_sense`): Deaf-oracle `BLACK` detector (16 patterns), helper unrolling (`depth <= 4`), MSA gauge scoring, and isolated single-flip predicate verifier.
  - **Shared Infrastructure**: `canonical`, `contracts` (`@invariant_contract`, `@rule_contract`), `pipeline`, `mcp_server` (Stdio MCP), `rust_bridge`, and `witness-parity-worker` (Pure Safe Rust).
- **Topics**: `deterministic`, `formal-verification`, `static-analysis`, `bisimulation`, `differential-testing`, `mutation-testing`, `ddmin`, `python`, `rust`, `zero-dependency`, `mcp`, `model-context-protocol`.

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
