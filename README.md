# witness-parity

![Version](https://img.shields.io/badge/version-0.1.0-blue.svg)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB.svg)
![Rust Core](https://img.shields.io/badge/rust-forbid(unsafe__code)-orange.svg)
![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20runtime-2ea44f.svg)
![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)

## About

`witness-parity` is a zero-dependency Python 3.10+ and Pure Safe Rust (`#![forbid(unsafe_code)]`) verification suite for polyglot behavioral equivalence and test-oracle fault sensitivity.

- **Mathematical Invariants**: Lock-step dual-backend bisimulation (`CanonSHA256(py(x)) == CanonSHA256(rs(x))` and `ErrClass` parity) with bounded structural `ddmin` shrinking (`<= 256` steps), and `O(|AST|)` VLSI stuck-at-fault single-flip Boolean oracle sensitivity.
- **Core Modules**:
  - `GREEN` (`pyrs_bisim`): 16-class boundary corpus, `SplitMix64` differential fuzzer, bounded structural `ddmin` reducer, and atomic `test_parity_<sha12>.py` regression ratchets.
  - `BLUE` (`oracle_sense`): Deaf-oracle `BLACK` detector (16 patterns), helper unrolling (`depth <= 4`), MSA gauge scoring, and isolated single-flip predicate verifier.
  - **Shared Infrastructure**: `canonical`, `contracts` (`@invariant_contract`, `@rule_contract`), `pipeline`, `mcp_server` (Stdio MCP), `rust_bridge`, and `witness-parity-worker` (Pure Safe Rust).
- **Topics**: `deterministic`, `formal-verification`, `static-analysis`, `bisimulation`, `differential-testing`, `mutation-testing`, `ddmin`, `python`, `rust`, `zero-dependency`, `mcp`, `model-context-protocol`.

`witness-parity` is a zero-dependency Python 3.10+ and Pure Safe Rust (`#![forbid(unsafe_code)]`, 0 external crates) verification suite for polyglot behavioral equivalence and Boolean test-oracle fault sensitivity. It pairs lock-step `CanonSHA256` + `ErrClass` dual-backend bisimulation and bounded structural `ddmin` shrinking (`<= 256` steps) with `O(|AST|)` VLSI stuck-at-fault single-flip Boolean oracle verification—so silent Python-vs-Rust drift and deaf, tautological assertions fail loudly before merge.

---

## The Problem

Rewriting a hot Python path in Rust without lock-step bisimulation invites silent edge-case divergence (`NaN`/`-0.0`, `i64` overflow, Unicode `NFC`/`NFD`, BiDi controls, JSON key order, error taxonomy). Meanwhile, standard line coverage only proves code *executed*—not that test assertions would actually fail if the logic flipped.

```text
  Boundary Corpus (16 classes) + SplitMix64 Fuzzer
                    |
        +-----------+-----------+
        v                       v
  [Python Reference]    [Safe Rust Worker]
        |                       |
        +-----------+-----------+
                    v
    CanonSHA256(py(x)) == CanonSHA256(rs(x))  &  ErrClass parity
                    |
          (on mismatch)
                    v
    Bounded Structural ddmin (<= 256 steps) -> test_parity_<sha12>.py

  Test AST + SUT AST -> [oracle_sense] -> 16 BLACK patterns + single-flip oracle check
```

---

## Quickstart

```bash
pip install -e .
cargo build --release --manifest-path rust/Cargo.toml
witness-parity doctor --json
witness-parity corpus --seed 42 --json
witness-parity scan-oracles tests/ --sut src/ --json
witness-parity-mcp --self-test
```

Python contracts (`@invariant_contract` and `@rule_contract`):

```python
from witness_parity.contracts import invariant_contract, rule_contract

@invariant_contract
def check_parity(payload: dict[str, object]) -> bool:
    return True

@rule_contract
def check_oracle_sensitivity(predicate_result: bool) -> bool:
    return predicate_result
```

---

## Installation

Requires Python `>= 3.10` (`dependencies = []`). The optional Pure Safe Rust worker (`witness-parity-worker`) compiles with zero external crates and falls back cleanly to exact-parity pure Python (`--no-rust`).

```bash
# Pure-Python installation
pip install -e .

# Development & test toolchain
pip install -e ".[dev]"

# Optional Pure Safe Rust worker build
cargo build --release --manifest-path rust/Cargo.toml
```

---

## CLI & Stdio MCP Reference

- **`witness-parity doctor --json`**: Verify runtime environment and Pure Safe Rust worker parity.
- **`witness-parity corpus --seed 42 --json`**: Generate the 16-class boundary corpus (IEEE-754 `NaN`/`-0.0`/`+Inf`/`-Inf`, `i64` limits, bigint overflow, Unicode `NFC`/`NFD`, BiDi controls, `NUL` bytes, JSON key order, deep nesting, empty streams, error taxonomy).
- **`witness-parity scan-oracles tests/ --sut src/ --json`**: Detect 16 deaf-oracle `BLACK` patterns (tautologies `x or not x`, constant self-comparisons, swallowed exceptions, unverified mocks, `None`-only / `type`-only assertions) with helper unrolling (`depth <= 4`), MSA gauge scoring, and isolated single-flip predicate verification.
- **`witness-parity-mcp --self-test`**: Verify the stdio JSON-RPC 2.0 MCP server (`4 MiB` stdin limit, `8000`-char response cap).

---

## Competitive Comparison Matrix

| Capability | `witness-parity` | Hypothesis | `cargo-fuzz` / `libFuzzer` | `mutmut` | PITest |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Python-vs-Rust `CanonSHA256` bisimulation | Built-in (`pyrs_bisim.py`) | Manual harness | Manual harness | No | No |
| `ErrClass` parity verification | Built-in | Manual | Crash-oriented | No | No |
| Bounded structural `ddmin` (`<= 256` steps) | Built-in (`ddmin.rs`) | Integrated shrinking | `tmin` minimization | N/A | N/A |
| 16 deaf-oracle `BLACK` AST patterns | Built-in (`oracle_sense.py`) | No | No | Indirect (mutants) | Indirect (mutants) |
| Atomic `test_parity_<sha12>.py` ratchets | Built-in | Example DB | Corpus files | No | No |
| Runtime dependencies | `0` (pure stdlib) | Python pkg | Nightly Rust + LLVM | Python pkg | JVM + Gradle/Maven |
| Stdio MCP server | Built-in (`witness-parity-mcp`) | None | None | None | None |

See [docs/COMPETITIVE_RESEARCH.md](docs/COMPETITIVE_RESEARCH.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for full competitor profiles and primary citations.

---

## When NOT to Use witness-parity

- **Do not use as a coverage-guided binary fuzzer:** For deep branch exploration of parsers or unsafe C/C++ libraries, use **`cargo-fuzz` / LLVM `libFuzzer`** or **`Atheris`**.
- **Do not use as a full-program mutation runner:** `oracle_sense` checks Boolean test-oracle sensitivity in `O(|AST|)`; use **`mutmut`** (Python) or **PITest** (Java) to execute full mutant test suites across all arithmetic/control-flow operators.
- **Do not use as a general property-based generator:** For rich domain strategies (`st.datetimes`, recursive grammars), pair it with **Hypothesis**.

---

## Architecture & Verification

- [Architecture](docs/ARCHITECTURE.md) — `GREEN` (`pyrs_bisim`), `BLUE` (`oracle_sense`), shared modules, Rust worker (`canonical.rs`, `ddmin.rs`, `observability.rs`), wire bounds, and AIAG-VDA FMEA.
- [Competitive Research](docs/COMPETITIVE_RESEARCH.md) — cited analysis vs Zeller & Hildebrandt `ddmin`, Hypothesis, `cargo-fuzz`/`libFuzzer`, `mutmut`, PITest, and Schuler & Zeller checked coverage.
- Verify locally:

```bash
pytest -q
cargo test --manifest-path rust/Cargo.toml
```

---

## License

Licensed under **Apache-2.0**. See [`LICENSE`](LICENSE) for full terms.
