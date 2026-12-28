# witness-parity — Architecture

## 1. Architectural Overview

`witness-parity` (`v0.1.0`) is a zero-runtime-dependency verification suite combining a Python 3.10+ control plane (`src/witness_parity/`) with a Pure Safe Rust worker (`witness-parity-worker`, `#![forbid(unsafe_code)]`, 0 external crates). It unites two complementary planes:

- **`GREEN` Plane (`pyrs_bisim.py`)**: Lock-step differential Python-vs-Safe-Rust bisimulation enforcing `CanonSHA256(py(x)) == CanonSHA256(rs(x))` and `ErrClass` parity, backed by a 16-class boundary corpus, deterministic `SplitMix64` fuzzing, bounded structural `ddmin` shrinking (`<= 256` steps), and atomic `test_parity_<sha12>.py` regression ratchets.
- **`BLUE` Plane (`oracle_sense.py`)**: `O(|AST|)` VLSI stuck-at-fault single-flip Boolean test-oracle sensitivity verifier detecting 16 deaf-oracle `BLACK` patterns with helper unrolling (`depth <= 4`) and MSA gauge scoring.

## 2. Dual-Plane Pipeline Diagram

```text
+-----------------------------------------------------------------------------+
|                    CONTROL PLANE (Python 3.10+ stdlib)                      |
|                                                                             |
|  [pipeline.py]  Unified Verification Orchestrator                           |
|  [contracts.py] @invariant_contract  &  @rule_contract                      |
|                                                                             |
|         +-----------------------------------------------+                   |
|         v                                               v                   |
|  GREEN: [pyrs_bisim.py]                         BLUE: [oracle_sense.py]     |
|  - 16-class boundary corpus                     - 16 deaf-oracle BLACK      |
|  - SplitMix64 differential fuzzer                 patterns (tautologies,    |
|  - CanonSHA256 + ErrClass check                   swallowed excs, mocks)    |
|  - Bounded ddmin reducer (<=256 steps)          - Helper unroll (depth<=4)  |
|  - Atomic test_parity_<sha12>.py ratchet        - Single-flip verifier      |
|         |                                       - MSA gauge scoring         |
|         v                                               |                   |
|  [rust_bridge.py]  (4 MiB stdin guard, --no-rust fallback)                  |
|         |                                               |                   |
|         v                                               |                   |
|  +-------------------------------------------+          |                   |
|  |  RUST WORKER (witness-parity-worker)      |          |                   |
|  |  #![forbid(unsafe_code)], 0 crates        |          |                   |
|  |  - rust/src/canonical.rs                  |          |                   |
|  |  - rust/src/ddmin.rs                      |          |                   |
|  |  - rust/src/observability.rs              |          |                   |
|  |  - rust/src/main.rs                       |          |                   |
|  +-------------------------------------------+          |                   |
|         |                                               |                   |
|         +-----------------------------------------------+                   |
|                                     v                                       |
|  [canonical.py]  Canonical JSON + SHA-256 + ErrClass Normalization          |
|  [cli.py]        doctor | corpus | scan-oracles                             |
|  [mcp_server.py] Stdio JSON-RPC 2.0 MCP (4 MiB stdin, 8000-char cap)        |
+-----------------------------------------------------------------------------+
```

## 3. Source Module Map

### Python Control Plane (`src/witness_parity/`)

| Module | Plane | Responsibility | Key Contracts / Guarantees |
| :--- | :--- | :--- | :--- |
| `pyrs_bisim.py` | `GREEN` | 16-class boundary corpus, `SplitMix64` fuzzer, `ddmin`, ratchets | `<= 256` structural shrink steps; atomic `test_parity_<sha12>.py` |
| `oracle_sense.py` | `BLUE` | 16 deaf-oracle `BLACK` patterns, single-flip verifier, MSA gauge | `O(|AST|)` complexity; helper unrolling `depth <= 4` |
| `canonical.py` | Shared | Canonical serialization, `CanonSHA256`, and `ErrClass` taxonomy | Bit-identical cross-language digest |
| `contracts.py` | Shared | `@invariant_contract` and `@rule_contract` decorators | Declarative parity and oracle-sensitivity gates |
| `pipeline.py` | Shared | End-to-end orchestration across `GREEN` and `BLUE` planes | Deterministic structured result reports |
| `rust_bridge.py` | Shared | Subprocess bridge to `witness-parity-worker` | Automatic `--no-rust` exact-parity fallback |
| `cli.py` | Surface | CLI entrypoint (`witness-parity`) | `doctor`, `corpus`, `scan-oracles` |
| `mcp_server.py` | Surface | Stdio JSON-RPC 2.0 MCP server (`witness-parity-mcp`) | `--self-test`, `4 MiB` stdin, `8000`-char response cap |

### Pure Safe Rust Worker (`rust/src/`)

| File | Responsibility | Safety Invariant |
| :--- | :--- | :--- |
| `main.rs` | Persistent stdio JSON-lines `--worker` loop | Bounded reads; zero `unsafe` |
| `canonical.rs` | Canonical serialization & `CanonSHA256` hashing | Bit-identical to `canonical.py` |
| `ddmin.rs` | Bounded structural delta debugging (`<= 256` steps) | Terminates deterministically |
| `observability.rs` | Structured worker diagnostics & telemetry | Never pollutes stdout protocol stream |

## 4. Core Mathematical Invariants

1. **Dual-Backend Bisimulation**: For every input `x` in the 16-class boundary corpus and `SplitMix64` fuzz stream, `CanonSHA256(py(x)) == CanonSHA256(rs(x))` and `ErrClass(py(x)) == ErrClass(rs(x))`.
2. **Bounded Structural `ddmin` Shrinking**: Any divergence witness is reduced to a 1-minimal structural reproducer in at most `256` steps, preventing runaway minimization loops in CI.
3. **Atomic Content-Addressed Ratchets**: Emitted `test_parity_<sha12>.py` regression files are content-addressed by the witness digest so duplicates never accumulate and partial writes cannot corrupt `tests/`.
4. **VLSI Stuck-At-Fault Oracle Sensitivity**: `oracle_sense.py` models each Boolean predicate as a stuck-at-0 / stuck-at-1 node and detects assertions that stay true regardless of predicate flip (`BLACK` patterns) in `O(|AST|)`.
5. **Bounded Helper Unrolling**: Assertion helper functions are unrolled up to `depth <= 4` to catch hidden deaf assertions without risking cyclic recursion.

## 5. 16-Class Cross-Language Boundary Corpus

The `GREEN` corpus explicitly covers edge cases where Python and Rust silently diverge:

- IEEE-754 `NaN`, `-0.0`, `+Inf`, and `-Inf`
- `i64` min/max boundaries and arbitrary-precision bigint overflow
- Unicode `NFC`/`NFD` normalization, BiDi control characters, and embedded `NUL` bytes
- JSON object key ordering and deep nesting limits
- Empty streams and canonical `ErrClass` error taxonomy mapping

## 6. Rust-vs-Python Parity & Wire Bounds

- **Fallback Guarantee**: Every operation executed by `witness-parity-worker` has a matching pure-Python implementation selected automatically when the binary is absent or when `--no-rust` is passed.
- **Stdin Guard**: Incoming stdio payloads are bounded at **`4 MiB`** to prevent memory exhaustion on malformed streams.
- **MCP Output Cap**: Responses emitted by `witness-parity-mcp` are capped at **`8000` characters** so agent context windows stay bounded.
- **Zero External Crates**: `rust/` compiles with `#![forbid(unsafe_code)]` and zero third-party crates.

## 7. AIAG-VDA FMEA (Failure Mode and Effects Analysis)

| ID | Failure Mode | Potential Effect | S | O | D | RPN | Mitigation & Control |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| F1 | Rust worker binary absent | Native worker unavailable | 3 | 4 | 1 | 12 | Automatic `--no-rust` exact-parity pure-Python fallback |
| F2 | `-0.0` vs `0.0` or `NaN` serialization drift | False parity pass or digest mismatch | 8 | 3 | 1 | 24 | `canonical.py` / `canonical.rs` normalize IEEE-754 edge cases |
| F3 | Unbounded `ddmin` shrink loop | CI timeout on large divergence witness | 6 | 2 | 1 | 12 | Hard `<= 256` step bound in `ddmin.rs` and `pyrs_bisim.py` |
| F4 | Cyclic assertion helper in test AST | Infinite recursion in `oracle_sense.py` | 7 | 2 | 1 | 14 | Bounded helper unrolling (`depth <= 4`) |
| F5 | Deaf tautology (`x or not x`) passes coverage | Real bug ships despite 100% line coverage | 9 | 3 | 1 | 27 | 16 `BLACK` patterns + single-flip Boolean oracle check |
| F6 | Oversized stdio JSON-RPC line | Memory spike or hung MCP client | 6 | 2 | 1 | 12 | `4 MiB` stdin limit and `8000`-char MCP output cap |
| F7 | Partial write of ratchet test file | Corrupt `tests/test_parity_*.py` | 6 | 2 | 1 | 12 | Atomic write with content-addressed `<sha12>` filename |

## 8. Verification & Quality Gates

- **Python Test Suite**: `pytest -q` (configured with `-W error`)
- **Rust Worker Tests**: `cargo test --manifest-path rust/Cargo.toml`
- **Strict Typing & Lint**: `ruff check` and `mypy --strict`
- **MCP Self-Test**: `witness-parity-mcp --self-test`
- **Related Docs**: `README.md`, `docs/COMPETITIVE_RESEARCH.md`

## 9. Example Workflow: Diagnosing a Silent Rust-vs-Python Drift

1. Run `witness-parity corpus --seed 42 --json` to execute the 16-class boundary corpus across both Python and `witness-parity-worker`.
2. On any `CanonSHA256` or `ErrClass` mismatch, `pyrs_bisim.py` invokes bounded structural `ddmin` (`<= 256` steps) to isolate a 1-minimal reproducer.
3. The reducer atomically emits `test_parity_<sha12>.py` so the regression stays locked in `pytest -q`.
4. Run `witness-parity scan-oracles tests/ --sut src/ --json` to verify test assertions are not deaf to Boolean predicate flips.

## 10. Operational Runbook

- **CI Gate**: Run `pytest -q` and `cargo test --manifest-path rust/Cargo.toml` on every pull request.
- **Health Check**: Run `witness-parity doctor --json` and `witness-parity-mcp --self-test`.
- **Fallback Check**: Pass `--no-rust` to verify exact pure-Python parity when debugging worker issues.

*Verified for `witness-parity` `v0.1.0` (`Apache-2.0`).*
