# witness-parity — Competitive Research

## 1. Executive Summary

Ensuring that a rewritten Rust backend behaves identically to its Python reference—and that tests actually fail when logic breaks—normally requires stitching together separate tools: a **property-based fuzzer** (**Hypothesis**), a **coverage-guided Rust fuzzer** (**`cargo-fuzz` / LLVM `libFuzzer`**), a **delta-debugging reducer** (**`ddmin`**), and a **mutation tester** (**`mutmut`** or **PITest**).

`witness-parity` (`v0.1.0`) unifies the two most fragile gaps in that workflow inside a single **zero-dependency** Python 3.10+ and Pure Safe Rust (`#![forbid(unsafe_code)]`) package: **lock-step `CanonSHA256` + `ErrClass` differential bisimulation** with bounded structural `ddmin` shrinking (`<= 256` steps) and atomic `test_parity_<sha12>.py` ratchets, alongside **`O(|AST|)` VLSI stuck-at-fault Boolean test-oracle sensitivity verification**.

## 2. Key Research Findings

1. **Delta Debugging (`ddmin`) Isolates 1-Minimal Failure Inputs**: Andreas Zeller and Ralf Hildebrandt (*"Simplifying and Isolating Failure-Inducing Input"*, IEEE TSE 2002) formalized `ddmin` to systematically shrink failing inputs to a 1-minimal subset where removing any element eliminates the failure (https://doi.org/10.1109/32.988498).
2. **Checked Coverage Exposes Test-Oracle Deficiency**: David Schuler and Andreas Zeller (*"Assessing Oracle Quality with Checked Coverage"*, ICST 2011) proved that standard line coverage proves only execution, not verification—using dynamic backward slicing from assertions to expose unverified statements (https://doi.org/10.1109/ICST.2011.32).
3. **Hypothesis Popularized Integrated Shrinking for Python**: `HypothesisWorks/hypothesis` replaces ad-hoc test inputs with composable strategies and integrated test-case shrinking, serving as the standard Python property-based testing library (https://github.com/HypothesisWorks/hypothesis).
4. **`cargo-fuzz` and LLVM `libFuzzer` Dominate Coverage-Guided Rust Fuzzing**: Combining nightly Rust with LLVM sanitizers (ASan) and `cargo fuzz tmin`, `cargo-fuzz` discovers panics, memory-safety bugs, and differential mismatches in Rust crates (https://github.com/rust-fuzz/cargo-fuzz).
5. **Atheris Extends `libFuzzer` to Python Entry Points**: Google's **Atheris** brings coverage-guided LLVM `libFuzzer` instrumentation to Python and native extensions, enabling differential fuzzing across the Python/Rust boundary (https://github.com/google/atheris).
6. **Mutation Testing Empirically Measures Oracle Strength**: **`mutmut`** (Python) and **PITest** (Java) seed artificial faults to expose surviving mutants caused by missing or weak assertions (https://github.com/boxed/mutmut, https://pitest.org/).
7. **Differential Testing Turns Reference Implementations into Oracles**: Comparing outputs and error taxonomies across two independent implementations (Python reference vs Safe Rust worker) catches semantic bugs even when neither side crashes.

## 3. Competitor Profiles

### 1. Hypothesis (`HypothesisWorks/hypothesis`)
- **Category**: Open-source property-based testing library for Python (https://github.com/HypothesisWorks/hypothesis).
- **Strengths**: Rich composable strategies (`st.integers`, `st.text`, recursive data), deterministic replay database, and integrated shrinking.
- **Limitations**: Does not ship a pre-built Python-vs-Rust `CanonSHA256`/`ErrClass` bisimulation worker, atomic `test_parity_<sha12>.py` ratchet emission, or 16 deaf-oracle `BLACK` AST patterns.

### 2. `cargo-fuzz` / LLVM `libFuzzer`
- **Category**: Coverage-guided fuzzing harness for Rust (https://github.com/rust-fuzz/cargo-fuzz).
- **Strengths**: Industry-standard branch-coverage feedback, AddressSanitizer integration, and `cargo fuzz tmin` crash minimization.
- **Limitations**: Requires nightly Rust toolchain and custom differential harnesses; does not perform static Boolean test-oracle sensitivity auditing on Python test suites.

### 3. `mutmut`
- **Category**: Open-source mutation testing tool for Python (https://github.com/boxed/mutmut).
- **Strengths**: Automatically mutates operators, conditions, and return values and runs `pytest` to expose surviving mutants.
- **Limitations**: High runtime cost (executes tests repeatedly per mutant); does not perform cross-language bisimulation or `O(|AST|)` static `BLACK` oracle detection.

### 4. PITest
- **Category**: Industry-standard bytecode mutation testing system for Java/JVM (https://pitest.org/).
- **Strengths**: Fast bytecode-level mutation generation and rich HTML/XML reporting integrated with JUnit/TestNG and Gradle/Maven.
- **Limitations**: JVM-only; unrelated to Python-vs-Safe-Rust differential bisimulation or stdio MCP workflows.

### 5. Atheris (`google/atheris`)
- **Category**: Coverage-guided Python fuzzer built on LLVM `libFuzzer` (https://github.com/google/atheris).
- **Strengths**: Instruments Python bytecode and native extensions to discover crashes and differential bugs at speed.
- **Limitations**: Requires native LLVM toolchain setup; no built-in 16-class boundary corpus, `ddmin.rs`, or `oracle_sense.py` static auditor.

### 6. Delta Debugging (`ddmin` / C-Reduce)
- **Category**: Automated test-case reduction algorithms and CLI minimizers (https://github.com/csmith-project/creduce).
- **Strengths**: Shrinks huge failing inputs down to minimal reproducers for compiler and parser bugs.
- **Limitations**: Standalone reduction tools without dual-backend `CanonSHA256` bisimulation or Boolean oracle-sensitivity checking.

## 4. Competitive Comparison Matrix

| Dimension | `witness-parity` | Hypothesis | `cargo-fuzz` | `mutmut` | PITest | Atheris |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Primary Job** | Bisimulation & oracle sense | Property testing | Rust coverage fuzz | Py mutation test | JVM mutation test | Py coverage fuzz |
| **Py-vs-Rust `CanonSHA256` Parity** | Built-in (`pyrs_bisim.py`) | Manual | Manual | No | No | Manual |
| **`ErrClass` Taxonomy Parity** | Built-in | Manual | Crash-only | No | No | Crash-only |
| **16-Class Boundary Corpus** | Built-in | Custom strategies | Seed corpus | N/A | N/A | Seed corpus |
| **Bounded `ddmin` Shrinking** | `<= 256` steps (`ddmin.rs`) | Integrated shrink | `cargo fuzz tmin` | N/A | N/A | libFuzzer minimizer |
| **Atomic `test_parity_<sha12>.py`** | Built-in | Example DB | Corpus file | No | No | Corpus file |
| **16 `BLACK` Oracle AST Patterns** | Built-in (`oracle_sense.py`) | No | No | Indirect | Indirect | No |
| **Full Mutant Execution** | No (`O(|AST|)`) | No | No | Yes | Yes | No |
| **Runtime Dependencies** | `0` (pure stdlib) | Python pkg | Nightly + LLVM | Python pkg | JVM + build tool | LLVM + C++ |
| **Pure Safe Rust Worker** | `#![forbid(unsafe_code)]` | No | Rust target | No | No | C++/LLVM |
| **Stdio MCP Server** | Built-in (`4 MiB`/`8000`c) | None | None | None | None | None |
| **License** | Apache-2.0 | MPL-2.0 | MIT / Apache-2.0 | BSD-3-Clause | Apache-2.0 | Apache-2.0 |

## 5. When Competitors Are Strictly Superior

- Choose **Hypothesis** when you need **expressive, domain-specific property-based strategies** (`st.datetimes`, recursive grammars, stateful rule machines) in Python.
- Choose **`cargo-fuzz` / LLVM `libFuzzer`** when running **continuous coverage-guided fuzzing** with AddressSanitizer against Rust parsers or unsafe FFI boundaries.
- Choose **Atheris** when running **coverage-guided fuzzing** directly on Python bytecode and CPython native extensions.
- Choose **`mutmut`** (Python) or **PITest** (Java) when you want **empirical mutant execution** across every arithmetic and control-flow operator rather than `O(|AST|)` static oracle-sensitivity checks.
- Choose **C-Reduce** when minimizing **large C/C++ compiler bug reproducers** using grammar-aware transforms.

## 6. Architectural Differentiators

- **Two Fragile Gaps in One Zero-Dep Suite**: Combines lock-step Python-vs-Safe-Rust bisimulation (`GREEN`) and `O(|AST|)` Boolean oracle-sensitivity verification (`BLUE`).
- **Deterministic & Bounded**: Hard `<= 256`-step `ddmin` limit, `depth <= 4` helper unrolling, `4 MiB` stdin guard, and `8000`-char MCP output cap keep CI and agent loops predictable.
- **Content-Addressed Ratchets**: Emits atomic `test_parity_<sha12>.py` regression tests directly on divergence.

## 7. Evaluation Methodology

Each tool was evaluated on documented upstream capabilities: differential bisimulation, `ErrClass` parity, shrinking bounds, oracle-sensitivity checks, mutation execution, and runtime footprint. No synthetic latency benchmarks against external tools are claimed.

## 8. Glossary

- **Bisimulation**: Equivalence relation verifying two backends produce identical canonical outputs and error classes for all tested inputs.
- **Deaf Oracle (`BLACK` pattern)**: An assertion (e.g., `x or not x`) that passes regardless of whether the underlying predicate flips.
- **`ddmin`**: Zeller & Hildebrandt's delta-debugging algorithm reducing a failing input to a 1-minimal reproducer.
- **Checked Coverage**: Fraction of executed statements that transitively influence a test assertion (Schuler & Zeller, 2011).

## 9. Maintenance & Update Cadence

- **Quarterly**: Re-verify upstream links and features for Hypothesis, `cargo-fuzz`, `mutmut`, PITest, and Atheris.
- **Per Release**: Re-run `pytest -q` and `cargo test --manifest-path rust/Cargo.toml`.

## 10. Sources & References

1. Zeller & Hildebrandt (2002) — *Simplifying and Isolating Failure-Inducing Input* (IEEE TSE): https://doi.org/10.1109/32.988498
2. Schuler & Zeller (2011) — *Assessing Oracle Quality with Checked Coverage* (ICST): https://doi.org/10.1109/ICST.2011.32
3. Hypothesis (`HypothesisWorks/hypothesis`): https://github.com/HypothesisWorks/hypothesis
4. `cargo-fuzz` (LLVM `libFuzzer` for Rust): https://github.com/rust-fuzz/cargo-fuzz
5. Atheris (`google/atheris`): https://github.com/google/atheris
6. `mutmut` (Python Mutation Testing): https://github.com/boxed/mutmut
7. PITest (JVM Mutation Testing): https://pitest.org/
8. C-Reduce: https://github.com/csmith-project/creduce

*Maintained in `witness-parity` under Apache-2.0.*

## 11. Frequently Asked Questions (FAQ)

**Q: Does `witness-parity` replace `mutmut` or PITest?**
No. `oracle_sense.py` performs fast `O(|AST|)` static detection of 16 deaf-oracle `BLACK` patterns and single-flip Boolean predicate checks. Run **`mutmut`** or **PITest** when you need exhaustive mutant execution across your entire codebase.

**Q: Does `witness-parity` replace Hypothesis?**
No. Use **Hypothesis** for rich property-based data generation (`st.datetimes`, recursive grammars, stateful machines); use `witness-parity` for lock-step Python-vs-Safe-Rust `CanonSHA256` + `ErrClass` bisimulation and atomic `test_parity_<sha12>.py` ratchets.

**Q: Why bound `ddmin` to `<= 256` structural steps?**
Unbounded delta debugging can stall CI on large divergence witnesses. Capping at `256` steps guarantees deterministic runtime while shrinking the vast majority of structural mismatches to a 1-minimal reproducer.

**Q: Why enforce `4 MiB` stdin and `8000`-char MCP output caps?**
Bounded wire framing prevents memory exhaustion on malformed stdio streams and stops oversized JSON payloads from crowding out AI agent context windows.

## 12. Summary Recommendation

- **Python-vs-Safe-Rust Bisimulation & Oracle-Sensitivity Audits**: Adopt **`witness-parity`**.
- **Rich Property-Based Strategies**: Pair with **Hypothesis**.
- **Coverage-Guided Fuzzing**: Pair with **`cargo-fuzz` / LLVM `libFuzzer`** or **Atheris**.
- **Exhaustive Mutant Execution**: Pair with **`mutmut`** (Python) or **PITest** (Java).

*Last verified against upstream documentation in 2026.*
