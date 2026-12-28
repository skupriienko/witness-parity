# Contributing

Thank you for contributing to `witness-parity`!

## Development Setup

```bash
pip install -e ".[dev]"
cargo test --manifest-path rust/Cargo.toml
cargo clippy --manifest-path rust/Cargo.toml -- -D warnings
pytest -q -W error tests
ruff check src tests
mypy --strict src/witness_parity
```

## Standards

- Zero third-party runtime dependencies in `[project].dependencies`.
- Pure Safe Rust (`#![forbid(unsafe_code)]`) with zero external crates.
- All functions must maintain McCabe cyclomatic complexity `<= 10`.
- Zero circular imports between `pyrs_bisim` and `oracle_sense`.
