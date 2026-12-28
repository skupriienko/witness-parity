# Changelog

All notable changes to `witness-parity` will be documented in this file.

## [0.1.0] - 2026-12-28

### Added
- Initial release of `witness-parity` (`pyrs_bisim` + `oracle_sense` + `pipeline`).
- Pure Safe Rust worker (`#![forbid(unsafe_code)]`, 0 external crates) with FIPS 180-4 SHA-256, tagged IEEE-754 canonicalizer, structural `ddmin`, and MSA oracle classifier.
- CLI (`witness-parity`) and 7-tool JSON-RPC 2.0 Stdio MCP server (`witness-parity-mcp`).
