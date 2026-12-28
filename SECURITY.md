# Security Policy

## Reporting a Vulnerability

Please do not open public issues for security vulnerabilities. Report privately via GitHub Security Advisories for this repository.

## Security Guarantees

- Zero third-party Python runtime dependencies (`dependencies = []`).
- Pure Safe Rust (`#![forbid(unsafe_code)]`, 0 external crates).
- Bounded `<= 4 MiB` (`4,194,304` bytes) payload guard across CLI, Rust worker, and Stdio MCP.
- Subprocess execution uses `shell=False`, explicit argv, `stdin=DEVNULL` or bounded pipe, and explicit timeouts.
