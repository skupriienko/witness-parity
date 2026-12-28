"""Subprocess bridge to Pure Safe Rust worker with <= 4 MiB guard and 1:1 Python fallback."""

from __future__ import annotations

import json
import shutil
import subprocess  # nosec B404
from pathlib import Path
from typing import Any

from witness_parity.canonical import MAX_PAYLOAD_BYTES, canonical_json


def find_rust_worker() -> Path | None:
    """Locate the compiled witness-parity-worker binary if available."""
    pkg_dir = Path(__file__).resolve().parent
    bundled = pkg_dir / "_bin" / "witness-parity-worker"
    if bundled.is_file():
        return bundled
    repo_rel = pkg_dir.parent.parent / "rust" / "target" / "release" / "witness-parity-worker"
    if repo_rel.is_file():
        return repo_rel
    which_bin = shutil.which("witness-parity-worker")
    return Path(which_bin) if which_bin else None


def call_rust_worker(
    op: str,
    payload: dict[str, Any],
    *,
    timeout: float = 2.0,
    use_rust: bool = True,
) -> dict[str, Any] | None:
    """Invoke the Pure Safe Rust worker over bounded stdio, or return None for fallback."""
    if not use_rust:
        return None
    worker = find_rust_worker()
    if worker is None:
        return None
    req = {"op": op, **payload}
    raw = (canonical_json(req) + "\n").encode("utf-8")
    if len(raw) > MAX_PAYLOAD_BYTES:
        raise ValueError(f"Request exceeds {MAX_PAYLOAD_BYTES} byte limit")
    proc = subprocess.run(  # nosec B603
        [str(worker)],
        input=raw,
        capture_output=True,
        shell=False,
        timeout=timeout,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout:
        return None
    first_line = proc.stdout.decode("utf-8", errors="replace").split("\n", 1)[0].strip()
    if not first_line:
        return None
    parsed = json.loads(first_line)
    return parsed if isinstance(parsed, dict) else None
