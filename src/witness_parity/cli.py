"""Command-line interface for witness-parity."""

from __future__ import annotations

import argparse
import importlib
import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from witness_parity.canonical import MAX_PAYLOAD_BYTES, canonical_json, canonical_sha256
from witness_parity.oracle_sense import scan_oracles
from witness_parity.pipeline import certify_repo
from witness_parity.pyrs_bisim import (
    delta_shrink,
    emit_ratchet_test,
    generate_boundary_corpus,
    run_lockstep,
)
from witness_parity.rust_bridge import call_rust_worker, find_rust_worker


def _load_callable(spec: str) -> Callable[[Any], Any]:
    if ":" not in spec:
        raise ValueError(f"Expected module:attr callable spec, got {spec!r}")
    mod_name, attr_name = spec.split(":", 1)
    mod = importlib.import_module(mod_name)
    fn = getattr(mod, attr_name)
    if not callable(fn):
        raise TypeError(f"Target {spec!r} is not callable")
    return fn  # type: ignore[no-any-return]


def _resolve_rust_target(spec: str) -> Callable[[Any], Any] | Path:
    if ":" in spec and not Path(spec).exists():
        return _load_callable(spec)
    return Path(spec)


def _emit(data: dict[str, Any], as_json: bool) -> None:
    if as_json:
        sys.stdout.write(canonical_json(data) + "\n")
    else:
        for k, v in data.items():
            sys.stdout.write(f"{k}: {v}\n")


def _cmd_corpus(args: argparse.Namespace) -> int:
    cases = generate_boundary_corpus(seed=args.seed, fuzz_count=args.fuzz_count)
    _emit({"count": len(cases), "cases": cases}, args.json)
    return 0


def _cmd_bisim(args: argparse.Namespace) -> int:
    py_fn = _load_callable(args.py)
    rust_target = _resolve_rust_target(args.rust)
    corpus = generate_boundary_corpus(seed=args.seed, fuzz_count=16)
    report = run_lockstep(py_fn, rust_target, corpus, use_rust=not args.no_rust)
    ratchets: list[str] = []
    if args.emit_ratchet and report.mismatches:
        out_dir = Path(args.emit_ratchet)
        for m in report.mismatches:
            ratchets.append(str(emit_ratchet_test(m.payload, out_dir)))
    payload = report.to_dict()
    payload["ratchets"] = ratchets
    _emit(payload, args.json)
    return 0 if report.verdict == "WHITE" else 1


def _cmd_shrink(args: argparse.Namespace) -> int:
    path = Path(args.divergence)
    raw = path.read_bytes()
    if len(raw) > MAX_PAYLOAD_BYTES:
        raise ValueError(f"Input file exceeds {MAX_PAYLOAD_BYTES} byte limit")
    data = json.loads(raw.decode("utf-8"))
    target = data.get("payload", data)
    res = delta_shrink(
        target,
        lambda cand: len(canonical_json(cand)) > 2,
        max_steps=args.max_steps,
        use_rust=not args.no_rust,
    )
    _emit(res.to_dict(), args.json)
    return 0


def _cmd_scan_oracles(args: argparse.Namespace) -> int:
    report = scan_oracles(Path(args.tests_dir), Path(args.sut), use_rust=not args.no_rust)
    _emit(report.to_dict(), args.json)
    return 0 if report.verdict == "WHITE" else 1


def _cmd_certify(args: argparse.Namespace) -> int:
    py_fn = _load_callable(args.py)
    rust_target = _resolve_rust_target(args.rust)
    ratchet_dir = Path(args.emit_ratchet) if args.emit_ratchet else None
    report = certify_repo(
        py_fn,
        rust_target,
        Path(args.tests),
        Path(args.sut),
        emit_ratchet_dir=ratchet_dir,
        use_rust=not args.no_rust,
    )
    _emit(report.to_dict(), args.json)
    return 0 if report.verdict == "WHITE" else 1


def _cmd_doctor(args: argparse.Namespace) -> int:
    worker = find_rust_worker()
    ping = call_rust_worker("ping", {}, use_rust=True)
    probe_sha = canonical_sha256({"neg_zero": -0.0, "nan": float("nan")})
    info = {
        "ok": True,
        "rust_worker": str(worker) if worker else None,
        "rust_ping": bool(ping and ping.get("pong")),
        "canonical_probe_sha256": probe_sha,
        "max_payload_bytes": MAX_PAYLOAD_BYTES,
    }
    _emit(info, args.json)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="witness-parity")
    sub = parser.add_subparsers(dest="command", required=True)

    p_corpus = sub.add_parser("corpus", help="Generate 16-class boundary corpus")
    p_corpus.add_argument("--seed", type=int, default=42)
    p_corpus.add_argument("--fuzz-count", type=int, default=16)
    p_corpus.add_argument("--json", action="store_true")

    p_bisim = sub.add_parser("bisim", help="Run lock-step Python vs Rust bisimulation")
    p_bisim.add_argument("--py", required=True)
    p_bisim.add_argument("--rust", required=True)
    p_bisim.add_argument("--seed", type=int, default=42)
    p_bisim.add_argument("--emit-ratchet", default="")
    p_bisim.add_argument("--no-rust", action="store_true")
    p_bisim.add_argument("--json", action="store_true")

    p_shrink = sub.add_parser("shrink", help="Shrink a divergence JSON witness")
    p_shrink.add_argument("divergence")
    p_shrink.add_argument("--max-steps", type=int, default=256)
    p_shrink.add_argument("--no-rust", action="store_true")
    p_shrink.add_argument("--json", action="store_true")

    p_scan = sub.add_parser("scan-oracles", help="Scan test suite for deaf oracles")
    p_scan.add_argument("tests_dir")
    p_scan.add_argument("--sut", required=True)
    p_scan.add_argument("--no-rust", action="store_true")
    p_scan.add_argument("--json", action="store_true")

    p_cert = sub.add_parser("certify", help="Run unified bisimulation + oracle sensitivity gate")
    p_cert.add_argument("--py", required=True)
    p_cert.add_argument("--rust", required=True)
    p_cert.add_argument("--tests", required=True)
    p_cert.add_argument("--sut", required=True)
    p_cert.add_argument("--emit-ratchet", default="")
    p_cert.add_argument("--no-rust", action="store_true")
    p_cert.add_argument("--json", action="store_true")

    p_doc = sub.add_parser("doctor", help="Check Rust worker and canonicalizer health")
    p_doc.add_argument("--json", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    dispatch = {
        "corpus": _cmd_corpus,
        "bisim": _cmd_bisim,
        "shrink": _cmd_shrink,
        "scan-oracles": _cmd_scan_oracles,
        "certify": _cmd_certify,
        "doctor": _cmd_doctor,
    }
    return dispatch[args.command](args)


if __name__ == "__main__":
    raise SystemExit(main())
