"""JSON-RPC 2.0 Stdio MCP server for witness-parity (7 tools, <= 4 MiB guard, <= 8000 wire chars)."""

from __future__ import annotations

import argparse
import importlib
import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from witness_parity.canonical import MAX_PAYLOAD_BYTES, canonical_json, canonical_sha256
from witness_parity.oracle_sense import scan_oracles, verify_flip
from witness_parity.pipeline import certify_repo
from witness_parity.pyrs_bisim import delta_shrink, generate_boundary_corpus, run_lockstep
from witness_parity.rust_bridge import call_rust_worker, find_rust_worker

MAX_WIRE_CHARS = 8000

TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "name": "witness_parity_generate_corpus",
        "description": "Generate deterministic 16-class cross-language boundary corpus + SplitMix64 fuzz cases.",
        "inputSchema": {
            "type": "object",
            "properties": {"seed": {"type": "integer"}, "fuzz_count": {"type": "integer"}},
        },
    },
    {
        "name": "witness_parity_run_bisim",
        "description": "Run lock-step Python-vs-Rust canonical bisimulation over boundary corpus.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "py_target": {"type": "string"},
                "rust_target": {"type": "string"},
                "seed": {"type": "integer"},
                "use_rust": {"type": "boolean"},
            },
            "required": ["py_target", "rust_target"],
        },
    },
    {
        "name": "witness_parity_delta_shrink",
        "description": "Apply bounded structural Zeller ddmin (<=256 steps) to a failing payload.",
        "inputSchema": {
            "type": "object",
            "properties": {"payload": {}, "max_steps": {"type": "integer"}, "use_rust": {"type": "boolean"}},
            "required": ["payload"],
        },
    },
    {
        "name": "witness_parity_scan_oracles",
        "description": "Scan test files for deaf-oracle BLACK patterns and compute MSA sensitivity score.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tests_dir": {"type": "string"},
                "sut_dir": {"type": "string"},
                "use_rust": {"type": "boolean"},
            },
            "required": ["tests_dir"],
        },
    },
    {
        "name": "witness_parity_verify_flip",
        "description": "Verify single-predicate inversion causes test suite to fail or hit bounded timeout.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "sut_file": {"type": "string"},
                "test_file": {"type": "string"},
                "timeout": {"type": "number"},
            },
            "required": ["sut_file", "test_file"],
        },
    },
    {
        "name": "witness_parity_certify_repo",
        "description": "Run unified bisimulation + oracle sensitivity certification pipeline.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "py_target": {"type": "string"},
                "rust_target": {"type": "string"},
                "tests_dir": {"type": "string"},
                "sut_dir": {"type": "string"},
                "use_rust": {"type": "boolean"},
            },
            "required": ["py_target", "rust_target", "tests_dir"],
        },
    },
    {
        "name": "witness_parity_doctor",
        "description": "Inspect Rust worker availability, ping health, and canonical SHA-256 probe.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def _load_fn(spec: str) -> Callable[[Any], Any]:
    mod_name, attr_name = spec.split(":", 1)
    mod = importlib.import_module(mod_name)
    fn = getattr(mod, attr_name)
    return fn  # type: ignore[no-any-return]


def _resolve_target(spec: str) -> Callable[[Any], Any] | Path:
    if ":" in spec and not Path(spec).exists():
        return _load_fn(spec)
    return Path(spec)


def _tool_corpus(args: dict[str, Any]) -> dict[str, Any]:
    cases = generate_boundary_corpus(int(args.get("seed", 42)), int(args.get("fuzz_count", 8)))
    return {"count": len(cases), "cases": cases}


def _tool_bisim(args: dict[str, Any]) -> dict[str, Any]:
    corpus = generate_boundary_corpus(int(args.get("seed", 42)), 8)
    rep = run_lockstep(
        _load_fn(args["py_target"]),
        _resolve_target(args["rust_target"]),
        corpus,
        use_rust=bool(args.get("use_rust", True)),
    )
    return rep.to_dict()


def _tool_shrink(args: dict[str, Any]) -> dict[str, Any]:
    res = delta_shrink(
        args["payload"],
        lambda c: len(canonical_json(c)) > 2,
        max_steps=int(args.get("max_steps", 256)),
        use_rust=bool(args.get("use_rust", True)),
    )
    return res.to_dict()


def _tool_scan(args: dict[str, Any]) -> dict[str, Any]:
    sut = Path(args["sut_dir"]) if args.get("sut_dir") else None
    return scan_oracles(Path(args["tests_dir"]), sut, use_rust=bool(args.get("use_rust", True))).to_dict()


def _tool_flip(args: dict[str, Any]) -> dict[str, Any]:
    return verify_flip(
        Path(args["sut_file"]),
        Path(args["test_file"]),
        timeout=float(args.get("timeout", 2.0)),
    ).to_dict()


def _tool_certify(args: dict[str, Any]) -> dict[str, Any]:
    sut = Path(args["sut_dir"]) if args.get("sut_dir") else None
    return certify_repo(
        _load_fn(args["py_target"]),
        _resolve_target(args["rust_target"]),
        Path(args["tests_dir"]),
        sut,
        use_rust=bool(args.get("use_rust", True)),
    ).to_dict()


def _tool_doctor(_args: dict[str, Any]) -> dict[str, Any]:
    worker = find_rust_worker()
    ping = call_rust_worker("ping", {}, use_rust=True)
    return {
        "ok": True,
        "rust_worker": str(worker) if worker else None,
        "rust_ping": bool(ping and ping.get("pong")),
        "probe_sha256": canonical_sha256({"v": -0.0}),
    }


_TOOL_DISPATCH: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
    "witness_parity_generate_corpus": _tool_corpus,
    "witness_parity_run_bisim": _tool_bisim,
    "witness_parity_delta_shrink": _tool_shrink,
    "witness_parity_scan_oracles": _tool_scan,
    "witness_parity_verify_flip": _tool_flip,
    "witness_parity_certify_repo": _tool_certify,
    "witness_parity_doctor": _tool_doctor,
}


def _call_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    handler = _TOOL_DISPATCH.get(name)
    if handler is None:
        raise KeyError(f"Unknown tool: {name}")
    return handler(args)


def _bounded_text(payload: dict[str, Any]) -> str:
    text = canonical_json(payload)
    if len(text) <= MAX_WIRE_CHARS:
        return text
    summary = {
        "truncated": True,
        "max_wire_chars": MAX_WIRE_CHARS,
        "verdict": payload.get("verdict", "UNKNOWN"),
        "keys": sorted(payload.keys()),
    }
    return canonical_json(summary)[:MAX_WIRE_CHARS]


def handle_request(req: dict[str, Any]) -> dict[str, Any]:
    """Handle a single JSON-RPC 2.0 MCP request."""
    req_id = req.get("id")
    method = req.get("method", "")
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "witness-parity", "version": "0.1.0"},
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOL_SCHEMAS}}
    if method == "tools/call":
        params = req.get("params") or {}
        name = str(params.get("name", ""))
        args = params.get("arguments") or {}
        try:
            out = _call_tool(name, args)
            content = [{"type": "text", "text": _bounded_text(out)}]
            return {"jsonrpc": "2.0", "id": req_id, "result": {"content": content}}
        except Exception as exc:  # noqa: BLE001
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": str(exc)}}
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def run_self_test() -> int:
    """Verify initialize, tools/list (7 tools), and doctor/corpus tool calls."""
    init = handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    listed = handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    tools = listed["result"]["tools"]
    if init["result"]["serverInfo"]["name"] != "witness-parity" or len(tools) != 7:
        return 1
    doc = handle_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "witness_parity_doctor", "arguments": {}},
        }
    )
    corpus = handle_request(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "witness_parity_generate_corpus", "arguments": {"seed": 42, "fuzz_count": 2}},
        }
    )
    doc_txt = doc["result"]["content"][0]["text"]
    corpus_txt = corpus["result"]["content"][0]["text"]
    if len(doc_txt) > MAX_WIRE_CHARS or len(corpus_txt) > MAX_WIRE_CHARS:
        return 1
    if not json.loads(doc_txt).get("ok"):
        return 1
    sys.stdout.write("witness-parity-mcp self-test: PASS (7 tools, <=8000 wire chars)\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="witness-parity-mcp")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_test()
    for line in sys.stdin:
        if len(line.encode("utf-8")) > MAX_PAYLOAD_BYTES:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32000, "message": "payload exceeds 4 MiB limit"}}
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()
            return 1
        stripped = line.strip()
        if not stripped:
            continue
        resp = handle_request(json.loads(stripped))
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
