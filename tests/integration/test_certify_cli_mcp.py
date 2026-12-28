"""Integration tests for CLI --json, --no-rust parity, and MCP --self-test."""

from __future__ import annotations

import json
from pathlib import Path

from witness_parity.cli import main as cli_main
from witness_parity.mcp_server import MAX_WIRE_CHARS, handle_request, run_self_test


def _echo_fn(val: object) -> object:
    return val


def test_cli_corpus_and_doctor_json(capsys: object) -> None:
    assert cli_main(["doctor", "--json"]) == 0
    assert cli_main(["corpus", "--seed", "42", "--json"]) == 0


def test_cli_certify_rust_vs_no_rust_parity(tmp_path: Path, capsys: object) -> None:
    tdir = tmp_path / "tests"
    sdir = tmp_path / "src"
    tdir.mkdir()
    sdir.mkdir()
    (tdir / "test_ok.py").write_text("def test_real():\n    assert 1 + 1 == 2\n", encoding="utf-8")
    target = f"{__name__}:_echo_fn"
    rc_rust = cli_main(
        ["certify", "--py", target, "--rust", target, "--tests", str(tdir), "--sut", str(sdir), "--json"]
    )
    out_rust = capsys.readouterr().out.strip()  # type: ignore[attr-defined]
    rc_py = cli_main(
        ["certify", "--py", target, "--rust", target, "--tests", str(tdir), "--sut", str(sdir), "--no-rust", "--json"]
    )
    out_py = capsys.readouterr().out.strip()  # type: ignore[attr-defined]
    assert rc_rust == 0
    assert rc_py == 0
    assert json.loads(out_rust) == json.loads(out_py)


def test_mcp_self_test_and_wire_ceiling() -> None:
    assert run_self_test() == 0
    listed = handle_request({"jsonrpc": "2.0", "id": 10, "method": "tools/list"})
    assert len(listed["result"]["tools"]) == 7
    resp = handle_request(
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {"name": "witness_parity_generate_corpus", "arguments": {"seed": 42, "fuzz_count": 20}},
        }
    )
    text = resp["result"]["content"][0]["text"]
    assert len(text) <= MAX_WIRE_CHARS
