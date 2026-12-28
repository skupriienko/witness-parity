"""Unit tests for oracle_sense VLSI AST sensitivity, helper unrolling, and MSA score."""

from __future__ import annotations

import ast
from pathlib import Path

from witness_parity.oracle_sense import compute_msa_score, is_boolean_tautology, scan_oracles


def test_boolean_tautology_detection() -> None:
    expr1 = ast.parse("x or not x", mode="eval").body
    expr2 = ast.parse("x and y", mode="eval").body
    assert is_boolean_tautology(expr1) is True
    assert is_boolean_tautology(expr2) is False


def test_scan_oracles_detects_deaf_patterns(tmp_path: Path) -> None:
    tfile = tmp_path / "test_sample.py"
    tfile.write_text(
        "def test_deaf_const():\n"
        "    assert True\n\n"
        "def test_deaf_self():\n"
        "    x = 5\n"
        "    assert x == x\n\n"
        "def test_sensitive():\n"
        "    val = 2 + 2\n"
        "    assert val == 4\n",
        encoding="utf-8",
    )
    report = scan_oracles(tmp_path, use_rust=True)
    assert report.total_tests == 3
    assert report.black_count == 2
    assert report.white_count == 1
    assert report.verdict == "BLACK"


def test_helper_unrolling_depth_4(tmp_path: Path) -> None:
    tfile = tmp_path / "test_helpers.py"
    tfile.write_text(
        "def h3(v):\n"
        "    assert v == 42\n\n"
        "def h2(v):\n"
        "    h3(v)\n\n"
        "def h1(v):\n"
        "    h2(v)\n\n"
        "def test_via_helpers():\n"
        "    h1(42)\n",
        encoding="utf-8",
    )
    report = scan_oracles(tmp_path, use_rust=False)
    assert report.total_tests == 1
    assert report.white_count == 1
    assert report.findings[0].helper_depth == 3


def test_msa_score_bounds() -> None:
    msa_ok = compute_msa_score(10, 0, use_rust=True)
    msa_bad = compute_msa_score(8, 2, use_rust=True)
    assert msa_ok.verdict == "WHITE"
    assert msa_ok.grr_pct == 0.0
    assert msa_bad.verdict == "BLACK"
    assert msa_bad.sensitivity_ratio == 0.8
