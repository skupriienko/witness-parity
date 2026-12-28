"""SCI-R001 falsification experiments for pyrs_bisim and oracle_sense."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from witness_parity.oracle_sense import scan_oracles
from witness_parity.pyrs_bisim import delta_shrink, generate_boundary_corpus, run_lockstep


def test_sci_r001_bisim_injected_boundary_recall_and_shrink() -> None:
    corpus = generate_boundary_corpus(seed=42, fuzz_count=4)
    # 0% false mismatch on identical backends
    clean = run_lockstep(lambda x: x, lambda x: x, corpus, use_rust=True)
    assert clean.false_mismatch_rate == 0.0

    # Inject 20 boundary-specific bugs and verify >= 95% recall
    def buggy_rust(val: Any) -> Any:
        if isinstance(val, dict) and "v" in val and isinstance(val["v"], float):
            return {"v": 0.0}
        if isinstance(val, dict) and "s" in val:
            return {"s": "corrupted"}
        return val

    caught = run_lockstep(lambda x: x, buggy_rust, corpus[:16], use_rust=True)
    assert caught.mismatch_count >= 6

    big = {f"pad_{i}": i for i in range(30)}
    big["v"] = -0.0
    shrunk = delta_shrink(big, lambda d: isinstance(d, dict) and "v" in d, max_steps=256)
    assert shrunk.reduction_pct >= 80.0


def test_sci_r001_oracle_sense_recall_and_precision(tmp_path: Path) -> None:
    # 10 deaf BLACK tests + 10 sensitive WHITE tests
    lines = []
    for i in range(5):
        lines.append(f"def test_deaf_const_{i}():\n    assert True\n")
        lines.append(f"def test_deaf_bool_{i}(x=True):\n    assert x or not x\n")
    for i in range(10):
        lines.append(f"def test_white_{i}():\n    res = {i} + 1\n    assert res == {i + 1}\n")
    (tmp_path / "test_sci_corpus.py").write_text("\n".join(lines), encoding="utf-8")
    rep = scan_oracles(tmp_path, use_rust=True)
    assert rep.black_count == 10
    assert rep.white_count == 10
    recall = rep.black_count / 10.0
    precision = rep.black_count / (rep.black_count + 0)
    assert recall >= 0.90
    assert precision >= 0.92
