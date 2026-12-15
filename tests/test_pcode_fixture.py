from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from triage_web.pcode import REGISTERS

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = REPO / "scripts" / "differential_pcode"
SAMPLE = REPO / "samples" / "keycheck"
FIXTURE = Path(__file__).resolve().parent / "fixtures" / "keycheck_ghidra.json"

sys.path.insert(0, str(SCRIPTS))

from compare import compare_pair  # noqa: E402
from dump_local import dump_binary  # noqa: E402

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module")
def local_dump(tmp_path_factory) -> dict:
    out = tmp_path_factory.mktemp("pcode") / "keycheck.local.json"
    dump_binary(str(SAMPLE), str(out), 1500000)
    return json.loads(out.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def ghidra_dump() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def test_fixture_dump_is_not_truncated(ghidra_dump: dict) -> None:
    assert ghidra_dump.get("truncated", False) is False
    assert ghidra_dump["count"] > 0


def test_fixture_dump_schema_is_current() -> None:
    names = {name for (_off, _size), name in REGISTERS.items()}
    assert "RSP" in names and "RAX" in names


def test_keycheck_matches_ghidra_fixture(local_dump: dict, ghidra_dump: dict) -> None:
    report = compare_pair(local_dump, ghidra_dump)
    joined = report["joined"]
    assert joined >= 100
    assert report["ghidra_only"] == 0
    assert report["local_only"] <= 0.25 * joined
    agreement = report["pct"]
    worst = sorted(
        ((m, s) for m, s in report["mnem_stats"].items() if s[0] and s[1] < s[0]),
        key=lambda kv: kv[1][0] - kv[1][1],
        reverse=True,
    )
    detail = "; ".join(f"{m} {a}/{n}" for m, (n, a) in worst[:10])
    assert agreement >= 99.0, f"agreement={agreement:.3f}% joined={joined} worst: {detail}"
