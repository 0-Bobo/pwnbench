from __future__ import annotations

import json
from pathlib import Path

import pytest

from triage_web.autopwn import recon

GOLDEN = Path(__file__).parent / "golden" / "recon"
SAMPLES = Path(__file__).resolve().parent.parent / "samples"

CASES = {
    "keygate": "constant-compare -> keygen leads",
    "ret2win": "BOF sink + win() -> ret2win leads",
    "keycheck": "flag string in binary -> static_strings leads, then string check strategies",
    "vuln_pie": "PIE + Full RELRO -> no keygen, ret2win demoted",
    "vuln_rwx": "RWX PT_LOAD -> smc leads",
}


def shape(rc: dict) -> dict:
    return {
        "format": rc["format"],
        "arch": rc["arch"],
        "bits": rc["bits"],
        "protections": rc["protections"],
        "plan": [p["name"] for p in rc["plans"]],
    }


@pytest.mark.parametrize("name", CASES, ids=list(CASES))
def test_recon_matches_golden(name: str) -> None:
    binary = SAMPLES / name
    if not binary.exists():
        pytest.skip(f"sample {name} not present")
    got = shape(recon(str(binary)))
    expected = json.loads((GOLDEN / f"{name}.json").read_text(encoding="utf-8"))
    assert got == expected, f"recon shape drifted for {name} ({CASES[name]})"
