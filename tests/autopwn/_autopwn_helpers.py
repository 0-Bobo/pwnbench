"""Shared builders and capability gates for the autopwn test package."""

from __future__ import annotations

import platform

from triage_web import autopwn as autopwn_mod

_CAN_RUN_ELF = platform.system() == "Linux"
_CAN_BUILD_ELF_FIXTURES = platform.system() == "Linux"


def _view(**over):
    from triage_web.autopwn.registry import StaticView

    base = {
        "path": "x",
        "fmt": "ELF",
        "arch": "x86_64",
        "bits": 64,
        "imports": frozenset(),
        "func_names": frozenset(),
        "strings_lc": "",
        "wins": (),
        "smc_reason": None,
    }
    return StaticView(**{**base, **over})


def _secret_cmp_path():
    from pathlib import Path

    return Path(__file__).resolve().parent.parent.parent / "samples" / "secret_cmp"


_UAF_HOSTILE_PATH = "evil'\"; rm -rf ~; $(touch pwned).bin"


class _FakeCompleted:
    def __init__(self, rc=0, out=b"flag{sub}", err=b""):
        self.returncode, self.stdout, self.stderr = rc, out, err


def _no_evidence(monkeypatch) -> None:
    """Neutralise the recon-time evidence pass so a test that exercises the
    strategy-loop mechanics can't be short-circuited by an oracle-accepted
    evidence flag."""
    monkeypatch.setattr(autopwn_mod, "collect_evidence_rows", lambda *a, **k: ())
