"""Guards that crypto tests keep their pyproject-declared markers/config."""

from __future__ import annotations

import re
from pathlib import Path


def test_pyproject_omit_list_does_not_cover_the_crypto_package() -> None:
    # The coverage contract: triage_web/crypto/ is measured, not
    # omitted: the omit entries are explicit paths and none names crypto;
    # the 100% fail_under gate itself stays intact.
    src = (Path(__file__).resolve().parent.parent.parent / "pyproject.toml").read_text(encoding="utf-8")
    omit_block = re.search(r"\[tool\.coverage\.run\].*?omit = \[(.*?)\]", src, re.S)
    assert omit_block, "the coverage omit block was not found in pyproject.toml"
    for raw_line in omit_block.group(1).splitlines():
        entry = raw_line.split("#", 1)[0].strip().strip('",')
        if entry:
            assert "crypto" not in entry.lower(), f"crypto got omit-listed: {entry}"
    assert "fail_under = 100" in src
