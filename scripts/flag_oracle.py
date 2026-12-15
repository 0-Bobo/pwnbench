#!/usr/bin/env python

from __future__ import annotations

import re


def flag_matches(candidate: str, flags_text: str) -> bool:
    cand = candidate.strip()
    for line in flags_text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("^") and line.endswith("$"):
            if re.fullmatch(line, cand):
                return True
        elif cand == line:
            return True
    return False
