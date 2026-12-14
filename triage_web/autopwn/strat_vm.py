from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from triage_web.autopwn.runner import run_target


@dataclass
class VmResult:
    ok: bool
    flag: str | None = None
    stdout: str = ""
    reason: str = ""


def solve_vm(path: str, bytecode_path: str, *, timeout: float = 30.0) -> VmResult:
    res = run_target(path, argv=(str(Path(bytecode_path).resolve()),), timeout=timeout)
    if not res.runnable:
        return VmResult(False, reason=res.note or "no runtime available for this VM binary")
    flag = res.best_flag()
    if flag:
        return VmResult(True, flag, res.text)
    reason = "VM ran but produced no flag" + (" (timed out)" if res.timed_out else "")
    return VmResult(False, stdout=res.text, reason=reason)
