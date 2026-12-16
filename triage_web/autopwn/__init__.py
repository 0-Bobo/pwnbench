from __future__ import annotations

import json
import os
import re
import threading
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from pathlib import Path

from triage_web.autopwn.attempt import Attempt
from triage_web.autopwn.classify import StratPlan, classify
from triage_web.autopwn.evidence import (
    collect as collect_evidence_rows,
)
from triage_web.autopwn.evidence import (
    flag_candidates as evidence_flag_candidates,
)
from triage_web.autopwn.evidence import (
    input_candidates as evidence_input_candidates,
)
from triage_web.autopwn.registry import RunCtx, is_remote_capable, run_strategy
from triage_web.loader import BinaryLoader

_ACCEPT_PATTERN = re.compile(r"[A-Za-z0-9_]{2,32}\{[!#-z|~]{1,64}\}")


def _flag_accepted(flag: str, flag_pattern: str | None) -> bool:
    if flag_pattern:
        return re.search(flag_pattern, flag) is not None
    return _ACCEPT_PATTERN.search(flag) is not None


def _evidence_oracle_flag(
    rows: object,
    flag_pattern: str | None,
    exclude: frozenset[str] = frozenset(),
) -> str | None:
    """Evidence-driven finishing, direct branch: the first evidence-recovered value the
    oracle accepts, or None. Pure oracle check: no target execution. Values in
    ``exclude`` (the staged dummy flag) never finish a solve."""
    for candidate in evidence_flag_candidates(rows):
        if candidate in exclude:
            continue
        if _flag_accepted(candidate, flag_pattern):
            return candidate
    return None


def _evidence_input_flag(
    path: str,
    rows: object,
    flag_pattern: str | None,
    *,
    deadline: float,
    exclude: frozenset[str] = frozenset(),
) -> tuple[str, str] | None:
    """Evidence-driven finishing, derived-input branch: run the real target with each
    cmp_value-recovered expected string as stdin and return the first
    ``(flag, input)`` whose output the oracle accepts.

    Rides the existing run_target sandbox plumbing (no new execution paths);
    bounded by ``deadline`` and the per-run timeout; never raises: a target
    that refuses to run simply yields no candidate. Inputs and extracted flags
    in ``exclude`` (the staged dummy flag) are skipped so a solve can never
    "finish" on the synthetic staging artifact.
    """
    from triage_web.autopwn import runner as _runner

    candidates = evidence_input_candidates(rows)
    if not candidates:
        return None
    for candidate in candidates:
        if candidate in exclude or time.monotonic() > deadline:
            continue
        try:
            proc = _runner.run_target(path, stdin=(candidate + "\n").encode(), timeout=10.0)
        except Exception:  # noqa: S112  candidate crashed: skip quietly, brute force is best-effort
            continue
        out = (proc.stdout or b"") + (proc.stderr or b"")
        for flag in _runner.extract_flags(out, flag_pattern):
            if flag not in exclude and _flag_accepted(flag, flag_pattern):
                return flag, candidate
    return None


def _staged_dummy_flags(staged_dir: Path | None) -> frozenset[str]:
    """The synthetic flag values staged next to the solve target (empty when no
    staging happened, e.g. remote-only solves)."""
    if staged_dir is None:
        return frozenset()
    from triage_web.autopwn.runner import _FLAG_FILE_NAMES

    values: set[str] = set()
    for name in _FLAG_FILE_NAMES:
        try:
            value = (staged_dir / name).read_text(encoding="utf-8").strip()
        except OSError:
            continue
        if value:
            values.add(value)
    return frozenset(values)


_MECHANISM_STAGED_NOTE = "mechanism proven against staged flag; real flag not recovered - no remote endpoint"
_MECHANISM_PLAIN_NOTE = "mechanism proven; real flag not recovered - no remote endpoint"
_MECHANISM_NOTE_MARK = "real flag not recovered"


def _flag_hunt_target(path: str | None, remote: tuple[str, int] | None) -> bool:
    """Flag hunting only makes sense when a real flag exists somewhere to hunt:
    the run was given a remote endpoint, a real flag artifact sits next to the
    binary, or the binary itself carries a flag-shaped string. Everything else
    runs in mechanism mode, where staged flag scaffolding may execute but never
    counts as a solve."""
    if remote is not None:
        return True
    if not path:
        return False
    from triage_web.autopwn.runner import _FLAG_FILE_NAMES, find_remote

    base = Path(path)
    if any((base.parent / name).is_file() for name in _FLAG_FILE_NAMES):
        return True
    if find_remote(base) is not None:
        return True
    return _binary_string_flag(path, None) is not None


def _binary_string_flag(
    path: str | None,
    flag_pattern: str | None,
    exclude: frozenset[str] = frozenset(),
) -> tuple[str, str] | None:
    """Opt-in last resort: scan the original binary bytes for a flag-shaped
    string when the run produced no capture (the remote may overwrite or
    mask the flag while the real one still sits in rodata). Rides the single
    static-strings scan pipeline; the hit lands on the dedicated
    ``binary_flag`` field, never on the captured-flag fields. Staged dummy
    values never count."""
    if not path:
        return None
    from triage_web.autopwn.strat_static_strings import solve_static_strings

    try:
        res = solve_static_strings(path, flag_pattern=flag_pattern)
    except Exception:
        return None
    if not res.ok or not res.flag or res.flag in exclude:
        return None
    if not _flag_accepted(res.flag, flag_pattern):
        return None
    return res.flag, res.reason


__all__ = ["Attempt", "SolveResult", "recon", "solve"]


@dataclass
class SolveResult:
    path: str
    success: bool
    flag: str | None
    strategy: str | None
    seconds: float
    plans: list[dict] = field(default_factory=list)
    attempts: list[dict] = field(default_factory=list)
    proof: str = ""
    stdout: str = ""
    notes: str = ""
    recon: dict = field(default_factory=dict)
    binary_flag: str | None = None
    binary_flag_reason: str = ""

    def summary(self) -> str:
        if self.success and self.flag:
            conf = next((a.get("confidence") for a in reversed(self.attempts) if a.get("flag")), "") or "solved"
            return f"[+] {self.path}: {self.flag}  (via {self.strategy}, {conf}, {self.seconds:.1f}s)"
        if self.success:
            conf = next((a.get("confidence") for a in reversed(self.attempts) if a.get("ok")), "") or "unconfirmed"
            return (
                f"[+] {self.path}: mechanism proven, no flag collected  "
                f"(via {self.strategy}, {conf}, {self.seconds:.1f}s)"
            )
        out = (
            f"[-] {self.path}: no flag in {self.seconds:.1f}s, "
            f"{len(self.attempts)} strategies tried (recon + scaffold still in the report) - {self.notes}"
        )
        if self.binary_flag:
            out += f" - flag found in the binary: {self.binary_flag} (not produced by the run)"
        return out


def _record(result: SolveResult, context: str | None = None) -> None:
    dest = os.environ.get("TRIAGE_RESULTS") or str(Path.home() / ".triage" / "results.jsonl")
    row = {
        "ts": round(time.time(), 1),
        "path": result.path,
        "context": context,
        "success": result.success,
        "flag": result.flag,
        "binary_flag": result.binary_flag,
        "strategy": result.strategy,
        "seconds": result.seconds,
        "plan": [p.get("name") for p in result.plans],
        "attempts": [
            {"s": a["strategy"], "ok": a["ok"], "t": a["seconds"], "conf": a["confidence"]} for a in result.attempts
        ],
        "arch": result.recon.get("arch"),
        "format": result.recon.get("format"),
        "capa_n": len(result.recon.get("capa", ())),
    }
    try:
        p = Path(dest)
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(row) + "\n")
    except OSError:
        pass


def recon(
    path: str,
    *,
    use_capa: bool = False,
    on_event: Callable[[dict], None] | None = None,
    companions: dict[str, str] | None = None,
    collect_evidence: bool = False,
    flag_pattern: str | None = None,
) -> dict:
    ldr = BinaryLoader(path)
    try:
        info = ldr.get_info()
        prot = ldr.protections()
        imports = sorted({i["name"].split("@")[0] for i in ldr.get_imports()})
        funcs = [n for n, _ in ldr.get_functions()]
    finally:
        ldr.close()
    caps: frozenset[str] = frozenset()
    if use_capa:
        from triage_web.autopwn.capa_scan import capabilities

        on_start = (lambda: on_event({"kind": "capa_running"})) if on_event else None
        caps = capabilities(path, on_start=on_start)
    evidence_rows: tuple[dict, ...] = ()
    if collect_evidence:
        # Dynamic evidence pass: unicorn-driven cmp/decrypted-buffer
        # capture between static recon and scoring (no-op without unicorn).
        evidence_rows = collect_evidence_rows(path, flag_pattern=flag_pattern)
    plans = classify(path, caps, companions=companions or {}, evidence=evidence_rows)
    out = {
        "path": path,
        "format": info["format"],
        "arch": info["arch"],
        "bits": info["bits"],
        "protections": {k: str(v) for k, v in prot.items()},
        "imports": imports,
        "functions": funcs[:60],
        "plans": [asdict(p) for p in plans],
    }
    if use_capa:
        out["capa"] = sorted(caps)
    if collect_evidence:
        out["evidence"] = list(evidence_rows)
    if companions:
        out["companions"] = sorted(companions.keys())
    return out


# ---------------------------------------------------------------------------
# Per-strategy budget-slice enforcement (SMD baseline: ret2libc ran ~690s
# against an 87s slice on stdin-menu targets because the loop only checked the
# budget BETWEEN strategies). Strategies execute in-process (registry dispatch
# is a plain call), so a hung attempt cannot be killed from outside; see
# _run_watched_strategy for the cooperative + watchdog mechanism.
# ---------------------------------------------------------------------------

# Watchdog grace on top of a strategy's slice: 10% of the slice, capped at 5s,
# floored at 1s (a nearly-exhausted budget still leaves a runnable window
# instead of abandoning the attempt instantly).
_WATCHDOG_GRACE_CAP_S = 5.0
_WATCHDOG_GRACE_FLOOR_S = 1.0

# The ret2libc family shares strat_ret2libc's solver plumbing; when
# one row fails with a solver-level verdict (its own emitter markers, matched on
# the attempt detail string), the same verdict is certain for the siblings -
# they differ only in delivery plumbing. one_gadget is scored as the family's
# scarce-frame fallback but runs gadget-free, so it is not skipped here.
_RET2LIBC_FAMILY = ("ret2libc", "pie_ret2libc", "menu_ret2libc")
_FAMILY_SKIP_MARKERS = (
    "GADGET_ERROR:",
    "no register-setting gadget",
    "libc identification ambiguous",
)


def _strategy_watchdog_grace(slice_s: float) -> float:
    return max(_WATCHDOG_GRACE_FLOOR_S, min(_WATCHDOG_GRACE_CAP_S, 0.10 * max(slice_s, 0.0)))


class _WatchCancel:
    """Duck-typed cancellation token: set when the solve-level cancel OR the
    per-attempt watchdog fires. The consumers (runner._popen polls it every
    <=1s slice, strat_angr checks it between explore steps) only call
    ``is_set()``, so a full threading.Event subclass is unnecessary."""

    def __init__(self, *sources: threading.Event | None) -> None:
        self._sources = sources

    def is_set(self) -> bool:
        return any(source is not None and source.is_set() for source in self._sources)


def _run_watched_strategy(
    name: str,
    path: str,
    flag_pattern: str | None,
    slice_s: float,
    *,
    companions: dict[str, str] | None,
    cancel: threading.Event | None,
    remote: tuple[str, int] | None,
    server_cmd: str | None,
    args: tuple[str, ...],
    stdin: str,
    box: dict,
) -> None:
    """Run one strategy attempt to completion inside a worker thread, storing
    the Attempt (or exception) in ``box``. Runs as a module-level function so
    tests can still patch ``_run_strategy``; the call resolves the module
    global at call time."""
    try:
        box["attempt"] = _run_strategy(
            name,
            path,
            flag_pattern,
            slice_s,
            companions=companions,
            cancel=cancel,
            remote=remote,
            server_cmd=server_cmd,
            args=args,
            stdin=stdin,
        )
    except Exception as exc:  # recorded as a crashed attempt
        box["error"] = exc


def solve(
    path: str | None,
    *,
    only: list[str] | None = None,
    budget_s: float = 1200.0,
    flag_pattern: str | None = None,
    use_capa: bool = False,
    on_event: Callable[[dict], None] | None = None,
    context: str | None = None,
    companions: dict[str, str] | None = None,
    cancel: threading.Event | None = None,
    remote: tuple[str, int] | None = None,
    server_cmd: str | None = None,
    args: list[str] | None = None,
    stdin: str = "",
    find_binary_flag: bool = False,
) -> SolveResult:
    emit = on_event or (lambda _e: None)
    ctx = context or os.environ.get("TRIAGE_CTX")
    t0 = time.monotonic()
    orig_path = path
    staged_dir: Path | None = None
    if path and remote is None:
        from triage_web.autopwn.runner import stage_dummy_flag

        try:
            staged_dir = stage_dummy_flag(path)
        except Exception:
            staged_dir = None
        if staged_dir is not None:
            emit({"kind": "flag_staged", "workdir": str(staged_dir)})
            path = str(staged_dir / Path(path).name)
    if path:
        try:
            rec = recon(
                path,
                use_capa=use_capa,
                on_event=on_event,
                companions=companions,
                collect_evidence=True,
                flag_pattern=flag_pattern,
            )
        except Exception as exc:
            rec = {"error": f"{type(exc).__name__}: {exc}"}
    else:
        rec = {"error": "no binary loaded; remote-only solve"}
    emit({"kind": "recon", "recon": rec})
    for row in rec.get("evidence", ()):
        emit(row)  # evidence rows flow through the SSE queue as new kind values
    plans: list[StratPlan] = [] if "error" in rec else [StratPlan(**p) for p in rec.get("plans", [])]
    if only:
        plans = [p for p in plans if p.name in only] or [StratPlan(n, 0, "forced") for n in only]
    if remote is not None:
        plans = [p for p in plans if is_remote_capable(p.name)]
        if not path and (only is None or "remote_quiz" in only):
            plans = [StratPlan("remote_quiz", 95, "interactive remote service; play the quiz protocol")]
    emit({"kind": "plan", "plan": [asdict(p) for p in plans]})

    def _finish(
        *, success, flag, strategy, attempts, proof="", stdout="", binary_flag=None, binary_flag_reason=""
    ) -> SolveResult:
        try:
            from triage_web.autopwn import runner as _runner_mod

            _runner_mod.CANCEL_EVENT = None
        except Exception:  # pragma: no cover - defensive cleanup; solve returns its result
            pass
        if staged_dir is not None:
            from triage_web import tmpstore
            from triage_web.autopwn.runner import disarm_synthetic_env

            disarm_synthetic_env()
            tmpstore.discard(staged_dir)
        res = SolveResult(
            path=orig_path,
            success=success,
            flag=flag,
            strategy=strategy,
            seconds=round(time.monotonic() - t0, 2),
            plans=[asdict(p) for p in plans],
            attempts=[asdict(a) for a in attempts],
            proof=proof,
            stdout=stdout,
            recon=rec,
            binary_flag=binary_flag,
            binary_flag_reason=binary_flag_reason,
            notes=(
                ""
                if success
                else "; ".join(f"{a.strategy}: {a.detail[:120]}" for a in attempts if a.detail) or "no strategy applied"
            ),
        )
        _record(res, ctx)
        return res

    attempts: list[Attempt] = []

    # Evidence-driven finishing (direct branch): the recon-time evidence
    # pass may already have recovered the flag itself (decrypted_buffer /
    # flag_candidate rows, or a cmp_value side whose expected string IS the
    # flag). Verify it against the oracle here: zero strategy runs, zero human
    # input: instead of stopping at "parameters recovered". The staged dummy
    # flag never counts as a solve.
    dummy_flags = _staged_dummy_flags(staged_dir)
    flag_hunt = _flag_hunt_target(orig_path, remote)
    direct_flag = _evidence_oracle_flag(rec.get("evidence", ()), flag_pattern, exclude=dummy_flags)
    if direct_flag is not None and not flag_hunt:
        # Mechanism mode: flag-shaped evidence next to a staged scaffold is the
        # scaffold's own output, not a recovery.
        direct_flag = None
    if direct_flag is not None:
        att = Attempt(
            "evidence-oracle",
            True,
            0.0,
            f"dynamic evidence row carried the oracle-accepted flag {direct_flag!r}",
        )
        att.flag = direct_flag
        att.confidence = "solved"
        attempts.append(att)
        res = _finish(
            success=True,
            flag=direct_flag,
            strategy=att.strategy,
            attempts=attempts,
            proof=att.detail,
        )
        emit({"kind": "done", "result": asdict(res)})
        return res

    from triage_web.autopwn import runner as _runner

    _runner.CANCEL_EVENT = cancel
    family_failed: str | None = None  # first ret2libc-family row that failed on a solver verdict
    for i, plan in enumerate(plans):
        if cancel is not None and cancel.is_set():
            emit({"kind": "cancelled"})
            break
        if time.monotonic() - t0 > budget_s:
            att = Attempt(plan.name, False, 0.0, "skipped - time budget exhausted")
            attempts.append(att)
            emit({"kind": "strategy_done", "name": plan.name, "ok": False, "detail": att.detail, "seconds": 0.0})
            continue
        if plan.name in _RET2LIBC_FAMILY and family_failed is not None:
            att = Attempt(
                plan.name,
                False,
                0.0,
                f"skipped - ret2libc family sibling {family_failed} already failed on this binary",
            )
            attempts.append(att)
            emit({"kind": "strategy_done", "name": plan.name, "ok": False, "detail": att.detail, "seconds": 0.0})
            continue
        emit(
            {
                "kind": "strategy_start",
                "name": plan.name,
                "index": i,
                "total": len(plans),
                "why": plan.why,
                "budget_remaining": round(budget_s - (time.monotonic() - t0), 1),
            }
        )
        started = time.monotonic()
        remaining = budget_s - (started - t0)
        # Each attempt owns a fair share of what's left (baseline SMD: angr as
        # plan idx 0 otherwise consumes the whole budget and later rows only
        # ever see "skipped - time budget exhausted"). Unused time flows
        # forward: a row returning early grows the later shares; the last row
        # always gets everything remaining. The cooperative half of slice
        # enforcement: the attempt derives its inner timeouts (angr wall-clock
        # cap, run_target timeouts) from this slice, and the per-attempt
        # cancel event arms runner._popen's cancellation (<=1s poll) once the
        # watchdog fires.
        slice_s = remaining / max(len(plans) - i, 1)
        strat_cancel = threading.Event()
        watch_cancel = _WatchCancel(cancel, strat_cancel)
        prev_cancel_event = _runner.CANCEL_EVENT
        _runner.CANCEL_EVENT = watch_cancel
        box: dict = {}
        worker = threading.Thread(
            target=_run_watched_strategy,
            args=(plan.name, path or "", flag_pattern, slice_s),
            kwargs={
                "companions": companions,
                "cancel": watch_cancel,
                "remote": remote,
                "server_cmd": server_cmd,
                "args": tuple(args or ()),
                "stdin": stdin,
                "box": box,
            },
            name=f"autopwn-{plan.name}",
            daemon=True,
        )
        worker.start()
        grace_s = _strategy_watchdog_grace(slice_s)
        worker.join(max(slice_s, 0.0) + grace_s)
        timed_out = worker.is_alive()
        if timed_out:
            # Watchdog half: the loop ALWAYS proceeds after slice + grace. The
            # in-process thread cannot be killed - signal the cooperative
            # cancel (so run_target process trees and angr steps wind down)
            # and abandon the thread in the background.
            strat_cancel.set()
            emit(
                {
                    "kind": "strategy_overrun",
                    "name": plan.name,
                    "slice_s": round(slice_s, 1),
                    "grace_s": round(grace_s, 1),
                }
            )
            att = Attempt(
                plan.name,
                False,
                round(time.monotonic() - started, 2),
                "strategy did not yield its budget slice; killed by watchdog after "
                f"{max(slice_s, 0.0):.1f}s +{grace_s:.1f}s grace (in-process attempt "
                "cannot be killed: cancel signalled, thread abandoned in background)",
            )
        else:
            error = box.get("error")
            if error is not None:
                att = Attempt(plan.name, False, round(time.monotonic() - started, 2), f"crashed: {error}")
            else:
                att = box.get("attempt") or Attempt(
                    plan.name,
                    False,
                    round(time.monotonic() - started, 2),
                    "crashed: attempt thread ended without a record",
                )
        _runner.CANCEL_EVENT = prev_cancel_event
        if att.ok and att.flag and not _flag_accepted(att.flag, flag_pattern):
            att.ok = False
            att.detail = f"{att.detail}; rejected non-flag-shaped candidate {att.flag!r}"
            att.flag = None
        if att.ok and att.flag and att.flag in dummy_flags:
            # The value came from our own staging: in flag-hunt mode that is
            # not a recovery, and in mechanism mode it only proves the
            # exploit reached the win path.
            att.flag = None
            if flag_hunt:
                att.ok = False
                att.detail = f"{att.detail}; rejected synthetic staged value (not a real flag source)"
            else:
                att.confidence = "unconfirmed"
                att.detail = f"{att.detail}; {_MECHANISM_STAGED_NOTE}"
        elif att.ok and att.flag and not flag_hunt:
            # The mechanism itself completed; only the flag claim is dropped,
            # so the run still finishes as a mechanism success. The value is
            # never echoed anywhere: mechanism mode has no real flag source,
            # and the reports must stay free of unsourced flag strings.
            att.flag = None
            att.confidence = "unconfirmed"
            att.detail = f"{att.detail}; rejected flag-shaped output (mechanism mode: no real flag source)"
        att.seconds = round(time.monotonic() - started, 2)
        if att.ok and att.flag and not att.confidence:
            att.confidence = "solved"
        if att.ok and not att.flag and not flag_hunt and _MECHANISM_NOTE_MARK not in att.detail:
            att.detail = f"{att.detail}; {_MECHANISM_PLAIN_NOTE}"
            att.confidence = att.confidence or "unconfirmed"
        if not att.ok and plan.name in _RET2LIBC_FAMILY and family_failed is None:
            marker = next((m for m in _FAMILY_SKIP_MARKERS if m in att.detail), None)
            if marker is not None:
                family_failed = plan.name
        attempts.append(att)
        emit(
            {
                "kind": "strategy_done",
                "name": plan.name,
                "ok": bool(att.ok and (att.flag or not flag_hunt)),
                "flag": att.flag,
                "detail": att.detail,
                "seconds": att.seconds,
                "confidence": att.confidence,
                "timed_out": timed_out,
            }
        )
        if att.ok and not flag_hunt:
            # Mechanism completion: the exploit works end to end, but no real
            # flag source existed, so the run reports success without a flag.
            res = _finish(
                success=True,
                flag=None,
                strategy=plan.name,
                attempts=attempts,
                proof=att.script or att.detail,
                stdout=att.detail,
            )
            emit({"kind": "done", "result": asdict(res)})
            return res
        if att.ok and att.flag:
            res = _finish(
                success=True,
                flag=att.flag,
                strategy=plan.name,
                attempts=attempts,
                proof=att.script or att.detail,
                stdout=att.detail,
            )
            emit({"kind": "done", "result": asdict(res)})
            return res

    # Evidence-driven finishing (derived-input branch): every strategy
    # failed, but the evidence pass may have recovered the exact expected input
    # (cmp_value rows). Replay it against the real target via the sandbox and
    # let the oracle decide: the loop finishes instead of stopping at
    # "parameters recovered". No candidates or no acceptance → contract holds:
    # the failed solve still returns full recon. Mechanism mode skips it: a
    # replay that only satisfies the oracle has no flag to report either.
    if flag_hunt and path and "error" not in rec:
        started = time.monotonic()
        late = _evidence_input_flag(
            path, rec.get("evidence", ()), flag_pattern, deadline=t0 + budget_s, exclude=dummy_flags
        )
        if late is not None:
            late_flag, late_input = late
            att = Attempt(
                "evidence-input",
                True,
                round(time.monotonic() - started, 2),
                f"cmp_value-derived input {late_input!r} replayed against the real target; "
                f"oracle accepted {late_flag!r}",
            )
            att.flag = late_flag
            att.confidence = "solved"
            attempts.append(att)
            emit(
                {
                    "kind": "strategy_done",
                    "name": att.strategy,
                    "ok": True,
                    "flag": late_flag,
                    "detail": att.detail,
                    "seconds": att.seconds,
                    "confidence": att.confidence,
                }
            )
            res = _finish(
                success=True,
                flag=late_flag,
                strategy=att.strategy,
                attempts=attempts,
                proof=att.detail,
                stdout=att.detail,
            )
            emit({"kind": "done", "result": asdict(res)})
            return res

    # Opt-in binary scan: the run produced no flag, but the real flag may
    # sit in the binary (the remote often overwrites it). Reported
    # separately: success stays False, the captured-flag fields stay empty.
    if find_binary_flag:
        hit = _binary_string_flag(orig_path, flag_pattern, exclude=dummy_flags)
        if hit is not None:
            bin_flag, bin_reason = hit
            emit(
                {
                    "kind": "binary_flag",
                    "flag": bin_flag,
                    "reason": bin_reason,
                    "seconds": round(time.monotonic() - t0, 2),
                }
            )
            res = _finish(
                success=False,
                flag=None,
                strategy=None,
                attempts=attempts,
                binary_flag=bin_flag,
                binary_flag_reason=bin_reason,
            )
            emit({"kind": "done", "result": asdict(res)})
            return res
    res = _finish(success=False, flag=None, strategy=None, attempts=attempts)
    emit({"kind": "done", "result": asdict(res)})
    return res


def _run_strategy(
    name: str,
    path: str,
    flag_pattern: str | None,
    remaining: float,
    *,
    companions: dict[str, str] | None = None,
    cancel: threading.Event | None = None,
    remote: tuple[str, int] | None = None,
    server_cmd: str | None = None,
    args: tuple[str, ...] = (),
    stdin: str = "",
) -> Attempt:
    return run_strategy(
        name,
        RunCtx(
            path=path,
            flag_pattern=flag_pattern,
            remaining=remaining,
            companions=companions or {},
            cancel=cancel,
            remote=remote,
            server_cmd=server_cmd,
            args=tuple(args),
            stdin=stdin,
        ),
    )
