#!/usr/bin/env python

from __future__ import annotations

import argparse
import dataclasses
import json
import multiprocessing
import os
import queue
import re
import sys
import tarfile
import zipfile
from pathlib import Path

from fetch_openecsc_corpus import _CHALLENGE_DIR_RE, safe_corpus_path
from flag_oracle import flag_matches

from triage_web import archives
from triage_web.autopwn import solve
from triage_web.autopwn.runner import (
    _resolve_bundled_pair,
    build_bundled_server_cmd,
    build_server_cmd,
    bundled_libc_identity,
    measure_serve_bases,
    pick_port,
    prepare_local_sim_workdir,
    provide_service_binary,
    serve_service,
    stage_serve_tree,
    synthesize_flag,
    target_kind,
)

CORPUS_DIR = Path(__file__).resolve().parents[1] / "benchmarks" / "openecsc2024"
MANIFEST_NAME = ".corpus-manifest.json"
DEFAULT_BUDGET = 60.0
WATCHDOG_BUFFER_S = 10.0

_COMPANION_LABEL_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")


@dataclasses.dataclass
class ChallengeResult:
    challenge: str
    outcome: str
    seconds: float
    strategy: str | None = None
    angr_confidence: str | None = None
    note: str = ""
    attempts: list[dict] = dataclasses.field(default_factory=list)
    # D-05/D-01 harness-side serve facts (appended defaulted fields, 18-01 additive pattern):
    # stamped on every post-probe outcome; pre-probe early returns keep the defaults.
    bundled_used: bool | None = None
    bundled_libc: str | None = None
    flag_shape_only: bool | None = None
    serve: dict | None = None
    # Phase 45 (appended defaulted fields, additive pattern): provenance note when the
    # primary target was unwrapped from an attachment archive; None otherwise.
    target_provenance: str | None = None


def combined_flag_pattern(flags_text: str) -> str | None:
    bodies = []
    for line in flags_text.splitlines():
        line = line.strip()
        if line.startswith("^") and line.endswith("$"):
            bodies.append(line[1:-1])
    if not bodies:
        return None
    return "(?:" + "|".join(bodies) + ")"


_DECLARED_ARCHIVE_KINDS = ("zip", "tar", "7z")
# Thin Mach-O magic numbers only (32/64-bit, both byte orders). The fat (universal)
# magic is skipped on purpose: cafebabe collides with Java class files.
_MACHO_THIN_MAGICS = (
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
)


def _member_head(container_kind: str, archive_path: str, member_name: str) -> bytes:
    """Bounded member head read (archives._DETECTOR_HEAD_BYTES, the same cap the
    archives.py zip/tar listings use) for the Mach-O plausibility check on
    unknown-kind members. 7z has no streaming per-member read (py7zr 1.x), so its
    unknown-kind members cannot be head-checked here; they only qualify via the
    elf/pe kinds the archives.py listing already assigned."""
    try:
        if container_kind == "zip":
            with zipfile.ZipFile(archive_path) as zf, zf.open(member_name) as fh:
                return fh.read(archives._DETECTOR_HEAD_BYTES)
        if container_kind == "tar":
            with tarfile.open(archive_path, mode="r:*") as tf:
                fh = tf.extractfile(member_name)
                return b"" if fh is None else fh.read(archives._DETECTOR_HEAD_BYTES)
    except (OSError, KeyError, zipfile.BadZipFile, tarfile.TarError):
        return b""
    return b""


def _executable_members(container_kind: str, archive_path: str, members: list) -> list:
    """Plausible executable members of one archive, deterministic order:
    largest first, then member-path name order."""
    candidates = []
    for m in members:
        if m.is_dir or m.refused:
            continue
        if m.kind in ("elf", "pe"):
            candidates.append(m)
        elif m.kind == "unknown" and _member_head(container_kind, archive_path, m.path).startswith(_MACHO_THIN_MAGICS):
            candidates.append(m)
    return sorted(candidates, key=lambda m: (-m.size, m.path))


def _unwrap_target_from_archive(container_kind: str, archive_path: str) -> tuple[str | None, str | None]:
    """Phase 45 nested-attachment resolution: look ONE level inside a declared
    archive attachment for the challenge binary. Returns (staged path, provenance)
    or (None, None) for the honest no-binary degradation: unreadable container,
    zero executable members, or an extraction cap/path-safety refusal."""
    try:
        members = list(archives.inspect_archive(archive_path).members)
    except (archives.UnsafeArchiveError, OSError):
        return None, None
    candidates = _executable_members(container_kind, archive_path, members)
    if not candidates:
        return None, None
    chosen = candidates[0]
    try:
        staged = archives.extract_to_staged(archive_path, chosen.path)
    except (archives.UnsafeArchiveError, OSError):
        return None, None
    note = ""
    if len(candidates) > 1:
        note = f" (largest, then name order, of {len(candidates)} executable members)"
    provenance = f"target extracted from {Path(archive_path).name} -> member {chosen.path}{note}"
    return staged, provenance


def resolve_target(
    corpus_dir: Path, challenge: str, challenge_json: dict
) -> tuple[str | None, dict[str, str], str | None]:
    """Resolve the challenge's target binary.

    Returns (primary, companions, provenance). provenance records the Phase 45
    archive unwrap when the primary came from inside a declared attachment
    archive (one level only); it is None for a top-level binary and for the
    honest no-binary degradation."""
    primary: str | None = None
    companions: dict[str, str] = {}
    declared_archives: list[tuple[str, str]] = []
    for entry in challenge_json.get("files") or []:
        rel = entry.get("path", "").removeprefix("./")
        try:
            resolved = safe_corpus_path(corpus_dir, challenge, rel)
        except ValueError:
            return None, {}, None
        if target_kind(resolved) in ("elf", "pe"):
            if primary is not None:
                return None, {}, None
            primary = str(resolved)
        else:
            try:
                archive_kind = archives.detect_kind_path(resolved)
            except OSError:
                archive_kind = "unknown"
            if archive_kind in _DECLARED_ARCHIVE_KINDS:
                declared_archives.append((str(resolved), archive_kind))
            label = Path(rel).stem.lower()
            if not _COMPANION_LABEL_RE.fullmatch(label):
                return None, {}, None
            if label in companions:
                return None, {}, None
            companions[label] = str(resolved)
    if primary is None:
        # No top-level ELF/PE: follow declared archive attachments one level deep
        # (declaration order; first archive with a plausible executable wins).
        for archive_path, container_kind in declared_archives:
            unwrapped, provenance = _unwrap_target_from_archive(container_kind, archive_path)
            if unwrapped is not None:
                return unwrapped, companions, provenance
        return None, {}, None
    return primary, companions, None


def _angr_confidence(attempts: list[dict]) -> str | None:
    angr_attempt = next((a for a in attempts if a.get("strategy") == "angr" and a.get("flag")), None)
    return angr_attempt.get("confidence") if angr_attempt else None


def _attempt_rows(solve_result) -> list[dict]:
    return [
        {
            "strategy": a["strategy"],
            "ok": a["ok"],
            "confidence": a.get("confidence") or "",
            "seconds": a["seconds"],
            "reason": (a.get("detail") or "")[:160],
        }
        for a in solve_result.attempts
    ]


def classify(challenge: str, manifest_entry: dict, solve_result, flags_text: str) -> ChallengeResult:
    if manifest_entry["solvability"] == "manual-only":
        return ChallengeResult(challenge, "out-of-scope", 0.0, note=manifest_entry.get("solvability_note", ""))
    if manifest_entry["kind"] == "service" and solve_result is None:
        return ChallengeResult(challenge, "out-of-scope", 0.0, note=manifest_entry.get("solvability_note", ""))
    if solve_result is None:
        return ChallengeResult(challenge, "timeout", 0.0)
    confidence = _angr_confidence(solve_result.attempts)
    if solve_result.success and flag_matches(solve_result.flag, flags_text):
        return ChallengeResult(
            challenge,
            "solved",
            solve_result.seconds,
            solve_result.strategy,
            confidence,
            note=solve_result.flag,
            attempts=_attempt_rows(solve_result),
        )
    if solve_result.success:
        return ChallengeResult(
            challenge,
            "false-positive",
            solve_result.seconds,
            solve_result.strategy,
            confidence,
            attempts=_attempt_rows(solve_result),
        )
    return ChallengeResult(challenge, "no-flag", solve_result.seconds, attempts=_attempt_rows(solve_result))


def criterion3_status(result: ChallengeResult) -> tuple[str, str]:
    if result.outcome == "solved":
        return "solved", f"flag recovered: {result.note or '<unrecorded>'}"
    if result.outcome == "no-flag":
        return (
            "blocked-on-Phase-19",
            "connected to the served instance and attempted a real solve, but no currently available "
            "strategy (e.g. EXT-01 ret2libc/ret2csu) recovered the flag",
        )
    return (
        "blocked-on-Phase-19",
        f"outcome {result.outcome!r}: no real solve attempt reached a flag over this outcome; a missing "
        "strategy such as EXT-01 may or may not be the cause - see note for the actual reason",
    )


class WatchdogCrash(RuntimeError):
    pass


def _watchdog_child(target, args: tuple, result_queue: multiprocessing.Queue) -> None:
    try:
        result_queue.put(("ok", target(*args)))
    except BaseException as exc:
        result_queue.put(("error", f"{type(exc).__name__}: {exc}"))


def run_with_watchdog(target, args: tuple, timeout_s: float):
    result_queue: multiprocessing.Queue = multiprocessing.Queue()
    proc = multiprocessing.Process(target=_watchdog_child, args=(target, args, result_queue))
    proc.start()
    try:
        tag, payload = result_queue.get(timeout=timeout_s)
    except queue.Empty:
        proc.terminate()
        proc.join()
        result_queue.close()
        return None
    proc.join()
    result_queue.close()
    if tag == "error":
        raise WatchdogCrash(payload)
    return payload


def _solve_wrapper(
    path: str, budget: float, pattern: str | None, companions: dict[str, str], context: str | None = None
):
    return solve(path, budget_s=budget, flag_pattern=pattern, companions=companions, context=context)


def load_manifest(corpus_dir: Path) -> dict | None:
    path = corpus_dir / MANIFEST_NAME
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return None


_DOCKER_NO_GO_CHALLENGES = frozenset({"round-2/pwn01", "round-3/pwn01"})
_SERVE_PROBE_OK = "SERVE_PROBE_OK"


def _service_flag_template(challenge_dir: Path) -> str | None:
    try:
        deploy = json.loads((challenge_dir / "deploy.json").read_bytes())
    except (OSError, json.JSONDecodeError):
        return None
    services = deploy.get("services")
    if not isinstance(services, dict):
        return None
    for service in services.values():
        if not isinstance(service, dict):
            continue
        env = service.get("environment")
        if isinstance(env, dict) and isinstance(env.get("FLAG"), str):
            return env["FLAG"]
    return None


def _serve_probe_script(port: int) -> str:
    return (
        "import socket\n"
        "try:\n"
        f'    with socket.create_connection(("127.0.0.1", {int(port)}), timeout=5):\n'
        f"        print({_SERVE_PROBE_OK!r})\n"
        "except OSError:\n"
        "    pass\n"
    )


def _solve_wrapper_remote(
    path: str,
    budget: float,
    pattern: str | None,
    host: str,
    port: int,
    server_cmd: str,
    companions: dict[str, str] | None = None,
):
    return solve(
        path,
        budget_s=budget,
        flag_pattern=pattern,
        remote=(host, port),
        server_cmd=server_cmd,
        companions=companions,
    )


def _run_service_challenge(
    challenge: str, challenge_dir: Path, entry: dict, flags_text: str, budget: float
) -> ChallengeResult:
    if challenge in _DOCKER_NO_GO_CHALLENGES:
        return ChallengeResult(
            challenge,
            "out-of-scope",
            0.0,
            note="Docker no-go (D-04): challenge ships its own Docker build, not served by this harness",
        )

    binary_path = provide_service_binary(challenge_dir, entry)
    if binary_path is None:
        return ChallengeResult(
            challenge,
            "out-of-scope",
            0.0,
            note="service harness: no reachable local instance (no pre-built binary, no buildable src/)",
        )

    flag_template = _service_flag_template(challenge_dir)
    flag_value = synthesize_flag(flag_template) if flag_template else None
    if flag_value is None:
        return ChallengeResult(
            challenge, "out-of-scope", 0.0, note="service harness: could not synthesize a FLAG value from deploy.json"
        )

    port = pick_port()
    probe = serve_service(binary_path, flag_value, _serve_probe_script(port), port)
    if _SERVE_PROBE_OK.encode() not in probe.stdout:
        return ChallengeResult(
            challenge,
            "out-of-scope",
            0.0,
            note="service harness: could not stand up a reachable local instance (port-bind failure)",
        )

    pair = _resolve_bundled_pair(challenge_dir)
    workdir = prepare_local_sim_workdir(flag_value)
    staged = stage_serve_tree(
        binary_path,
        ld_path=pair["ld"] if pair is not None else None,
        libdirs=pair["libdirs"] if pair is not None else None,
    )
    serve_binary = binary_path
    serve_ld = pair["ld"] if pair is not None else None
    serve_libdirs = pair["libdirs"] if pair is not None else None
    companions = None
    if staged is not None:
        serve_binary = staged["binary"]
        serve_ld = staged["ld"]
        serve_libdirs = staged["libdirs"]
        if staged["ld"] is not None and staged.get("libc"):
            companions = {"libc": staged["libc"], "ld": staged["ld"], "libdirs": staged["libdirs"]}

    serve_bases = measure_serve_bases(serve_binary, ld_path=serve_ld, libdirs=serve_libdirs)
    if serve_bases is not None:
        os.environ["APWN_SERVE_BASES"] = json.dumps(serve_bases)

    if pair is not None:
        server_cmd = build_bundled_server_cmd(serve_binary, serve_ld, serve_libdirs, flag_value, port, workdir=workdir)
        loader = "bundled"
        if companions is None:
            companions = {"libc": pair["libc"], "ld": pair["ld"]}
        bundled_libc = bundled_libc_identity(companions["libc"])
    else:
        server_cmd = build_server_cmd(serve_binary, flag_value, port, workdir=workdir)
        loader = "system"
        bundled_libc = None

    def _stamp_served(result: ChallengeResult) -> ChallengeResult:
        # D-05/D-01: stamp the serve facts the harness knows unconditionally onto every
        # post-probe outcome (solved / no-flag / false-positive / watchdog-None / crashed)
        # so an environmental kill stays distinguishable from a pre-probe out-of-scope row.
        result.serve = {
            "binary": Path(serve_binary).name,
            "loader": loader,
            "flag_source": "synthesized deploy FLAG (+ flag file workdir)",
        }
        if staged is not None:
            result.serve["staged"] = True
        result.bundled_used = loader == "bundled"
        result.bundled_libc = bundled_libc
        result.flag_shape_only = True if result.outcome == "solved" else None
        return result

    pattern = combined_flag_pattern(flags_text)
    try:
        try:
            result = run_with_watchdog(
                _solve_wrapper_remote,
                (serve_binary, budget, pattern, "127.0.0.1", port, server_cmd, companions),
                budget + WATCHDOG_BUFFER_S,
            )
        except WatchdogCrash as exc:
            return _stamp_served(ChallengeResult(challenge, "crashed", 0.0, note=str(exc)))
        return _stamp_served(classify(challenge, entry, result, flags_text))
    finally:
        os.environ.pop("APWN_SERVE_BASES", None)


def run_one(challenge: str, corpus_dir: Path, budget: float) -> ChallengeResult:
    manifest = load_manifest(corpus_dir)
    try:
        entry = manifest["challenges"][challenge]
    except (TypeError, KeyError) as exc:
        return ChallengeResult(challenge, "corpus-error", 0.0, note=f"manifest: {exc}")
    challenge_dir = corpus_dir / challenge
    try:
        flags_text = (challenge_dir / "flags.txt").read_text(encoding="utf-8")
    except OSError as exc:
        return ChallengeResult(challenge, "corpus-error", 0.0, note=f"flags.txt: {exc}")

    if entry["solvability"] == "manual-only":
        return classify(challenge, entry, None, flags_text)

    if entry["kind"] == "service":
        return _run_service_challenge(challenge, challenge_dir, entry, flags_text, budget)

    try:
        challenge_json = json.loads((challenge_dir / "challenge.json").read_bytes())
    except (OSError, json.JSONDecodeError) as exc:
        return ChallengeResult(challenge, "corpus-error", 0.0, note=f"challenge.json: {exc}")
    primary, companions, provenance = resolve_target(corpus_dir, challenge, challenge_json)
    if primary is None:
        return ChallengeResult(challenge, "no-binary", 0.0)

    pattern = combined_flag_pattern(flags_text)
    try:
        result = run_with_watchdog(
            _solve_wrapper,
            (primary, budget, pattern, companions, provenance),
            budget + WATCHDOG_BUFFER_S,
        )
    except WatchdogCrash as exc:
        crashed = ChallengeResult(challenge, "crashed", 0.0, note=str(exc))
        crashed.target_provenance = provenance
        return crashed
    result = classify(challenge, entry, result, flags_text)
    result.target_provenance = provenance
    return result


_TABLE_COLUMNS = ("challenge", "outcome", "seconds", "strategy", "angr_confidence", "note")


def _trace_cell(result: ChallengeResult) -> str:
    # --trace (D-05): the short trace suffix for the stdout table.
    trace = getattr(result, "trace", None)
    if not trace:
        return ""
    if "error" in trace:
        return "trace=error"
    return f"trace={trace.get('reason')}/{trace.get('event_count')}ev"


def _print_table(results: list[ChallengeResult]) -> None:
    # trailing trace/target columns appear ONLY when the rows carry that data, so the
    # plain table output stays byte-identical to the pre-29-03 shape.
    trace_column = any(getattr(r, "trace", None) for r in results)
    target_column = any(getattr(r, "target_provenance", None) for r in results)
    columns = _TABLE_COLUMNS
    if trace_column:
        columns = (*columns, "trace")
    if target_column:
        columns = (*columns, "target")

    def field(result: ChallengeResult, col: str) -> str:
        value = getattr(result, col)
        return "" if value is None else str(value)

    rows = [[field(r, c) for c in _TABLE_COLUMNS] for r in results]
    if trace_column:
        for row, r in zip(rows, results, strict=True):
            row.append(_trace_cell(r))
    if target_column:
        for row, r in zip(rows, results, strict=True):
            row.append(r.target_provenance or "")
    widths = [
        max(len(columns[i]), *(len(row[i]) for row in rows)) if rows else len(columns[i]) for i in range(len(columns))
    ]
    print("  ".join(col.ljust(w) for col, w in zip(columns, widths, strict=True)), flush=True)
    for row in rows:
        print("  ".join(val.ljust(w) for val, w in zip(row, widths, strict=True)), flush=True)


def _trace_target_path(corpus_dir: Path, challenge: str, entry: dict | None) -> str | None:
    """The challenge's own target binary for --trace (mirrors run_one's resolution:
    service challenges via provide_service_binary, everything else via resolve_target)."""
    if entry is None:
        return None
    challenge_dir = corpus_dir / challenge
    if entry.get("kind") == "service":
        return provide_service_binary(challenge_dir, entry)
    try:
        challenge_json = json.loads((challenge_dir / "challenge.json").read_bytes())
    except (OSError, json.JSONDecodeError):
        return None
    primary, _companions, _provenance = resolve_target(corpus_dir, challenge, challenge_json)
    return primary


def _attach_trace(result: ChallengeResult, binary_path: str | None) -> ChallengeResult:
    """--trace (D-05): trace the challenge's own target with the sandboxed gdb tracer.

    The flag gates only WHETHER tracing runs, every spawn still rides the 29-01
    build_trace_command → _sandbox_wrap chain (no containment-affecting parameter here),
    and grading never depends on tracing (A-29-12): a failed trace records {"error": ...}
    and the row's grading fields are untouched.
    """
    if not binary_path:
        result.trace = {"error": "no target binary resolved for this challenge"}
        return result
    try:
        from triage_web.autopwn.tracer import trace_path  # lazy, matching the script's local-import style

        traced = trace_path(Path(binary_path))
        result.trace = {"reason": traced.reason, "event_count": traced.event_count, "seconds": traced.seconds}
    except Exception as exc:  # a trace failure is a recorded row error, never a run crash (A-29-12)
        result.trace = {"error": str(exc)}
    return result


def main(argv: list[str] | None = None) -> int:
    sys.stdout.reconfigure(errors="backslashreplace")

    parser = argparse.ArgumentParser(
        description="Run autopwn against one or all openECSC 2024 benchmark corpus challenges."
    )
    parser.add_argument("challenges", nargs="*", default=None, help="e.g. round-1/rev03 round-2/rev03; omit to run all")
    parser.add_argument("--budget", type=float, default=DEFAULT_BUDGET, help="per-challenge seconds (default 60)")
    parser.add_argument("--json", action="store_true", help="emit a JSON list instead of the stdout table")
    parser.add_argument(
        "--trace",
        action="store_true",
        help=(
            "trace each challenge run's target with the sandboxed gdb tracer "
            "(adds a trace block per row; grading unchanged)"
        ),
    )
    args = parser.parse_args(argv)

    for ch in args.challenges or []:
        if not _CHALLENGE_DIR_RE.match(ch):
            print(f"ERROR: {ch!r} is not a valid challenge path (expected round-N/{{pwn,rev}}0N)", file=sys.stderr)
            return 1

    corpus_dir = CORPUS_DIR
    manifest = load_manifest(corpus_dir)
    if manifest is None:
        print(f"ERROR: could not read or parse {MANIFEST_NAME} under {corpus_dir}", file=sys.stderr)
        return 1
    challenges = manifest.get("challenges", {})

    for ch in args.challenges or []:
        if ch not in challenges:
            print(f"ERROR: {ch!r} not found in {MANIFEST_NAME}", file=sys.stderr)
            return 1

    seen: list[str] = []
    for ch in args.challenges or []:
        if ch in seen:
            print(f"ERROR: duplicate challenge {ch!r} - one official attempt per challenge (D-03)", file=sys.stderr)
            return 1
        seen.append(ch)

    ids = args.challenges or sorted(challenges)

    results: list[ChallengeResult] = []
    for challenge_id in ids:
        try:
            result = run_one(challenge_id, corpus_dir, args.budget)
        except Exception as exc:
            result = ChallengeResult(challenge_id, "corpus-error", 0.0, note=str(exc))
        if args.trace:
            _attach_trace(result, _trace_target_path(corpus_dir, challenge_id, challenges.get(challenge_id)))
        results.append(result)

    if args.json:
        rows = []
        for r in results:
            row = dataclasses.asdict(r)
            trace = getattr(r, "trace", None)
            if trace is not None:
                # --trace only: the JSON row gains the trace block; without the flag the
                # rows carry NO trace key at all (asdict output byte-identical).
                row["trace"] = trace
            rows.append(row)
        json.dump(rows, sys.stdout, indent=2)
        print(file=sys.stdout)
    else:
        _print_table(results)
    return 0


if __name__ == "__main__":
    sys.exit(main())
