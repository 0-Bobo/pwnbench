# Changelog

## 1.1.2

Two fixes out of a 100-challenge Google-CTF autopwn sweep.

Loading statically linked ELFs whose `.rela.plt` section links to the null
symbol table raised `'NullSection' object has no attribute 'get_symbol'`;
all three relocation walks (loader PLT map, heap strategy GOT slots,
emulation GOT targets) now share one `reloc_symtab()` helper that rejects
non-symbol sections. Twelve sweep challenges that failed to load load fine.

`extract_flags` matched printf format templates baked into binaries: the
sweep "solved" two challenges with `CTF{%016llx}` and `CTF{%s}`. A brace
body made up solely of printf conversion directives is now rejected, while
percent-shaped real flags (`CTF{50%_off}`) still pass.

`angr` and `z3` can abort the whole process from native code, which took
the server down mid-solve. Solver calls now run in a throwaway child
interpreter (`registry.solver_call` + `autopwn/worker.py`): a child that
dies hard or overstays its budget returns a typed failure instead of a
crash. ret2win keeps its orchestration in process and isolates only its
symbolic offset probe. Solver children prefer a native-FS mirror venv
(`~/triage-solver-venv` or `TRIAGE_SOLVER_PYTHON`); under WSL that cuts
`angr` imports from ~12s to ~4s per child.

## 1.1.1

Documentation correction plus Status-panel install fixes. The v1.1.0 parity figure measured
local dumps from a `dump_local.py` revision that did not record opcode bytes;
the committed dumper does, and the same shipped lifter measures 99.344%
(2,431,841 of 2,447,903). ENGINEERING.md §7 carries the corrected number and
refreshed residuals; the corpus benchmark now reports 18/18 targets completed,
10 flagged, 8 honest no-flag finishes.

Also in 1.1.1: the Status panel installs Triton through `triton-library`
(PyPI `triton` is OpenAI's unrelated GPU compiler and imports under the same
name), and `py7zr`, `cryptography` and `bcrypt` get Install buttons. Missing
`tshark`/`editcap` rows now carry their apt hint next to the Missing badge.

The archive view parses APK contents (manifest fields, dex header, v1
signing) and degrades honestly when a member is not real APK data: unknown
fields read "not present", malformed structures carry their reason. The
autopwn plan flow renders as styled tokens instead of one text line.
Unloading a binary cancels an in-flight capa analysis instead of letting it
finish into a dead session. The autopwn flag policy gates the hunt: runs
that cannot reach a flag finish with a typed no-flag outcome, and a remote
session replays ret2win end to end. A new Memory Trace tab replays recorded
gdb snapshots on a single-canvas timeline with playhead scrubbing and LIVE
follow.

## 1.1.0

The p-code lifter is rewritten table-driven from committed Ghidra 12.2 dumps:
99.218% per-instruction op-sequence agreement across 72 x86-64 ELF binaries
(2,428,769 of 2,447,903 instructions). The residual 0.78% is itemized per
mnemonic in ENGINEERING.md §7: REP string unrolls, LOCK read-modify-write,
CPUID, x87 compare forms, SSE shuffles.

The decompiler's coverage omit-list is gone: pcode.py, cfg.py, ssa_engine.py,
emit_c.py and decompile_actions.py are measured, and the suite holds 100.00%
of 20,755 statements (4,217 tests, 10 skips). A new differential harness
(scripts/differential_pcode/) joins Ghidra and local output per address and
reports per-mnemonic tables with mismatch examples; a fixture test pins ≥99%
agreement on samples/keycheck with no Ghidra at test time.

New autopwn corpus benchmark (ENGINEERING.md §8): 24 OpenECSC 2024 challenges
from a pinned upstream manifest, typed outcomes, 60-second budgets. Result:
2 solved, 16 no-flag with recorded attempt reasons, 5 out-of-scope, 1
no-binary. The outcome distribution is stable across independent runs.

Fixes: the ussd companion scan no longer crashes on heterogeneous RunCtx
values; the ret2libc leak window is 2.5s so it survives full-suite load; the
CyberChef CSP hash cache invalidates on mtime and size together, closing a
flake from kernel timestamp granularity. SolveResult carries
binary_flag/binary_flag_reason and the autopwn oracle defaults to the active
flag format.

## 1.0.0

First release.

Pwnbench is a local binary-analysis workbench for CTF reverse engineering
and pwn: disassembly, CFG exploration, ROP gadget search, CAPA
classification with MITRE ATT&CK attribution, and an autopwn engine that
classifies a target and drives it to a solved run. It runs on Linux and
needs only the standard toolchain: gdb, objdump, Python 3.12 or newer.
