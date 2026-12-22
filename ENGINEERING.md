# Engineering notes

Why six subsystems are built the way they are, including approaches that were
dropped. [`ARCHITECTURE.md`](ARCHITECTURE.md) covers what lives where.

## 1. Two decompilers, one of them shipped

The repository has two decompilers; one ships.

**What ships** (`engine.py::decompile_function`) is a single linear pass
over Capstone's instruction list. Each instruction is matched against a
small set of string/regex patterns on its mnemonic and operand text
(`_insn_to_c`), register state is tracked in a plain dict, and a lightweight
`SSAMemory` cache remembers the last value stored to a given stack slot so a
later reload can reuse the original expression instead of re-reading a raw
register name. It is not real SSA despite the name; it is store-forwarding
over a dict, which is all the shipped decompiler needs.

**What doesn't ship** is a second, structurally different pipeline built
from the same primitives Ghidra uses internally:

- `pcode.py` lifts Capstone instructions into a generic p-code IR (opcodes
  1-74, mirroring Ghidra's `CPUI_*` enumeration) so every later pass works
  on one representation regardless of source architecture.
- `cfg.py` partitions that IR into basic blocks and computes dominance.
  The docstring says Lengauer-Tarjan; the actual implementation is the
  simpler Cooper-Harvey-Kennedy iterative fixed-point algorithm, O(n²)
  worst case. That's a deliberate downgrade from the paper it's named
  after: real Lengauer-Tarjan needs DFS numbering, semidominators, and a
  union-find with path compression to hit near-linear time, and CTF
  binaries are small enough that the O(n²) version is never the
  bottleneck. The simpler algorithm is also something a reviewer can
  verify by hand in one sitting; the real one isn't.
- `ssa_engine.py` places phi nodes at dominance frontiers and renames
  variables via a dominator-tree walk, the textbook Cytron et al. (1991)
  construction, not a shortcut.
- `decompile_actions.py` runs a Ghidra-shaped action pipeline in phases:
  dead-code elimination and constant/copy propagation first, then
  control-flow cleanup, then type recovery, then naming, each action
  optionally repeating to a fixed point.
- `cfg.py`'s `CFGStructurer` pattern-matches the now-simplified graph back
  into if/else, while, and switch shapes instead of leaving raw gotos.
- `emit_c.py` walks the structured blocks and prints C, with an explicit
  operator-precedence table (so it parenthesizes only when
  needed) and a De Morgan negation table so an if-with-no-else renders as
  `if (cond)` instead of `if (!!cond)` or an inverted mess.

Both pipelines live in the same file tree. `decompile_with_pcode` is wired
to `GET /api/disasm/decompile/pcode`, and the p-code modules are inside the
coverage gate with the rest of the package. The string-matching decompiler
stays the default because it is good enough for CTF-sized functions and has
the battle scars; the p-code route is the checked one: its lift output is
held to Ghidra 12.2's own per-instruction p-code by the differential
harness in section 7.

**Verified bugs, now fixed.** Running both decompilers side by side on real
sample binaries (`decompile_with_pcode_demo` exists for exactly this) turned
up three concrete problems in the p-code path, all fixed:

- **Dropped statements.** On `samples/keygate`'s `__do_global_dtors_aux`,
  the p-code pipeline emitted one line, `char tmp_0 = (reg_7229 != 0);`, and
  silently dropped the conditional call, the store, and the return that
  followed it. Two causes: `CFGStructurer._detect_if_else` only structured
  merge diamonds, so a two-armed branch where both arms return stayed
  PLAIN, and `_emit_plain` refused to walk successors past a conditional
  branch, so the arms were never emitted. No-merge diamonds are now
  structured as CONDITION blocks, `_emit_plain` walks CBRANCH succs, and
  compare-flag ops feeding a CBRANCH are folded inline into the condition
  instead of leaking as statements.
- **Lost call arguments, every call, every function.** `sub_4010a0(qword
  ptr [rip + 0x2e3d], 0, 2, 0)` in the shipped decompiler came out as
  `sub_4010a0()` in the p-code one. The Translator never collected ABI
  arguments. It now tracks the last-defined varnode per SysV integer-arg
  register (rdi/rsi/rdx/rcx/r8/r9) and attaches them as CALL inputs at
  lift time (CALLIND keeps inputs[0] as the target), so dead-code
  elimination keeps the arg defs and copy propagation folds them into the
  emitted call.
- **No prologue/epilogue idiom recognition.** `push rbp; mov rbp, rsp`
  rendered as raw stack arithmetic (`long tmp_0 = tmp_0 - 8; *(tmp_0) =
  rbp; ...`). The first fix elided the frame-setup pair at lift time; the
  table-driven rewrite (section 7) removed that elision again, because a
  differential harness that joins every address needs every instruction to
  translate, and the downstream dead-code elimination already cleans up the
  dead frame stores.

Alongside the three, two latent lift bugs surfaced while fixing the first:
a `cmp` against a sized memory operand built no flag varnodes (the
conditional fell back to a garbage eflags read), and `mov [mem], imm`
always stored 0. Both fixed in the same pass. Still open: the error
handler in `decompile_with_pcode` discards whatever C was already emitted
when a mid-structuring crash happens, returning only `// p-code error:
<e>`.

`repne cmpsb` byte-compare loops (with a preceding `cld`/`std`, esi/edi
setup, and an ecx/rcx count) are rendered as `memcmp(src, dst, n)` by the
*shipped* decompiler's idiom matcher (`_match_memcmp_idiom`), the same way
its `repne scasb` matcher produces `strlen`.

## 2. Anti-disassembly handling

A linear disassembler reads bytes left to right and trusts that the next
byte it sees is the start of the next real instruction. A classic
anti-reversing trick breaks that assumption on purpose: `eb 01` (an
unconditional short jump) or `74 01`/`75 01` (a conditional one) followed by
one junk byte, where the jump's target lands exactly one byte past that
junk byte. A disassembler that doesn't take the jump decodes the junk byte
as if it were a real instruction and desyncs every instruction after it.

`_disassemble_skip_junk` handles this by checking, after every instruction
it decodes, whether that instruction was exactly a two-byte short jump
whose opcode is in the `0x70-0x7f` or `0xeb` range with a one-to-six-byte
gap to its target. If so, it jumps straight to the real target and skips
the junk byte entirely, whether or not the jump is conditional (the
fall-through path still lands past the junk either way). Anything that
doesn't decode at all gets stepped over one byte at a time until the
stream resyncs, instead of giving up on the rest of the function.

## 3. autopwn: a ranked plan with a budget, not a decision tree

Thirty-six exploitation strategies exist, and most binaries only match a
handful of them. The registry (`autopwn/registry.py`) builds one `StaticView`
per binary (imports, function names, strings, detected win functions, capa
capability tags) and runs it through one independent scorer function per
strategy, each returning `(priority, rationale)` or `None`. `plan()`
keeps whatever scored and sorts by priority; the orchestrator runs them in
that order against a shared time budget, and every attempt's recovered
detail is kept even when the run itself doesn't produce a flag.

That shape over a hardcoded decision tree is a specific choice: a tree
commits to a branch early and can't revise as more evidence (a capa hit
after the fact) comes in, and growing a tree means editing a shared
if/elif chain shared by every binary shape. Each scorer here is small,
independent, and testable on its own; adding another strategy is "write
`strat_foo.py`, append one `Strategy(...)` to a list" with no edit to
anything else. `smc`'s scorer shows the cross-check this buys: a static
heuristic hit (a trashed ELF header, a writable+executable segment) scores
90 on its own; a capa-only hit with no static signal scores 62, high enough
to try but clearly below the "this is obviously it" case. Neither signal
fully gates the other.

The heavy backends (`angr`, `z3`, `unicorn`, `pwntools`) are imported
inside each strategy's own `_run_*` function, never at module load, so
asking for a recon-only plan or opening the Engines panel never pays the
cost of importing five optional packages it isn't going to use.

### The native solver calls run in a throwaway interpreter

`angr` and `z3` can abort the whole process from native code (a Z3
`UNEXPECTED CODE WAS REACHED` is an access violation, not an exception),
which used to take the server down mid-solve. So the server keeps its
orchestration and ships only the solver call itself to a child interpreter
(`registry.solver_call`): arguments and the result dataclass cross the
process boundary as JSON (`autopwn/worker.py`), and a child that dies hard
or overstays its budget comes back as a typed failure instead of a crash.
`ret2win` stays in process — its only native-solver code is the symbolic
offset probe, and that probe alone is isolated; when the probe fails, the
overflow-site heuristic still answers.

The child costs an interpreter boot plus imports on every run, and under
WSL a repo venv on `/mnt/c` makes those imports crawl (~12s for `angr`
over the 9p boundary). `~/triage-solver-venv` — a native-FS mirror with
the same heavy packages — cuts that to seconds; `_fast_child_python()`
prefers it (or `TRIAGE_SOLVER_PYTHON`) and falls back to the repo
interpreter when neither exists. Without a mirror on a slow mount, a
solver child can eat enough of its budget on imports to starve the actual
search — the e2e crackme regressed exactly this way before the mirror.

## 4. The sandbox availability probe

Every target binary and every generated exploit script this tool runs is
untrusted by definition: a CTF binary is adversarial by construction, and a
generated script embeds parameters pulled out of that same binary. `runner.py`
wraps both in whichever isolation tool is available, preferring
`bwrap` (full namespace unshare, read-only root, private `/tmp`, no network
by default) over `unshare` (a new user+network namespace, lighter but less
isolated) when both are present.

The isolation probe runs each of `bwrap`/`unshare` as a real, minimal
invocation and keeps only the ones that exit 0, because a locked-down host
(a CI runner, some
container setups) can ship `unshare` while forbidding the unprivileged user
namespaces it needs, and `command -v unshare` would say yes right before the
real run fails. That probe result is cached once per process rather than
re-run on every target.

Two network policies cover two different needs: `net=False` is the default,
a fully offline sandbox for strategies that only need a static
self-check (`emulate`, `keygen`, `ret2win`'s self-test). `net=True` brings up
loopback only, for the handful of strategies (`uaf`, `format_string`) whose
self-test is a client and server that have to talk to each other but never
need a route off the host. Refusing to run without a sandbox is already the
default; `TRIAGE_SANDBOX=off` is the explicit escape hatch for hosts with
neither tool (`=strict` is an alias of the default, kept for
back-compat), and any run that happens unsandboxed is recorded in
`ProcResult.note` rather than happening silently.

## 5. One platform

Pwnbench targets Linux only. The automation layer drives ptrace, `/proc`,
and gdb directly, and every strategy assumes that surface exists. Solver
scripts run under the same interpreter as the server, engine status is
`native`/`missing`, and the install cost is a Linux box plus
`apt install gdb`. One platform means one test matrix, one set of process
semantics, and no conditional path that exists to paper over a second
operating system. Coverage claims are made against that single matrix,
which is what makes them trustworthy.

## 6. Every return that can be a reason or a finding

A strategy reporting "no flag" can still have recovered something real on
the way: a win address, a decrypted key, a struct layout. Several autopwn
entry points therefore return either a reason (why there is no flag) or a
finding (what the run recovered), and callers branch on that value. An
`or` that folds the two together silently discards one side: Python takes
the left operand whenever it is truthy, and every solver sets a non-empty
reason on every no-flag branch.

The invariant: a return carries one thing, typed. Before extending the
surface, grep the strategy file for `reason or f"` and for a bare `or`
between a reason and a finding, and keep a test per call site that pins
which side the caller reads. When a defect turns out to be a pattern
rather than an instance, fix it by searching for the pattern across the
codebase, not by fixing the case a report happened to name.

## 7. The p-code differential harness

The lifter in `triage_web/pcode.py` is table-driven, and the table is
derived from, and checked against, Ghidra 12.2's own p-code output for
x86-64. `scripts/differential_pcode/` holds the harness; it is a Linux-only
development tool and is not part of the runtime package.

- `dump_ghidra_pcode.py` runs headless PyGhidra over a directory of ELF
  binaries and writes one JSON file per binary: every instruction with its
  exact ordered op list, varnodes with space, offset, size, and register
  name. Point it at a downloaded Ghidra install with `GHIDRA_INSTALL_DIR`
  and `JAVA_HOME`; nothing is pip-installed. Cap the JVM with
  `-Xmx` (6g held 72 binaries including sshd and objdump on a 16GB box);
  `MAX_INSNS` (default 1500000) stops a pathological binary from taking
  the whole run down, and a dump that hit the cap records `"truncated":
  true`.
- `dump_local.py` produces the same schema from capstone (detail mode on)
  fed through the repository's own lifter. The lifter consumes typed
  operand descriptors (register family plus offset, memory form, immediate
  value) instead of parsing operand text, so the differential path cannot
  drift on operand syntax.
- `gen_tables.py` derives `triage_web/pcode_tables.py` from the dumps. For
  each mnemonic and operand-pattern family it tokenizes Ghidra's op
  sequence: operand-boundable registers become family tokens, immediates
  and RIP-relative displacements become slots, unique temps are numbered by
  first use, and Ghidra's flag writes stay in Ghidra's order. Structurally
  identical examples merge into one template with a set of accepted
  constants. The committed table carries a generated header citing the
  derivation.
- `compare.py` joins the two streams per address and normalizes before
  comparing: unique varnodes by size, commutative operand sort, conditional
  branch flag chains collapsed to the branch itself. It prints total
  agreement, a per-mnemonic table, a per-opcode table, and the first
  mismatches with both sides.

Measured on 72 x86-64 ELF binaries, 2,447,903 Ghidra instructions:
2,431,841 agree, 99.344%. The local dumps for this measurement come from the
committed `dump_local.py`, which records each instruction's opcode bytes;
dumps produced by older revisions of that script lack the descriptor and
measure 99.218% on the same corpus. The fixture test
(`tests/test_pcode_fixture.py`) pins the same agreement on
`samples/keycheck` against a committed Ghidra dump
(`tests/fixtures/keycheck_ghidra.json`) so the invariant holds in `pytest`
without Ghidra installed.

What was fixed to get there, each found by a mismatch example: frame-setup
elision removed (every instruction translates); the register table made
deterministic (derived from the dumps, hash-free); unknown mnemonics return
an explicit `UNSUPPORTED` marker instead of silence; SSE lane views
(`XMM*_Da` reads inside packed compares) bound as family tokens instead of
freezing the derivation example's registers; `lea`'s machinery-address
slots stopped requiring the memory operand size to equal the address size;
immediate matching made width-aware (Ghidra renders `cmp r32, -1` as the
const 4294967295); `nop` lifts to no ops, matching Ghidra.

Listed residuals, measured, not fixed:

| family | agree/total | why |
| --- | --- | --- |
| `*.REP` string ops | 0/1042 | Ghidra lowers them to a `CBRANCH` loop via callother machinery the lifter does not model |
| CPUID | 0/35 | same callother-driven expansion |
| PSHUFD | 2/61 | the shuffle immediate becomes computed selector constants inside Ghidra's op sequence; each order needs its own template |
| MOVZX | 26369/27814 | partial coverage across width pairs |
| IMUL | 2354/2772 | three-operand forms partially covered |
| x87 compare/move forms | scattered | FCOMIP 0/16, FSTP 174/200, FXCH 27/32 |

The remaining non-listed mass sits in near-miss families (LEA 98.69%,
MOVSX 98.42%, TEST 99.15%). 148,926 local instructions have no Ghidra
counterpart (alignment padding and addresses Ghidra declines to lift);
they are excluded from the denominator rather than counted as agreement.
\n
## 8. The autopwn corpus benchmark

`scripts/run_openecsc_benchmark.py` drives the autopwn strategy pipeline
(`triage_web/autopwn`) over the 24 challenge binaries in
`benchmarks/openecsc2024`. The corpus is fetched by
`scripts/fetch_openecsc_corpus.py` from upstream `ECSC2024/openECSC-2024`
and pinned by `benchmarks/openecsc2024/.corpus-manifest.json` (commit
`2602f22c664e`, tree `b16cbc954626`); the binaries are not part of the
runtime package. Outcomes are typed: `solved`, `no-flag`, `out-of-scope`
(service rows with no exploitable binary), `no-binary` (absent from the
upstream tree). The default budget is 60 seconds per challenge, split
across strategies by the planner score.

Full-corpus results, 60-second budget: 2 solved (round-2/pwn02 via
`ret2libc`, round-2/rev03 via `angr`), 16 `no-flag` with recorded
attempts, 5 `out-of-scope`, 1 `no-binary` (round-4/rev03, missing
upstream). The service lane staged 10 rows for serving
(`provide_service_binary` + `stage_serve_tree` + `measure_serve_bases`):
7 with the bundled dynamic loader, 3 on the system loader, each with a
synthesized FLAG injected. One earlier
version of the runner dropped every bundled-pwn row before strategies
ran: `RunCtx.companions` values are heterogeneous (path strings plus
structured entries such as the libdirs list), and the pcap/dex
companion scans iterated all values, crashing on non-strings. The scan
now goes through a typed helper that keeps only string values.

Why the remaining rows stay `no-flag`, from the recorded attempt reasons:

- No overflow-reachable stack-constant guard (7 rows): the binary reads
  bounded input into a heap buffer or checks a magic value; the
  corruption precondition does not hold. This is the honest answer, not
  a strategy failure.
- Watchdog kills on heavy strategies (`angr`, `ret2libc`, `emulate`,
  `z3`, `brute`): the per-strategy budget slice expired before a
  constraint solve finished. Widening the budget trades wall time for
  marginal rows.
- Interpreter challenges (round-1/rev01, rev01/rev02 bytecode VMs):
  the VM runs the companion bytecode and answers `no`; there is no
  memory-corruption surface for the current strategy set. `vm_lift`
  learns the op map but does not interpret companion programs.
- Binary-shape gaps: round-2/rev02 self-modifies to a header the
  parser rejects after repair (`Too small e_phentsize: 0`);
  round-4/rev02 needs a synthetic TLS model for GS-relative accesses;
  round-4/rev01 has 7 gadgets but no `pop rax; syscall` chain.
- Decoys: round-2/rev01's format-string leak prints a planted
  `FLAG: not in this build` string.

The benchmark is deterministic in outcome distribution across runs
(two independent full runs produced the same outcome per row);
per-strategy timing varies with machine load.
