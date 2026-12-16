# Architecture

A local CTF workbench. Load an ELF or PE, get disassembly, pseudo-C,
cross-references, ROP gadgets, vulnerability hints, capa capabilities, and an
`autopwn` subsystem that classifies the target and runs solver strategies in
priority order. Two panels need no target: Network (pcap/pcapng forensics) and
Crypto (CTF crypto handouts).

This is the orientation map for picking the repo up cold; read it after the README. For *what changed when*, read [`CHANGELOG.md`](CHANGELOG.md).

---

## 1. The two pieces

| Piece | Path | Status |
|---|---|---|
| **Web app** | `triage_web/` | The shipped product. FastAPI backend + single-file SPA (`index.html`, inline CSS/JS/fonts, no build step). 100% line coverage on the shipped surface (gate at 100%, see §6), 4,050 tests. |
| **autopwn** | `triage_web/autopwn/` | "Recon + first-move accelerator" (see §5). Importable library + `python -m triage_web.autopwn` CLI + the `/api/autopwn*` and `/api/trace*` routes. |

`main.py` launches it; CI builds it; the tests cover it.

---

## 2. Directory map

```
main.py                     thin launcher -> triage_web.server:main
triage_web/                  the package (see §3)
  index.html                 the whole SPA: markup + inline <style> + inline JS + embedded
                                base64 Geist Sans/Mono @font-face data (~7,400 lines), no build step
  frontend.py                reads index.html once at import into HTML_PAGE
  server.py                  FastAPI app: 77 /api routes, upload handling, entry point
  analysis.py                pure domain helpers over BinaryLoader (no FastAPI)
  loader.py                  BinaryLoader: ELF/PE parse, protections, strings, hashes, arch detection
  engine.py                  Disassembler, ROP scanner, xref DB, basic blocks (Capstone)
  rop.py, xref.py            extracted from engine.py during a modular refactor
  archives.py                zip/tar/7z inspect + staged member extract (magic-first, capped)
  pcap.py                    pcap/pcapng parse, dissection, stream reassembly, finding strategies
  pcap_tls.py                TLS record walk, ClientHello/ServerHello (JA3/JA3S/JA4), X.509 parse
  pcap_files.py              Files inventory, HTTP body decode, signature scan, safe download names
  pcap_filter.py             display-filter parser and evaluator, packet table, hex detail, follow stream
  pcap_mail.py               SMTP/POP3/IMAP message extraction, bounded MIME walk, attachment rows
  pcap_tlsdec.py             NSS key log parse, TLS 1.2/1.3 key derivation and record decryption, installs plaintext as stream material
  pcap_http2.py              HTTP/2 frame walk and HPACK decode, rendered as HTTP/1.1 text
  pcap_ftp.py                FTP control parse, data-channel association, ftp Files rows
  pcap_redis.py              bounded RESP parser, Redis write replay, fragment assembly for redis_fragments
  pcap_tshark.py             tshark dissection and editcap conversion (external processes)
  pcap_images.py             image previews and tesseract OCR (external process)
  pcap_stego.py              steganography checks on extracted images and audio (external processes)
  pcap_archives.py           encrypted zips opened with passwords from the capture
  pcap_nested.py             archives nested inside other archives, scanned through
  tmpstore.py                temporary staging directory
  crypto/                    Crypto panel backend (see §5a)
  cyberchef.py               CyberChef install and isolated-origin static serving
  knowledge.py               static tables: vuln patterns, crypto/packer sigs, ATT&CK
  solvers.py                 generates + executes standalone exploit scripts (pwntools/z3/angr templates)
  config.py                  colour palette + visual constants
  cfg.py pcode.py            Ghidra-style p-code decompiler pipeline, served by
  ssa_engine.py emit_c.py      GET /api/disasm/decompile/pcode, inside the 100%
  decompile_actions.py         coverage gate, pinned against Ghidra 12.2 dumps (see §4).
  autopwn/                   the accelerator (see §5)
tests/                       pytest suite (see §6)
samples/                     small purpose-built test binaries + their C source in samples/src/
samples/src/build.sh         rebuilds the sample binaries
capa-rules/                  git submodule -> github.com/mandiant/capa-rules
```

---

## 3. Request flow

```
browser (index.html)
   |  fetch /api/*
   v
server.py  --uses-->  analysis.py  --over-->  loader.BinaryLoader
   |                       |                    engine.Disassembler / rop / xref
   |                       '-- knowledge.py tables
   '-- GET /  -> frontend.HTML_PAGE  (index.html served verbatim)
```

- **`server.py`** owns HTTP only: routing, the uploaded-file lifecycle, error
  mapping. No analysis logic lives here.
- `analysis.py` is pure functions on a `BinaryLoader`, unit-tested directly
  against a sample binary with no TestClient. This is where `/api/disasm/*`
  and `/api/vuln-hints` logic lives.
- **`loader.py`** shells out to `strings` / `objdump` (trusted, from PATH) and
  uses `pyelftools` / `pefile` / optionally `lief`. `md5`/`sha1` here are file
  *identifiers*, not security.
- **`engine.py`** is Capstone-based. `Disassembler.disassemble(..., skip_junk=True)`
  is an anti-disassembly mode that steps over `eb 01` / `7x 01` + junk-byte
  sequences. `autopwn/strat_smc` uses it.
- Heavy backends (`angr`, `unicorn`, `lief`, `flare-capa`, `z3`, `keystone`) are
  all **runtime-optional**; modules degrade via `HAS_*` feature flags.

### Route groups (server.py)
`/api/health`, `/api/shutdown` · `/api/load` (upload) · info/functions/imports/
exports/sections/segments/symbols/strings · hex + hex/search · disasm +
disasm/functions/function/variables/decompile · xrefs (+build) · vulns +
vuln-hints · rop/scan + rop/gadgets · protections/crypto/packer/entropy ·
memory-map · capa · solver + solver/execute + solvers · exploit-techniques ·
**autopwn/recon**, **autopwn** (POST), **autopwn/stream** (SSE), **autopwn/cancel**,
**autopwn/writeup** · **trace/stream** (SSE) + **trace/cancel** · status + status/install ·
load/companion + unload/companion + unload · **archive/inspect** + **archive/extract** ·
**pcap/analyze**, pcap/stream/{capture_id}/{index}, pcap/extract/{capture_id}/{object_index},
pcap/tls/{capture_id}[/{record_id}], pcap/file/{capture_id}/{file_id}, pcap/keylog/{capture_id},
pcap/preview/{capture_id}/{file_id}, pcap/stego/{capture_id}/{file_id}, cyberchef,
pcap/packets/{capture_id}, pcap/packet and pcap/follow, pcap/dissect/{capture_id}[/{number}] ·
**crypto/analyze**, crypto/result/{crypto_id}, crypto/strategies[/{name}],
crypto/tools[/{tool_id}], **crypto/autochain**, **crypto/remote/connect**,
**crypto/remote/send**, **crypto/remote/close** · `/` (SPA).

Two middlewares guard every request: a `Host` check against the loopback names
or `TRIAGE_TRUSTED_HOSTS` (DNS rebinding), and an `Origin` check on mutating
methods (same-origin only for a literal loopback hostname, or an entry in
`TRIAGE_CORS_ORIGINS`).

The capture, crypto and archive routes keep their state in module-level
registries keyed by a uuid (`pcap._CAPTURES`, `crypto._CRYPTO_RESULTS`, the
archive registry), not on `Session`, so loading a binary does not clear them.
Their path ids are registry keys only; no filesystem path is derived from one.
Staged uploads use the same `_safe_staged_upload_path` boundary as `/api/load`.

---

## 4. The experimental p-code decompiler pipeline

`pcode.py` -> `cfg.py` -> `ssa_engine.py` -> `decompile_actions.py` -> `emit_c.py`
is a from-scratch, Ghidra-inspired decompiler (p-code IR, Cooper-Harvey-Kennedy
dominance, Cytron SSA, an action/rule pass pipeline, structured C emission).

The pipeline is served by `GET /api/disasm/decompile/pcode` (backed by
`engine.decompile_with_pcode`) and sits inside the 100% coverage gate.
`pcode.py` is table-driven: its register table and per-mnemonic op templates are
generated artifacts, derived from Ghidra 12.2 x86-64 p-code dumps by
`scripts/differential_pcode/gen_tables.py` and regenerated rather than
hand-edited. `scripts/differential_pcode/` also holds the differential harness
(`dump_ghidra_pcode.py`, `dump_local.py`, `compare.py`) that pins the lifter's
op sequences against Ghidra's on real binaries; ENGINEERING.md §7 records the
measured agreement and the residual mismatches.

Two deliberate divergences from the shipped string-matching decompiler: the
p-code pipeline translates every instruction (no `push rbp`/`mov rbp, rsp`
frame-idiom elision), and an instruction outside the template table lifts to an
explicit UNSUPPORTED op instead of producing nothing.

---

## 5. autopwn

The primary output is the recon: format, arch, protections, the ranked strategy plan, and per-strategy recovered parameters
(win address, overflow offset, struct size, compare key, decoded SMC image) plus
a runnable exploit *scaffold*. A recovered flag is a bonus. A *failed* solve
still returns the full picture. In docs and commit messages a strategy
surfaces, ranks, or recovers parameters; it does not "solve".

### Flow

```
recon(path, use_capa=?)              solve(path, budget_s=180, ...)
   |                                    |  emits on_event: recon->plan->
   v                                    |  strategy_start->strategy_done->done
BinaryLoader.get_info/protections       v
   |                              classify(path, capa)
   v                                    |
capa_scan.capabilities(path)  ----->  registry.build_view -> StaticView
   (optional, cached on disk at         |
    ~/.triage/capa-cache/)              v
                                  registry.plan(view)  -> ranked [StratPlan]
                                        |
                                        v  for each, in order, within budget
                                  registry.run_strategy(name, RunCtx)
                                        |      -> strat_<name>.run()
                                        v
                                  Attempt(strategy, ok, seconds, detail, flag, script)
                                        |  first ok+flag wins; else all recon kept
                                        v
                                  SolveResult  ->  JSONL telemetry row
                                                   ($TRIAGE_RESULTS or ~/.triage/results.jsonl)
```

### Module roles (`triage_web/autopwn/`)

| Module | Role |
|---|---|
| `__init__.py` | `recon()`, `solve()`, `SolveResult`, `_record()` telemetry. Public API. |
| `__main__.py` | `python -m triage_web.autopwn` CLI: `--only --budget --pattern --recon --json`. |
| `registry.py` | **The declarative core.** `Strategy(name, score(view)->(prio,why)|None, run(ctx)->Attempt)`. `STRATEGIES` list, `build_view`, `plan`, `run_strategy`. Adding a strategy = write `strat_<x>`, append one `Strategy`. |
| `classify.py` | Thin adapter: `BinaryLoader` -> `StaticView` -> `registry.plan`. Separate entry point because `recon` and tests call `classify(path)` directly. |
| `capa_scan.py` | Best-effort flare-capa pass; lowercased rule + namespace names feed `StaticView.capa` and reprioritise scores. Cached per file (path+size+mtime), in-process and on disk. |
| `runner.py` | Process bridge, flag extraction, `run_script(env=)`. Wraps every target/script run in `bwrap` -> `unshare` sandbox (`TRIAGE_SANDBOX=off`/`strict`). |
| `attempt.py` | The `Attempt` dataclass. |
| `writeup.py`, `cwe_db.py` | Markdown writeup builder behind `POST /api/autopwn/writeup`; local CWE/MITRE table with a weekly-TTL cache (`TRIAGE_CWE_CACHE`). |
| `libc_id.py` | Exact libc identification for `ret2libc`, cached weekly (`TRIAGE_LIBC_CACHE`). |
| `tracer.py`, `trace_snapshots.py` | The Memory Trace panel: a gdb batch-Python driver run inside the sandbox, streamed over `/api/trace/stream`; `trace_snapshots` is the `triage-trace/1` schema, coalescer and normalizer. Limits are the `TRIAGE_TRACE_*` variables. |

### Strategy catalog

| name | score signal | what it recovers / does |
|---|---|---|
| `static_strings` | a `flag{...}` pattern in the binary's own strings (76), else any ELF non-net target as a cheap scan (30) | Ranks `flag{...}` candidates (hex-bodied preferred over plain alphanumerics) before any heavier strategy runs; also catches zero-padded word-array flags in data sections. |
| `smc` | RWE `PT_LOAD` or trashed `e_ident`; capa `anti-analysis`/`self-modifying` | Static self-modifying-code unwrap: repairs mangled ELF header, reads the decoder stub's `mov end`/`mov count` via skip-junk disasm, brute-forces a reversible per-byte transform family (incl. the `rol1;not;rol3` involution), writes a byte-exact decoded image with `e_entry` repointed, neutralises hand-rolled `fork`/`ptrace` anti-debug (`0f 05`->`31 c0`), drops overlapping `PT_LOAD`s. |
| `keygen` | `input == CONSTANT -> win()` shape, any arch | Recovers the constant + win address; reconstructs a static flag when the win function assembles it from immediates. |
| `emulate` | small self-contained check function | Unicorn function run + memory scan. |
| `uncalled_fn` | x86 ELF, not networked | A flag-printing function may sit off the reachable call graph; emulated in isolation and decoded without running the rest of the program. |
| `gdb_answers` | x86 ELF, reads input or has checker words, no win function, no BOF sink | Stages scripted gdb commands, decodes ranked flag candidates from the captured register/memory snapshots at user breakpoints. |
| `z3` | short arithmetic chain (`add/sub/xor/mul/shl/shr/rol/ror/neg/not`) before a constant compare | Models the chain, solves with z3 (`keygate` -> `0xdeadbeef`). |
| `stdin_fuzz` | x86 ELF, not networked, reads input, no BOF sink | Enumerates numeric input sequences against a staged dummy flag for a stdin-driven menu. |
| `ret2win` | BOF sink + a win function | Symbolic offset + pwntools payload + run. |
| `stack_leak` | x86 ELF, executable stack (`PT_GNU_STACK` RWX) + BOF sink | Leaks a stack address and jumps to shellcode; remote-capable. |
| `stackcmp` | x86 ELF stack overflow, no win function | An overflow that clobbers a neighbouring constant-compare guard; remote-capable. |
| `ret2libc` | x86_64 ELF overflow sink, no win function, `puts`/`printf`/`write` import | Leaks GOT entries, identifies the exact local libc (`libc_id.py`, weekly-TTL cache), builds the `system("/bin/sh")` chain; ret2csu fallback; remote-capable. |
| `menu_ret2libc` | x86_64 ELF BOF sink behind an stdin menu loop, no win function, `fgets`/`gets`/`read` + `puts`/`printf` + `scanf`/`__isoc99_scanf` imports and a `%d`/`%i`-shaped format string | Drives the menu's own protocol for a two-stage ret2libc; remote-capable. |
| `rop_syscall` | x86 ELF, no win, no BOF sink, no stdin reads, a non-RWE `PT_GNU_STACK`, raw syscall instructions present | Builds an open/read/write ROP chain from the binary's own syscalls; remote-capable. |
| `uaf` | dangling-callback pattern | Recon classifies how the planted callback's `arg1` is consumed (session `id` / socket `fd` / `ptr`; needs a leak, bails) and routes the exploit accordingly. |
| `format_string` | `%p`-style user-controlled format | `%p` probe / leak script. |
| `remote_quiz` | explicit `only=` selection or remote dispatch only (scoreless) | Drives remote number-sum, integer-packing (little-endian, raw bytes) and symbol-address quiz services over plain TCP with an adaptive greeting phase. |
| `angr` | fallback: symbolic stdin/argv -> success state, steered toward addresses the static picture already flags as interesting | |
| `secretleak` | `rand()`-derived secret + `strcmp`-family checker, no win function | Replays the real libc's `rand()` sequence to recover the secret. |
| `vm` | a `bytecode` companion loaded + an interpreter string hint | VM-interpreter decode of the companion bytecode. |
| `brute` | runnable checker + feedback oracle | char-by-char, then a short digit-keyspace, bounded by time + a 4000-run ceiling. |
| `argv_transform` | x86 ELF, not networked, no stdin reads, no win, checker words, a `_CMP_FUNCS` import (last resort, lowest priority) | Per-position character tables built from an instrumented probe matrix, brute-forced under gdb. |
| `argv_checker` | x86 ELF, not networked, reads input, checker words, no win, `scanf`/`__isoc99_scanf` import | A stdin checker with inline per-character compares; emulated and brute-forced position by position. |

### 5a. Network and Crypto

**Network** (`pcap.py`, `pcap_tls.py`, `pcap_files.py`). `POST /api/pcap/analyze`
runs, in order: `read_capture` (magic-first container parse over bounded walks;
only a non-pcap magic raises `PcapFormatError`, a 400), `build_streams`
(Ethernet/VLAN/QinQ and Linux cooked SLL/SLL2, IPv4/IPv6/TCP/UDP dissection,
reassembly, DNS decode, TLS/SNI labels), `run_strategies`, `pcap_tls.analyze_tls`, `pcap_files.build_files`,
`build_endpoints`, `build_summary`, then `register_capture`. Everything is
written before registration, so a registered capture is immutable. Findings
rank verified before shape-only, then by strategy: `plaintext`,
`redis_fragments`, `base64`, `hex`, `arp_metadata`, `header_bytes`,
`xor_reply`, `http_objects`, `dns_exfil`, `carve_files`, `redis_state`. An optional flag format adds a second
flag shape.
A flag pattern (flags.txt content: literal lines or `^anchored$` regex lines)
only relabels confidence; it never gates discovery. Streams classified as TLS
skip `http_objects`, `dns_exfil`, `carve_files` and the Files signature scan.
`redis_fragments` (ranked after `plaintext`) and `redis_state` (ranked last)
come from `pcap_redis`: a bounded RESP parser (depth, element, bulk and item
caps, fail closed) over each non-TLS TCP stream, Redis detected by port 6379
or by RESP command shape, writes replayed in time order across connections,
error replies ignored, and the result stored in `capture.stats["_redis"]` for
the `redis` section of the analyze response. Nothing is ever executed.
A finding whose value is not printable text is replaced by a
`[binary N B] <hex>` label with `binary: true`. Caps are env-overridable
(`TRIAGE_PCAP_MAX_PACKETS`, `_MAX_PACKET_BYTES`, `_MAX_STREAMS`,
`_MAX_STREAM_BYTES`, `_MAX_COMMENTS`, `_MAX_ENDPOINTS`, `_MAX_DNS_MESSAGES`,
`_MAX_CARVE_BYTES`, `_MAX_SHAPE_CARVE_ROWS`, `_MAX_TLS_RECORDS`, `_MAX_FILES`,
`_MAX_DECODED_BYTES`). `GET /api/pcap/file/...` serves a stored file as an
attachment (`application/octet-stream`, `nosniff`, `no-store`) under a name
rebuilt by `safe_download_name`; over `MAX_CARVE_BYTES` it is a 413. Capture
bytes are never executed.

`pcap_tshark` is the one part of the Network panel that starts processes.
`GET /api/pcap/dissect/{id}` writes the capture (and the TLS key log, if any) to
the temporary directory and runs `tshark` on it with a timeout and an output cap;
the files are removed afterwards. When the built-in parser rejects an upload and
`editcap` is present, the server converts it to pcapng and parses the result.
Posting `clear=true` to the keylog route drops the stored keys.

`pcap_mail.analyze_mail` runs before `build_files`: for non-TLS TCP streams it
pulls SMTP `DATA` bodies, POP3 `+OK` messages and IMAP `FETCH`/`APPEND` literals,
walks the MIME tree (caps: depth 5, 64 parts, `TRIAGE_PCAP_MAX_MAIL_BYTES` per
message, 64 messages, decoded part size `MAX_DECODED_BYTES`) and decodes base64
and quoted-printable. Attachments become `source: "mail"` Files rows; the text
body becomes a `mail_body` finding placed after the verified rows, and a skipped
part becomes a `mail_note` finding. `pcap_filter.index_capture` builds a
per-packet table once, before registration. `GET /api/pcap/packets/{id}` takes
`filter`, `offset` and `limit` (max 1000); a bad expression is a 400 with the
reason. The grammar is a hand-written tokenizer and recursive-descent parser
(512 characters, 256 tokens, depth 32): fields `frame`, `frame.number`,
`frame.len`, `eth.*`, `ip.*`, `ipv6.*`, `tcp.*`/`udp.*` ports and stream,
`data`, `dns.qry.name`, `http.request.*`, `tls.handshake.extensions_server_name`,
protocol names, and the operators `== != < > <= >= contains icontains matches`.
Regexes are limited to 128 characters, reject nested quantifiers and
backreferences, and run over at most 64 KB per packet; evaluation stops at a
5 second budget. `GET /api/pcap/packet/{id}/{no}` returns a bounded hex/ASCII
dump and `GET /api/pcap/follow/{id}/{no}` the direction-split text of the
packet's stream.

**Crypto** (`triage_web/crypto/`). `build_view` (or
`source_parse.build_combined_view` when a challenge source is supplied) turns
the input into a `ChallengeView` of signals, families, integers and structures;
`registry.plan` scores each of the 23 `STRATEGIES` against it; `run_plans` runs
the ranked plan synchronously under pre-computed iteration, window and
dimension budgets (no wall-clock threads). The source is parsed with `ast` and
never executed, and the package spawns no process. Strategy modules:
`strategies.py` (RSA, classical, XOR, lattice/PRNG), `solvers.py` (`bacon`,
`hash_charmap`, `vigenere_crib`, `progressive_caesar`, `rsa_per_char`,
`xor_known_prefix`), `lattice.py` (LLL: lazy
sympy, with a pure-Python fallback). The manual toolkit is `toolkit.py`
(registry, parameter schema, input caps) plus `tools_encoding`,
`tools_classical`, `tools_hashes`, `tools_symmetric`, `tools_math` and
`tools_analysis`: 93 tools in six categories behind `GET /api/crypto/tools` and
`POST /api/crypto/tools/{tool_id}` (run in a threadpool; a `ToolError` is a 400,
an unknown id a 404). `sympy` and `bcrypt` are optional (`HAS_SYMPY`,
`HAS_BCRYPT`). The limits are the `TRIAGE_CRYPTO_*` variables listed in
[`CHANGELOG.md`](CHANGELOG.md). `autochain.py` is a bounded beam search over
34 of those same tool-backed steps, run in a threadpool behind a single-run
lock with a cooperative deadline checked before every tool call (no timer
thread); it is not one of the 23 `STRATEGIES`.
`crypto/remote.py` and `crypto/rsa_dialog.py`
back the Remote subview: a single module-level session slot holds one socket,
`connect`/`send`/`close` run in the threadpool, and the dialog loop never
streams (the browser polls per request, not SSE).

---

## 6. Tests & the coverage contract

- `uv run pytest -q` (or `.venv/bin/python -m pytest -q`): 4,050 tests.
  The Linux run (2026-12-14) measured 100% coverage (18,696 statements). The
  gate is green.
- `pyproject.toml` sets `fail_under = 100` for coverage, with a small `omit`
  list: every `strat_*.py` plus `capa_scan.py` (the p-code pipeline left the
  omit list when it was wired up, see §4). Only the autopwn *orchestration* layer (`runner`, `classify`,
  `registry`, `__init__`) is line-covered. The stated contract: the shipped web
  surface is 100%; the strategies are exercised end-to-end against `samples/`
  fixtures by the `tests/autopwn/` package but not line-counted (unicorn is unstable
  under `sys.settrace`, and line-counting means every libc stub branch).
  `make coverage-strat` reports the strategy layer's real number with no gate
  (74% on 2026-11-27).
- Test files: `test_engine.py` (locks decompiler/engine behaviour, the big one),
  `test_web_api.py` (TestClient), `test_server_unit.py`,
  `test_loader.py`, `test_analysis.py`, `test_solvers.py`, `test_rop.py`,
  `test_xref.py`, `test_config.py`, `test_golden_recon.py` (locks the
  deterministic `recon()` shape for 5 samples in `tests/golden/recon/*.json`),
  `test_archives.py`, `test_pcap_tls.py`, `test_pcap_files.py`, `test_pcap_filter.py`, `test_pcap_mail.py`,
  `test_crypto*.py` (source parsing and one file per toolkit category),
  `test_tracer.py`, `test_trace_snapshots.py` (replays
  `tests/golden/trace`). The autopwn, pcap and crypto
  strategy/attack suites live in the `tests/autopwn/`, `tests/pcap/` and
  `tests/crypto/` packages: focused modules, each package with shared helpers
  (`_*_helpers.py`) and its own `conftest.py`. `conftest.py` builds/locates
  sample binaries.
- `test_web_api.py` pins two counts in the served `index.html`: the number of
  `aria-label="` attributes and the number of `if (!r.ok)` fetch guards. A UI
  change that adds an icon-only control or a fetcher refreshes the pin in the
  same commit.
- `test_web_ui.py` runs the served page script under Node.js with a small DOM
  stand-in (`ui_harness.js`) and is skipped when `node` is not installed.
- `archives`, `pcap*`, `crypto/`, `trace_snapshots` and `tracer` are inside the
  100% gate; only the `strat_*` files and `capa_scan` are omitted.

---

## 7. Tooling

| Command | Purpose |
|---|---|
| `make dev` | install uv, `uv sync --all-extras --dev`, install pre-commit hooks |
| `make test` | fast pytest (skips slow capa/vivisect tests) |
| `make check` | `ruff check` + `ruff format --check` + pytest |
| `make coverage` | pytest with term/html/xml coverage, `--cov=triage_web` |
| `make coverage-strat` | report-only line coverage of the `omit`-ed `strat_*` / `capa_scan` layer (no gate) |
| `make deps-canary` | solver suite against **unpinned latest** angr/unicorn/pwntools/capstone, to catch upstream breakage. Weekly in CI (`schedule:`) + on demand; never gates a PR. |
| `make autopwn BIN=path` | `python -m triage_web.autopwn` on one binary |

- **Package manager:** `uv`. `uv.lock` is committed; CI installs `--frozen`.
- **Lint:** ruff (`check` + `format --check`), line-length 120, rule sets
  `E W F I B C4 UP RUF S`. Per-file ignores in `pyproject.toml`
  (frontend/knowledge/solvers embed long strings; autopwn spawns processes on
  purpose). `samples/` and the `capa-rules` submodule are excluded wholesale
  (`extend-exclude`).
- **pre-commit:** ruff + ruff-format + whitespace/EOF/yaml; a `pre-push` hook
  runs the coverage gate.
- **CI** (`.github/workflows/ci.yml`): push/PR on `master` + `workflow_dispatch`
  + weekly `schedule:`. `test` job: matrix Python 3.12 & 3.13,
  `uv sync --all-extras --dev --frozen` -> `make lint` -> `make coverage` ->
  `pip-audit` (non-blocking) -> Codecov. `deps-canary` job: schedule /
  dispatch only, `continue-on-error`, runs `make deps-canary`.
- **Commits:** conventional (`feat: fix: docs: refactor: test: chore:`).

---

## 8. Samples & binaries

- `samples/` holds small, purpose-built binaries (`keygate`, `keycheck`,
  `ret2win`, `vuln_pie`, `vuln_canary`, `elf64_crackme`, `memflag`,
  `pe64_hello.exe`, ...) with C source in `samples/src/`; `build.sh` rebuilds
  them. These are the test fixtures.
- `Binaries/` is gitignored. Drop your own target binaries there for
  end-to-end runs; nothing in the repo depends on its contents.
- `capa-rules/` is a submodule: `git clone --recurse-submodules` or
  `git submodule update --init`.

---

## 9. Gotchas / known divergences

- The two decompilers disagree on frame idioms: the p-code pipeline (§4)
  translates `push rbp`/`mov rbp, rsp` literally; the shipped decompiler elides
  them. `decompile_with_pcode_demo` shows both outputs side by side.
- capa needs the `capa-rules` submodule and `flare-capa`; without them
  `capa_scan` returns an empty capability set and strategy scoring silently falls
  back to static signals only.
- Sandbox: `runner` wraps execution in `bwrap` or `unshare`. Refusing to run
  without one is the default; on a host without either, set
  `TRIAGE_SANDBOX=off` to run unsandboxed anyway (`=strict` is an
  alias of the default, kept for back-compat).
- Telemetry is best-effort and silent on failure. Every `solve()` appends a
  JSONL row to `$TRIAGE_RESULTS` or `~/.triage/results.jsonl`.
