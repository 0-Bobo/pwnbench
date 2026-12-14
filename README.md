<img src="assets/logo.svg" width="72" height="72" alt="Pwnbench logo">

# Pwnbench

[![CI](https://github.com/0-Bobo/pwnbench/actions/workflows/ci.yml/badge.svg)](https://github.com/0-Bobo/pwnbench/actions/workflows/ci.yml)
![Python 3.12+](https://img.shields.io/badge/python-3.12%20%7C%203.13-blue)
![Coverage 100%](https://img.shields.io/badge/coverage-100%25-green)
![License MIT](https://img.shields.io/badge/license-MIT-green)

A local CTF workbench for binary analysis, autopwn, packet captures and crypto
challenges. Load an ELF or PE in the browser and get disassembly, a pseudo-C
decompiler, cross-references, ROP gadgets, entropy and packer checks,
[capa](https://github.com/mandiant/capa) capabilities, and vulnerability hints.

The Network panel (pcap/pcapng forensics) and the Crypto panel (classifying and
attacking CTF crypto handouts) work without a binary. Both are described below.

It also has `autopwn`: point it at a target and it classifies the binary, ranks
a handful of solver strategies, and prints their recovered parameters (win
address, overflow offset, decoded self-modifying code, the compare constant, and
so on) plus a runnable exploit skeleton. It solves simple challenges on its own.
For harder ones it reports the ranked plan and the recovered parameters.

The UI is a single `index.html` (markup, inline JS, inline styles, embedded fonts), no build step, no bundler.

## Documentation

- [`CONTEXT.md`](CONTEXT.md): orientation map, reading order, where to make a change.
- [`ARCHITECTURE.md`](ARCHITECTURE.md): directory-by-directory reference, request flow, coverage contract.
- [`ENGINEERING.md`](ENGINEERING.md): why six specific subsystems (the two
  decompilers, anti-disassembly handling, autopwn's strategy registry, the
  sandbox, the Linux-only decision, a real bug and how it was found) are built
  the way they are.
- [`CONTRIBUTING.md`](CONTRIBUTING.md): dev setup, PR expectations.
- [`SECURITY.md`](SECURITY.md): the threat model.

## Quick start

Needs Linux and Python 3.12 or newer. [uv](https://docs.astral.sh/uv/) is the
easiest way in:

```bash
git clone --recurse-submodules https://github.com/0-Bobo/pwnbench
cd pwnbench
export UV_PROJECT_ENVIRONMENT=.uv
uv sync --extra analysis --extra exploit --dev
uv run python main.py path/to/target
```

The uv environment lives in `.uv` (the `Makefile` and CI set the same variable),
which keeps `.venv` free for the plain-pip route below. Without the variable, uv
creates `.venv` instead.

Or with pip:

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-web.txt
python main.py path/to/target
```

`requirements-web.txt` covers the web server plus angr, z3, unicorn,
flare-capa and pwntools.

Then open <http://127.0.0.1:8888>. The heavy backends (angr, unicorn,
flare-capa, z3) are optional; each module checks for its dependency at import
and disables that feature if it is missing.

## What it does

Static analysis:

- ELF/PE loading via pyelftools/pefile (lief optional): sections, symbols,
  imports and exports, protections (NX, PIE, RELRO, canary, RWX), hashes, an
  entropy map, crypto and packer signatures.
- A Capstone disassembler with a `skip_junk` mode that steps over `eb 01` /
  `7x 01` plus junk-byte anti-disassembly and resyncs on the real jump target.
- A pseudo-C decompiler: one linear pass over Capstone output that maps
  instruction patterns to C and forwards stack-slot stores. A p-code/SSA
  pipeline is in the tree but no route uses it.
- ROP gadget scanning, a cross-reference database, a basic-block CFG, and
  vulnerability hints that map unsafe imports to fixes and MITRE ATT&CK IDs.

`autopwn`:

- A declarative strategy registry. Each strategy is one
  `Strategy(name, score(view), run(ctx))`; `score` turns the static picture into
  a priority, `run` does the work. Adding a strategy is one new module and one
  list entry.
- capa capabilities feed the scoring: an `anti-analysis` match pushes the SMC
  unwrap up the plan, an `arithmetic` match pushes the z3 modeller up.
- Strategies: `static_strings`, `smc` (static self-modifying-code unwrap: header
  repair, stub-derived rewrite span, per-byte transform brute force,
  `fork`/`ptrace` anti-debug de-fang), `keygen`, `emulate` (unicorn),
  `uncalled_fn`, `gdb_answers`, `z3`, `stdin_fuzz`, `ret2win`, `stack_leak`,
  `stackcmp`, `ret2libc`, `pie_ret2libc`, `menu_ret2libc`, `rop_syscall`,
  `srop`, `uaf`, `format_string`, `remote_quiz`, `angr`, `secretleak`, `brute`,
  `argv_transform`, `argv_checker`, `vm`, `vm_lift`, `heap`, `pivot`,
  `triton_concolic` (Triton backend), `ussd_channel`
  (SCTP/M3UA/TCAP/MAP USSD chains, GSM 03.38), `gs_vm` (stack-pivot VM license
  inversion), `meda` (MEDA archive OOB-read leak + off-by-0x0f overflow,
  SROP), `medisplay` (missing-retain UAF type confusion, arbitrary R/W, FLAG
  env walk).
- Every target and generated script runs inside a `bwrap` (or `unshare`)
  sandbox. Refusing to run without one is the default (`TRIAGE_SANDBOX=strict`
  is an explicit alias of the default, kept for back-compat); set
  `TRIAGE_SANDBOX=off` to run unsandboxed instead.
- Progress streams over Server-Sent Events; every run appends a JSONL telemetry
  row.

Network forensics (the Network panel):

- Upload a pcap or pcapng (detected by magic bytes). Pwnbench parses it in pure
  Python with bounded walks, reassembles TCP/UDP streams, and shows a protocol
  breakdown, a summary of what the capture contains, the streams,
  ranked flag-hunting findings, pcapng comments, MAC/IP endpoints, and carved
  objects you can hand straight to the binary loader.
- Finding strategies: `plaintext`, `redis_fragments`, `base64`, `hex`,
  `arp_metadata` (a payload hidden in ARP sender MACs), `header_bytes` (a flag
  spelled one byte per frame, across all frames or one ethertype), `xor_reply`
  (a TCP exchange where a challenge and its binary reply reveal a repeating
  XOR key that decrypts later messages),
  `http_objects`,
  `dns_exfil` and `carve_files`; `redis_state` is the fallback row when no flag
  is rebuilt. DNS streams are decoded, TLS streams get SNI labels, and TLS
  streams are not scanned for files or objects (they hold ciphertext).
- Ethernet and Linux cooked captures (SLL and SLL2) are dissected.
- A custom flag format (`ptm`, `ptm{...}`, `ptm[...]` or `ptm(...)`) adds a
  second shape to the flag search.
- A tshark view runs a Wireshark display filter and shows the protocol
  hierarchy, a packet table and per-packet detail. It needs `tshark` on the
  host. When `editcap` is installed, other capture formats are converted to
  pcapng on upload. `TRIAGE_TSHARK` and `TRIAGE_EDITCAP` set the tool paths;
  `TRIAGE_TSHARK_TIMEOUT`, `TRIAGE_TSHARK_MAX_OUTPUT` and
  `TRIAGE_TSHARK_MAX_CONVERTED` set the limits.
- The Files view shows a thumbnail for each PNG, JPEG, GIF, BMP and WebP file;
  click it to enlarge. When `tesseract` is installed
  (`sudo apt install tesseract-ocr`), text drawn on those images is read and
  searched for flags (`ocr` findings). OCR often misreads braces and similar
  characters, so check a reading against the picture. `TRIAGE_TESSERACT` sets
  the tool path; `TRIAGE_OCR_MAX_IMAGES`, `TRIAGE_OCR_TIMEOUT`,
  `TRIAGE_OCR_BUDGET`, `TRIAGE_IMAGE_MAX_BYTES` and `TRIAGE_IMAGE_MAX_PIXELS`
  set the limits.
- Extracted images and WAV files get steganography checks, shown under each
  file: data appended after the image end, `exiftool`, `zsteg` (PNG, BMP),
  `pngcheck`, `zbarimg` (QR and barcodes) and `steghide` (JPEG, BMP, WAV) with
  an empty password. Type a password in the Files toolbar and press Check to try
  it with `steghide`; extracted data appears as a new file. No passwords are
  guessed. Flags in any output become `stego` findings. Install on Ubuntu with
  `sudo apt-get install -y steghide libimage-exiftool-perl pngcheck zbar-tools ruby-dev`
  and `sudo gem install zsteg -v 0.2.14`. `TRIAGE_<TOOL>` sets a tool path;
  `TRIAGE_STEGO_MAX_FILES`, `TRIAGE_STEGO_TIMEOUT` and `TRIAGE_STEGO_BUDGET`
  set the limits.
- Files uploaded in multipart forms are listed by name, and a file repeated
  across many streams is shown at most three times with a count. Encrypted zips
  (ZipCrypto and WinZip AES) are opened with passwords mentioned in the capture,
  after words such as `password`, `pass` or `pwd`; no wordlist is used. Type a
  password and press Check to try another. Members become files and flags become
  `archive` findings. AES needs the `tls` extra.
- A `redis_fragments` strategy rebuilds the final key/value state of a Redis
  (RESP) session from the SET/APPEND/SETRANGE/list/hash/set writes the server
  accepted, joins keys by numeric suffix (and arrival and reversed order,
  hex/base64 decoded per value) and scans the result for a flag. Without a
  flag it shows a lower-ranked `redis_state` row; the Findings view lists the
  commands and the reconstructed keyspace per Redis server.
- TLS decryption from an NSS key log (`SSLKEYLOGFILE`): paste or drop it in
  the Network panel, before or after analysis. Clear keys removes it and
  re-analyzes without it. Streams are matched by the
  ClientHello random; TLS 1.3 (AES-GCM, ChaCha20-Poly1305) and TLS 1.2
  (AES-GCM, ChaCha20-Poly1305, AES-CBC) records are decrypted in both
  directions and feed the normal findings, Files, Follow stream and display
  filter. HTTP/2 (HPACK) is shown as HTTP/1.1. Needs the `tls` extra
  (`pip install .[tls]`, the `cryptography` package, used for the AEAD and
  CBC ciphers); without it the view says so.
- FTP data channels: PASV/EPSV/PORT/EPRT announcements are matched to the
  next STOR/RETR/APPE/LIST/NLST/MLSD, the data connection is reassembled into a
  Files row named from the command (source `ftp`, with direction and control
  stream), and a file whose bytes contradict its extension is kept and flagged
  `corrupted` instead of dropped. The summary lists the user and each transfer.
  IPv4 frames with a zero total-length field (segmentation offload) now keep
  their payload.
- A TLS records view with ClientHello/ServerHello parsing, JA3/JA3S/JA4 and
  certificate parsing, and a Files inventory (HTTP bodies, carves, signature
  hits, certificates) with a per-file download.
- A Packets subview with a Wireshark-style display filter (`frame contains
  "text"`, `ip.addr == 10.0.0.1 and tcp.port == 80`, `dns.qry.name matches
  "..."`, protocol names, `and`/`or`/`not`, parentheses), a per-packet hex/ASCII
  pane and Follow stream. The filter is a bounded parser (length, depth and
  regex limits, a time budget) that fails closed with a message and never
  evaluates code.
- Mail extraction: SMTP (DATA), POP3 and IMAP bodies in plaintext streams are
  walked as MIME with depth, part and size caps. Attachments land in the Files
  inventory (source `mail`) with a download, and the plain-text body is a
  `mail_body` finding, so passwords in the body show up in Findings.

Crypto (the Crypto panel):

- Paste a handout or upload it, optionally with the challenge source. The
  source is parsed with `ast` and never executed. `POST /api/crypto/analyze`
  classifies it, ranks 23 strategies and runs the plan: RSA (`rsa_small_e`,
  `common_modulus`, `hastad_broadcast`, `wiener`, `factor_small`), classical
  and XOR (`caesar`, `vigenere`, `xor_repeating`, `xor_single`), lattice and
  PRNG (`knapsack_lll`, `hnp_lll`, `mt19937_seed`), and crib/shape solvers
  (`bacon`, `hash_charmap`, `vigenere_crib`, `progressive_caesar`). A strategy
  that does not apply returns a reason rather than an error.
- A Tools subview with 93 manual tools in six categories (encoders/decoders,
  classical ciphers, hashes and checksums, modern symmetric ciphers,
  asymmetric and number theory, analysis), served from `/api/crypto/tools`.
  `bcrypt` is optional (`--extra crypto`).
- An Auto solve button chains the 34 reversible manual tools through a
  bounded search (`POST /api/crypto/autochain`, run off the event loop) to
  recover layered handouts without picking a tool by hand, and shows the
  winning recipe with the recovered output. Limits are env-overridable:
  `TRIAGE_CRYPTO_AUTO_MAX_DEPTH`, `TRIAGE_CRYPTO_AUTO_BEAM`,
  `TRIAGE_CRYPTO_AUTO_MAX_NODES`, `TRIAGE_CRYPTO_AUTO_TIMEOUT_S`,
  `TRIAGE_CRYPTO_AUTO_MAX_BYTES`.
- Limits are env-overridable: `TRIAGE_CRYPTO_MAX_INPUT_BYTES`,
  `TRIAGE_CRYPTO_FACTOR_MAX_BITS`, `TRIAGE_CRYPTO_LLL_MAX_DIM`,
  `TRIAGE_CRYPTO_MT_MAX_SEED`, the `TRIAGE_CRYPTO_TOOL_*` set and a few more;
  the full list is in [`CHANGELOG.md`](CHANGELOG.md).
- The Analyze toolbar takes an optional flag prefix and known text for the
  repeating XOR solver; its ranked candidates are not recoveries.
- **Open in CyberChef.** The Output / ciphertext box (or a chosen file), below
  51200 bytes, is sent to a local CyberChef as the Magic operation or a typed
  recipe. Install it first: `python -m triage_web.cyberchef install ZIP`
  (example: `~/Downloads/CyberChef.zip`), default directory
  `~/.triage/cyberchef`, overridable with `TRIAGE_CYBERCHEF_DIR` and
  `TRIAGE_CYBERCHEF_HOST`. CyberChef is served on its own origin,
  `cyberchef.localhost` on the same port, and only opens when Pwnbench itself
  is reached through `localhost`, `127.0.0.1` or `::1`; its operations that
  call the network are blocked by the origin's policy. Compare the zip's
  SHA-256 against the official release before installing it.
- A Remote subview opens one bounded TCP session to a typed `host:port` and
  solves interactive RSA challenge dialogs automatically (Italian or English
  prompts); dry run is the default everywhere, a connection is attempted only
  against resolved public addresses, and the solver stops and hands control
  back on any prompt it does not recognise.

Other features: archive loading (zip, tar, 7z with the optional `py7zr`) in the
Overview panel, and a Memory Trace panel that streams a live gdb trace of the
loaded binary as a 3D view.

## Using autopwn

```console
$ python -m triage_web.autopwn samples/keygate
samples/keygate: x86_64 64-bit ELF
  protections: NX enabled, PIE off, no canary
  plan:
     92  keygen         input == CONSTANT -> win()
     40  emulate        small self-contained check
[+] samples/keygate: flag{keygate_static}  (via keygen, 0.4s)
```

`--recon` stops after classification. `--json` prints a machine-readable report.
`--only smc,angr` restricts the plan. `--budget 120` caps seconds per target.

The same thing runs from the web UI (Autopwn panel, "Run autopwn") with a live
per-strategy log.

## How autopwn is wired

```
recon(path)                        solve(path, budget_s=180)
   |                                  |  emits recon -> plan ->
   v                                  |  strategy_start / strategy_done -> done
BinaryLoader (format, protections)    v
   |                            classify(path, capa)
   v  (capa optional, cached)         |
capa_scan.capabilities  ---------> registry.build_view -> StaticView
                                      |
                                      v  registry.plan(view) -> ranked strategies
                                      v  run each in order, within the budget
                                Attempt(ok, seconds, detail, flag, confidence)
                                      |  first flag wins; recon is kept either way
                                      v
                                SolveResult -> JSONL telemetry
```

| strategy | fires on | recovers |
|---|---|---|
| `static_strings` | any binary with readable strings | a compiled-in `flag{...}` candidate, no exploitation needed |
| `smc` | RWE `PT_LOAD` or trashed `e_ident`; capa `anti-analysis` | a byte-exact decoded image with `e_entry` repointed and anti-debug de-fanged |
| `keygen` | `input == CONSTANT -> win()`, any arch | the constant, the win address, a static flag when the win function assembles one |
| `emulate` | small self-contained check | a unicorn run plus a memory scan |
| `uncalled_fn` | x86 ELF, not networked; a function sits off the reachable call graph | a flag-printing function decoded without running it |
| `gdb_answers` | interactive binary; scripted gdb breakpoints | a ranked flag decoded from captured register/memory snapshots |
| `z3` | arithmetic chain before a constant compare | the satisfying input |
| `stdin_fuzz` | x86 ELF stdin-driven menu, no overflow sink | a numeric input sequence found by fuzzing against a staged dummy flag |
| `ret2win` | overflow sink plus a win function | the offset, the win address, a pwntools script |
| `stack_leak` | x86 ELF, executable stack (`PT_GNU_STACK` RWX) plus overflow sink | a leaked stack address and a jump to shellcode |
| `stackcmp` | x86 ELF stack overflow, no win function | an overflow that clobbers a neighbouring constant-compare guard |
| `ret2libc` | x86_64 ELF overflow sink, no win function, dynamically linked | a libc leak, the exact local libc, and a `system("/bin/sh")` chain |
| `menu_ret2libc` | x86_64 ELF overflow sink behind an stdin menu loop, no win function | a two-stage ret2libc driven through the menu protocol |
| `rop_syscall` | x86 ELF, no libc imports, raw syscall instructions | an open/read/write ROP chain built from the binary's own syscalls |
| `uaf` | dangling callback | how `arg1` is consumed (`id` / `fd` / `ptr`) and a matching exploit |
| `format_string` | user-controlled `%p` / `%n` | a leak or probe script |
| `remote_quiz` | a remote target, no local binary | number-sum, integer-packing or symbol-address quiz answers over plain TCP |
| `secretleak` | `rand()`-derived secret plus a string-compare checker | the secret, by replaying the real libc's `rand()` sequence |
| `vm` | a bytecode companion file loaded alongside the interpreter | a VM-interpreter decode |
| `angr` | fallback | a symbolic stdin/argv that reaches the success state |
| `brute` | runnable checker with a pass/fail oracle | the key, char by char or over a small keyspace |
| `argv_transform` | x86 ELF `argv[1]`-style checker, no stdin input (last resort) | the key, brute-forced per-position under gdb |
| `argv_checker` | x86 ELF stdin checker with inline per-character compares, no win function | the key, emulated and brute-forced position by position |

## Running on Linux

Pwnbench is Linux-only. Every target run, generated exploit script, and the
memory-trace driver need a real Linux process (`pwntools`' `process()` and
`gdb.debug()` are POSIX-only), and all of them are wrapped in the
`bwrap`/`unshare` sandbox. One platform means one runtime environment and
two engine states.

Install the system tools:

```bash
sudo apt install gdb
```

`uv sync --all-extras --dev` installs the Python side, including `pwntools`
and `triton-library`. The Engines panel (pulse icon, bottom of the sidebar)
reports each engine as `native` or `missing`; a `missing` engine names the
fix in its detail (for gdb: `install gdb: sudo apt install gdb`).

ELF targets and every generated script are additionally sandboxed (`bwrap`
if available, else `unshare`); see [`ARCHITECTURE.md`](ARCHITECTURE.md) for the isolation
details and `TRIAGE_SANDBOX` override.

## Layout

```
main.py                  launcher for triage_web.server:main
triage_web/
  server.py              FastAPI app, 77 /api routes
  analysis.py            domain helpers over BinaryLoader, no FastAPI
  loader.py  engine.py   ELF/PE parsing; Capstone disasm, ROP, xrefs
  archives.py            zip/tar/7z inspect + staged member extract
  pcap.py pcap_tls.py    Network panel: pcap/pcapng parse, streams, strategies,
  pcap_files.py            TLS records, files inventory
  pcap_tlsdec.py           key log parse and TLS decryption
  pcap_http2.py            HTTP/2 and HPACK, shown as HTTP/1.1
  pcap_ftp.py              FTP data channels
  pcap_redis.py            Redis session replay
  pcap_tshark.py           tshark view and editcap conversion
  pcap_images.py           image previews and tesseract OCR
  pcap_stego.py            steganography checks on extracted images and audio
  pcap_archives.py         encrypted zips opened with passwords from the capture
  tmpstore.py              temporary staging directory
  pcap_filter.py           display filter, packet table, hex pane, follow stream
  pcap_mail.py             SMTP/POP3/IMAP bodies and MIME attachments
  crypto/                Crypto panel: classify, 23 strategies, 93-tool toolkit,
                           remote.py and rsa_dialog.py for the Remote subview
  cyberchef.py            CyberChef install and isolated static serving
  pcode.py cfg.py ...     the experimental p-code decompiler (not yet wired)
  autopwn/               the recon + strategy layer
  index.html             the whole SPA: markup + inline styles/JS + embedded fonts, no build step
tests/                   pytest suite plus the golden-recon fixtures
samples/                 small purpose-built test binaries and their C source
```

See [Documentation](#documentation) above for the full walkthrough and the engineering deep-dive.

## Development

```bash
make dev        # uv sync + install the pre-commit hooks
make check      # ruff check + ruff format --check + pytest
make coverage   # + term-missing / html / xml
```

- 4,050 tests. `fail_under = 100` on the shipped web surface; the Linux run
  (2026-12-14) measured 100% and the gate is green. The solver-strategy
  layer drives angr/unicorn/pwntools, so it is exercised end to end but left out
  of the line-coverage gate; `make coverage-strat` reports its real number, and a
  module only joins that opt-out list together with a golden-output test.
- `tests/test_golden_recon.py` pins the deterministic `recon()` output (arch,
  protections, ranked plan) for five sample binaries. `tests/golden/trace` holds the recorded memory-trace
  fixtures. `tests/test_web_api.py` pins the counts of `aria-label`s and
  `if (!r.ok)` fetch guards in the served `index.html`; a UI change that adds one
  refreshes the pin in the same commit. `tests/test_web_ui.py` runs the page
  script under Node.js and is skipped when `node` is not installed.
- CI runs lint, tests, and coverage on Python 3.12 and 3.13, plus `pip-audit`. A
  weekly job (`make deps-canary`) reruns the solver suite against the latest
  unpinned angr/unicorn/pwntools/capstone so a breaking release shows up on a
  schedule instead of during a competition.

## Roadmap

Shipped changes are listed in [`CHANGELOG.md`](CHANGELOG.md).

**Planned**
- `decompile_with_pcode`'s error handler discards whatever C the p-code
  generator had already emitted before a mid-structuring crash, returning
  only `// p-code error: <e>`.

## License

MIT. See `LICENSE`.
