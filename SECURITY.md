# Security Policy

## Threat model: read this before you run it anywhere but your own machine

Pwnbench is built for one person, running it locally, against a binary they
chose to analyze. It is **not** a multi-tenant service, and it does not try
to be safe against anyone but the analyst sitting at the keyboard. Concretely:

- `/api/load` will open any local path the server process can read,
  including a `path=` form field pointing anywhere on disk, not just an
  uploaded file.
- `/api/solver/execute` runs the generated (or edited) exploit script as a
  real Python subprocess with the server's own privileges. This is the
  point of the tool: it is not a sandbox escape, it is the documented
  feature.
- There is no authentication, no session concept beyond "the one binary
  currently loaded," and no rate limiting.
- The Network, Crypto and archive routes only parse what they are given:
  capture bytes, challenge source (read with `ast`, never executed) and
  archive members are never run, and their ids are registry keys, not paths.
  A file downloaded from a capture (`/api/pcap/file/...`) is served as an
  attachment with `nosniff` and a server-built filename, and the carve and
  extract routes stage under a sanitized name inside the temp directory. The
  parsers clamp every declared length and stop at env-overridable caps rather
  than raising on hostile input, but a capture or an archive is still
  attacker-controlled data: treat what you extract from one as untrusted.
- If `tshark` or `editcap` is installed, uploaded captures are written to the
  temp directory and parsed by those programs, outside the sandbox used for
  targets. `editcap` runs when the built-in parser rejects an upload; `tshark`
  runs when you use the tshark view, and then the TLS key log, if one is loaded,
  is written there too. Keep both tools patched.
- The same applies to the image and audio tools. When `tesseract`, `exiftool`,
  `zsteg`, `pngcheck`, `zbarimg` or `steghide` is installed, files extracted from
  a capture are written to the temp directory and passed to it, unsandboxed, with
  a timeout. These files are attacker-controlled; keep the tools patched.
- CyberChef is third-party code that renders hostile data by design, so it is
  served only on its own `cyberchef.localhost` origin with a policy that
  blocks calls back to the Pwnbench origin. The installer refuses traversal,
  symlink and oversize zip members. Only install a zip you trust: compare its
  SHA-256 against the digest published for the release before running
  `python -m triage_web.cyberchef install`. `TRIAGE_CORS_ORIGINS=*` defeats
  this isolation and must stay unset. GET routes with side effects, such as
  `/api/autopwn/stream` and `/api/trace/stream`, are reachable from any page
  by navigation; this is pre-existing and unchanged by CyberChef's addition.
- `/api/crypto/remote/connect`, `/send` and `/close` are the only place the
  server opens an outbound connection on request: a typed `host:port` that
  must resolve to a public address, and only once `dry_run` is the literal
  `false`. On a non-loopback bind, any client who can reach the port can use
  this the same as any other route here (already inside the risk stated
  above): it is a bounded, user-directed TCP client, not a new capability.

The server binds to `127.0.0.1` by default specifically because of the
above. Widening `--host` past loopback (e.g. to share with a CTF team on a
trusted LAN) now requires an explicit `--i-understand-the-network-risk`
flag alongside it; the server refuses to start on a non-loopback host
without it. The server also rejects any request whose `Host` header is not a loopback name
(or listed in `TRIAGE_TRUSTED_HOSTS`, which `main()` derives from `--host`) and
any mutating request with a foreign `Origin`. Even with that flag: only do this
on a network you trust. Anyone who can reach the port can read any file the server process
can read and run arbitrary code as that process.

## Reporting a vulnerability

If you find a security issue that's specific to Pwnbench itself, something
beyond the threat model above (e.g. a way to break out of the sandboxing
`autopwn` applies to a *target* binary's execution, a bypass of the
`--host` confirmation gate, a path-traversal that reaches outside the
intended staging directory), please report it privately rather than
opening a public issue first:

- Open a [GitHub Security Advisory](https://github.com/0-Bobo/pwnbench/security/advisories/new)
  for this repository, **or**
- Email the maintainer via the contact on the
  [GitHub profile](https://github.com/0-Bobo) listed on this repo.

Please include a reproduction case and the version/commit you tested
against. There's no bug bounty here, this is a hobby-scale, single-author
tool, but reports are welcome and will be credited in the fix's
changelog entry unless you'd rather stay anonymous.

## What's explicitly *not* a vulnerability report

- "Pwnbench can read files from disk" / "Pwnbench can run arbitrary code" when
  used as documented, on `127.0.0.1`, by the person who started it. That's
  the threat model above, not a bug.
- A generated exploit script failing to pop a shell on a target binary.
  `autopwn`/the solver generators are a recon + first-move accelerator,
  not a guaranteed exploit, see [`ARCHITECTURE.md`](ARCHITECTURE.md).
- A dependency (angr, pwntools, capstone, flare-capa, ...) having its own
  known CVE. Report those upstream; `pip-audit` already tracks them here
  (see `.github/workflows/ci.yml`).
