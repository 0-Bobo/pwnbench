# Contributing

## Development setup

**Prerequisites:** Python 3.12+ and [uv](https://docs.astral.sh/uv/).

```bash
make dev        # installs uv (if missing), syncs deps + dev tools, installs pre-commit hooks
make check      # ruff lint + pytest, verify the setup
```

`make dev` runs `uv sync --all-extras --dev`, which pulls the heavy optional
backends (`angr`, `lief`, …) plus `py7zr` (7z archives) and `bcrypt` (the
Crypto panel's bcrypt tool). The `Makefile` sets `UV_PROJECT_ENVIRONMENT=.uv`, so
the uv env is `.uv`, not `.venv`; export the same variable when calling `uv`
directly. To work on the web core only:

```bash
uv sync --dev                       # runtime deps + dev tools, no extras
uv sync --extra analysis --dev      # + symbolic/CAPA backends
```

## Make targets

| target | action |
| --- | --- |
| `make sync` | sync dependencies with uv |
| `make test` | run pytest |
| `make lint` | `ruff check .` + `ruff format --check .` |
| `make format` | `ruff format .` + `ruff check --fix .` |
| `make check` | lint + test |
| `make coverage` | pytest with term/html/xml coverage (`--cov=triage_web`) |
| `make clean` | remove caches and build artifacts |

## Layout

- `triage_web/`: the FastAPI package (`main.py` / `python -m triage_web`).
  This is the package that ships and is covered by tests.
- `tests/`: pytest suite (`test_engine.py` locks decompiler/engine behaviour).
  `test_web_api.py` pins the served `index.html`'s `aria-label` count and its
  `if (!r.ok)` guard count: add an icon-only control or a guarded fetcher and the
  pin changes in the same commit. `test_web_ui.py` runs the page script with
  Node.js and is skipped when `node` is not installed.
- `archives`, `pcap*`, `crypto/` and the tracer are inside the 100% coverage
  gate. A new Crypto strategy is a `Strategy(...)` row in `crypto/registry.py`
  with positive and negative fixtures; a new manual tool is a `@tool(...)`
  function in `crypto/tools_*.py` with a test in the matching
  `tests/test_crypto_tools_*.py`. Crypto code must never execute challenge
  input.
- `samples/`: test binaries; excluded from lint.

## Auto-solver (`autopwn`) conventions

- **Wording:** `autopwn` is a *recon + first-move accelerator*, not a solver.
  In the CHANGELOG and docstrings, a strategy **surfaces**, **ranks**, or
  **recovers parameters**. It does not "solve end to end" or "land every
  time". A recovered flag is a bonus; the ranked plan and the scaffold are
  the product. Describe only what the tool does, so it does not get
  over-trusted mid-competition.
- **Confidence:** when a strategy returns a `flag`, set `Attempt.confidence`
  (`"solved"` verified, `"likely"`, `"guess"`). The orchestrator defaults it to
  `"solved"` if unset; a guess must say so.
- **Coverage:** the shipped web surface is gated at `fail_under = 100` (met: the
  2026-12-14 Linux run measured 100%). The
  `strat_*` / `capa_scan` layer is `omit`-ed because it drives the heavy
  backends. A file joins that `omit` list **only in the same commit that
  adds a golden-output regression test for it** (`tests/test_golden_recon.py`
  for the deterministic recon path; a checked-in fixture + expected artifact
  for strategy output). Check the real number any time with `make coverage-strat`
  (report-only, no gate). Measured 2026-11-27: **74%** of the
  strategy layer, with `strat_stackcmp` (19%) and `strat_secretleak` (23%) the
  weak points.

## Before committing

```bash
make format
make check
```

Pre-commit hooks (ruff + ruff-format + whitespace/EOF/yaml checks) run
automatically on `git commit`. Run them by hand with:

```bash
uv run pre-commit run --all-files
```

## Dependencies

```bash
uv add <pkg>                        # runtime dependency
uv add --optional analysis <pkg>    # optional-dependency group
uv add --dev <pkg>                  # dev tool
```

`uv.lock` is committed. `uv add` / `uv lock` updates it, so commit the
change alongside the `pyproject.toml` edit. CI installs with `--frozen`.

## Commit messages

Conventional commits: `feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`.

## Pull requests

CI (`.github/workflows/ci.yml`) must pass on Python 3.12 and 3.13: lint,
tests, and coverage. Keep PRs focused.
