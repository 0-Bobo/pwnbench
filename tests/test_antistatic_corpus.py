"""Phase 33 anti-static corpus harness.

Each entry in ``CORPUS`` is a purpose-built sample under ``samples/`` that
guards a machine-checkable ground truth behind one anti-analysis
technique. Cases assert recovery once their phase lands, and stay red
(asserting the gap) until then:

    opaque_predicates       -> Phase 34 GREEN (opaque-predicate resolution)
    junk_insertion          -> Phase 34 GREEN (junk-resync beyond eb01/7x01)
    control_flow_flattening -> Phase 34 GREEN (flattened-CFG recovery)
    api_hashing             -> Phase 35 GREEN (dlsym resolution under emulation)
    string_encryption       -> Phase 35 GREEN (emulate capture of the decrypt loop)
    tiny_vm                 -> Phase 35 GREEN (embedded-bytecode devirtualization)
    smc_variant             -> Phase 35 GREEN (position-indexed keyed unwrap)

The cases deliberately exercise only the static surface (loader, engine,
direct strategy calls) so they run without a Linux exec host and without
the dynamic strategies. The Phase 35 api_hashing/string_encryption
recoveries ride the unicorn emulate strategy - those two cases skip when
the optional extra is absent; everything else stays dependency-free.

``test_ground_truth_runtime`` complements them (Linux-gated): it runs each
sample and asserts the embedded flag is printed, proving the corpus
itself is correct so the red cases above measure engine gaps, not
broken samples.
"""

from __future__ import annotations

import platform
import re
from collections import Counter
from pathlib import Path

import pytest

from triage_web.autopwn import runner, strat_smc
from triage_web.autopwn.strat_emulate import HAS_UNICORN, emulate_for_flag
from triage_web.autopwn.strat_static_strings import solve_static_strings
from triage_web.autopwn.strat_vm_lift import solve_vm_lift
from triage_web.engine import Disassembler
from triage_web.loader import BinaryLoader

SAMPLES = Path(__file__).resolve().parents[1] / "samples"

# Registry: sample -> technique -> ground truth. The checker lives in the
# test function of the same name; ``fixed_by_phase`` names the phase whose
# work turns that case green.
CORPUS: dict[str, dict[str, str | int]] = {
    "opaque_predicates": {
        "technique": "opaque predicates",
        "flag": "flag{opaque_pruned}",
        "ground_truth": "tautology-guarded decoy branches never execute; one live path prints the flag",
        "fixed_by_phase": 34,
    },
    "junk_insertion": {
        "technique": "junk insertion",
        "flag": "flag{junk_skipped}",
        "ground_truth": "no instruction exists inside the junk blocks (eb disp>6, 0F 84 rel32, e9 rel32 skipped)",
        "fixed_by_phase": 34,
    },
    "control_flow_flattening": {
        "technique": "control-flow flattening",
        "flag": "flag{cfg_unflattened}",
        "ground_truth": "true CFG is a linear 0xC0FFEE byte-check chain, not the dispatcher loop",
        "fixed_by_phase": 34,
    },
    "api_hashing": {
        "technique": "API hashing",
        "flag": "flag{api_unhashed}",
        "ground_truth": "djb2 table resolves puts; no API name in imports or .rodata",
        "fixed_by_phase": 35,
    },
    "string_encryption": {
        "technique": "string encryption",
        "flag": "flag{strings_decrypted}",
        "ground_truth": "rolling-key blob decrypts to the flag; no plaintext anywhere",
        "fixed_by_phase": 35,
    },
    "tiny_vm": {
        "technique": "tiny VM",
        "flag": "flag{vm_devirtualized}",
        "ground_truth": "bytecode (stored XOR 0xA5) recomputes the flag and folds digest 0x3c",
        "fixed_by_phase": 35,
    },
    "smc_variant": {
        "technique": "SMC (position-dependent)",
        "flag": "flag{smc_rolled}",
        "ground_truth": "payload stored ror8-by-(i&7) then XOR 0x5D; decode key rotates with position",
        "fixed_by_phase": 35,
    },
}


@pytest.fixture
def make_loader():
    """BinaryLoader factory that closes every loader it created on teardown.

    LIEF objects raise during interpreter GC if left unclosed, and pytest
    attributes that unraisable exception to whatever test is running.
    """
    created: list[BinaryLoader] = []

    def _make(name: str) -> BinaryLoader:
        ldr = BinaryLoader(str(SAMPLES / name))
        created.append(ldr)
        return ldr

    yield _make
    for ldr in created:
        ldr.close()


def _raw(name: str) -> bytes:
    return (SAMPLES / name).read_bytes()


def _function_code(ldr: BinaryLoader, func: str) -> tuple[bytes, int]:
    """Slice a function's bytes via its symtab entry (samples are not stripped)."""
    syms = {s["name"]: s for s in ldr.get_symbols() if s["type"] == "STT_FUNC"}
    sym = syms[func]
    code = ldr.read_vaddr(sym["address"], sym["size"])
    assert code, f"no bytes for {func}"
    return code, sym["address"]


def _known_calls(ldr: BinaryLoader) -> dict[int, str]:
    return {address: name for name, address in ldr.get_functions()}


def _decompile_main(ldr: BinaryLoader, func: str = "main") -> str:
    d = Disassembler()
    code, base = _function_code(ldr, func)
    known = _known_calls(ldr)
    analysis = d.analyze_function(code, base, known)
    # read_mem gives the decompiler the same binary access the server route
    # has; the flattened-dispatcher recovery needs it for the jump table.
    return d.decompile_function(analysis, known, read_mem=ldr.read_vaddr)


# ---------------------------------------------------------------------------
# Recovery cases (flipped per phase - see module docstring)
# ---------------------------------------------------------------------------


def test_opaque_predicates_prunes_dead_path(make_loader) -> None:
    """Phase 34: opaque-predicate resolution.

    Ground truth: decoy()/decoy2() are tautology-guarded (e.g.
    (x*(x+1))&1 == 0) and never run. The prover proves the predicates by
    GF(2) parity algebra, so the decompiler keeps only the live flag path.
    """
    ldr = make_loader("opaque_predicates")
    code = _decompile_main(ldr)
    assert "decoy" not in code, "opaque-guarded dead path still shown as reachable"
    assert "win()" in code, "live flag path lost while pruning decoys"
    d = Disassembler()
    fcode, base = _function_code(ldr, "main")
    calls = d.analyze_function(fcode, base, _known_calls(ldr))["calls"]
    call_names = {c.get("name", "") for c in calls}
    assert not any("decoy" in n for n in call_names), "dead decoy calls not filtered from call map"
    assert "win" in call_names
    # the flag itself stays hidden from the string surface
    assert not any("flag{" in s for s in ldr.get_strings())


def test_junk_insertion_skip_junk_swallows_all_forms(make_loader) -> None:
    """Phase 34: junk-resync beyond eb01/7x01.

    Ground truth: no instruction exists inside any junk block. Junk jumps
    come in eb rel8 (disp up to 10), 0F 84 rel32 and e9 rel32 forms; the
    skipped blocks carry 0x2222222222222222- (old handled forms) and
    0x1111111111111111-shaped (new forms) movabs markers that must never
    decode as code.
    """
    ldr = make_loader("junk_insertion")
    code, base = _function_code(ldr, "main")
    insns = Disassembler().disassemble(code, base, skip_junk=True)
    ops = [i["op_str"] for i in insns]
    assert not any("0x1111111111111111" in op for op in ops), (
        "eb>6 / 0F 84 / e9 junk forms still decode their marker blobs"
    )
    assert not any("0x22222222" in op for op in ops), "handled eb/7x rel8 forms are mis-decoded - skip_junk regressed"
    # the real instruction chain around the junk must survive intact
    assert any(i["mnemonic"] == "mov" and i["op_str"] == "rax, 1" for i in insns), (
        "real post-junk instruction lost by over-eager skipping"
    )
    assert any("qword ptr [rbp - 8], 1" in i["op_str"] for i in insns), (
        "real compare before the win() call lost by over-eager skipping"
    )


def test_control_flow_flattening_recovers_linear_chain(make_loader) -> None:
    """Phase 34: flattened-CFG recovery.

    Ground truth: the checker is a linear compare chain (acc&0xff == 0xee,
    then 0x11, then 0xd1, then win()) with no back-edge. The decompiler
    resolves the dispatcher's .rodata jump table (read_mem) and re-emits
    the case bodies as structured nested ifs in source order.
    """
    code = _decompile_main(make_loader("control_flow_flattening"))
    gotos = re.findall(r"goto (L_\d+)", code)
    assert len(gotos) <= 3, "dispatcher still decompiles as goto soup"
    repeats = Counter(gotos).most_common(1)[0][1] if gotos else 0
    assert repeats < 2, "dispatch back-edge still duplicated"
    # the linear check order must be visible, ending in the flag call
    positions = [code.find(marker) for marker in ("0xee", "0x11", "0xd1", "win()")]
    assert all(p >= 0 for p in positions), f"check chain incomplete: {positions}"
    assert positions == sorted(positions), f"check order not linear: {positions}"


@pytest.mark.skipif(not HAS_UNICORN, reason="unicorn optional extra not installed")
def test_api_hashing_emulate_resolves_hashed_call(make_loader) -> None:
    """Phase 35: API-hash resolution.

    Ground truth: a djb2 table resolves puts at runtime; the plaintext
    name never enters the import surface or the image. Recovery: unicorn
    emulation stubs dlsym, resolves the decoded name against the built-in
    libc handlers, and the flag flows through the resolved pointer to
    stdout with the callee named in the trace.
    """
    ldr = make_loader("api_hashing")
    raw = _raw("api_hashing")
    imports = {i["name"].split("@")[0] for i in ldr.get_imports()}
    # at rest the name stays hidden: recon import surface, image and the
    # decompiled indirect call
    assert "puts" not in imports, "hash resolution landed in recon"
    assert b"\x00puts\x00" not in raw
    code = _decompile_main(ldr)
    assert "puts" not in code, "decompiler named the hashed call statically"
    r = emulate_for_flag(str(SAMPLES / "api_hashing"))
    assert r.ok, r.reason
    assert r.flag == "flag{api_unhashed}", "dlsym-resolved call did not carry the flag"
    assert "call puts() [dlsym]" in r.trace_tail, "resolved callee never named in the trace"


@pytest.mark.skipif(not HAS_UNICORN, reason="unicorn optional extra not installed")
def test_string_encryption_emulate_recovers_plaintext(make_loader) -> None:
    """Phase 35: string-decrypt recovery.

    Ground truth: a rolling-key blob (rol3 of flag[i] ^ (0xA7+i)) decrypts
    to the flag inside a stack buffer. Recovery: unicorn emulation runs
    the decrypt loop and captures the plaintext - as stdout via puts and
    as a decrypted_buffer evidence row from the post-run memory scan.
    """
    name = "string_encryption"
    ldr = make_loader(name)
    # at rest the blob stays encrypted: loader scan and the flag extractor
    assert not any("flag{" in s for s in ldr.get_strings())
    assert runner.extract_flags(_raw(name)) == []
    # static_strings stays empty too - recovery rides emulation, not statics
    r = solve_static_strings(str(SAMPLES / name))
    assert not r.ok
    assert r.flag is None, "static surface should stay encrypted; recovery is emulate's job"
    r = emulate_for_flag(str(SAMPLES / name))
    assert r.ok, r.reason
    assert r.flag == "flag{strings_decrypted}", "decrypt loop not recovered under emulation"
    assert any(e.get("kind") == "decrypted_buffer" for e in r.evidence), (
        "decrypted plaintext buffer not captured as evidence"
    )


def test_tiny_vm_devirtualizer_lifts_program(make_loader) -> None:
    """Phase 35: devirtualization.

    Ground truth: the XOR 0xA5-encoded bytecode recomputes the flag and
    folds digest 0x3c. Recovery: the vm_lift strategy scans the
    non-executable data sections for a bytecode-like blob, sweeps the
    XOR key, and interprets the 7-op stack-VM program statically
    (clean HALT, OUT buffer carries the flag).

    Limitation noted per the roadmap: the embedded program is straight-
    line with a single guard branch - deliberately minimal, but it still
    exercises loader, disassembler and static strategies end to end.
    """
    name = "tiny_vm"
    ldr = make_loader(name)
    raw = _raw(name)
    assert not any("flag{" in s for s in ldr.get_strings())
    assert runner.extract_flags(raw) == []
    assert b"flag{" not in raw
    code = _decompile_main(ldr, "vm_run")
    assert "flag{" not in code, "decompiler should not see through the dispatch loop"
    r = solve_vm_lift(str(SAMPLES / name))
    assert r.ok, r.reason
    assert r.flag == "flag{vm_devirtualized}", "embedded bytecode not lifted"
    assert r.key == 0xA5, f"unexpected XOR key {r.key!r}"
    assert r.ops > 100, f"interpreted too few ops ({r.ops}) - program not fully lifted"


def test_smc_variant_keyed_transform_unwraps() -> None:
    """Phase 35: keyed/position-dependent unpack.

    Ground truth: the payload is stored ror8-by-(i&7) then XOR 0x5D - a
    position-dependent transform the position-independent tables miss.
    Recovery: strat_smc's keyed family sweeps candidate data runs across
    ``rol8(x ^ k, (i + phase) & 7)`` decode maps and unwraps the payload
    statically.

    Scope note: the full-pipeline "smc" strategy (registry.py) layers a
    gdb dynamic dump on top of solve_smc; that dynamic path is Phase 36
    territory and deliberately out of harness here.
    """
    name = "smc_variant"
    raw = _raw(name)
    # at rest the stored payload yields no flag to the extractor
    assert runner.extract_flags(raw) == []
    r = strat_smc.solve_smc(str(SAMPLES / name))
    assert r.ok, r.reason
    assert r.flag == "flag{smc_rolled}", "position-dependent SMC not unwrapped statically"
    assert "i&7" in (r.transform or ""), "recovered by accident, not by the position-indexed family"


# ---------------------------------------------------------------------------
# Registry sanity + corpus ground truth (proves the samples themselves work)
# ---------------------------------------------------------------------------


def test_corpus_registry_sane() -> None:
    assert len(CORPUS) == 7
    techniques = {e["technique"] for e in CORPUS.values()}
    assert len(techniques) == 7
    for name in CORPUS:
        assert (SAMPLES / name).is_file(), f"missing built sample: {name}"
        assert CORPUS[name]["fixed_by_phase"] in (34, 35)


@pytest.mark.parametrize("name", sorted(CORPUS))
def test_ground_truth_runtime(name: str) -> None:
    """Run each sample and assert the embedded flag is printed (Linux-gated)."""
    if platform.system() != "Linux":
        pytest.skip("non-Linux host: cannot execute ELF samples")
    rr = runner.run_target(str(SAMPLES / name), timeout=15)
    assert rr.returncode == 0, f"{name} exited {rr.returncode}: {rr.stderr!r}"
    flag = str(CORPUS[name]["flag"]).encode()
    assert flag in rr.stdout, f"{name} did not print {flag!r}: got {rr.stdout!r}"
