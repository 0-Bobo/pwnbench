from __future__ import annotations

import sys
from pathlib import Path

import pytest

from triage_web.loader import BinaryLoader

SAMPLES = Path(__file__).resolve().parent.parent / "samples"

# Make the per-package helper modules (_autopwn_helpers, _pcap_helpers,
# _crypto_helpers) importable from anywhere: sibling test modules in tests\
# and standalone selections import them without a package dir on sys.path.
for _pkg in ("autopwn", "pcap", "crypto"):
    _p = str(Path(__file__).resolve().parent / _pkg)
    if _p not in sys.path:
        sys.path.insert(0, _p)


@pytest.fixture(scope="session")
def sample_path() -> Path:
    return SAMPLES / "test_func_pe"


@pytest.fixture(scope="session")
def crackme_path() -> Path:
    return SAMPLES / "elf64_crackme"


@pytest.fixture(scope="session")
def pe_path() -> Path:
    return SAMPLES / "pe64_hello.exe"


@pytest.fixture(scope="session")
def null_section_reloc_path() -> Path:
    return SAMPLES / "null_section_reloc" / "check"


@pytest.fixture(scope="session")
def vuln_samples() -> dict[str, Path]:
    names = (
        "vuln_pie",
        "vuln_canary",
        "vuln_execstack",
        "vuln_fortify",
        "vuln_rwx",
        "nostrings",
        "nostrings_stripped",
        "nosections",
    )
    return {n: SAMPLES / n for n in names}


@pytest.fixture(scope="session")
def autopwn_samples() -> dict[str, Path]:
    names = (
        "memflag",
        "ret2win",
        "ret2libc",
        "ret2libc_csu",
        "keycheck",
        "keygate",
        "brute_pin",
        "smc",
        "uaf_service",
        "arith_check",
    )
    return {n: SAMPLES / n for n in names}


@pytest.fixture(scope="session")
def vm_samples() -> dict[str, Path]:
    return {"binary": SAMPLES / "vm_flag", "bytecode": SAMPLES / "vm_flag.bytecode"}


@pytest.fixture
def loader(sample_path: Path) -> BinaryLoader:
    ldr = BinaryLoader(str(sample_path))
    yield ldr
    ldr.close()


@pytest.fixture(scope="session", autouse=True)
def _trust_the_test_client_host():
    # httpx's TestClient always sends Host: testserver, which isn't a real
    # loopback name, so the DNS-rebinding Host check would reject every
    # request by default. Session-scoped so it's in place before any
    # module/class-scoped fixture that issues requests during its own setup
    # (e.g. test_web_api.py's module-scoped `client` fixture). Individual
    # tests override it with their own monkeypatch to exercise the real check.
    import os

    previous = os.environ.get("TRIAGE_TRUSTED_HOSTS")
    os.environ["TRIAGE_TRUSTED_HOSTS"] = "testserver"
    yield
    if previous is None:
        os.environ.pop("TRIAGE_TRUSTED_HOSTS", None)
    else:
        os.environ["TRIAGE_TRUSTED_HOSTS"] = previous
