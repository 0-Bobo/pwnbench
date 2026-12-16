from __future__ import annotations

import re

import pytest
from fastapi.testclient import TestClient

from triage_web import analysis, server
from triage_web.loader import BinaryLoader
from triage_web.rop import ROPEngine

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module")
def client(sample_path) -> TestClient:
    with TestClient(server.app) as c:
        resp = c.post("/api/load", data={"path": str(sample_path)})
        assert resp.status_code == 200, resp.text
        assert resp.json()["status"] == "ok"
        yield c


def test_health_reports_dependency_flags() -> None:
    body = TestClient(server.app).get("/api/health").json()
    assert body["status"] == "ok"
    assert {"pyelftools", "pefile", "capstone", "lief"} <= body["deps"].keys()


def test_status_reports_every_engine_with_native_or_missing_availability() -> None:
    body = TestClient(server.app).get("/api/status").json()
    ids = {e["id"] for e in body["engines"]}
    assert {"capstone", "pyelftools", "pefile", "lief", "capa", "angr", "z3", "unicorn", "triton", "pwntools"} <= ids
    for e in body["engines"]:
        assert isinstance(e["installed"], bool)
        assert e["availability"] in {"native", "missing"}
        assert e["installed"] == (e["availability"] != "missing")
    assert body["runtime"]["platform"]


def test_status_install_runs_pip_for_a_known_engine(monkeypatch) -> None:
    calls = {}

    class _FakeProc:
        returncode = 0
        stdout = "Successfully installed z3-solver-4.12\n"
        stderr = ""

    def fake_run(cmd, **kwargs):
        calls["cmd"] = cmd
        return _FakeProc()

    monkeypatch.setattr(server.subprocess, "run", fake_run)
    resp = TestClient(server.app).post("/api/status/install", json={"id": "z3"})
    assert resp.status_code == 200
    body = resp.json()
    assert body == {"ok": True, "returncode": 0, "timed_out": False, "output": _FakeProc.stdout}
    assert calls["cmd"][:3] == [server.sys.executable, "-m", "pip"]
    assert "z3-solver>=4.12" in calls["cmd"]


def test_status_install_reports_a_failed_pip_run(monkeypatch) -> None:
    class _FakeProc:
        returncode = 1
        stdout = ""
        stderr = "ERROR: no matching distribution\n"

    monkeypatch.setattr(server.subprocess, "run", lambda cmd, **kw: _FakeProc())
    body = TestClient(server.app).post("/api/status/install", json={"id": "angr"}).json()
    assert body["ok"] is False
    assert body["returncode"] == 1
    assert "no matching distribution" in body["output"]


def test_status_install_rejects_an_unknown_engine_id() -> None:
    resp = TestClient(server.app).post("/api/status/install", json={"id": "not-a-real-engine"})
    assert resp.status_code == 400


def test_status_install_triton_targets_the_concolic_package(monkeypatch) -> None:
    # `pip install triton` on PyPI is OpenAI's GPU Triton compiler, not the
    # Quarkslab concolic engine; both import as `triton`, so installing the
    # wrong one would satisfy the probe and break every strategy call.
    calls = {}

    class _FakeProc:
        returncode = 0
        stdout = "Successfully installed triton-library-1.0.0\n"
        stderr = ""

    def fake_run(cmd, **kwargs):
        calls["cmd"] = cmd
        return _FakeProc()

    monkeypatch.setattr(server.subprocess, "run", fake_run)
    resp = TestClient(server.app).post("/api/status/install", json={"id": "triton"})
    assert resp.status_code == 200
    assert resp.json()["ok"] is True
    assert "triton-library>=0.9" in calls["cmd"]
    assert not any(spec.split(">")[0].split("=")[0] == "triton" for spec in calls["cmd"] if spec.startswith("triton"))


def test_installable_packages_pin_pyproject_specs_and_stay_openai_free() -> None:
    from triage_web.server import _INSTALLABLE_PACKAGES

    assert _INSTALLABLE_PACKAGES["triton"] == ["triton-library>=0.9"]
    assert _INSTALLABLE_PACKAGES["py7zr"] == ["py7zr>=1.1.0"]
    assert _INSTALLABLE_PACKAGES["cryptography"] == ["cryptography==50.0.1"]
    assert _INSTALLABLE_PACKAGES["bcrypt"] == ["bcrypt>=4.1"]
    assert all(spec != "triton" for specs in _INSTALLABLE_PACKAGES.values() for spec in specs)


def test_status_panel_installable_set_matches_the_server_map() -> None:
    from triage_web.server import _INSTALLABLE_PACKAGES

    resp = TestClient(server.app).get("/")
    line = next(line for line in resp.text.splitlines() if "const INSTALLABLE_ENGINES = new Set" in line)
    for eid in _INSTALLABLE_PACKAGES:
        assert f"'{eid}'" in line, eid
    for system_tool in ("gdb", "tshark", "editcap"):
        assert f"'{system_tool}'" not in line


def test_status_install_reports_a_timed_out_pip_run(monkeypatch) -> None:
    def fake_run(cmd, **kwargs):
        raise server.subprocess.TimeoutExpired(cmd, kwargs.get("timeout"), output="Collecting angr\n")

    monkeypatch.setattr(server.subprocess, "run", fake_run)
    body = TestClient(server.app).post("/api/status/install", json={"id": "angr"}).json()
    assert body == {"ok": False, "returncode": None, "timed_out": True, "output": "Collecting angr\n"}


def test_index_status_panel_renders_native_or_missing_availability() -> None:
    resp = TestClient(server.app).get("/")
    assert '<span class="badge badge-low">Installed</span>' in resp.text
    assert '<span class="badge badge-crit">Missing</span>' in resp.text
    assert "const badge = AVAILABILITY_BADGES[e.availability] || AVAILABILITY_BADGES.missing;" in resp.text
    assert "AVAILABILITY_BADGES[e.installed" not in resp.text
    assert 'onclick="loadStatus(true)"' in resp.text
    assert "async function installEngine(id)" in resp.text
    assert "fetch('/api/status/install'" in resp.text
    assert "fetch('/api/status' + (refresh ? '?refresh=1' : ''))" in resp.text
    assert "function onShowStatus() { loadStatus(); }" in resp.text
    assert 'onclick="loadStatus()"' not in resp.text


def test_index_serves_the_spa_uncached() -> None:
    resp = TestClient(server.app).get("/")
    assert resp.status_code == 200
    assert resp.headers["cache-control"] == "no-store"
    assert "<!DOCTYPE html>" in resp.text


def test_index_carries_csp_and_nosniff_headers() -> None:
    resp = TestClient(server.app).get("/")
    csp = resp.headers["content-security-policy"]
    assert csp == server.CSP_POLICY
    assert "script-src 'self' 'unsafe-inline'" in csp
    assert "font-src 'self' data:" in csp
    assert "object-src 'none'" in csp
    assert "frame-ancestors 'none'" in csp
    assert resp.headers["x-content-type-options"] == "nosniff"


def test_index_is_self_contained_with_embedded_fonts() -> None:
    resp = TestClient(server.app).get("/")
    assert "<style>" in resp.text
    assert "data:font/woff2;base64," in resp.text
    assert 'rel="stylesheet"' not in resp.text


def test_index_has_accessible_labels_on_icon_only_controls() -> None:
    resp = TestClient(server.app).get("/")
    # Phase-30 Network panel (30-04): +2 icon-only labels (the Network
    # sidebar button, Toggle raw hex view), 40 → 42, refreshed in the same
    # commit as the panel (the 27-01 → 28 → 29 → 30 refresh chain).
    # Network Packets subview: +1 (the display filter input) - 54 -> 55, same
    # commit as the subview; the guard count is unchanged (it reuses pcapGet).
    # Autopwn run inputs: +2 (program arguments, fixed stdin) - 59 -> 61.
    # Binwalk panel: +1 (the sidebar button; Scan and Carve carry text) - 61 -> 62.
    # Autopwn SSE panel: +3 (cancel button, budget, stdin) - 62 -> 65.
    # Global flag format box: +2 (recent formats select, format input) - 65 -> 67.
    # APK contents view: +1 (the DEX class search input) - 67 -> 68, same
    # change that added the search box to the archive panel's apk branch.
    # Memviz telemetry rework: +6 net (the old panel's three icon-only labels
    # and the trace sidebar entry stay; the playhead adds start/stop/play/
    # step-back/step-forward/speed/ring-depth/live-edge/table-mode and keeps
    # close-inspector) - 68 -> 74.
    assert resp.text.count('aria-label="') == 74
    labels = (
        "Autopwn",
        "Overview",
        "Functions",
        "Decompiler",
        "Disassembly",
        "Hex",
        "Imports & Strings",
        "Exploit",
        "Capabilities",
        "Cross-refs",
        "Shut down",
        "Engines",
        "About",
        "Toggle offset / virtual-address mode",
        "Previous page",
        "Next page",
        "Find next",
        "Find previous",
        "Search functions",
        "Address to disassemble",
        "Go to address",
        "Find hex bytes or string",
        "Search ROP gadgets",
        "Search strings",
        "Search imports",
        "Address to look up cross references",
        "Autopwn budget in seconds",
        "Decrease budget",
        "Increase budget",
        "Companion label",
        "Program arguments for the binary, leave blank for none",
        "Fixed stdin text to feed the binary, leave blank for none",
        # Archive-tree row controls (28-03): each dynamic label contributes
        # exactly one aria-label template to the served source, so the pinned
        # strings include the template tail up to the closing quote.
        "Load member ' + escAttr(m.path) + '",
        "Browse nested archive ' + escAttr(m.path) + '",
        "Toggle member tree expansion ' + escAttr(m.path) + '",
        # Memory Map panel (29-02): the sidebar panel button and the two
        # icon-only in-panel controls (Start/Stop trace are text buttons).
        "Memory Trace",
        "Toggle 2D list view",
        "Close inspector",
        # Memviz telemetry rework: the playhead transport (Start/Stop carry
        # visible text; play, stepping, speed, ring depth, the live-edge jump
        # and the scrub input itself are icon-only) plus the tables-mode
        # toggle.
        "Play or pause snapshot replay",
        "Step one snapshot back",
        "Step one snapshot forward",
        "Replay speed",
        "Snapshot ring depth",
        "Jump playhead to the live edge",
        "Trace snapshot timeline",
        # Network panel (30-04): the sidebar panel button and the one
        # icon-only in-panel control (Extract/Load are text links).
        "Network",
        "Toggle raw hex view",
        # Phase-30 follow-up (furto/nw-intro feedback): the Network panel's
        # client-side Clear control (no new fetcher, guard count unchanged).
        "Clear loaded capture",
        # Collapsible sidebar (operator feedback: icon-only is opaque to new
        # users): the toggle at the top of the rail.
        "Toggle sidebar",
        "Crypto",
        # Phase 32 Network findings filters (live baseline 45 -> +2: the strategy
        # select and the text input; the verified checkbox sits in a visible label).
        "Filter findings by strategy",
        "Filter findings by text",
        # Phase 33 Network TLS and Files subviews (live baseline 47 -> +4: the two
        # selects and two text inputs; Download is a text button).
        "Filter TLS records by type",
        "Filter TLS records by text",
        "Filter files by type",
        "Filter files by text",
        "Display filter",
        "TLS key log text",
        # Crypto tab rework (live baseline 51 -> +3: the tool search input and the
        # two source/output textareas; the file pickers and Run buttons carry text).
        "Search crypto tools",
        "Source file contents",
        "Output or ciphertext contents",
        # Binwalk panel (sidebar button only; Scan and Carve are text buttons).
        "Binwalk",
    )
    for label in labels:
        assert f'aria-label="{label}"' in resp.text


def test_index_wires_hash_based_panel_routing() -> None:
    resp = TestClient(server.app).get("/")
    assert "function activatePanel(" in resp.text
    assert "if (!panel) return;" in resp.text
    assert "history.pushState(null, '', '#' + name);" in resp.text
    assert "addEventListener('hashchange'" in resp.text


def test_index_escapes_the_imports_library_cell() -> None:
    resp = TestClient(server.app).get("/")
    assert "'</td><td style=\"color:var(--text-dim)\">' + esc(i.library || '') + '</td>" in resp.text
    assert "'</td><td style=\"color:var(--text-dim)\">' + (i.library || '') + '</td>" not in resp.text


def test_index_escapes_the_disasm_mnemonic_cell() -> None:
    resp = TestClient(server.app).get("/")
    assert "'<td class=\"mnem\" style=\"color:' + i.color + '\">' + esc(i.mnemonic) + '</td>" in resp.text
    assert "'<td class=\"mnem\" style=\"color:' + i.color + '\">' + i.mnemonic + '</td>" not in resp.text


def test_index_jump_links_use_a_quote_safe_dataset_pattern() -> None:
    resp = TestClient(server.app).get("/")
    assert "function escAttr(s) {" in resp.text
    win_link = 'data-name="\' + escAttr(w.name) + \'" onclick="showCodeWithSearch(this.dataset.name);return false"'
    ovf_link = 'data-name="\' + escAttr(s.function) + \'" onclick="showCodeWithSearch(this.dataset.name);return false"'
    vuln_link = 'data-name="\' + escAttr(f.name) + \'" onclick="showCodeWithSearch(this.dataset.name);return false"'
    assert win_link in resp.text
    assert ovf_link in resp.text
    assert vuln_link in resp.text
    assert 'onclick="showCodeWithSearch(\\\'"+esc(w.name)+"\\\');return false"' not in resp.text
    assert 'onclick="showCodeWithSearch(\\\'"+esc(s.function)+"\\\');return false"' not in resp.text
    assert 'onclick="showCodeWithSearch(\\\'"+esc(f.name)+"\\\');return false"' not in resp.text


def test_index_adds_a_companion_control_without_resetting_panels() -> None:
    resp = TestClient(server.app).get("/")
    assert 'id="add-companion-btn"' in resp.text
    assert 'id="header-companions"' in resp.text
    assert "function renderCompanions(" in resp.text
    assert "function addCompanionDialog(" in resp.text
    assert "function handleCompanionFile(" in resp.text
    assert "function removeCompanion(" in resp.text

    text = resp.text
    start_handle = text.index("function handleCompanionFile(")
    start_remove = text.index("function removeCompanion(")
    assert start_handle < start_remove
    handle_body = text[start_handle:start_remove]
    assert "resetPanels()" not in handle_body

    next_fn = text.index("function ", start_remove + len("function removeCompanion("))
    remove_body = text[start_remove:next_fn]
    assert "resetPanels()" not in remove_body


def test_index_companion_chip_uses_the_quote_safe_dataset_pattern() -> None:
    resp = TestClient(server.app).get("/")
    assert "data-label=\"' + escAttr(label) + '\"" in resp.text
    assert 'onclick="removeCompanion(this.dataset.label);return false"' in resp.text
    assert "esc(label) + ': ' + esc(name)" in resp.text


def test_index_load_and_unload_clear_the_companion_chip_row() -> None:
    resp = TestClient(server.app).get("/")
    assert resp.text.count("renderCompanions({})") >= 2


def test_index_response_ok_guard_covers_every_load_fetcher() -> None:
    resp = TestClient(server.app).get("/")
    guard = "if (!r.ok) { const e = await r.json(); throw new Error(e.detail || r.statusText); }"
    # 30-04 adds three guarded fetchers in the Network panel: POST
    # /api/pcap/analyze, GET /api/pcap/stream/<cid>/<n>, POST
    # /api/pcap/extract/<cid>/<n>: 19 → 22, same commit as the panel.
    # 31-05 adds two in the Crypto panel: POST /api/crypto/analyze and
    # GET /api/crypto/result/<id>: 22 → 24, same commit as the panel.
    # 33 adds one in the Network panel: pcapGet for the TLS record list and
    # detail routes - 24 -> 25, same commit as the TLS/Files subviews.
    # Crypto tab rework adds cryptoFetchJson, the one guarded helper behind the
    # tools catalog, strategies list, tool run and manual strategy run routes -
    # 25 -> 26, same commit as the UI.
    # GET /api/libraries (needed-libraries panel in Imports & Strings) adds one
    # guarded fetcher, loadLibraries - 28 -> 29, same commit as the panel.
    # Global flag format box adds one guarded fetcher, saveFlagFormat - 29 -> 30.
    assert resp.text.count(guard) == 30


def test_index_crypto_panel_joins_the_sidebar_and_escapes_every_render_site() -> None:
    text = TestClient(server.app).get("/").text
    assert 'data-panel="crypto"' in text
    assert 'id="panel-crypto"' in text
    assert "window.onShowCrypto" in text
    assert "'/api/crypto/analyze'" in text
    assert "'/api/crypto/result/'" in text
    assert "No stored crypto analysis" in text
    assert "full math backends" in text and "reduced math backends" in text
    start = text.index("function renderCrypto(")
    body = text[start : text.index("async function onShowCrypto(", start)]
    assert "esc(r.detail)" in body
    assert "esc(p.why)" in body
    assert "esc(sig)" in body
    assert "+ r.detail +" not in body
    assert "+ p.why +" not in body
    assert "+ sig +" not in body
    helpers = text[text.index("function cryptoParamsHtml(") : start]
    assert "esc(kv[0])" in helpers and "esc(cryptoParamValue(kv[1]))" in helpers
    assert "esc(flag)" in helpers
    reset_start = text.index("function resetPanels(")
    reset_body = text[reset_start : text.index("function ", reset_start + 20)]
    assert "_cryptoState" not in reset_body


def test_index_memviz_panel_wires_the_trace_frontend() -> None:
    resp = TestClient(server.app).get("/")
    text = resp.text
    # The Memory Map panel joins the sidebar/panel system (auto-wired by the
    # unmodified activatePanel via the window.onShowMemviz hook: module-scope
    # code assigns its entry point onto window because inline module scope is
    # isolated from the classic script). The telemetry rework made it a
    # single-canvas bench driven by the SSE feed with one playhead that
    # scrubs recorded snapshots and tails the live stream; the old WebGL
    # probe and its hand-rebound three.js namespace are gone.
    assert 'data-panel="memviz"' in text
    assert 'id="panel-memviz"' in text
    assert "window.onShowMemviz" in text
    assert "'/api/trace/stream?max_snapshots='" in text
    assert 'id="memviz-canvas"' in text
    assert "getContext('2d')" in text
    assert "getContext('webgl" not in text
    assert "THREE" not in text
    assert "Start trace" in text
    assert "Stop trace" in text
    assert 'id="memviz-timeline"' in text
    assert 'id="memviz-play"' in text
    # Empty states are explicit placeholders, never a blank frame (A-29-9).
    assert "No trace yet. Press Start trace." in text
    assert "No snapshot. Press Start trace." in text


def test_index_vendors_no_third_party_scripts() -> None:
    resp = TestClient(server.app).get("/")
    text = resp.text
    # The memviz telemetry rework removed the inline three.js vendor block
    # (670,681 bytes, MIT license header): the replay path is a single 2D
    # canvas, so the page ships zero third-party script bytes and exactly
    # one first-party module block, still with no CDN and no external
    # script tags of any kind.
    assert text.count("<script src=") == 0
    assert text.count('<script type="module">') == 1
    assert "THREE" not in text
    assert "Copyright 2010-2023 Three.js Authors" not in text


def test_index_memviz_module_renders_target_strings_escaped() -> None:
    resp = TestClient(server.app).get("/")
    text = resp.text
    # Target-derived strings in the memviz module (frame names, region
    # paths, heap tags, inspector addresses) cross the mvEsc() boundary at
    # every innerHTML sink, like every other target-derived cell.
    start = text.index('<script type="module">')
    body = text[start : text.index("</script>", start)]
    # Positive pairs: the tables-mode frame-name cell, the tables-mode
    # region-path cell, the inspector region path, and the inspector heap
    # addresses.
    assert "'<tr><td>' + mvEsc(f.name || '(unknown)')" in body
    assert "mvEsc(r.path || '')" in body
    assert "(r.path ? mvEsc(r.path) : 'anonymous')" in body
    assert "mvEsc(mvHex2(r.lo))" in body
    # Negative pairs: no raw innerHTML concatenation of snapshot fields.
    assert "+ MV.latest" not in body
    assert "+ f.name +" not in body
    assert "+ r.path +" not in body


def test_index_archive_panel_is_the_third_state_with_inspect_first_upload() -> None:
    resp = TestClient(server.app).get("/")
    text = resp.text
    # D-04: the archive tree is a third state inside panel-info, no new tab,
    # no sidebar data-panel value, no hash route.
    assert 'id="info-archive"' in text
    assert 'data-panel="archive"' not in text
    for fn in (
        "function inspectArchive(",
        "function extractMember(",
        "function loadArchiveMember(",
        "function browseNestedArchive(",
        "function renderArchiveTree(",
    ):
        assert fn in text

    # handleFile routes every picked file through inspectArchive FIRST (the
    # verified format:Unknown trap is killed by construction); the not-archive
    # fall-through reuses the staged path via loadBinary, never _load directly.
    start = text.index("async function handleFile(")
    end = text.index("function ", start + len("async function handleFile("))
    handle_body = text[start:end]
    assert "inspectArchive(fd)" in handle_body
    assert "_load(" not in handle_body
    assert "loadBinary(d.staged_path)" in handle_body

    # resetPanels + unloadBinary fully clear the archive state so a stale tree
    # cannot masquerade as a loaded binary (T-28-10). The slice end pins the
    # known next function: resetPanels' body itself contains "function "
    # inside the "Click a function in the left sidebar" placeholder.
    start = text.index("function resetPanels(")
    end = text.index("async function _load(")
    reset_body = text[start:end]
    assert "info-archive" in reset_body
    assert "state.archive = null" in reset_body

    start = text.index("async function unloadBinary(")
    end = text.index("function ", start + len("async function unloadBinary("))
    unload_body = text[start:end]
    assert "info-archive" in unload_body


def test_index_archive_rows_escape_member_paths_and_use_the_dataset_pattern() -> None:
    resp = TestClient(server.app).get("/")
    text = resp.text
    # Positive pairs: every member path / refusal reason renders escaped.
    assert "' + esc(m.path) + '" in text
    assert "' + esc(m.refuse_reason || 'refused') + '" in text
    # Negative pairs: the raw concatenations are absent (tests:174-197 style).
    assert "+ m.path +" not in text
    assert "+ m.refuse_reason +" not in text
    # Quote-safe dataset pattern (mirrors the jump-link/companion pins).
    member_attr = "data-member=\"' + escAttr(m.path) + '\""
    assert member_attr + ' onclick="loadArchiveMember(this.dataset.member);return false"' in text
    assert member_attr + ' onclick="browseNestedArchive(this.dataset.member);return false"' in text
    assert member_attr + ' onclick="loadArchiveMember(this.dataset.member);return false"' in text
    assert member_attr + ' onclick="browseNestedArchive(this.dataset.member);return false"' in text


def test_index_network_panel_wires_the_pcap_frontend() -> None:
    resp = TestClient(server.app).get("/")
    text = resp.text
    # The Network tab joins the sidebar/panel system (auto-wired by the
    # UNMODIFIED activatePanel via the window.onShowNetwork hook: the memviz
    # precedent), with the three pinned subviews inside ONE panel via the
    # existing subnav/subview mechanism: breakdown / streams / findings.
    assert 'data-panel="network"' in text
    assert 'id="panel-network"' in text
    assert 'id="network-subnav"' in text
    assert "switchSubview('network','breakdown')" in text
    assert "switchSubview('network','streams')" in text
    assert "switchSubview('network','findings')" in text
    assert 'data-sub="breakdown"' in text
    assert 'data-sub="streams"' in text
    assert 'data-sub="findings"' in text
    assert "window.onShowNetwork" in text
    assert "SUB_ONSHOW['network:findings']" in text
    assert "switchSubview('network','comments')" in text
    assert "switchSubview('network','endpoints')" in text
    assert 'data-sub="comments"' in text
    assert 'data-sub="endpoints"' in text
    assert "SUB_ONSHOW['network:comments']" in text
    assert "SUB_ONSHOW['network:endpoints']" in text
    for element_id in (
        "pcap-comments-view",
        "pcap-endpoints-view",
        "pcap-filter-strategy",
        "pcap-filter-verified",
        "pcap-filter-text",
        "pcap-summary",
    ):
        assert f'id="{element_id}"' in text
    clear_start = text.index("function clearPcap(")
    clear_body = text[clear_start : text.index("async function handlePcapFile(", clear_start)]
    assert "pcap-comments-view" in clear_body
    assert "pcap-endpoints-view" in clear_body
    assert "resetPcapFilters(null)" in clear_body
    assert (
        "new RegExp("
        not in text[text.index("function pcapFindingMatches(") : text.index("async function pcapAnalyze(")]
    )
    # The three guarded fetchers' URL strings (the guard-count pin holds the
    # count; these pin the routes they speak to).
    assert "'/api/pcap/analyze'" in text
    assert "'/api/pcap/stream/'" in text
    assert "'/api/pcap/extract/'" in text
    # The pinned optional flags.txt-pattern input (the auto-flag-pattern
    # precedent, 30-04's breakdown toolbar).
    assert 'id="pcap-flag-pattern"' in text
    # The one icon-only in-panel control (the raw hex view toggle).
    assert 'aria-label="Toggle raw hex view"' in text
    assert "function togglePcapHex(" in text
    # The A-30-1 frontend half: resetPanels must NOT touch the network
    # panel's module state: a loaded binary leaves the network view alive.
    start = text.index("function resetPanels(")
    end = text.index("async function _load(")
    reset_body = text[start:end]
    assert "pcap-" not in reset_body
    assert "_pcapState" not in reset_body


def test_index_network_tls_and_files_subviews_are_wired_and_escaped() -> None:
    text = TestClient(server.app).get("/").text
    assert "switchSubview('network','tls')" in text
    assert "switchSubview('network','files')" in text
    assert 'data-sub="tls"' in text and 'data-sub="files"' in text
    assert "SUB_ONSHOW['network:tls']" in text and "SUB_ONSHOW['network:files']" in text
    for element_id in (
        "pcap-tls-view",
        "pcap-tls-rtype",
        "pcap-tls-text",
        "pcap-tls-hide",
        "pcap-files-view",
        "pcap-files-kind",
        "pcap-files-text",
    ):
        assert f'id="{element_id}"' in text
    assert "'/api/pcap/tls/'" in text
    assert 'href="/api/pcap/file/' in text
    clear_start = text.index("function clearPcap(")
    clear_body = text[clear_start : text.index("async function handlePcapFile(", clear_start)]
    assert "resetPcapTls()" in clear_body and "pcap-files-view" in clear_body
    start = text.index("function pcapTlsStreamTable(")
    body = text[start : text.index("async function pcapAnalyze(", start)]
    for needle in (
        "esc(s.sni)",
        "esc(r.info)",
        "esc(r.src)",
        "esc(f.name)",
        "esc(f.sha256.slice(0, 16))",
        "esc(kv[0])",
        "esc(String(value))",
        "escAttr(String(f.id))",
        "escAttr(captureId)",
    ):
        assert needle in body, needle
    for raw in ("+ s.sni +", "+ r.info +", "+ f.name +", "+ f.sha256 +", "+ f.kind +", "+ r.rtype +"):
        assert raw not in body, raw
    assert 'class="btn" href="/api/pcap/file/' in body and " download " in body
    reset_start = text.index("function resetPanels(")
    reset_body = text[reset_start : text.index("async function _load(", reset_start)]
    assert "pcap" not in reset_body.lower()


def test_index_network_packets_subview_is_wired_and_escaped() -> None:
    text = TestClient(server.app).get("/").text
    assert "switchSubview('network','packets')" in text
    assert 'data-sub="packets"' in text
    for element_id in ("pcap-pkt-filter", "pcap-pkt-status", "pcap-packets-view"):
        assert f'id="{element_id}"' in text
    for route in ("'/api/pcap/packets/'", "'/api/pcap/packet/'", "'/api/pcap/follow/'"):
        assert route in text
    clear_start = text.index("function clearPcap(")
    clear_body = text[clear_start : text.index("async function handlePcapFile(", clear_start)]
    assert "resetPcapPackets()" in clear_body
    start = text.index("function renderPcapPackets(")
    body = text[start : text.index("async function selectPcapPacket(", start)]
    for needle in (
        "esc(r.src)",
        "esc(r.dst)",
        "esc(r.proto)",
        "esc(r.info)",
        "esc(lines.join(",
        "esc(seg.text)",
        "esc(fo.endpoints.join(",
        "escAttr(String(r.no))",
    ):
        assert needle in body, needle
    for raw in ("+ r.src +", "+ r.dst +", "+ r.info +", "+ seg.text +", "+ l.ascii +"):
        assert raw not in body.replace("l.ascii);", ""), raw
    assert "f.detail" in text and "esc(f.detail)" in text


def test_index_network_panel_renders_capture_strings_escaped() -> None:
    resp = TestClient(server.app).get("/")
    text = resp.text
    # The Network panel's JS block (delimited by its section banners).
    start = text.index("// ── Network panel (30-04)")
    body = text[start : text.index("// ── Companions", start)]
    # Positive pairs: the stream text (XSS surface per RESEARCH Pitfall 9)
    # renders through esc() in BOTH view modes, endpoints/protocol labels,
    # finding values, DNS names, filenames and the hex view's ascii column.
    assert "esc(d.text) + '</pre>'" in body
    assert "+ pcapToHex(d.text) +" in body
    assert "esc(st.src) + ':' + esc(String(st.sport))" in body
    assert "esc(st.dst) + ':' + esc(String(st.dport))" in body
    assert "esc(f.value)" in body
    assert "esc(f.decoded_from)" in body
    assert "esc(d.filename)" in body
    assert "esc(c.text)" in body
    assert "esc(st.sni)" in body
    assert "esc(r.address)" in body
    assert "esc(s) + '</option>'" in body
    assert "esc(String(findings.length))" in body
    assert "esc(line)" in body
    assert "esc(e.join(':'))" in body
    # Negative pairs: no raw concatenation of any response-derived string
    # into an innerHTML-bound builder (the toast() call path is a
    # textContent sink, the pre-existing archive-toast precedent, and is
    # pinned as such below).
    assert "+ d.text +" not in body
    assert "+ s.text +" not in body
    assert "+ st.src +" not in body
    assert "+ st.dst +" not in body
    assert "+ f.value +" not in body
    assert "+ c.text +" not in body
    assert "+ st.sni +" not in body
    assert "+ r.address +" not in body
    assert "+ line +" not in body
    assert "el.textContent = msg" in text  # the toast sink is textContent-based
    # Quote-safe dataset patterns for the click targets (the loadArchiveMember
    # shape): object extract by index, Load by server-generated staged path.
    idx_attr = 'data-idx="' + "' + escAttr(String(o.index)) + '" + '"'
    assert idx_attr + ' onclick="extractPcapObject(this.dataset.idx);return false"' in body
    path_attr = 'data-path="' + "' + escAttr(d.path) + '" + '"'
    assert path_attr + ' onclick="loadBinary(this.dataset.path);return false"' in body
    # Stream rows carry the dataset pattern too (breakdown → streams handoff).
    assert 'onclick="followPcapStream(this.dataset.idx);return false"' in body


def test_index_network_panel_block_is_free_of_external_resources() -> None:
    resp = TestClient(server.app).get("/")
    text = resp.text
    # CSP/self-containment, scoped to the Network panel's own blocks (the
    # plan's verify command scans from 'panel-network' to EOF, which sweeps
    # in PRE-EXISTING external strings elsewhere in the file, the panel-about
    # github link and the vendored three.js license URLs, so the honest check
    # is the block-scoped one below; the file-wide self-contained pin
    # (test_index_is_self_contained_with_embedded_fonts + the <script src>
    # count) stays the mechanical whole-file proof).
    panel_start = text.index('id="panel-network"')
    panel_body = text[panel_start : text.index("<!-- ===== Status ===== -->", panel_start)]
    js_start = text.index("// ── Network panel (30-04)")
    js_body = text[js_start : text.index("// ── Companions", js_start)]
    for block in (panel_body, js_body):
        assert not re.search(r"https?://(?!localhost|127\.0\.0\.1)", block), "external resource in network panel"


def test_index_search_inputs_filter_client_side_without_a_fetch() -> None:
    resp = TestClient(server.app).get("/")
    assert 'oninput="filterCodeFunctions(this.value)"' in resp.text
    assert 'oninput="filterImports()"' in resp.text
    assert "function filterCodeFunctions(query) {" in resp.text
    assert "function filterImports() {" in resp.text
    assert 'oninput="loadCodeFunctions(this.value)"' not in resp.text
    assert 'oninput="loadImports()"' not in resp.text


def test_index_subtab_switch_uses_a_non_ambiguous_name() -> None:
    resp = TestClient(server.app).get("/")
    assert "function switchSubview(panel, name) {" in resp.text
    assert "onclick=\"switchSubview('imports','imp')\"" in resp.text
    assert "onclick=\"switchSubview('exploit','vulns')\"" in resp.text
    assert "function sub(panel, name) {" not in resp.text
    assert 'onclick="sub(' not in resp.text


def test_index_autopwn_no_flag_trace_renders_notes_on_top() -> None:
    resp = TestClient(server.app).get("/")
    assert "esc((ev.detail || '').slice(0, 260))" in resp.text
    assert "const findings = attempts.filter(a => a.detail)" in resp.text
    assert "'Solved via <b>' + esc(d.strategy) + '</b> in ' + d.seconds" in resp.text
    assert resp.text.count("attemptsEl.innerHTML = ''") == 1


def test_read_endpoint_requires_a_loaded_binary(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server._session, "loader", None)
    resp = TestClient(server.app).get("/api/functions")
    assert resp.status_code == 400


def test_info_and_functions(client: TestClient) -> None:
    info = client.get("/api/info").json()
    assert info["arch"] and info["bits"] in (32, 64)

    funcs = client.get("/api/functions").json()
    assert isinstance(funcs, list) and funcs
    assert {"name", "address"} <= funcs[0].keys()


@pytest.mark.parametrize(
    "path",
    ["/api/imports", "/api/exports", "/api/sections", "/api/segments", "/api/symbols"],
)
def test_listing_endpoints_return_lists(client: TestClient, path: str) -> None:
    resp = client.get(path)
    assert resp.status_code == 200
    assert isinstance(resp.json(), list)


def test_hex_by_offset_and_vaddr(client: TestClient) -> None:
    by_off = client.get("/api/hex", params={"off": "0x0", "size": 64}).json()
    assert by_off["off"] == 0
    assert by_off["total"] > 0
    assert len(by_off["hex"]) == 128

    entry = client.get("/api/info").json()["entry_point"]
    by_va = client.get("/api/hex", params={"vaddr": entry, "size": 32}).json()
    assert by_va["vaddr"] is not None
    assert by_va["section"]


def test_hex_search_finds_the_elf_magic(client: TestClient) -> None:
    hits = client.get("/api/hex/search", params={"q": "7f454c46", "kind": "hex"}).json()
    assert hits["needle_len"] == 4
    assert 0 in hits["hits"]


def test_disasm_and_decompile_resolve_a_real_symbol(client: TestClient) -> None:
    funcs = client.get("/api/disasm/functions").json()["functions"]
    main = next((f for f in funcs if f["name"] == "main"), funcs[0])

    disasm = client.get("/api/disasm", params={"vaddr": main["address"], "size": 128}).json()
    assert disasm["count"] > 0
    assert {"address", "mnemonic", "op_str"} <= disasm["insns"][0].keys()

    dec = client.get("/api/disasm/decompile", params={"vaddr": main["address"]}).json()
    assert dec["func_name"]
    assert dec["code"].lstrip().startswith("//")


def test_vulns_and_hints(client: TestClient) -> None:
    vulns = client.get("/api/vulns").json()
    assert isinstance(vulns, list)

    hints = client.get("/api/vuln-hints").json()
    assert "protections" in hints
    assert isinstance(hints["paths"], list) and hints["paths"]

    prot = client.get("/api/protections").json()
    assert isinstance(prot, dict) and prot


@pytest.mark.parametrize(
    "path",
    [
        "/api/strings",
        "/api/crypto",
        "/api/exploit-techniques",
    ],
)
def test_misc_get_endpoints_ok(client: TestClient, path: str) -> None:
    assert client.get(path).status_code == 200


@pytest.mark.parametrize(
    "path",
    [
        "/api/functions?search=main",
        "/api/strings?search=a",
        "/api/symbols?search=_",
    ],
)
def test_search_filters(client: TestClient, path: str) -> None:
    r = client.get(path)
    assert r.status_code == 200 and isinstance(r.json(), list)


@pytest.mark.parametrize(
    "path",
    [
        "/api/disasm?vaddr=0xfffffff0&size=64",
        "/api/disasm/function?vaddr=0xfffffff0",
        "/api/disasm/variables?vaddr=0xfffffff0",
        "/api/disasm/decompile?vaddr=0xfffffff0",
    ],
)
def test_disasm_endpoints_on_unmapped_address(client: TestClient, path: str) -> None:
    r = client.get(path)
    assert r.status_code == 200


def test_xrefs_build_on_unmapped_address(client: TestClient) -> None:
    r = client.post("/api/xrefs/build", params={"vaddr": "0xfffffff0", "size": 64})
    assert r.json()["count"] == 0
    assert "no data" in r.json()["status"]


def test_hex_search_str_and_autodetect(client: TestClient) -> None:
    by_str = client.get("/api/hex/search", params={"q": "ELF", "kind": "str"}).json()
    assert by_str["needle_len"] == 3
    auto = client.get("/api/hex/search", params={"q": "not-hex-so-treated-as-string"}).json()
    assert auto["needle_len"] == len("not-hex-so-treated-as-string")
    auto_hex = client.get("/api/hex/search", params={"q": "7f454c46"}).json()
    assert auto_hex["needle_len"] == 4
    assert 0 in auto_hex["hits"]


def test_solver_execute_runs_code(client: TestClient) -> None:
    r = client.post("/api/solver/execute", json={"code": "print('solver-ran')"})
    assert r.status_code == 200
    assert "solver-ran" in r.json()["stdout"]


def test_vuln_hints_heap_path_for_the_malloc_free_sample(client: TestClient) -> None:
    hints = client.get("/api/vuln-hints").json()
    names = {p["name"] for p in hints["paths"]}
    assert "Heap exploitation" in names


def test_entropy_and_memory_map(client: TestClient) -> None:
    ent = client.get("/api/entropy").json()
    assert ent["block_size"] == 256
    assert ent["total_bytes"] > 0
    assert len(ent["blocks"]) == -(-ent["total_bytes"] // 256)

    mm = client.get("/api/memory-map").json()
    assert {"sections", "segments"} <= mm.keys()
    assert any(s["name"] == ".text" for s in mm["sections"])


def test_packer_report_shape(client: TestClient) -> None:
    body = client.get("/api/packer").json()
    assert isinstance(body, (dict, list))


def test_disasm_function_and_variables(client: TestClient) -> None:
    main = next(f for f in client.get("/api/disasm/functions").json()["functions"] if f["name"] == "main")
    fn = client.get("/api/disasm/function", params={"vaddr": main["address"]}).json()
    assert {"insns", "stack_frame", "stack_vars", "calls"} <= fn.keys()

    variables = client.get("/api/disasm/variables", params={"vaddr": main["address"]}).json()
    assert variables["address"] == main["address"]
    assert isinstance(variables["stack_vars"], list)


def test_solver_generation_and_listing(client: TestClient) -> None:
    listed = client.get("/api/solvers").json()["solvers"]
    assert any(s["id"] == "static_string_reconstruct" for s in listed)

    gen = client.get("/api/solver", params={"solver_type": "static_string_reconstruct"}).json()
    assert gen["type"] == "static_string_reconstruct"
    compile(gen["code"], "<api/solver>", "exec")


def test_solver_ret2libc_wiring_matches_independent_recompute(client: TestClient, sample_path) -> None:
    resp = client.get("/api/solver", params={"solver_type": "ret2libc"})
    assert resp.status_code == 200
    code = resp.json()["code"]
    compile(code, "<api/solver:ret2libc>", "exec")

    ldr = BinaryLoader(str(sample_path))
    try:
        gadgets = analysis.scan_gadgets(ROPEngine(ldr))
    finally:
        ldr.close()

    expected_pop_rdi = int(gadgets["pop rdi; ret"], 16)
    assert f"POP_RDI = {hex(expected_pop_rdi)}" in code
    assert "OFFSET  = 64" in code


def test_rop_scan_then_search(client: TestClient) -> None:
    summary = client.post("/api/rop/scan").json()
    assert "total" in summary
    gadgets = client.get("/api/rop/gadgets", params={"cls": "ret"}).json()
    assert "gadgets" in gadgets and "total" in gadgets


def test_xrefs_build_then_query(client: TestClient) -> None:
    entry = int(client.get("/api/info").json()["entry_point"], 16)
    built = client.post("/api/xrefs/build", params={"vaddr": hex(entry), "size": 2048}).json()
    assert built["status"] == "ok"
    xr = client.get("/api/xrefs", params={"vaddr": hex(entry)}).json()
    assert {"callers", "callees"} <= xr.keys()


def test_vuln_hints_builds_a_ret2win_path_for_the_crackme(crackme_path) -> None:
    c = TestClient(server.app)
    assert c.post("/api/load", data={"path": str(crackme_path)}).status_code == 200

    vulns = {v["name"] for v in c.get("/api/vulns").json()}
    assert "strcpy" in vulns

    hints = c.get("/api/vuln-hints").json()
    assert hints["summary"]["win_functions"], "the crackme has a `win` symbol"
    ret2win = next((p for p in hints["paths"] if p["name"] == "ret2win"), None)
    assert ret2win is not None
    assert ret2win["skeleton"].startswith("from pwn import *")
    assert any(s["function"] == "main" for s in hints["overflow_sites"])


@pytest.mark.parametrize(
    ("sample", "expected_path", "absent_path"),
    [
        ("vuln_pie", "ret2win", None),
        ("vuln_pie", "Format string", None),
        ("vuln_canary", "Defeat the stack canary first", "Shellcode injection (NX off)"),
        ("vuln_execstack", "Shellcode injection (NX off)", "Defeat the stack canary first"),
        ("nostrings", "No obvious memory-corruption primitive", "ret2win"),
        ("vuln_rwx", "No obvious memory-corruption primitive", None),
    ],
)
def test_vuln_hints_paths_are_binary_specific(vuln_samples, sample, expected_path, absent_path) -> None:
    c = TestClient(server.app)
    assert c.post("/api/load", data={"path": str(vuln_samples[sample])}).status_code == 200
    names = {p["name"] for p in c.get("/api/vuln-hints").json()["paths"]}
    assert expected_path in names
    if absent_path:
        assert absent_path not in names


def test_vuln_hints_pie_step_and_ret2libc_family(vuln_samples) -> None:
    c = TestClient(server.app)
    c.post("/api/load", data={"path": str(vuln_samples["vuln_pie"])})
    hints = c.get("/api/vuln-hints").json()
    ret2win = next(p for p in hints["paths"] if p["name"] == "ret2win")
    assert any("PIE is ON" in s for s in ret2win["steps"])
    assert "ret2libc (leak + return)" in {p["name"] for p in hints["paths"]}


def test_exploit_techniques_without_a_binary_falls_back(monkeypatch) -> None:
    monkeypatch.setattr(server._session, "loader", None)
    body = TestClient(server.app).get("/api/exploit-techniques").json()
    assert body["count"] == len(body["techniques"])


def test_exploit_techniques_flags_nx_off(vuln_samples) -> None:
    c = TestClient(server.app)
    c.post("/api/load", data={"path": str(vuln_samples["vuln_rwx"])})
    techs = c.get("/api/exploit-techniques").json()["techniques"]
    t = next((x for x in techs if x["mitre_id"] == "T1059.006"), None)
    assert t is not None and t.get("nx_status") == "disabled"


@pytest.mark.slow
@pytest.mark.filterwarnings("ignore::ResourceWarning")
@pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")
def test_capa_runs_with_the_bundled_rules(crackme_path) -> None:
    pytest.importorskip("capa", reason="flare-capa is an optional dependency (analysis extra)")
    c = TestClient(server.app)
    assert c.post("/api/load", data={"path": str(crackme_path)}).status_code == 200

    resp = c.post("/api/capa")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert "count" in body and isinstance(body["capabilities"], list)
    if body["capabilities"]:
        assert {"rule", "namespace", "matches"} <= body["capabilities"][0].keys()


def test_index_crypto_tools_browser_and_source_output_inputs_are_wired_and_escaped() -> None:
    text = TestClient(server.app).get("/").text
    assert 'data-sub="analyze"' in text and 'data-sub="tools"' in text
    assert "switchSubview('crypto','tools')" in text and "SUB_ONSHOW['crypto:tools']" in text
    for element_id in (
        "crypto-source",
        "crypto-text",
        "crypto-src-input",
        "crypto-file-input",
        "crypto-tool-search",
        "crypto-tool-list",
        "crypto-tool-pane",
    ):
        assert f'id="{element_id}"' in text
    assert "Source file" in text and "Output / ciphertext" in text
    for url in ("'/api/crypto/tools'", "'/api/crypto/tools/'", "'/api/crypto/strategies'", "'/api/crypto/strategies/'"):
        assert url in text
    assert "fd.append(upload, _cryptoState[b.field])" in text and "source_file" in text
    assert "ondrop=\"cryptoDrop(event,'src',this)\"" in text
    start = text.index("function cryptoSourceHtml(")
    body = text[start : text.index("function renderCrypto(", start)]
    for needle in ("esc(c.name)", "esc(c.value)", "esc(s.detail)", "esc(ig)"):
        assert needle in body
    tools = text[text.index("function cryptoFieldHtml(") : text.index("function cryptoSelectTool(")]
    for needle in ("esc(p.label)", "esc(p.help)", "escAttr(p.name)", "escAttr(c)", "esc(dflt)"):
        assert needle in tools
    listing = text[text.index("function renderCryptoToolList(") : text.index("function cryptoFindTool(")]
    assert "esc(e.title)" in listing and "escAttr(e.id)" in listing and "esc(group)" in listing
    render = text[text.index("function renderCrypto(") : text.index("async function cryptoEnsureStrategies(")]
    assert render.count("cryptoRunBtn(") >= 2
    run_btn = text[text.index("function cryptoRunBtn(") : text.index("function cryptoSourceHtml(")]
    assert "escAttr(name)" in run_btn
    assert "'_fmt'" in text or "+ '_fmt'" in text
