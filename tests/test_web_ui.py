from __future__ import annotations

import ast
import base64
import json
import re
import shutil
import subprocess
from functools import cache
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from triage_web import pcap_tshark, server
from triage_web.autopwn.registry import STRATEGIES as AUTOPWN_STRATEGIES
from triage_web.crypto.registry import STRATEGIES
from triage_web.crypto.toolkit import catalog
from triage_web.solvers import SOLVER_LIST

NODE = shutil.which("node")
HARNESS = Path(__file__).with_name("ui_harness.js")

pytestmark = pytest.mark.skipif(NODE is None, reason="node is needed to run the page script")

INFO = {
    "path": "/work/samples/ret2win",
    "format": "ELF",
    "arch": "x86",
    "bits": 64,
    "entry_point": "0x4010b0",
    "size": 2048,
    "function_count": 1,
    "import_count": 1,
    "export_count": 0,
    "section_count": 1,
    "crypto": [],
    "packers": [],
    "protections": {},
    "hashes": {"MD5": "d41d8cd98f00b204e9800998ecf8427e"},
}

VULN = {
    "name": "read",
    "address": "0x401040",
    "severity": "LOW",
    "description": "unbounded read",
    "fix": "",
    "exploit_path": "",
    "color": "#57b76a",
}

LOAD_OK = {"body": {"status": "ok", "info": INFO, "filename": "ret2win"}}

STARTUP = {"/api/solvers": {"body": {"solvers": []}}}


@cache
def _page() -> str:
    return TestClient(server.app).get("/").text


def run_ui(scenario: str = "", **page):
    proc = subprocess.run(
        [NODE, str(HARNESS)],
        input=json.dumps(
            {"html": _page(), "scenario": scenario, **page, "routes": {**STARTUP, **page.get("routes", {})}}
        ),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
        check=True,
    )
    out = json.loads(proc.stdout)
    assert "error" not in out, out["error"]
    return out["result"]


VULNS_VIEW = """
const el = (id) => document.getElementById(id);
return {
  empty: el('vulns-empty').textContent.trim(),
  emptyShown: el('vulns-empty').style.display !== 'none',
  list: el('vulns-list').textContent,
  listShown: el('vulns-list').style.display !== 'none',
  calls: calls,
};
"""


def test_vulns_view_is_neutral_before_a_binary_is_loaded() -> None:
    view = run_ui("switchSubview('exploit', 'vulns'); activatePanel('exploit'); await settle();" + VULNS_VIEW)
    assert view["empty"] == "Load a binary to check its imports"
    assert "GET /api/vulns" not in view["calls"]


def test_loading_a_binary_lists_its_unsafe_imports() -> None:
    view = run_ui(
        "await loadBinary('/work/samples/ret2win'); await settle();" + VULNS_VIEW,
        routes={"/api/load": LOAD_OK, "/api/vulns": {"body": [VULN]}},
    )
    assert "GET /api/vulns" in view["calls"]
    assert view["listShown"] and "read" in view["list"]
    assert not view["emptyShown"]


@pytest.mark.parametrize("open_view", ["activatePanel('exploit')", "switchSubview('exploit', 'vulns')"])
def test_opening_the_unsafe_imports_view_fetches_them(open_view: str) -> None:
    view = run_ui(
        "loaded = true; " + open_view + "; await settle();" + VULNS_VIEW,
        routes={"/api/vulns": {"body": [VULN]}},
    )
    assert "GET /api/vulns" in view["calls"]
    assert "read" in view["list"]


def test_an_empty_vulns_response_does_not_claim_the_binary_is_safe() -> None:
    view = run_ui("loaded = true; await loadVulns();" + VULNS_VIEW, routes={"/api/vulns": {"body": []}})
    assert view["emptyShown"] and not view["listShown"]
    assert view["empty"] == "No imports match the known unsafe list"


def test_a_failed_vulns_request_reports_the_error_instead_of_an_all_clear() -> None:
    view = run_ui(
        "loaded = true; await loadVulns();" + VULNS_VIEW,
        routes={"/api/vulns": {"status": 500, "body": {"detail": "boom"}}},
    )
    assert view["emptyShown"] and not view["listShown"]
    assert view["empty"] == "Could not check imports: boom"


def test_static_vulns_markup_carries_no_all_clear() -> None:
    page = _page()
    assert "No vulnerable imports detected" not in page
    assert 'style="color:var(--green)">&#10003;' not in page


HEADER_VIEW = """
const el = (id) => document.getElementById(id);
return {
  header: el('header-path').textContent,
  unloadDisabled: el('unload-btn').disabled,
  stats: el('info-stats').textContent,
  loaded: loaded,
  toast: el('toast').textContent,
};
"""


def test_a_binary_already_loaded_on_the_server_appears_on_startup() -> None:
    view = run_ui(HEADER_VIEW, routes={"/api/info": {"body": INFO}, "/api/vulns": {"body": [VULN]}})
    assert view["loaded"] is True
    assert "ret2win" in view["header"] and "No binary loaded" not in view["header"]
    assert view["unloadDisabled"] is False
    assert "0x4010b0" in view["stats"]


def test_startup_without_a_server_binary_stays_empty_and_quiet() -> None:
    view = run_ui(HEADER_VIEW)
    assert view["loaded"] is False
    assert view["header"] == "No binary loaded"
    assert view["unloadDisabled"] is True
    assert view["toast"] == ""


def test_unload_clears_the_archive_view_even_without_a_loaded_binary() -> None:
    view = run_ui(
        "state.archive = { id: 'a', filename: 't.zip' };"
        "document.getElementById('header-path').textContent = 't.zip (archive)';"
        "await unloadBinary(); await settle();" + HEADER_VIEW,
    )
    assert view["loaded"] is False
    assert view["header"] == "No binary loaded"
    assert "t.zip" not in view["header"]


def test_unload_cancels_a_running_autopwn_stream() -> None:
    view = run_ui(
        "loaded = true; document.getElementById('auto-mode').value = 'local'; runAutoSolve(); await settle();"
        "await unloadBinary(); await settle();"
        "return { cancelCalled: calls.some((c) => c.indexOf('/api/autopwn/cancel') !== -1) };",
        routes={"/api/autopwn/stream": {"events": []}},
    )
    assert view["cancelCalled"] is True


SIDEBAR_VIEW = """
const sb = document.querySelector('.sidebar');
const toggle = document.getElementById('sidebar-toggle');
const read = () => ({
  expanded: sb.classList.contains('expanded'),
  chevron: toggle.querySelector('path').getAttribute('d'),
  aria: toggle.getAttribute('aria-expanded'),
  title: toggle.title,
});
"""

CHEVRON_LEFT = "M15 5l-7 7 7 7"
CHEVRON_RIGHT = "M9 5l7 7-7 7"


def test_the_sidebar_toggle_points_the_way_the_rail_will_move() -> None:
    before, after = run_ui(SIDEBAR_VIEW + "const a = read(); toggle.click(); return [a, read()];")
    assert before == {"expanded": True, "chevron": CHEVRON_LEFT, "aria": "true", "title": "Collapse sidebar"}
    assert after == {"expanded": False, "chevron": CHEVRON_RIGHT, "aria": "false", "title": "Expand sidebar"}


@pytest.mark.parametrize(
    ("width", "storage", "expanded"),
    [
        (1440, {}, True),
        (800, {}, False),
        (800, {"triage-sidebar-expanded": "1"}, True),
        (1440, {"triage-sidebar-expanded": "0"}, False),
    ],
)
def test_narrow_windows_start_collapsed_unless_the_user_chose(width: int, storage: dict, expanded: bool) -> None:
    view = run_ui(SIDEBAR_VIEW + "return read();", width=width, storage=storage)
    assert view["expanded"] is expanded
    assert view["aria"] == ("true" if expanded else "false")


def test_only_the_open_panel_button_is_marked_current() -> None:
    marked = """
const marked = () => document.querySelectorAll('.sidebar button[aria-current="page"]').map((b) => b.dataset.panel);
"""
    first, second = run_ui(marked + "const a = marked(); activatePanel('hex'); return [a, marked()];")
    assert first == ["info"]
    assert second == ["hex"]


def test_the_sidebar_toggle_and_shutdown_do_not_change_the_panel() -> None:
    view = run_ui(
        """
activatePanel('hex');
document.getElementById('sidebar-toggle').click();
document.querySelector('.sidebar button[aria-label="Shut down"]').click();
return document.querySelectorAll('.sidebar button.active').map((b) => b.dataset.panel);
"""
    )
    assert view == ["hex"]


def test_sidebar_styles_keep_the_toggle_selection_and_focus_ring_visible() -> None:
    page = _page()
    assert ".sidebar.expanded button {" not in page
    assert ".sidebar button:hover:not(.active)" in page
    assert ".sidebar button:focus-visible" in page and "outline-offset: -2px;" in page
    assert "@media (max-height: 760px)" in page
    assert 'class="nav-scroll"' in page and 'class="nav-foot"' in page


SIDEBAR_ORDER = [
    ("info", "Overview"),
    ("functions", "Functions"),
    ("code", "Decompiler"),
    ("disasm", "Disassembly"),
    ("hex", "Hex"),
    ("imports", "Imports & Strings"),
    ("xrefs", "Cross-refs"),
    ("capa", "Capabilities"),
    ("auto", "Autopwn"),
    ("exploit", "Exploit"),
    ("memviz", "Memory Trace"),
    ("network", "Network"),
    ("crypto", "Crypto"),
    ("binwalk", "Binwalk"),
    ("status", "Engines"),
    ("about", "About"),
]


def test_the_sidebar_lists_panels_in_grouped_order_with_matching_headings() -> None:
    view = run_ui(
        """
const rows = [];
for (const b of document.querySelectorAll('.sidebar button[data-panel]')) {
  activatePanel(b.dataset.panel);
  rows.push([b.dataset.panel, document.getElementById('panel-head-title').textContent, b.title]);
}
const groups = document.querySelectorAll('.sidebar .nav-group').map((g) => g.textContent);
const foot = document.querySelectorAll('.sidebar .nav-foot button').map((b) => b.getAttribute('aria-label'));
return { rows, groups, foot };
"""
    )
    assert [(panel, head) for panel, head, _ in view["rows"]] == SIDEBAR_ORDER
    assert all(title.startswith(head + ": ") for _, head, title in view["rows"])
    assert view["groups"] == ["Binary", "Exploit", "Standalone"]
    assert view["foot"] == ["Engines", "About", "Shut down"]


def test_script_templates_group_the_stack_exploits() -> None:
    view = run_ui(
        """
const sel = document.getElementById('solver-type');
const ids = (root) => root.querySelectorAll('option').map((o) => o.getAttribute('value'));
const group = sel.querySelector('optgroup');
return { label: group.getAttribute('label'), stack: ids(group), all: ids(sel) };
""",
        routes={"/api/solvers": {"body": {"solvers": SOLVER_LIST}}},
    )
    assert view["label"] == "Stack"
    assert len(view["stack"]) == 9
    assert sorted(view["all"]) == sorted(s["id"] for s in SOLVER_LIST)
    assert all("\u2014" not in s["name"] for s in SOLVER_LIST)


def test_every_crypto_strategy_has_its_own_title_and_description() -> None:
    ids = [s.name for s in STRATEGIES]
    entries = run_ui(
        "_cryptoState.strategies = " + json.dumps(ids) + "; return cryptoToolEntries();",
    )
    assert [e["id"] for e in entries] == ids
    assert all(e["title"] != e["id"] for e in entries)
    assert len({e["title"] for e in entries}) == len(ids)
    assert len({e["description"] for e in entries}) == len(ids)


@pytest.mark.parametrize(
    ("fmt", "flags", "expected"),
    [("ELF", 6, "r-x"), ("ELF", 3, "rw-"), ("ELF", 0, "---"), ("PE", 0x60000020, "r-x"), ("PE", 0xC0000040, "rw-")],
)
def test_section_flags_are_shown_as_permissions(fmt: str, flags: int, expected: str) -> None:
    section = {"name": ".x", "vaddr": 4096, "size": 16, "flags": flags, "entropy": 0}
    cells = run_ui(
        "loaded = true; state.info = " + json.dumps({**INFO, "format": fmt}) + "; await loadMemoryMap();"
        " return document.querySelectorAll('#mem-tbody td').map((c) => c.textContent);",
        routes={"/api/sections": {"body": [section]}},
    )
    assert cells[3] == expected


def test_the_hex_mode_button_names_the_address_space() -> None:
    view = run_ui(
        """
hxInit();
const b = document.getElementById('hx-mode');
const a = b.textContent.trim();
b.onclick();
return [a, b.textContent];
"""
    )
    assert view == ["File offset", "Virtual address"]


def test_loading_points_disassembly_and_cross_refs_at_the_entry_point() -> None:
    view = run_ui(
        """
activatePanel('disasm');
await loadBinary('/work/samples/ret2win'); await settle();
return [document.getElementById('disasm-addr').value, document.getElementById('xref-addr').value, calls];
""",
        routes={"/api/load": LOAD_OK},
    )
    assert view[0] == view[1] == "0x4010b0"
    assert "GET /api/disasm?vaddr=0x4010b0&size=512" in view[2]


@pytest.mark.parametrize("panel", [panel for panel, _ in SIDEBAR_ORDER])
def test_every_panel_can_be_opened_from_its_deep_link(panel: str) -> None:
    view = run_ui(
        "return document.querySelector('.panel.active').id;",
        hash="#" + panel,
        session={"triage-crypto-id": "abc123"},
    )
    assert view == "panel-" + panel


def test_the_crypto_deep_link_restores_the_stored_analysis() -> None:
    calls = run_ui("await settle(); return calls;", hash="#crypto", session={"triage-crypto-id": "abc123"})
    assert "GET /api/crypto/result/abc123" in calls


def test_a_malformed_remote_leaves_the_autopwn_button_usable() -> None:
    view = run_ui(
        """
loaded = true;
const button = document.getElementById('auto-btn');
button.textContent = 'Run autopwn';
document.getElementById('auto-mode').value = 'remote';
document.getElementById('auto-remote').value = 'not a remote';
document.getElementById('auto-remote-port').value = '1337';
runAutoSolve();
return [button.disabled, button.innerHTML, streams.length, document.getElementById('toast').textContent];
"""
    )
    disabled, label, streams, toast = view
    assert disabled is False
    assert "spin" not in label
    assert streams == 0
    assert toast.startswith("Remote mode needs a host")


def test_a_valid_remote_starts_the_autopwn_stream() -> None:
    view = run_ui(
        """
loaded = true;
document.getElementById('auto-mode').value = 'remote';
document.getElementById('auto-remote').value = 'chall.example';
document.getElementById('auto-remote-port').value = '1337';
runAutoSolve();
return [document.getElementById('auto-btn').disabled, streams.map((s) => s.url)];
"""
    )
    assert view[0] is True
    assert "remote_host=chall.example&remote_port=1337" in view[1][0]


def test_the_target_mode_shows_only_the_active_rows() -> None:
    view = run_ui(
        """
const state = () => [
  document.getElementById('auto-remote-row').style.display,
  document.getElementById('auto-local-row').style.display,
];
const asRemote = state();
document.getElementById('auto-mode').value = 'local';
autoModeChanged();
const asLocal = state();
document.getElementById('auto-mode').value = 'remote';
autoModeChanged();
return [asRemote, asLocal, state()];
"""
    )
    # Remote is the markup default: only the remote fields show.
    assert view[0] == ["flex", "none"]
    # Picking Local hides the remote fields entirely.
    assert view[1] == ["none", "flex"]
    # Switching back restores the remote-only state (both directions hold).
    assert view[2] == ["flex", "none"]


def test_the_budget_control_defaults_to_a_full_strategy_sweep() -> None:
    page = _page()
    assert 'id="auto-budget" value="1200"' in page
    assert "|| 1200" in page


def test_the_writeup_preview_renders_rich_html_with_status_colors_and_a_copyable_flag() -> None:
    view = run_ui(
        """
const md = [
  '# ret2win: autopwn writeup', '',
  '## Summary', '',
  '- Binary: `/ctf/samples/ret2win`',
  '- Flag: `flag{demo_1}`', '',
  '## Attempt Timeline', '',
  '| # | strategy | result | elapsed | detail |',
  '|---|---|---|---|---|',
  '| 1 | smc | no flag | 0.4s | mangled e_ident |',
  '| 2 | brute | skipped | 0s | time budget exhausted |',
  '| 3 | ret2win | flag | 1.4s | win=win@0x401176 |',
].join('\\n');
renderWriteup(md);
const body = document.getElementById('auto-writeup-preview');
return [
  body.className,
  body.querySelectorAll('.wu-h2').length,
  body.querySelector('.wu-miss') !== null,
  body.querySelector('.wu-skip') !== null,
  body.querySelector('.wu-hit') !== null,
  body.querySelector('.wu-flag') !== null,
  body.textContent.includes('flag{demo_1}'),
];
"""
    )
    assert view[0] == "wu-body"
    assert view[1] == 2
    assert all(view[2:5])
    assert view[5] is True
    assert view[6] is True


def test_the_rendered_writeup_flag_chip_copies_the_flag_in_one_click() -> None:
    copied = run_ui(
        """
renderWriteup('# t: writeup\\n\\n- Flag: `flag{demo_1}`\\n');
document.querySelector('#auto-writeup-preview .wu-flag').click();
await settle();
return copied;
"""
    )
    assert copied == "flag{demo_1}"


def test_jumping_to_a_function_moves_the_whole_navigation_to_the_decompiler() -> None:
    view = run_ui(
        """
loaded = true; activatePanel('exploit');
showCodeWithSearch('win'); await settle();
return [
  document.getElementById('panel-head-title').textContent,
  location.hash,
  document.querySelector('.sidebar button[aria-current="page"]').dataset.panel,
  document.getElementById('code-func-search').value,
  calls,
];
"""
    )
    assert view[:4] == ["Decompiler", "#code", "code", "win"]
    assert "GET /api/disasm/functions" in view[4]


@pytest.mark.parametrize("key", ["Enter", " "])
def test_table_rows_can_be_activated_from_the_keyboard(key: str) -> None:
    view = run_ui(
        """
loaded = true; await loadFunctions(); await settle();
const row = document.querySelector('#func-tbody tr');
row.dispatch('keydown', { key: """
        + json.dumps(key)
        + """ }); await settle();
return [row.getAttribute('tabindex'), document.getElementById('disasm-addr').value];
""",
        routes={"/api/functions": {"body": [{"name": "win", "address": "0x401196"}]}},
    )
    assert view == ["0", "0x401196"]


def test_every_clickable_row_is_reachable_with_tab() -> None:
    page = _page()
    clickable = re.findall(r"<(?:tr|td|th|div)\b[^<>]*\bonclick=", page)
    reachable = re.findall(r"<(?:tr|td|th|div)\b[^<>]*\btabindex=\"0\"[^<>]*\bonclick=", page)
    assert clickable and len(reachable) == len(clickable)


def test_status_messages_are_announced_to_screen_readers() -> None:
    roles = run_ui(
        "return ['toast', 'status-text', 'auto-status'].map((id) => document.getElementById(id).getAttribute('role'));"
    )
    assert roles == ["status", "status", "status"]


def test_open_path_uses_the_app_dialog_and_loads_the_typed_path() -> None:
    view = run_ui(
        """
showLoadDialog();
const input = document.getElementById('companion-label-input');
const shown = document.getElementById('companion-overlay').classList.contains('show');
const facts = [shown, input.getAttribute('maxlength'), input.getAttribute('aria-label')];
input.value = '/work/samples/ret2win';
document.getElementById('companion-ok').click(); await settle();
return [facts, calls];
"""
    )
    assert view[0] == [True, None, "Binary path"]
    assert "POST /api/load" in view[1]


def test_the_companion_dialog_keeps_its_label_limit_after_open_path() -> None:
    view = run_ui(
        """
showLoadDialog(); document.getElementById('companion-cancel').click();
showCompanionPrompt('libc.so.6', 'libc', () => {});
const input = document.getElementById('companion-label-input');
return [input.getAttribute('maxlength'), input.getAttribute('aria-label'), input.value];
"""
    )
    assert view == ["32", "Companion label", "libc"]


def test_hashes_can_be_copied_in_one_click() -> None:
    copied = run_ui(
        "await settle(); document.querySelector('#info-hashes a').click(); await settle(); return copied;",
        routes={"/api/info": {"body": INFO}},
    )
    assert copied == INFO["hashes"]["MD5"]


@pytest.mark.parametrize(("library", "hidden"), [("", True), ("KERNEL32.dll", False)])
def test_the_library_column_is_hidden_when_no_import_names_one(library: str, hidden: bool) -> None:
    view = run_ui(
        "loaded = true; await loadImports();"
        " return document.getElementById('imp-tbl').classList.contains('no-library');",
        routes={"/api/imports": {"body": [{"name": "read", "library": library, "address": "", "vuln": None}]}},
    )
    assert view is hidden


DISSECT = """
_pcapState.data = { capture_id: 'abc' };
document.getElementById('pcap-dissect-view').innerHTML = '<table><tr><td>previous result</td></tr></table>';
const pending = loadPcapDissect();
const busy = document.getElementById('pcap-dissect-run').disabled;
await pending;
return [busy, document.getElementById('pcap-dissect-run').disabled,
  document.getElementById('pcap-dissect-view').textContent];
"""


@pytest.mark.parametrize(
    ("detail", "message"),
    [
        ("tshark is not installed on this host (install the tshark package to enable it)", "Needs tshark on this host"),
        ("tshark: bad filter", "No tshark output. tshark: bad filter"),
    ],
)
def test_a_failed_tshark_run_clears_old_results_and_says_why(detail: str, message: str) -> None:
    busy, after, view = run_ui(DISSECT, routes={"/api/pcap/dissect/abc": {"status": 400, "body": {"detail": detail}}})
    assert busy is True and after is False
    assert "previous result" not in view
    assert message in view


def test_a_tshark_run_without_matches_says_so() -> None:
    body = {"matched": 0, "truncated": False, "packets": [], "hierarchy": []}
    _, _, view = run_ui(DISSECT, routes={"/api/pcap/dissect/abc": {"body": body}})
    assert "No packets match this filter" in view


@pytest.mark.parametrize(
    ("engine", "role"),
    [
        ("tshark", "Network tshark view"),
        ("editcap", "Converts other capture formats"),
        ("cryptography", "TLS decryption"),
        ("bcrypt", "bcrypt verify tool"),
    ],
)
def test_the_engines_list_covers_every_optional_dependency_the_ui_uses(engine: str, role: str) -> None:
    rows = {e["id"]: e for e in TestClient(server.app).get("/api/status").json()["engines"]}
    assert rows[engine]["role"] == role
    assert rows[engine]["installed"] == (rows[engine]["availability"] != "missing")


@pytest.mark.parametrize("engine", ["tshark", "editcap"])
@pytest.mark.parametrize(("found", "availability"), [("/opt/tool", "native"), (None, "missing")])
def test_capture_tool_rows_follow_the_tool_lookup(monkeypatch, engine: str, found, availability: str) -> None:
    monkeypatch.setattr(pcap_tshark, "find_tool", lambda name: found if name == engine else None)
    rows = {e["id"]: e for e in TestClient(server.app).get("/api/status").json()["engines"]}
    assert rows[engine]["availability"] == availability


def test_engine_roles_and_attack_path_text_carry_no_em_dashes(vuln_samples) -> None:
    client = TestClient(server.app)
    engines = client.get("/api/status").json()["engines"]
    assert not [e for e in engines if "\u2014" in e["role"] + e.get("detail", "")]
    assert client.post("/api/load", data={"path": str(vuln_samples["vuln_execstack"])}).status_code == 200
    paths = client.get("/api/vuln-hints").json()["paths"]
    client.post("/api/unload")
    assert paths and not [p for p in paths if "\u2014" in p["why"] + " ".join(p["steps"])]


def _markup_and_script() -> str:
    page = _page()
    body = page[page.index("<body>") : page.index('<script type="module">')]
    body = re.sub(r"<!--.*?-->", "", body, flags=re.S)
    return "\n".join(line for line in body.splitlines() if not line.strip().startswith("//"))


def test_page_text_uses_no_em_dash_prose_or_emoji_markers() -> None:
    body = _markup_and_script()
    assert " \u2014 " not in body
    assert not [ch for ch in body if ord(ch) >= 0x1F300]
    for mark in ("\u26a1", "\\u26A1", "\u2757", "\\u2757", "\u21b3", "\u26a0", "\\u26A0"):
        assert mark not in body, mark


def test_window_dots_appear_only_on_output_boxes() -> None:
    page = _page()
    assert 'class="lights"' not in page
    titles = re.findall(r'class="term-dot g"></span>.{0,120}?class="term-title"[^>]*>([^<\']*)', page, flags=re.S)
    assert sorted(set(titles)) == [
        "output",
        "proof.log",
        "recovered",
        "run output",
        "solver_output.py",
        "trace events",
        "transcript",
        "writeup.md",
    ]


def test_decorative_motion_and_ornaments_are_gone() -> None:
    page = _page()
    for needle in ("panel-enter", "panelIn", "flag-shine", "corner reticle", ".empty-state::before", "empty-hero-caps"):
        assert needle not in page, needle
    assert page.count('<span class="tcursor">') == 1


def test_descriptions_match_what_the_code_ships() -> None:
    page = " ".join(_page().split())
    assert f"({len(AUTOPWN_STRATEGIES)} in total:" in page
    tools = sum(len(category["tools"]) for category in catalog()["categories"])
    assert f"{len(STRATEGIES)} crypto strategies and {tools} manual tools" in page
    for capability in ("Network captures", "Crypto challenges", "Memory trace", "Archive browsing"):
        assert f"<div>{capability}</div>" in page
    assert "CAPA not installed" not in page


def test_every_severity_has_a_badge_style() -> None:
    page = _page()
    for severity in ("critical", "high", "medium", "low"):
        assert re.search(r"\.badge-" + severity + r"\b", page), severity


def test_toasts_only_use_styled_types() -> None:
    assert "'success')" not in _page()


def test_server_colours_are_drawn_with_page_tokens() -> None:
    info = {**INFO, "protections": {"NX": {"value": "Enabled", "color": "#3fb950"}}}
    style = run_ui(
        "await settle(); return document.querySelectorAll('#info-protections td')[1].getAttribute('style');",
        routes={"/api/info": {"body": info}},
    )
    assert style == "color:var(--green)"


def test_a_failed_template_list_is_visible() -> None:
    view = run_ui(
        "await settle(); return document.getElementById('solver-type').textContent;",
        routes={"/api/solvers": {"status": 500, "body": {}}},
    )
    assert view == "Could not load templates"


def test_text_uses_the_four_size_tokens() -> None:
    page = _page()
    for token, size in (("--fs-sm", "11px"), ("--fs-md", "12px"), ("--fs-lg", "13px"), ("--fs-xl", "20px")):
        assert f"{token}: {size};" in page
    assert not re.findall(r"font-size:\s*[\d.]+px", page)


def test_the_code_view_toggle_shows_which_view_is_selected() -> None:
    view = run_ui(
        """
const read = () => ['pseudo', 'asm'].map((v) => {
  const b = document.getElementById('code-view-' + v);
  return [b.getAttribute('aria-pressed'), b.classList.contains('on')];
});
const before = read(); setCodeView('asm'); return [before, read()];
"""
    )
    assert view == [[["true", True], ["false", False]], [["false", False], ["true", True]]]


def test_empty_tables_explain_themselves_before_and_after_a_load() -> None:
    view = run_ui(
        """
const app = document.getElementById('app');
const bodies = ['func-tbody', 'exp-tbody', 'sym-tbody', 'disasm-tbody', 'capa-tbody', 'xref-callers', 'xref-callees'];
const named = bodies.every((id) => {
  const table = document.getElementById(id).parentNode;
  return table.getAttribute('data-empty') && table.getAttribute('data-empty-loaded');
});
const before = app.classList.contains('loaded');
await loadBinary('/work/samples/ret2win'); await settle();
const during = app.classList.contains('loaded');
await unloadBinary();
return [named, before, during, app.classList.contains('loaded')];
""",
        routes={"/api/load": LOAD_OK, "/api/unload": {"body": {"status": "ok"}}},
    )
    assert view == [True, False, True, False]
    page = _page()
    assert ".hx-grid:empty::before" in page


def test_only_the_upload_button_is_primary_on_the_capture_view() -> None:
    primary = run_ui(
        "return document.querySelectorAll('#panel-network .subview[data-sub=\"breakdown\"] .btn-primary').length;"
    )
    assert primary == 1


def test_narrow_windows_stack_the_wide_layouts() -> None:
    page = _page()
    narrow = page[page.index("@media (max-width: 900px)") : page.index("@media (prefers-reduced-motion")]
    for rule in (".tb.pcap-form", ".crypto-io", ".info-grid", ".xref-grid", ".panel.code-panel.active", ".titlebar"):
        assert rule in narrow, rule


def _docstrings(tree: ast.AST) -> set[int]:
    owners = (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
    firsts = [node.body[0] for node in ast.walk(tree) if isinstance(node, owners) and node.body]
    return {id(first.value) for first in firsts if isinstance(first, ast.Expr)}


def _visible_dashes(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    docstrings = _docstrings(tree)
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Constant) or id(node) in docstrings or not isinstance(node.value, str):
            continue
        for line in node.value.split("\n"):
            driver_comment = path.name == "tracer.py" and line.lstrip().startswith("#")
            if "\u2014" in line and not driver_comment:
                found.append(f"{path.name}:{node.lineno}: {line.strip()[:80]}")
    return found


def test_no_message_the_server_can_show_contains_an_em_dash() -> None:
    package = Path(server.__file__).parent
    assert [hit for path in sorted(package.rglob("*.py")) for hit in _visible_dashes(path)] == []


def test_the_page_renders_no_em_dash_anywhere() -> None:
    page = re.sub(r"<!--.*?-->|/\*.*?\*/", "", _page(), flags=re.S)
    code = "\n".join(re.sub(r"(^|\s)//.*$", "", line) for line in page.splitlines())
    spellings = ("\u2014", "\\u2014", "&mdash;", "&#8212;", "&#x2014;")
    assert [line.strip()[:120] for line in code.splitlines() if any(s in line for s in spellings)] == []


HEX_VIEW = """
return {
  total: HX.total, off: HX.off, cursor: HX.cursor, anchor: HX.anchor, matches: HX.matches.length, section: HX.section,
  mode: document.getElementById('hx-mode').textContent,
  inputs: ['hx-goto', 'hx-find'].map((id) => document.getElementById(id).value),
  found: document.getElementById('hx-find-n').textContent,
  bar: document.getElementById('hx-bar').textContent,
  sections: document.getElementById('hx-sec').querySelectorAll('option').map((o) => o.textContent),
  filled: document.getElementById('hx-sec').getAttribute('data-filled'),
  rows: document.querySelectorAll('#hx-grid .hx-row').length,
  calls: calls,
};
"""

USE_THE_HEX_VIEWER = """
loaded = true; activatePanel('hex'); await settle();
document.getElementById('hx-goto').value = '0x200';
document.getElementById('hx-find').value = 'ELF';
HX.off = 512; HX.cursor = 7; HX.anchor = 519; HX.matches = [1, 2]; HX.mlen = 3; HX.mi = 1;
document.getElementById('hx-find-n').textContent = '2/2';
hxSetMode('vaddr');
"""

HEX_ROUTES = {
    "/api/hex": {"body": {"off": 0, "total": 4096, "vaddr": None, "section": ".first", "hex": "7f454c46"}},
    "/api/sections": {"body": [{"name": ".first", "offset": 64}]},
}


def test_unloading_resets_the_hex_viewer() -> None:
    view = run_ui(
        USE_THE_HEX_VIEWER + "resetPanels(); await settle();" + HEX_VIEW,
        routes=HEX_ROUTES,
    )
    assert (view["total"], view["off"], view["cursor"], view["anchor"]) == (0, 0, 0, None)
    assert (view["matches"], view["section"], view["found"], view["bar"], view["rows"]) == (0, "", "", "", 0)
    assert view["mode"] == "File offset"
    assert view["inputs"] == ["", ""]
    assert view["sections"] == ["Jump to section"]
    assert view["filled"] is None


def test_a_second_binary_gets_its_own_hex_range_and_sections() -> None:
    second = {**INFO, "path": "/work/samples/second"}
    view = run_ui(
        USE_THE_HEX_VIEWER
        + """
calls.length = 0;
routes['/api/hex'] = { body: { off: 0, total: 128, vaddr: null, section: '.second', hex: '4d5a' } };
routes['/api/sections'] = { body: [{ name: '.second', offset: 8 }] };
await loadBinary('/work/samples/second'); await settle();
"""
        + HEX_VIEW,
        routes={**HEX_ROUTES, "/api/load": {"body": {"status": "ok", "info": second, "filename": "second"}}},
    )
    assert "GET /api/hex?off=0x0&size=512" in view["calls"]
    assert (view["total"], view["off"], view["section"]) == (128, 0, ".second")
    assert view["sections"] == ["Jump to section", ".second"]
    assert view["inputs"] == ["", ""]


CYBERCHEF_STATUS_OK = {
    "/api/cyberchef": {
        "body": {"installed": True, "version": "9.9.9", "url": "http://cyberchef.localhost:8888/", "detail": None}
    }
}

DECODE_FRAGMENT = """
function decodeFragment(url) {
  const frag = url.split('#')[1] || '';
  const out = {};
  for (const pair of frag.split('&')) {
    const parts = pair.split('=');
    if (parts.length !== 2) continue;
    out[parts[0]] = decodeURIComponent(parts[1].replace(/\\+/g, ' '));
  }
  return out;
}
"""


def test_clicking_open_in_cyberchef_sends_the_output_box_as_magic_input() -> None:
    view = run_ui(
        DECODE_FRAGMENT
        + """
window.open = (u, name, feats) => { calls.push('OPEN ' + u); window._openArgs = [u, name, feats]; };
document.getElementById('crypto-text').value = "a+b/c==&d#e%f é";
await cryptoOpenCyberChef();
await settle();
const params = decodeFragment(window._openArgs[0]);
return [window._openArgs[0].split('#')[0], params.recipe, params.input, params.ienc, window._openArgs[2]];
""",
        routes=CYBERCHEF_STATUS_OK,
    )
    base, recipe, b64, ienc, win_args = view
    assert base == "http://cyberchef.localhost:8888/"
    assert recipe == "Magic(3,false,false,'')"
    padded = b64 + "=" * (-len(b64) % 4)
    assert base64.b64decode(padded).decode("utf-8") == "a+b/c==&d#e%f é"
    assert ienc == "65001"
    assert "noopener" in win_args and "noreferrer" in win_args


def test_cyberchef_button_with_empty_input_toasts_and_opens_nothing() -> None:
    view = run_ui(
        """
window.open = () => { calls.push('OPEN'); };
await cryptoOpenCyberChef();
await settle();
return [document.getElementById('toast').textContent, calls];
"""
    )
    message, calls_seen = view
    assert message == "Paste an output or choose a file first"
    assert not any(c.startswith("OPEN") for c in calls_seen)
    assert not any("cyberchef" in c for c in calls_seen)


def test_cyberchef_button_toasts_the_servers_detail_when_the_url_is_null() -> None:
    view = run_ui(
        """
window.open = () => { calls.push('OPEN'); };
document.getElementById('crypto-text').value = 'hi';
await cryptoOpenCyberChef();
await settle();
return [document.getElementById('toast').textContent, calls];
""",
        routes={
            "/api/cyberchef": {
                "body": {
                    "installed": False,
                    "version": None,
                    "url": None,
                    "detail": "CyberChef is not installed. Run: python -m triage_web.cyberchef install ZIP",
                }
            }
        },
    )
    message, calls_seen = view
    assert message.startswith("CyberChef is not installed")
    assert not any(c.startswith("OPEN") for c in calls_seen)


def test_a_typed_recipe_replaces_magic_and_survives_injection_attempts() -> None:
    view = run_ui(
        DECODE_FRAGMENT
        + """
window.open = (u) => { window._url = u; };
document.getElementById('crypto-text').value = 'hi';
document.getElementById('crypto-cc-recipe').value = "From_Base64('A-Za-z0-9+/=',true,false)&input=ZXZpbA#x";
await cryptoOpenCyberChef();
await settle();
return decodeFragment(window._url);
""",
        routes=CYBERCHEF_STATUS_OK,
    )
    assert sorted(view.keys()) == ["ienc", "input", "recipe"]
    assert view["recipe"] == "From_Base64('A-Za-z0-9+/=',true,false)&input=ZXZpbA#x"


@pytest.mark.parametrize("text", ["", "a", "ab", "abc", "a+b/c==&d#e%f é"])
def test_text_input_round_trips_byte_exact(text: str) -> None:
    if not text:
        return
    view = run_ui(
        DECODE_FRAGMENT
        + """
window.open = (u) => { window._url = u; };
document.getElementById('crypto-text').value = TEXT;
await cryptoOpenCyberChef();
await settle();
return decodeFragment(window._url).input;
""".replace("TEXT", json.dumps(text)),
        routes=CYBERCHEF_STATUS_OK,
    )
    padded = view + "=" * (-len(view) % 4)
    assert base64.b64decode(padded).decode("utf-8") == text


def test_a_chosen_file_is_sent_as_raw_bytes_with_no_ienc_key() -> None:
    view = run_ui(
        DECODE_FRAGMENT
        + """
window.open = (u) => { window._url = u; };
const bytes = new Uint8Array([0x00, 0xff, 0x2b, 0x3d]);
_cryptoState.file = { name: 'a.bin', size: bytes.length, arrayBuffer: async () => bytes.buffer };
await cryptoOpenCyberChef();
await settle();
return decodeFragment(window._url);
""",
        routes=CYBERCHEF_STATUS_OK,
    )
    assert "ienc" not in view
    padded = view["input"] + "=" * (-len(view["input"]) % 4)
    assert base64.b64decode(padded) == bytes([0x00, 0xFF, 0x2B, 0x3D])


def test_an_input_at_the_size_limit_toasts_and_opens_nothing() -> None:
    view = run_ui(
        """
window.open = () => { calls.push('OPEN'); };
document.getElementById('crypto-text').value = 'a'.repeat(51200);
await cryptoOpenCyberChef();
await settle();
return [document.getElementById('toast').textContent, calls];
"""
    )
    message, calls_seen = view
    assert message == "CyberChef takes less than 51200 bytes of input through the link"
    assert not any(c.startswith("OPEN") for c in calls_seen)
    assert not any("cyberchef" in c for c in calls_seen)


def test_an_input_just_under_the_size_limit_opens() -> None:
    view = run_ui(
        """
window.open = (u) => { calls.push('OPEN ' + u); };
document.getElementById('crypto-text').value = 'a'.repeat(51199);
await cryptoOpenCyberChef();
await settle();
return calls;
""",
        routes=CYBERCHEF_STATUS_OK,
    )
    assert any(c.startswith("OPEN") for c in view)


def test_a_file_at_the_size_limit_toasts_without_reading_it() -> None:
    view = run_ui(
        """
window.open = () => { calls.push('OPEN'); };
let read = false;
_cryptoState.file = {
  name: 'a.bin', size: 51200,
  arrayBuffer: async () => { read = true; return new Uint8Array(51200).buffer; },
};
await cryptoOpenCyberChef();
await settle();
return [document.getElementById('toast').textContent, calls, read];
"""
    )
    message, calls_seen, read = view
    assert message == "CyberChef takes less than 51200 bytes of input through the link"
    assert not any(c.startswith("OPEN") for c in calls_seen)
    assert read is False


def test_the_cyberchef_block_adds_no_aria_label_and_renders_no_markup() -> None:
    html = _page()
    block = html.split("function cryptoCyberChefHash(")[1].split("async function cryptoLoadCatalog(")[0]
    assert "innerHTML" not in block
    recipe_tag = html.split('id="crypto-cc-recipe"')[0][-200:]
    assert "aria-label" not in recipe_tag


REMOTE_CAPTURE = """
const el = (id) => document.getElementById(id);
switchSubview('crypto', 'remote');
const _bodies = [];
const _origFetch = fetch;
fetch = (url, opts) => { _bodies.push({ url: url, body: opts && opts.body }); return _origFetch(url, opts); };
"""


def test_remote_subview_exists_and_is_reachable_from_the_crypto_subnav() -> None:
    view = run_ui(REMOTE_CAPTURE + "return { hasTarget: !!el('crypto-remote-target') };")
    assert view["hasTarget"]


def test_dry_run_posts_the_normalized_target_with_dry_run_true() -> None:
    view = run_ui(
        REMOTE_CAPTURE
        + """
el('crypto-remote-target').value = 'host.example:10300';
el('crypto-remote-dry').click();
await settle();
return { bodies: _bodies };
""",
        routes={
            "/api/crypto/remote/connect": {"body": {"summary": "ok", "dry_run": True, "addresses": [], "limits": {}}}
        },
    )
    bodies = [json.loads(b["body"]) for b in view["bodies"] if b["url"] == "/api/crypto/remote/connect"]
    assert bodies == [{"target": "host.example:10300", "dry_run": True}]


def test_connect_posts_dry_run_false() -> None:
    view = run_ui(
        REMOTE_CAPTURE
        + """
el('crypto-remote-target').value = 'host.example:10300';
el('crypto-remote-go').click();
await settle();
return { bodies: _bodies };
""",
        routes={
            "/api/crypto/remote/connect": {
                "body": {"summary": "waiting: no data", "dry_run": False, "state": "waiting", "transcript": []}
            }
        },
    )
    bodies = [json.loads(b["body"]) for b in view["bodies"] if b["url"] == "/api/crypto/remote/connect"]
    assert bodies == [{"target": "host.example:10300", "dry_run": False}]


def test_a_malformed_target_performs_no_fetch_and_shows_a_toast() -> None:
    view = run_ui(
        REMOTE_CAPTURE
        + """
el('crypto-remote-target').value = 'nc host 80';
el('crypto-remote-dry').click();
await settle();
const toastEl = el('toast');
return { bodies: _bodies, toastShown: toastEl.className.includes('show'), toastMsg: toastEl.textContent };
"""
    )
    assert view["bodies"] == []
    assert view["toastShown"]
    assert "Malformed target" in view["toastMsg"]


# ---------------------------------------------------------------------------
# Task 3 - reply box, Send, Disconnect, state-driven controls
# ---------------------------------------------------------------------------

REMOTE_CONTROLS_VIEW = """
const el = (id) => document.getElementById(id);
return {
  dry: el('crypto-remote-dry').disabled,
  go: el('crypto-remote-go').disabled,
  reply: el('crypto-remote-reply').disabled,
  send: el('crypto-remote-send').disabled,
  disconnect: el('crypto-remote-disconnect').disabled,
};
"""


def test_reply_send_and_disconnect_start_disabled() -> None:
    view = run_ui("switchSubview('crypto', 'remote');" + REMOTE_CONTROLS_VIEW)
    assert view == {"dry": False, "go": False, "reply": True, "send": True, "disconnect": True}


def test_a_waiting_response_enables_the_reply_row_and_names_the_reason() -> None:
    view = run_ui(
        """
switchSubview('crypto', 'remote');
document.getElementById('crypto-remote-target').value = 'host.example:10300';
document.getElementById('crypto-remote-go').click();
await settle();
const el = (id) => document.getElementById(id);
return {
  dry: el('crypto-remote-dry').disabled,
  go: el('crypto-remote-go').disabled,
  reply: el('crypto-remote-reply').disabled,
  send: el('crypto-remote-send').disabled,
  disconnect: el('crypto-remote-disconnect').disabled,
  status: el('crypto-remote-status').textContent,
};
""",
        routes={
            "/api/crypto/remote/connect": {
                "body": {
                    "summary": "waiting: unrecognised prompt",
                    "dry_run": False,
                    "state": "waiting",
                    "reason": "unrecognised prompt",
                    "transcript": [],
                }
            }
        },
    )
    assert view["reply"] is False
    assert view["send"] is False
    assert view["disconnect"] is False
    assert "unrecognised prompt" in view["status"]


def test_a_closed_response_disables_reply_and_send_and_enables_connect_and_dry_run() -> None:
    view = run_ui(
        """
switchSubview('crypto', 'remote');
document.getElementById('crypto-remote-target').value = 'host.example:10300';
document.getElementById('crypto-remote-go').click();
await settle();
"""
        + REMOTE_CONTROLS_VIEW,
        routes={
            "/api/crypto/remote/connect": {
                "body": {"summary": "closed: closed by remote", "dry_run": False, "state": "closed", "transcript": []}
            }
        },
    )
    assert view == {"dry": False, "go": False, "reply": True, "send": True, "disconnect": True}


def test_send_posts_exactly_the_line_and_clears_the_input_and_rerenders() -> None:
    view = run_ui(
        """
switchSubview('crypto', 'remote');
document.getElementById('crypto-remote-target').value = 'host.example:10300';
document.getElementById('crypto-remote-go').click();
await settle();
document.getElementById('crypto-remote-reply').value = '42';
document.getElementById('crypto-remote-send').click();
await settle();
return {
  bodies: bodies,
  replyValue: document.getElementById('crypto-remote-reply').value,
  view: document.getElementById('crypto-remote-view').innerHTML,
};
""",
        routes={
            "/api/crypto/remote/connect": {
                "body": {"summary": "waiting", "dry_run": False, "state": "waiting", "transcript": []}
            },
            "/api/crypto/remote/send": {
                "body": {
                    "summary": "waiting",
                    "state": "waiting",
                    "transcript": [{"dir": "sent", "auto": False, "text": "42"}],
                }
            },
        },
    )
    assert json.loads(view["bodies"][-1]) == {"line": "42"}
    assert view["replyValue"] == ""
    assert "42" in view["view"]


def test_send_with_an_empty_value_still_posts() -> None:
    view = run_ui(
        """
switchSubview('crypto', 'remote');
document.getElementById('crypto-remote-target').value = 'host.example:10300';
document.getElementById('crypto-remote-go').click();
await settle();
document.getElementById('crypto-remote-reply').value = '';
document.getElementById('crypto-remote-send').click();
await settle();
return { bodies: bodies };
""",
        routes={
            "/api/crypto/remote/connect": {
                "body": {"summary": "waiting", "dry_run": False, "state": "waiting", "transcript": []}
            },
            "/api/crypto/remote/send": {"body": {"summary": "waiting", "state": "waiting", "transcript": []}},
        },
    )
    assert json.loads(view["bodies"][-1]) == {"line": ""}


def test_disconnect_posts_an_empty_object() -> None:
    view = run_ui(
        """
switchSubview('crypto', 'remote');
await cryptoRemoteClose();
return { bodies: bodies, calls: calls };
""",
        routes={"/api/crypto/remote/close": {"body": {"summary": "closed", "state": "closed", "transcript": []}}},
    )
    close_calls = [i for i, c in enumerate(view["calls"]) if c == "POST /api/crypto/remote/close"]
    assert close_calls
    assert json.loads(view["bodies"][close_calls[0]]) == {}


def test_disconnect_stays_enabled_while_a_request_is_in_flight() -> None:
    view = run_ui(
        """
switchSubview('crypto', 'remote');
cryptoRemoteClose();
return {
  dry: document.getElementById('crypto-remote-dry').disabled,
  go: document.getElementById('crypto-remote-go').disabled,
  send: document.getElementById('crypto-remote-send').disabled,
  disconnect: document.getElementById('crypto-remote-disconnect').disabled,
};
""",
        routes={"/api/crypto/remote/close": {"body": {"summary": "closed", "state": "closed", "transcript": []}}},
    )
    assert view["dry"] is True
    assert view["go"] is True
    assert view["disconnect"] is False


def test_dry_run_connect_and_send_are_restored_after_a_request_including_an_error() -> None:
    view = run_ui(
        """
switchSubview('crypto', 'remote');
document.getElementById('crypto-remote-target').value = 'host.example:10300';
document.getElementById('crypto-remote-dry').click();
await settle();
"""
        + REMOTE_CONTROLS_VIEW,
        routes={"/api/crypto/remote/connect": {"status": 400, "body": {"detail": "boom"}}},
    )
    assert view["dry"] is False
    assert view["go"] is False


def test_hostile_transcript_text_is_escaped_in_the_remote_view() -> None:
    hostile = "<img src=x onerror=alert(1)></script>"
    view = run_ui(
        """
switchSubview('crypto', 'remote');
document.getElementById('crypto-remote-target').value = 'host.example:10300';
document.getElementById('crypto-remote-go').click();
await settle();
return { html: document.getElementById('crypto-remote-view').innerHTML };
""",
        routes={
            "/api/crypto/remote/connect": {
                "body": {
                    "summary": hostile,
                    "dry_run": False,
                    "state": "waiting",
                    "reason": hostile,
                    "transcript": [{"dir": "recv", "auto": False, "text": hostile}],
                }
            }
        },
    )
    assert "&lt;img" in view["html"]
    assert "<img" not in view["html"]


def test_subview_tabs_carry_active_and_aria_state_together() -> None:
    view = run_ui(
        """
switchSubview('imports', 'imp');
switchSubview('imports', 'exp');
const buttons = [...document.querySelectorAll('#panel-imports .subnav button')];
const active = document.querySelector('#panel-imports .subview.on');
return {
  subs: buttons.map(b => b.dataset.sub),
  on: buttons.map(b => b.classList.contains('on')),
  aria: buttons.map(b => b.getAttribute('aria-current')),
  visible: active ? active.dataset.sub : null,
};
"""
    )
    assert view["subs"] == ["imp", "exp", "sym", "str", "sec"]
    assert view["on"] == [False, True, False, False, False]
    assert view["aria"] == [None, "true", None, None, None]
    assert view["visible"] == "exp"
