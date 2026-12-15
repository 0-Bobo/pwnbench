from __future__ import annotations

import pytest
from test_web_ui import NODE, run_ui

pytestmark = pytest.mark.skipif(NODE is None, reason="node is needed to run the page script")


def test_the_xor_hints_travel_in_the_form_only_when_filled() -> None:
    script = """
document.getElementById('crypto-text').value = 'deadbeef';
const keys = () => cryptoInputForm().fields.map((f) => f[0]);
const empty = keys();
document.getElementById('crypto-flag-prefix').value = ' ptm{ ';
document.getElementById('crypto-crib').value = 'known words';
const sent = Object.fromEntries(cryptoInputForm().fields);
return [empty, sent.flag_prefix, sent.crib];
"""
    empty, prefix, crib = run_ui(script)
    assert "flag_prefix" not in empty and "crib" not in empty
    assert (prefix, crib) == ("ptm{", "known words")


def test_candidate_lists_render_one_per_line_and_stay_escaped() -> None:
    html = run_ui("return cryptoParamsHtml({candidates: ['flag{a}', 'x<b>']});")
    assert "flag{a}<br>x&lt;b&gt;" in html
    assert "<b>x" not in html and "x<b>" not in html
