from __future__ import annotations

import pytest
from test_web_ui import NODE, run_ui

pytestmark = pytest.mark.skipif(NODE is None, reason="node is needed to run the page script")


def test_crypto_auto_click_posts_and_renders_the_recipe() -> None:
    body = {
        "status": "ok",
        "solved": True,
        "stopped": "solved",
        "stats": {"nodes": 2, "depth": 2, "seconds": 0.01, "limits": {}},
        "chains": [
            {
                "confidence": "flag-shaped",
                "score": 95,
                "flag": "flag{layered_decode_ok}",
                "output": "flag{layered_decode_ok}",
                "truncated": False,
                "recipe": [
                    {
                        "id": "b64",
                        "tool": "base_decode",
                        "params": {"scheme": "base64"},
                        "input": "data",
                        "input_fmt": None,
                        "label": "Base64 decode",
                        "found": {},
                    },
                    {
                        "id": "hex",
                        "tool": "base_decode",
                        "params": {"scheme": "base16"},
                        "input": "data",
                        "input_fmt": None,
                        "label": "Hex decode",
                        "found": {},
                    },
                ],
            }
        ],
        "partial": None,
        "notes": [],
    }
    view = run_ui(
        """
document.getElementById('crypto-text').value = 'ZmxhZ3t9';
await cryptoAutoClick();
const html = document.getElementById('crypto-view').innerHTML;
const disabled = document.getElementById('crypto-auto-btn').disabled;
return { calls, html, disabled };
""",
        routes={"/api/crypto/autochain": {"body": body}},
    )
    assert "POST /api/crypto/autochain" in view["calls"]
    assert "badge badge-neutral" in view["html"]
    assert "Base64 decode" in view["html"]
    assert "flag-shaped" in view["html"]
    assert "flag{layered_decode_ok}" in view["html"]
    assert view["disabled"] is False


def test_crypto_auto_click_with_empty_boxes_toasts_and_skips_the_fetch() -> None:
    view = run_ui(
        """
await cryptoAutoClick();
return { calls, toast: document.getElementById('toast').textContent };
"""
    )
    assert not any("autochain" in c for c in view["calls"])
    assert view["toast"]


def test_crypto_auto_renders_confidence_score_found_values_and_actions() -> None:
    body = {
        "status": "ok",
        "solved": True,
        "stopped": "solved",
        "stats": {"nodes": 1, "depth": 1, "seconds": 0.01, "limits": {}},
        "chains": [
            {
                "confidence": "readable",
                "score": 70,
                "flag": None,
                "output": "the quick brown fox",
                "truncated": False,
                "recipe": [
                    {
                        "id": "caesar",
                        "tool": "caesar_bruteforce",
                        "params": {},
                        "input": "text",
                        "input_fmt": None,
                        "label": "Caesar brute force",
                        "found": {"best_shift": 5},
                    }
                ],
            }
        ],
        "partial": None,
        "notes": [],
    }
    view = run_ui(
        """
document.getElementById('crypto-text').value = 'uyj!vznly!iwygt!oza';
await cryptoAutoClick();
return { html: document.getElementById('crypto-view').innerHTML };
""",
        routes={"/api/crypto/autochain": {"body": body}},
    )
    html = view["html"]
    assert "readable" in html
    assert "70" in html
    assert "Caesar brute force" in html
    assert "best_shift" in html
    assert "5" in html
    assert "the quick brown fox" in html
    assert "Move to output box" in html
    assert "Copy" in html


def test_crypto_auto_moves_a_chain_output_to_the_box() -> None:
    body = {
        "status": "ok",
        "solved": True,
        "stopped": "solved",
        "stats": {"nodes": 1, "depth": 1, "seconds": 0.01, "limits": {}},
        "chains": [
            {
                "confidence": "readable",
                "score": 70,
                "flag": None,
                "output": "the quick brown fox",
                "truncated": False,
                "recipe": [],
            }
        ],
        "partial": None,
        "notes": [],
    }
    view = run_ui(
        """
document.getElementById('crypto-text').value = 'uyj!vznly!iwygt!oza';
await cryptoAutoClick();
cryptoAutoUse(0);
return { box: document.getElementById('crypto-text').value };
""",
        routes={"/api/crypto/autochain": {"body": body}},
    )
    assert view["box"] == "the quick brown fox"


def test_crypto_auto_empty_recipe_reads_input_is_already_readable() -> None:
    body = {
        "status": "ok",
        "solved": True,
        "stopped": "solved",
        "stats": {"nodes": 0, "depth": 0, "seconds": 0.0, "limits": {}},
        "chains": [
            {
                "confidence": "readable",
                "score": 70,
                "flag": None,
                "output": "already readable text here",
                "truncated": False,
                "recipe": [],
            }
        ],
        "partial": None,
        "notes": [],
    }
    view = run_ui(
        """
document.getElementById('crypto-text').value = 'already readable text here';
await cryptoAutoClick();
return { html: document.getElementById('crypto-view').innerHTML };
""",
        routes={"/api/crypto/autochain": {"body": body}},
    )
    assert "Input is already readable" in view["html"]


def test_crypto_auto_with_no_chains_shows_stopped_reason_notes_and_partial() -> None:
    body = {
        "status": "ok",
        "solved": False,
        "stopped": "depth",
        "stats": {"nodes": 12, "depth": 6, "seconds": 0.5, "limits": {}},
        "chains": [],
        "partial": {
            "output": "deepest non root text",
            "truncated": False,
            "recipe": [
                {
                    "id": "b64",
                    "tool": "base_decode",
                    "params": {"scheme": "base64"},
                    "input": "data",
                    "input_fmt": None,
                    "label": "Base64 decode",
                    "found": {},
                }
            ],
        },
        "notes": ["xor1 skipped: input over 4096 bytes"],
    }
    view = run_ui(
        """
document.getElementById('crypto-text').value = 'c29tZSBpbnB1dA==';
await cryptoAutoClick();
const status = document.getElementById('crypto-status').textContent;
return { html: document.getElementById('crypto-view').innerHTML, status };
""",
        routes={"/api/crypto/autochain": {"body": body}},
    )
    assert "depth" in view["html"]
    assert "xor1 skipped: input over 4096 bytes" in view["html"]
    assert "deepest non root text" in view["html"]
    assert "Move to output box" in view["html"]
    assert "0 chains" in view["status"]
    assert "12 runs tried" in view["status"]
    assert "depth" in view["status"]


def test_crypto_auto_moves_the_partial_output_to_the_box() -> None:
    body = {
        "status": "ok",
        "solved": False,
        "stopped": "exhausted",
        "stats": {"nodes": 1, "depth": 1, "seconds": 0.01, "limits": {}},
        "chains": [],
        "partial": {"output": "partial text value", "truncated": False, "recipe": []},
        "notes": [],
    }
    view = run_ui(
        """
document.getElementById('crypto-text').value = 'c29tZSBpbnB1dA==';
await cryptoAutoClick();
cryptoAutoUse(-1);
return { box: document.getElementById('crypto-text').value };
""",
        routes={"/api/crypto/autochain": {"body": body}},
    )
    assert view["box"] == "partial text value"


def test_crypto_auto_hostile_strings_are_escaped_everywhere() -> None:
    body = {
        "status": "ok",
        "solved": True,
        "stopped": "solved",
        "stats": {"nodes": 1, "depth": 1, "seconds": 0.01, "limits": {}},
        "chains": [
            {
                "confidence": "readable",
                "score": 70,
                "flag": None,
                "output": '<img src=x onerror=1>"><script>1</script>',
                "truncated": False,
                "recipe": [
                    {
                        "id": "b64",
                        "tool": "base_decode",
                        "params": {},
                        "input": "data",
                        "input_fmt": None,
                        "label": "<script>alert(1)</script>",
                        "found": {"key_hex": '"><script>2</script>'},
                    }
                ],
            }
        ],
        "partial": None,
        "notes": ["<img src=x onerror=1>"],
    }
    view = run_ui(
        """
document.getElementById('crypto-text').value = 'c29tZSBpbnB1dA==';
await cryptoAutoClick();
return { html: document.getElementById('crypto-view').innerHTML };
""",
        routes={"/api/crypto/autochain": {"body": body}},
    )
    html = view["html"]
    assert "<img" not in html
    assert "<script" not in html
    assert "&lt;img" in html or "&lt;script" in html


def test_crypto_auto_click_shows_the_server_error_and_reenables_the_button() -> None:
    view = run_ui(
        """
document.getElementById('crypto-text').value = 'ZmxhZ3t9';
await cryptoAutoClick();
const status = document.getElementById('crypto-status').textContent;
const disabled = document.getElementById('crypto-auto-btn').disabled;
return { status, disabled };
""",
        routes={"/api/crypto/autochain": {"status": 429, "body": {"detail": "another auto-solve is already running"}}},
    )
    assert "another auto-solve is already running" in view["status"]
    assert view["disabled"] is False
