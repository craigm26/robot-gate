"""The console page offers no fingerprint button for a match-code enrollment (RS1-14).

An enrollment held for a phone that shows a match code is confirmed only by typing that code in
``robot-gate phone pair``; the gate refuses a fingerprint for it. The page says so instead of
offering a button that always fails. Older phones (no match code) keep the fingerprint button.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess

import pytest

from robot_gate.ui import MISSION_CONTROL_HTML

NODE = shutil.which("node")


def _function(name: str) -> str:
    m = re.search(r"(?:async )?function " + name + r"\(.*?\n}\n", MISSION_CONTROL_HTML, re.S)
    assert m, name
    return m.group(0)


def _render(rows: list[dict[str, object]]) -> str:
    script = (
        _function("escapeText")
        + _function("refreshEnrollments")
        + "const el = { innerHTML: '' };\n"
        + "globalThis.document = { getElementById: () => el };\n"
        + f"globalThis.api = async () => ({{ ok: true, data: {{ enrollments: {json.dumps(rows)} }} }});\n"
        + "refreshEnrollments().then(() => process.stdout.write(el.innerHTML));\n"
    )
    out = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    return out.stdout


ROW = {
    "pairing_id": "pair-0123456789ab",
    "device_label": "HearAura iPhone",
    "principal_id": "approver-phone-2",
    "key_storage": "secure_enclave",
    "fingerprint": "ab" * 32,
    "fingerprint_display": "abab abab",
}


@pytest.mark.skipif(NODE is None, reason="needs node to run the page's script")
def test_a_match_code_enrollment_gets_words_not_a_button() -> None:
    html = _render([{**ROW, "match_code_supported": True}])
    assert "Type the match code in the terminal: robot-gate phone pair" in html
    assert "enrollConfirm" not in html and "<button" not in html


@pytest.mark.skipif(NODE is None, reason="needs node to run the page's script")
def test_an_older_phone_keeps_the_fingerprint_button() -> None:
    html = _render([{**ROW, "match_code_supported": False}])
    assert "Fingerprints match: enroll" in html and "enrollConfirm" in html
