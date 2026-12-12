"""The live check never signs an envelope from a ROBOT.md whose signature does not verify, even
when gate.yaml says ``require_signed_manifest: false`` (FV2C-01).

In such a cell, with the cell's public key present:

* a ROBOT.md that carries a signature footer must verify, or stage 1 fails with the same words as
  in a signed cell, and no envelope is built, signed or written;
* a ROBOT.md with no footer passes stage 1 as before;
* a cell with no key (``init --no-sign``) is unchanged;
* arming after a failed check is still refused, and ``/v1/ready`` says ``manifest_invalid``.

Temp cells, throwaway keys, mock servo bus. robot-gate is a software check (0 PL/SIL).
"""

from __future__ import annotations

import dataclasses
import re
from pathlib import Path

import pytest

pytest.importorskip("rcan.hitl")

from fastapi.testclient import TestClient  # noqa: E402

from robot_gate.gate import run_gate_check  # noqa: E402
from robot_gate.manifest import _strip_sig_footer, sign_manifest  # noqa: E402
from robot_gate.server import create_app  # noqa: E402
from test_hitl_authorize import Cockpit, gate_clean_dry_run, make_cell  # noqa: E402
from test_pairing_v2 import LOOPBACK  # noqa: E402

ENVELOPE_REL = Path(".robot-gate") / "envelope.json"


def _unsigned_mode_cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):  # type: ignore[no-untyped-def]
    c = make_cell(tmp_path, monkeypatch)
    cfg = dataclasses.replace(c.cfg, require_signed_manifest=False)
    cfg.save(c.root / "gate.yaml")
    app = create_app(c.root, cfg)
    return c, cfg, app


def _tamper(md: Path) -> None:
    text = md.read_text(encoding="utf-8")
    md.write_text(re.sub(r"max_contact_force_n:\s*[0-9.]+", "max_contact_force_n: 999.0", text, count=1), encoding="utf-8")


def _stage1(rec: dict) -> dict:  # type: ignore[type-arg]
    return next(s for s in rec["stages"] if s["name"] == "manifest_provenance")


def test_a_footer_that_does_not_verify_fails_stage_1_and_writes_no_envelope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    c, cfg, app = _unsigned_mode_cell(tmp_path, monkeypatch)
    con = TestClient(app, client=LOOPBACK)
    env = c.root / ENVELOPE_REL
    before = env.read_bytes() if env.exists() else None
    _tamper(c.root / cfg.manifest_path)
    r = con.post("/v1/check", json={"live": True})
    assert r.status_code == 200, r.text
    rec = r.json()
    assert rec["passed"] is False
    s1 = _stage1(rec)
    assert s1["status"] == "FAIL"
    assert s1["failures"][0].startswith("manifest signature invalid: ")
    assert s1["metrics"].get("envelope_written") is False
    after = env.read_bytes() if env.exists() else None
    assert after == before, "an envelope was written from a ROBOT.md that does not verify"
    assert b"999" not in (after or b"")
    # /v1/ready says the same thing.
    doc = app.state.runtime.ready(None)
    assert doc["next"] == "manifest_invalid" and doc["blocked_by"] == "manifest_signature"


def test_the_cli_check_path_refuses_it_too(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    c, cfg, _app = _unsigned_mode_cell(tmp_path, monkeypatch)
    env = c.root / ENVELOPE_REL
    before = env.read_bytes() if env.exists() else None
    _tamper(c.root / cfg.manifest_path)
    rec = run_gate_check(c.root, cfg, sim_only=True).to_dict()
    assert _stage1(rec)["status"] == "FAIL"
    assert (env.read_bytes() if env.exists() else None) == before


def test_a_footer_with_text_after_it_does_not_count_as_unsigned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    c, cfg, _app = _unsigned_mode_cell(tmp_path, monkeypatch)
    md = c.root / cfg.manifest_path
    # The front-matter shape (YAML between --- markers, then Markdown), signed by the cell key.
    body, _kid, _sig = _strip_sig_footer(md.read_text(encoding="utf-8"))
    md.write_text("---\n" + body.rstrip("\n") + "\n---\n\n# Cell notes\n", encoding="utf-8")
    sign_manifest(md, c.root / str(cfg.private_key_path), cfg.signing_kid)
    assert run_gate_check(c.root, cfg, sim_only=True).to_dict()["stages"][0]["status"] == "PASS"
    md.write_text(md.read_text(encoding="utf-8") + "\nMore notes, added after signing.\n", encoding="utf-8")
    env = c.root / ENVELOPE_REL
    before = env.read_bytes() if env.exists() else None
    rec = run_gate_check(c.root, cfg, sim_only=True).to_dict()
    assert _stage1(rec)["status"] == "FAIL"
    assert (env.read_bytes() if env.exists() else None) == before


def test_a_manifest_with_no_footer_passes_stage_1_as_before(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    c, cfg, app = _unsigned_mode_cell(tmp_path, monkeypatch)
    md = c.root / cfg.manifest_path
    body, _kid, _sig = _strip_sig_footer(md.read_text(encoding="utf-8"))
    md.write_text(body, encoding="utf-8")
    r = TestClient(app, client=LOOPBACK).post("/v1/check", json={"live": True})
    assert r.status_code == 200, r.text
    s1 = _stage1(r.json())
    assert s1["status"] == "PASS", s1
    assert s1["metrics"].get("signature_required") is False
    assert (c.root / ENVELOPE_REL).is_file()


def test_a_signed_manifest_that_verifies_passes_in_this_mode(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    c, cfg, app = _unsigned_mode_cell(tmp_path, monkeypatch)
    r = TestClient(app, client=LOOPBACK).post("/v1/check", json={"live": True})
    assert r.status_code == 200, r.text
    assert r.json()["passed"] is True
    s1 = _stage1(r.json())
    assert s1["status"] == "PASS" and s1["metrics"].get("signature_required") is False


def test_a_cell_with_no_key_is_unchanged(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    c, cfg, _app = _unsigned_mode_cell(tmp_path, monkeypatch)
    no_key = dataclasses.replace(cfg, public_key_path=".robot-gate/keys/missing.pub.json")
    _tamper(c.root / cfg.manifest_path)
    rec = run_gate_check(c.root, no_key, sim_only=True).to_dict()
    s1 = _stage1(rec)
    assert s1["status"] == "PASS", s1
    assert (c.root / ENVELOPE_REL).is_file()


def test_arming_after_the_failed_check_is_still_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    c, cfg, app = _unsigned_mode_cell(tmp_path, monkeypatch)
    cl = TestClient(app)
    cp = Cockpit(cl, c.phone)
    gate_clean_dry_run(cl)
    assert cp.promote().status_code == 200
    _tamper(c.root / cfg.manifest_path)
    chk = cl.post("/v1/check", json={"live": True})
    assert chk.json().get("passed") is False
    try:
        arm = cp.arm()
        assert arm.status_code != 200
    except Exception:  # noqa: BLE001 - the approval itself is refused: also a refusal
        pass
    assert app.state.runtime.mode != "armed"
