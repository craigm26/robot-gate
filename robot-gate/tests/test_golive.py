"""`robot-gate go-live` and `robot-gate estop add` (SPEC-PAIRING v2 section 4.1).

Most tests run the command against robot-gate's REAL app (``create_app`` in a temporary cell
with throwaway keys and a mock servo bus, served by uvicorn on a random loopback port) with a
REAL phone link in front of it (``phone_link_support.RealGateRig``). A few use a small fake
gate on a random loopback port that answers the contract's shapes, for what the real gate
cannot be made to send (escape sequences in its text, a clock that is off, a 404).

The person at the terminal is a scripted stand-in that answers each prompt. Made-up keys and
tokens only, in temporary folders. Nothing here reaches a real gate, a real phone or a servo
bus: the servo reads are the mock bus of ``test_hitl_authorize.make_cell``.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable

import pytest

pytest.importorskip("rcan.hitl")

from hitl_support import Phone, gate_clean_dry_run  # noqa: E402
from phone_link_support import RealGateRig  # noqa: E402
from test_hitl_authorize import _healthy_servos  # noqa: E402
from test_pairing_v2 import _block_robot_md, _to_frontmatter  # noqa: E402
from test_ready import drifted_servos, pair_phone, set_estop_location  # noqa: E402

from robot_gate import __version__, golive  # noqa: E402
from robot_gate import pairing as pg  # noqa: E402
from robot_gate import phone_cli as pc  # noqa: E402
from robot_gate import phone_link as pl  # noqa: E402
from robot_gate.manifest import load_manifest, sign_manifest, verify_manifest_signature  # noqa: E402
from robot_gate.serial_port import SOURCE_DEFAULT, SOURCE_ENV, ServoPortChoice  # noqa: E402
from robot_gate.server import FeetechSTS3215Bus  # noqa: E402

ESC = "\x1b"


@pytest.fixture(autouse=True)
def _safe_process(monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory) -> None:
    """No prctl or core limit inside the test process, and the clear token locator's temp
    folder fallback points into a test folder."""
    monkeypatch.setattr(pc, "make_undumpable", lambda: True)
    monkeypatch.setattr(pc, "limit_core_dumps", lambda: None)
    monkeypatch.setattr(golive, "_limit_core_dumps", lambda: None)
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path_factory.mktemp("tmpdir")))


@pytest.fixture()
def sent(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, str, Any]]:
    """Every request go-live and estop add send to the gate: (method, path, body)."""
    log: list[tuple[str, str, Any]] = []
    real = golive.Gate._call

    def spy(self: golive.Gate, method: str, path: str, body: Any, timeout: float) -> golive.Reply:
        log.append((method, path, json.loads(json.dumps(body)) if body is not None else None))
        return real(self, method, path, body, timeout)

    monkeypatch.setattr(golive.Gate, "_call", spy)
    return log


def posts(log: list[tuple[str, str, Any]]) -> list[tuple[str, Any]]:
    return [(p, b) for m, p, b in log if m == "POST"]


@pytest.fixture()
def rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    r = RealGateRig(tmp_path / "cell", monkeypatch)
    serial = tmp_path / "ttyFAKE-arm"
    serial.write_text("")
    r.runtime.servo_port_choice = ServoPortChoice(port=str(serial), source=SOURCE_ENV, candidates=1)
    try:
        yield r
    finally:
        r.close()


# --- The person at the terminal ---------------------------------------------------------------


class _TtyIO(io.StringIO):
    def isatty(self) -> bool:
        return True


class ScriptTerm(pc.PairTerminal):
    """A terminal whose person types ``answers`` in order, one per prompt. When they run out,
    the input ends (as a closed terminal)."""

    def __init__(self, answers: list[str] | None = None, *, tty: bool = True,
                 on_prompt: Callable[[str], None] | None = None) -> None:
        cls = _TtyIO if tty else io.StringIO
        super().__init__(cls(), cls(), {"TERM": "xterm-256color"})
        self.answers = list(answers or [])
        self.prompts: list[str] = []
        self.on_prompt = on_prompt

    def text(self) -> str:
        return self.out.getvalue()

    def read_line(self, timeout: float | None) -> str | None:
        self.prompts.append(self.text().rsplit("\n", 1)[-1])
        if self.on_prompt is not None:
            self.on_prompt(self.prompts[-1])  # what happens elsewhere while the person reads it
        if not self.answers:
            raise EOFError
        got = self.answers.pop(0)
        self.write(got + "\n")
        return got


def args(**kw: Any) -> SimpleNamespace:
    # ``details``: the fact rows most tests here read. test_golive_one_ending.py has the default view.
    base = dict(gate_port=None, dir=None, state_dir=None, json=False, check=False, label=None, location=None,
                details=True)
    base.update(kw)
    return SimpleNamespace(**base)


def go(rig: Any, answers: list[str] | None = None, *, env: dict[str, str] | None = None, tty: bool = True,
       by_id_dir: Path | None = None, on_prompt: Callable[[str], None] | None = None,
       **kw: Any) -> tuple[int, ScriptTerm]:
    term = ScriptTerm(answers, tty=tty, on_prompt=on_prompt)
    port = rig.gate_port if hasattr(rig, "gate_port") else rig.port
    rc = golive.cmd_go_live(args(gate_port=port, **kw), term=term, env=env or {},
                            by_id_dir=by_id_dir or Path(tempfile.gettempdir()) / "no-by-id")
    return rc, term


def estop_add(rig: Any, answers: list[str] | None = None, *, env: dict[str, str] | None = None, tty: bool = True,
              on_prompt: Callable[[str], None] | None = None, **kw: Any) -> tuple[int, ScriptTerm]:
    term = ScriptTerm(answers, tty=tty, on_prompt=on_prompt)
    rc = golive.cmd_estop_add(args(gate_port=rig.gate_port, **kw), term=term, env=env or {})
    return rc, term


def ready(rig: Any) -> dict[str, Any]:
    r = rig.cell.client.get("/v1/ready")
    assert r.status_code == 200
    return r.json()


def audit_rows(rig: Any) -> int:
    path = rig.root / ".robot-gate" / "audit_log.jsonl"
    return len(path.read_text(encoding="utf-8").splitlines()) if path.exists() else 0


def folder_state(root: Path) -> dict[str, tuple[str, int]]:
    out = {}
    for p in sorted(root.rglob("*")):
        if p.is_file() and not p.is_symlink():
            out[str(p.relative_to(root))] = (hashlib.sha256(p.read_bytes()).hexdigest(), p.stat().st_mode)
    return out


def paired(rig: Any) -> None:
    """A phone paired and its match code typed (an approver)."""
    pair_phone(rig.cell, Phone("approver-golive"))


def baseline_recorded(rig: Any) -> None:
    assert rig.cell.client.post("/v1/snapshot", json={"live": True}).status_code == 200


def live_check_valid(rig: Any) -> None:
    r = rig.cell.client.post("/v1/check", json={"live": True})
    assert r.status_code == 200 and r.json()["passed"] is True, r.json()


def own(text: str) -> str:
    """go-live's own lines: the text before the one bring-up list and its closing line, which
    every run prints last (robot_gate.bringup; tests/test_one_checklist.py checks those)."""
    head = text.split("\n\nBring-up steps (", 1)[0]
    lines = head.rstrip("\n").split("\n")
    if lines and lines[-1].startswith("Now, on the Pi: "):
        lines = lines[:-1]  # the closing line alone, when no list could be read
    return "\n".join(lines) + "\n"


def closing(text: str) -> str:
    """The last line on the screen: the one next step."""
    return text.rstrip().splitlines()[-1]


def next_step(rig: Any, **kw: Any) -> str | None:
    """The one next step as ``--json`` gives it (the text output ends with the list's own line)."""
    return json.loads(go(rig, json=True, **kw)[1].text())["next_step"]


def assert_harmless(text: str) -> None:
    assert ESC not in text and "\x07" not in text and "\u202e" not in text and "\u200b" not in text


HHMM = re.compile(r"Good until (\d\d:\d\d)\.")


# --- 4.1: each bullet in its own state (real gate) ---------------------------------------------


def test_no_phone_paired_says_run_phone_pair_and_sends_nothing(rig, sent) -> None:
    rc, term = go(rig)
    out = term.text()
    assert rc == 1
    assert golive.RUN_PAIR in out.splitlines()
    assert f"{golive.OK} The gate answers at http://127.0.0.1:{rig.gate_port}" in out
    assert "[  ] Pair a phone with this robot: robot-gate phone pair (at the robot)." in out
    assert posts(sent) == []
    assert term.prompts == []
    assert_harmless(out)


def test_link_off_is_turned_on_and_said(rig, sent, monkeypatch: pytest.MonkeyPatch) -> None:
    import io as _io

    rig.link.stop()
    calls = []

    def fake_on(a: Any, out: Any, **_kw: Any) -> int:
        calls.append(a)
        rig.link = pl.PhoneLink(pl.Config(cell_dir=rig.root, bind="127.0.0.1", port=0, upstream_port=rig.gate_port,
                                          detect_lan=False, detect_mdns=False, advertise="robot.local",
                                          log_stream=_io.StringIO()))
        rig.link_port = rig.link.start()
        out.write("Phone link on.\nNext: robot-gate phone pair\n")
        return 0

    monkeypatch.setattr(pc, "cmd_on", fake_on)
    rc, term = go(rig)
    out = term.text()
    assert len(calls) == 1
    assert "[--] The phone link is off. Phones cannot reach this robot, including their HOLD button." in out
    assert "[--] The phone link is off. Turning it on now." in out
    assert "   Phone link on." in out and "Next: robot-gate phone pair" not in out.split("Turning it on now.")[1].split(golive.RUN_PAIR)[0]
    assert f"{golive.OK} The phone link is on: https://" in out
    assert rc == 1 and own(out).rstrip().endswith(golive.RUN_PAIR)


def test_link_that_does_not_start_stops_go_live(rig, sent, monkeypatch: pytest.MonkeyPatch) -> None:
    rig.link.stop()
    monkeypatch.setattr(pc, "cmd_on", lambda a, out, **kw: (out.write("robot-gate phone: port 8795 is taken\n"), 1)[1])
    rc, term = go(rig)
    assert rc == 1
    assert "[!!] The phone link did not start, so phones cannot reach this robot." in term.text()
    assert posts(sent) == []


def test_rs3_01_a_link_that_is_not_itself_stops_go_live(rig, sent, tmp_path: Path,
                                                         monkeypatch: pytest.MonkeyPatch) -> None:
    """The link stopped and left listen.json; another listener with its own certificate took its
    port. go-live calls it what it is, does not turn anything on and sends nothing."""
    from phone_link_support import TlsImpostor

    info_text = (rig.phone_dir / pl.LISTEN_NAME).read_text()
    info = json.loads(info_text)
    rig.link.stop()
    (rig.phone_dir / pl.LISTEN_NAME).write_text(info_text)
    imp = TlsImpostor(tmp_path, info["bind"], int(info["port"]), rig.gate_port)
    monkeypatch.setattr(pc, "cmd_on", lambda *a, **kw: pytest.fail("phone on was run"))
    try:
        rc, term = go(rig)
        out = term.text()
        assert rc == 1, out
        why = f"what answers at https://127.0.0.1:{info['port']} presents another certificate than the phone link's own"
        assert f"[!!] {pc.NOT_ITSELF_SENTENCE}: {why}." in out
        assert f"[!!] {pc.NOT_ITSELF_SENTENCE}: {why}. Nothing more was done." in out
        assert "The phone link is on" not in out
        assert posts(sent) == []
        rc, term = go(rig, check=True)
        assert rc == 1 and closing(term.text()) == (
            "Now, on the Pi: the phone link is not answering as itself. Check it: robot-gate phone status")
    finally:
        imp.close()


def test_provisional_phone_is_not_an_approver_yet(rig, sent) -> None:
    pair_phone(rig.cell, Phone("approver-new"), confirm=False)
    # The cell already pins two throwaway approvers: pair and enroll are done for a caller
    # without a bearer. Remove them so only the provisional phone is there.
    md = rig.root / "ROBOT.md"
    md.write_text(pg.edit_manifest_safety_text(md.read_text(), lambda s: s.__setitem__("hitl_approvers", [])))
    sign_manifest(md, rig.root / rig.cell.cfg.private_key_path, rig.cell.cfg.signing_kid)
    rc, term = go(rig)
    assert rc == 1 and golive.RUN_PAIR in term.text().splitlines()
    assert "[  ] Type the match code at the robot: robot-gate phone pair (at the robot)." in term.text()
    assert posts(sent) == []


def test_estop_declared_inline_when_robot_md_has_a_todo(rig, sent) -> None:
    paired(rig)
    set_estop_location(rig.cell, "TODO: where it is mounted")
    assert ready(rig)["next"] == "estop_declare"
    devices_before = len(golive.estop_devices_in((rig.root / "ROBOT.md").read_text()))
    # label (Enter keeps the old one), location, then q at the baseline prompt.
    rc, term = go(rig, ["", "bench edge, left of the arm", "q"])
    out = term.text()
    assert "[--] The red E-stop is not declared in ROBOT.md yet. Declare it now." in out
    assert "names an E-stop with no location yet: estop-1" in out
    assert "[ok] Filled in the red E-stop estop-1:" in out and "bench edge, left of the arm." in out
    assert "[ok] ROBOT.md was re-signed with the cell key, and its signature verifies." in out
    assert golive.VOIDS in out
    md = rig.root / "ROBOT.md"
    assert verify_manifest_signature(md, rig.root / rig.cell.cfg.public_key_path,
                                     expected_kid=rig.cell.cfg.signing_kid).valid
    devs = golive.estop_devices_in(md.read_text())
    assert len(devs) == devices_before  # filled in, not a second one
    assert devs[0]["location"] == "bench edge, left of the arm"
    assert ready(rig)["estop"]["declared"] is True
    # It went on to the serial port and the baseline prompt, where q stopped it.
    assert golive.BASELINE_PROMPT + ": " in term.prompts
    assert "[--] Stopped. Nothing more was changed." in out and rc == 1
    assert posts(sent) == []


def test_happy_path_baseline_live_check_and_check_run(rig, sent) -> None:
    paired(rig)
    before = ready(rig)
    assert before["next"] == "baseline" and before["tier"] == "L0_OBSERVE"
    rows_before = audit_rows(rig)
    rc, term = go(rig, ["", ""])
    out = term.text()
    assert rc == 0, out
    assert term.prompts == [golive.BASELINE_PROMPT + ": ", golive.CHECK_PROMPT + ": "]
    assert "[ok] Serial port: " in out
    assert "[ok] Recorded the arm's rest pose. A live check from before no longer counts." in out
    m = HHMM.search(out)
    assert m and f"[ok] Live check passed. Good until {m.group(1)}." in out
    assert f"[ok] {golive.CHECK_RUN_DONE}" in out
    # The requests, in order, and nothing else.
    p = posts(sent)
    assert [x[0] for x in p] == ["/v1/snapshot", "/v1/check", "/v1/plan/dry-run"]
    assert p[0][1] == {"live": True} and p[1][1] == {"live": True}
    plan = p[2][1]
    assert plan["goal"] == "Readiness check (nothing moves)" and plan["proposer_id"] == "robot-gate:go-live"
    assert plan["expect_tier"] == "L0_OBSERVE" and plan["expect_no_card"] is True and plan["draw_card"] is False
    assert len(plan["steps"]) == 1 and plan["steps"][0]["force_n"] == 0.0 and plan["steps"][0]["velocity_mps"] <= 0.05
    # The ready reads right before the check run (tier, card, HOLD again).
    gets = [x[1] for x in sent]
    i = gets.index("/v1/plan/dry-run")
    assert gets[i - 1] == "/v1/ready" and "/v1/console/state" in gets[:i]
    after = ready(rig)
    assert after["evidence"]["ok"] is True and after["card"]["waiting"] is False
    assert after["live_check"]["valid"] is True and after["baseline"]["recorded"] is True
    assert after["next"] == "estop_statement" and after["mode"] == "sim"
    assert rig.cell.writes == []  # no servo write
    assert audit_rows(rig) > rows_before
    # The HOLD sentence, the one list, and the one next step.
    assert own(out).rstrip().splitlines()[-1] == golive.HOLD_LINE
    assert "Next:" not in out and "On the phone, in HearAura" not in out
    assert closing(out).startswith("Now go to the arm: wire the red E-stop so it cuts servo power, then test it. Then "
                                   "pick up the phone: HearAura, Robot tab, Go live, ")
    assert_harmless(out)

    # Run again: everything at the robot is done; nothing is sent, nothing is asked.
    sent.clear()
    rc, term = go(rig)
    assert rc == 0 and posts(sent) == [] and term.prompts == []
    assert re.search(r"\[ok\] Live check good until \d\d:\d\d\.", term.text())
    assert "[ok] Check run recorded." in term.text()


def test_good_until_is_the_gates_clock_difference(rig, sent) -> None:
    paired(rig)
    baseline_recorded(rig)
    rc, term = go(rig, [""])
    doc = ready(rig)
    lc = doc["live_check"]
    left = (lc["valid_until_ms"] - doc["ts_ms"]) / 1000
    # Within a minute of this computer's clock plus the gate's own difference.
    m = HHMM.search(term.text())
    assert m
    allowed = {time.strftime("%H:%M", time.localtime(time.time() + left + d)) for d in (-60, 0, 60)}
    assert m.group(1) in allowed


def test_live_check_drift_says_rest_pose(rig, sent, monkeypatch: pytest.MonkeyPatch) -> None:
    paired(rig)
    baseline_recorded(rig)
    monkeypatch.setattr(FeetechSTS3215Bus, "read_all_servos", lambda self, **kw: drifted_servos())
    rc, term = go(rig, [""])
    out = term.text()
    assert rc == 1
    assert "[!!] Live check failed at hardware_drift: actuator" in out and "zero/pose drift" in out
    assert "     The arm is not in its rest pose. Put it there, then run robot-gate go-live again." in out
    assert [x[0] for x in posts(sent)] == ["/v1/check"]  # no check run after a failed live check
    assert ready(rig)["live_check"]["status"] == "failed"


def test_live_check_servos_silent_says_power(rig, sent, monkeypatch: pytest.MonkeyPatch) -> None:
    paired(rig)
    baseline_recorded(rig)

    def offline(**_kw: Any) -> dict[str, Any]:
        res = _healthy_servos()
        res["servos"] = [dict(s, online=False, status="OFFLINE") for s in res["servos"]]
        return res

    monkeypatch.setattr(FeetechSTS3215Bus, "read_all_servos", lambda self, **kw: offline())
    rc, term = go(rig, [""])
    assert rc == 1
    assert f"     {golive.POWER_NEXT}" in term.text()


def test_baseline_without_servo_answer_says_power(rig, sent, monkeypatch: pytest.MonkeyPatch) -> None:
    paired(rig)
    monkeypatch.setattr(FeetechSTS3215Bus, "read_all_servos",
                        lambda self, **kw: {"connected": False, "error": "no servos responded"})
    rc, term = go(rig, [""])
    assert rc == 1
    assert "[!!] The servos did not answer, so the rest pose was not recorded. " + golive.POWER_NEXT in term.text()
    assert [x[0] for x in posts(sent)] == ["/v1/snapshot"]
    assert ready(rig)["baseline"]["recorded"] is False


def test_serial_port_missing_prints_the_gate_yaml_line(rig, sent, tmp_path: Path) -> None:
    paired(rig)
    rig.runtime.servo_port_choice = ServoPortChoice(port="/nonexistent/robot-gate-test-serial", source=SOURCE_ENV,
                                                    candidates=1)
    by_id = tmp_path / "by-id"
    by_id.mkdir()
    (by_id / "usb-1a86_USB_Single_Serial_TEST-if00").symlink_to(tmp_path / "nowhere")
    rc, term = go(rig, by_id_dir=by_id)
    out = term.text()
    assert rc == 1
    assert ("[!!] Serial port: /nonexistent/robot-gate-test-serial (from BOB_SERIAL_PORT). "
            "That path does not exist now.") in out
    assert f"       serial_port: {by_id}/usb-1a86_USB_Single_Serial_TEST-if00" in out
    assert "     Then restart the gate: it reads gate.yaml only when it starts. go-live never restarts it." in out
    assert "     A change to gate.yaml also voids the live check." in out
    assert posts(sent) == [] and term.prompts == []
    assert "serial_port" not in (rig.root / "gate.yaml").read_text()


def test_serial_port_ambiguous_fallback_lists_each_line(rig, sent, tmp_path: Path) -> None:
    paired(rig)
    fallback = tmp_path / "ttyACM-fallback"
    fallback.write_text("")
    rig.runtime.servo_port_choice = ServoPortChoice(port=str(fallback), source=SOURCE_DEFAULT, candidates=2)
    by_id = tmp_path / "by-id"
    by_id.mkdir()
    for name in ("usb-1a86_arm-if00", "usb-Espressif_board-if00"):
        (by_id / name).symlink_to(tmp_path / "nowhere")
    rc, term = go(rig, by_id_dir=by_id)
    out = term.text()
    assert rc == 1
    assert "with 2 serial devices in /dev/serial/by-id. The gate cannot tell which one is the arm." in out
    assert "(one of these):" in out
    assert f"       serial_port: {by_id}/usb-1a86_arm-if00" in out
    assert f"       serial_port: {by_id}/usb-Espressif_board-if00" in out
    assert posts(sent) == []


def test_check_run_not_sent_while_a_card_waits(rig, sent) -> None:
    paired(rig)
    baseline_recorded(rig)
    live_check_valid(rig)
    card = rig.cell.client.post("/v1/plan/dry-run", json={
        "goal": "a phone's plan", "steps": [{"name": "p", "target_xyz_m": [0.1, 0.0, 0.12], "velocity_mps": 0.05,
                                             "force_n": 0.0}], "proposer_id": "phone:test"})
    assert card.status_code == 200
    doc = ready(rig)
    if doc["evidence"]["ok"]:  # that dry run itself counted; take the run back out for this test
        rig.runtime.trust_ladder.get(rig.runtime.hitl.cell_id()).clean_runs_at_level = 0
    doc = ready(rig)
    assert doc["card"]["waiting"] is True and doc["evidence"]["ok"] is False
    rc, term = go(rig)
    out = term.text()
    assert rc == 1
    assert "[!!] No check run was sent: a card is waiting on the phone, and go-live does not replace it." in out
    assert "[--] A card is waiting on the phone: plan.execute from phone:test." in out
    assert "/v1/plan/dry-run" not in [x[0] for x in posts(sent)]


def test_nothing_sent_while_hold_is_latched(rig, sent) -> None:
    paired(rig)
    assert rig.cell.client.post("/v1/hold", json={"reason": "test"}).status_code == 200
    rows = audit_rows(rig)
    rc, term = go(rig, ["", ""])
    out = term.text()
    assert rc == 1
    assert f"[!!] {golive.HOLD_LATCHED}" in out
    assert posts(sent) == [] and term.prompts == []
    assert audit_rows(rig) == rows


def test_nothing_sent_at_l1(rig, sent) -> None:
    paired(rig)
    baseline_recorded(rig)
    gate_clean_dry_run(rig.cell.client)
    prom = rig.cell.cockpit.promote()
    assert prom.status_code == 200 and prom.json()["to"] == "L1_ATOMIC_ASSIST", prom.json()
    live_check_valid(rig)
    doc = ready(rig)
    assert doc["tier"] == "L1_ATOMIC_ASSIST" and doc["live_check"]["valid"] is True
    rc, term = go(rig)
    out = term.text()
    assert rc == 0, out
    assert posts(sent) == []
    assert "[ok] Check run not needed at L1_ATOMIC_ASSIST." in out
    assert "  1. Turn on the motors (L1_ATOMIC_ASSIST)." in out or "Turn on the motors" in out


def test_check_run_decision_rules() -> None:
    base = {"tier": "L0_OBSERVE", "evidence": {"ok": False}, "hold_latched": False, "mode": "sim",
            "card": {"waiting": False}}
    assert golive.check_run_decision(base)[0] is True
    for change in ({"tier": "L1_ATOMIC_ASSIST"}, {"tier": None}, {"evidence": {"ok": True}},
                   {"hold_latched": True}, {"hold_latched": None}, {"mode": "armed"},
                   {"card": {"waiting": True}}, {"card": {}}):
        assert golive.check_run_decision({**base, **change})[0] is False, change
    assert golive.check_run_decision(None)[0] is False


def test_pick_check_point_is_inside_and_slow() -> None:
    env = {"workspace": {"min": [-0.2, -0.34, 0.0], "max": [0.34, 0.34, 0.25]},
           "exclusions": [{"min": [-0.5, -0.5, -0.2], "max": [0.5, 0.5, 0.0]}],
           "max_tcp_velocity_mps": 0.35, "allowed_tools": ["arm.move_bounded"]}
    xyz, v = golive.pick_check_point(env)
    assert all(lo < c < hi for c, lo, hi in zip(xyz, env["workspace"]["min"], env["workspace"]["max"]))
    assert xyz[2] > 0.0 and v == 0.05
    assert golive.pick_check_point({**env, "max_tcp_velocity_mps": 0.04})[1] == 0.02
    assert golive.pick_check_point({**env, "allowed_tools": ["arm.state"]}) is None
    assert golive.pick_check_point({**env, "max_tcp_velocity_mps": 0}) is None
    assert golive.pick_check_point({}) is None


# --- Read only ---------------------------------------------------------------------------------


def test_check_flag_is_read_only(rig, sent) -> None:
    paired(rig)
    state = folder_state(rig.root)
    rows = audit_rows(rig)
    rc, term = go(rig, ["", ""], check=True)
    out = term.text()
    assert rc == 1
    assert posts(sent) == [] and term.prompts == []
    assert folder_state(rig.root) == state and audit_rows(rig) == rows
    assert "[  ] Record the arm's rest pose (at the robot)." in out
    assert next_step(rig) == "robot-gate go-live (a person at the robot)"
    assert closing(out).startswith("Now go to the arm: put the arm in its rest pose with servo power on, ")
    assert {m for m, _p, _b in sent} == {"GET"}


def test_json_is_read_only_and_parses(rig, sent) -> None:
    paired(rig)
    state = folder_state(rig.root)
    rows = audit_rows(rig)
    rc, term = go(rig, json=True)
    doc = json.loads(term.text())
    assert rc == 1 and doc["read_only"] is True and doc["ready"] is False
    assert doc["next"] == "baseline" and doc["next_step"] == "robot-gate go-live (a person at the robot)"
    assert {r["id"] for r in doc["rows"]} >= {"pair", "enroll", "estop_declare", "baseline", "serial_port",
                                             "live_check", "estop_statement", "evidence", "arm"}
    assert doc["gate_ready"]["schema"] == "robot-gate.ready/0.1"
    assert posts(sent) == [] and folder_state(rig.root) == state and audit_rows(rig) == rows


def test_no_terminal_is_read_only(rig, sent) -> None:
    paired(rig)
    state = folder_state(rig.root)
    rc, term = go(rig, ["", ""], tty=False)
    assert rc == 1 and posts(sent) == [] and folder_state(rig.root) == state
    assert "[--] Read only: there is no terminal, so nothing was changed." in term.text()


@pytest.mark.parametrize("marker", ["CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "AI_AGENT", "GEMINI_CLI"])
def test_agent_session_is_read_only(rig, sent, marker: str) -> None:
    paired(rig)
    rc, term = go(rig, ["", ""], env={marker: "1"})
    assert rc == 1 and posts(sent) == [] and term.prompts == []
    assert f"this looks like an AI agent session ({marker} is set)" in term.text()


def test_read_only_ready_exits_zero(rig, sent) -> None:
    paired(rig)
    baseline_recorded(rig)
    live_check_valid(rig)
    rig.cell.cockpit.attest()
    gate_clean_dry_run(rig.cell.client)
    prom = rig.cell.cockpit.promote(arm=True)
    assert prom.status_code == 200 and prom.json().get("armed") is True, prom.json()
    rc, term = go(rig, check=True)
    assert rc == 0, term.text()
    assert "[ok] Ready for a real move." in term.text() and "Next:" not in term.text()
    assert "[ok] Motors ARMED at L1_ATOMIC_ASSIST." in term.text()


def test_cli_without_a_terminal_is_read_only(rig, sent, monkeypatch: pytest.MonkeyPatch,
                                             capsys: pytest.CaptureFixture[str]) -> None:
    import sys

    from robot_gate import cli

    monkeypatch.setattr(sys, "stdin", io.StringIO())
    rc = cli.main(["go-live", "--gate-port", str(rig.gate_port), "--json"])
    doc = json.loads(capsys.readouterr().out)
    assert rc == 1 and doc["next"] == "pair" and posts(sent) == []


# --- robot-gate estop add ----------------------------------------------------------------------


def _no_estop(rig: Any) -> None:
    md = rig.root / "ROBOT.md"
    md.write_text(pg.edit_manifest_safety_text(md.read_text(), lambda s: s["estop"].__setitem__("devices", [])))
    sign_manifest(md, rig.root / rig.cell.cfg.private_key_path, rig.cell.cfg.signing_kid)


@pytest.mark.parametrize("shape", ["plain", "frontmatter"])
@pytest.mark.parametrize("robot_md", ["installed", "absent"])
@pytest.mark.parametrize("start", ["none", "todo"])
def test_estop_add_on_both_shapes(rig, sent, monkeypatch: pytest.MonkeyPatch, shape: str, robot_md: str,
                                  start: str) -> None:
    if robot_md == "installed":
        pytest.importorskip("robot_md.approval")
    else:
        _block_robot_md(monkeypatch)
    if shape == "frontmatter":
        _to_frontmatter(rig.cell)
    if start == "none":
        _no_estop(rig)
    else:
        set_estop_location(rig.cell, "TODO: where it is mounted")
    md = rig.root / "ROBOT.md"
    other_before = {k: v for k, v in load_manifest(md).data.items() if k != "safety"}
    approvers_before = load_manifest(md).data["safety"]["hitl_approvers"]
    assert ready(rig)["estop"]["declared"] is False
    rc, term = estop_add(rig, ["Red E-stop on the bench", "bench edge, left of the arm"])
    out = term.text()
    assert rc == 0, out
    text = md.read_text()
    assert text.startswith("---") is (shape == "frontmatter")
    if shape == "frontmatter":
        assert "# The test cell\n\nNotes for people." in text
    assert verify_manifest_signature(md, rig.root / rig.cell.cfg.public_key_path,
                                     expected_kid=rig.cell.cfg.signing_kid).valid
    data = load_manifest(md).data
    devs = data["safety"]["estop"]["devices"]
    assert len(devs) == 1 and devs[0]["id"] == "estop-1"
    assert devs[0]["label"] == "Red E-stop on the bench" and devs[0]["location"] == "bench edge, left of the arm"
    assert data["safety"]["hitl_approvers"] == approvers_before
    assert {k: v for k, v in data.items() if k != "safety"} == other_before
    assert rig.runtime.hitl.estop_device_ids() == ["estop-1"]
    assert ready(rig)["estop"]["declared"] is True
    verb = "Declared" if start == "none" else "Filled in"
    assert own(out).rstrip().splitlines()[-5:] == [
        f"[ok] {verb} the red E-stop estop-1: \"Red E-stop on the bench\", bench edge, left of the arm.",
        "[ok] ROBOT.md was re-signed with the cell key, and its signature verifies.",
        golive.VOIDS + " Run robot-gate go-live, then sign the E-stop statement on the phone.",
        golive.HOLD_LINE,
        "Next: robot-gate go-live",
    ]
    assert posts(sent) == []  # estop add writes the file; it sends the gate nothing


def test_estop_add_second_device_and_flags(rig, sent) -> None:
    rc, term = estop_add(rig, label="Second red button", location="by the door")
    assert rc == 0, term.text()
    assert '[--] Already declared: estop-1 "' in term.text()
    assert term.prompts == []
    assert rig.runtime.hitl.estop_device_ids() == ["estop-1", "estop-2"]


def test_estop_add_voids_the_live_check_and_the_statement(rig, sent) -> None:
    paired(rig)
    baseline_recorded(rig)
    live_check_valid(rig)
    rig.cell.cockpit.attest()
    doc = ready(rig)
    assert doc["live_check"]["valid"] is True and doc["estop"]["statement"]["current"] is True
    rc, _term = estop_add(rig, label="Second red button", location="by the door")
    assert rc == 0
    doc = ready(rig)
    assert doc["live_check"]["valid"] is False
    assert doc["estop"]["statement"]["current"] is False


@pytest.mark.parametrize("what", ["armed", "full_auto"])
def test_estop_add_refused_while_armed_or_full_auto(rig, sent, what: str) -> None:
    md = rig.root / "ROBOT.md"
    before = md.read_bytes()
    if what == "armed":
        rig.runtime.mode = "armed"
    else:
        rig.runtime.full_auto.session = object()
    try:
        rc, term = estop_add(rig, label="x", location="y")
    finally:
        rig.runtime.mode = "sim"
        rig.runtime.full_auto.session = None
    assert rc == 1
    assert f"[!!] {golive.ARMED_SENTENCE}" in term.text()
    assert md.read_bytes() == before


def test_estop_add_refuses_a_manifest_that_no_longer_verifies(rig, sent) -> None:
    md = rig.root / "ROBOT.md"
    md.write_text(md.read_text().replace("organization:", "organization: Changed  #", 1))
    before = md.read_bytes()
    rc, term = estop_add(rig, label="x", location="y")
    assert rc == 1 and "ROBOT.md's signature does not verify now" in term.text()
    assert md.read_bytes() == before


def test_estop_add_bad_text_is_asked_again(rig, sent) -> None:
    _no_estop(rig)
    rc, term = estop_add(rig, ["", "Red\x1b[31m", "Red E-stop", "x" * 200, "bench"])
    out = term.text()
    assert rc == 0, out
    assert out.count("Type it again.") == 3
    assert golive.estop_devices_in((rig.root / "ROBOT.md").read_text())[0] == {
        "id": "estop-1", "label": "Red E-stop", "location": "bench"}


def test_estop_add_refusals_without_a_terminal_or_with_an_agent(rig, sent) -> None:
    md = rig.root / "ROBOT.md"
    before = md.read_bytes()
    rc, term = estop_add(rig, label="x", location="y", tty=False)
    assert rc == 2 and term.text().strip() == (
        "robot-gate estop add is a step for a person at the robot and needs a terminal (standard input and "
        f"output), so it was not run. {pc.PERSON_CHECK_LIMIT}")
    rc, term = estop_add(rig, label="x", location="y", env={"CLAUDECODE": "1"})
    assert rc == 2 and "this looks like an AI agent session (CLAUDECODE is set)" in term.text()
    assert md.read_bytes() == before and posts(sent) == [] and [x for x in sent] == []


def test_estop_add_from_the_cli_without_a_terminal(rig, monkeypatch: pytest.MonkeyPatch,
                                                   capsys: pytest.CaptureFixture[str]) -> None:
    import sys

    from robot_gate import cli

    monkeypatch.setattr(sys, "stdin", io.StringIO())
    before = (rig.root / "ROBOT.md").read_bytes()
    rc = cli.main(["estop", "add", "--gate-port", str(rig.gate_port), "--label", "x", "--location", "y"])
    assert rc == 2 and "needs a terminal" in capsys.readouterr().out
    assert (rig.root / "ROBOT.md").read_bytes() == before


def test_cli_help_lists_go_live_and_estop(capsys: pytest.CaptureFixture[str]) -> None:
    from robot_gate import cli

    with pytest.raises(SystemExit):
        cli.main(["--help"])
    text = capsys.readouterr().out
    assert "go-live" in text and "estop" in text
    with pytest.raises(SystemExit):
        cli.main(["estop", "add", "--help"])
    assert "--label" in capsys.readouterr().out


def test_fill_placeholder_refuses_without_a_todo() -> None:
    plain = "safety:\n  estop:\n    devices:\n    - id: estop-1\n      label: a\n      location: bench\n"
    with pytest.raises(ValueError):
        golive.fill_placeholder_estop_text(plain, device_id="estop-1", label="x", location="y")
    todo = plain.replace("location: bench", "location: 'TODO: fill me'")
    out = golive.fill_placeholder_estop_text(todo, device_id="estop-1", label="Red", location="bench edge")
    assert golive.estop_devices_in(out) == [{"id": "estop-1", "label": "Red", "location": "bench edge"}]


# --- A fake gate that answers the contract's shapes --------------------------------------------


def ready_doc(**over: Any) -> dict[str, Any]:
    steps = ["pair", "enroll", "estop_declare", "baseline", "live_check", "estop_statement", "evidence", "arm"]
    where = {"live_check": "either", "estop_statement": "phone", "arm": "phone"}
    done = over.pop("done", {"pair", "enroll", "estop_declare"})
    doc = {
        "schema": "robot-gate.ready/0.1", "ts_ms": 1797000000000,
        "robot": {"ruri": "rcan://local.rcan/graft/robot-gate/x", "cell_id": "so_arm101"},
        "gate": {"version": __version__, "approvals_available": True, "approvals_problem": None},
        "mode": "sim", "tier": "L0_OBSERVE", "hold_latched": False, "full_auto": False, "phone": None,
        "approvers": {"count": 1, "problem": None,
                      "list": [{"principal_id": "p", "device_label": "HearAura iPhone", "fingerprint_short": "4aa1 54dd"}]},
        "estop": {"declared": True, "device_ids": ["estop-1"], "statement": {"current": False, "expires_at_ms": None}},
        "baseline": {"recorded": "baseline" in done, "source": "live"},
        "live_check": {"valid": "live_check" in done, "status": "missing", "valid_until_ms": None,
                       "serial_port": over.pop("serial_port", "/x"), "serial_port_source": "env",
                       "serial_candidates": 1, "running": False},
        "evidence": {"needed": 1, "have": 0, "ok": False},
        "card": {"waiting": False, "kind": None, "proposer_id": None},
        "steps": [{"id": s, "done": s in done, "where": where.get(s, "robot")} for s in steps],
        "blocked_by": None,
    }
    doc["next"] = next((s for s in steps if s not in done), "ready")
    for k, v in over.items():
        doc[k] = v
    return doc


class FakeGate:
    """A loopback HTTP server that answers like the gate, from ``routes``: (method, path) ->
    fn(body, headers) -> (status, doc). It records every request."""

    def __init__(self, cell: Path, routes: dict[tuple[str, str], Callable[..., tuple[int, Any]]]) -> None:
        self.cell = cell
        self.routes = routes
        self.requests: list[tuple[str, str, dict[str, str], Any]] = []
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a: Any) -> None:
                pass

            def _do(self, method: str) -> None:
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n)) if n else None
                outer.requests.append((method, self.path, dict(self.headers), body))
                fn = outer.routes.get((method, self.path))
                if fn is None and (method, self.path) == ("GET", "/v1/health"):
                    status, doc = 200, {"ok": True, "version": __version__, "workspace": str(outer.cell)}
                elif fn is None:
                    status, doc = 404, {"detail": "Not Found"}
                else:
                    status, doc = fn(body, dict(self.headers))
                raw = json.dumps(doc).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                self._do("GET")

            def do_POST(self) -> None:
                self._do("POST")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.server.server_address[1]
        self.gate_port = self.port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture()
def fake_cell(tmp_path: Path) -> Path:
    cell = tmp_path / "fakecell"
    (cell / ".robot-gate").mkdir(parents=True)
    (cell / ".robot-gate").chmod(0o700)
    (cell / "gate.yaml").write_text("embodiment: so_arm101\n")
    return cell


@pytest.fixture()
def link_on(monkeypatch: pytest.MonkeyPatch) -> None:
    link = {"address": "robot.local", "port": 8795}
    if hasattr(pc, "LinkCheck"):
        monkeypatch.setattr(pc, "check_link", lambda pdir, **kw: pc.LinkCheck("on", link=dict(link)))
    monkeypatch.setattr(pc, "running_link", lambda pdir, **kw: dict(link))  # the same, for a run against 0.8.0


def test_gate_text_is_printed_harmlessly(fake_cell: Path, link_on: None, tmp_path: Path) -> None:
    serial = tmp_path / "tty"
    serial.write_text("")
    nasty = "Bob\x1b[2J\x1b]0;owned\x07\u202eevil\u200b"
    doc = ready_doc(done={"pair", "enroll", "estop_declare", "baseline"}, serial_port=str(serial),
                    robot={"ruri": "r", "cell_id": nasty},
                    card={"waiting": True, "kind": "plan.execute\x1b[31m", "proposer_id": nasty})
    doc["approvers"]["list"][0]["device_label"] = nasty
    doc["live_check"]["status"] = "expired\x1b[1m"
    receipt = {"passed": False, "stages": [{"name": "hardware_drift", "passed": False, "status": "FAIL",
                                             "summary": "x\x1b[5m", "failures": [f"actuator '{nasty}' zero/pose drift 1.0 rad"]}]}
    reads: list[int] = []

    def ready_reply(b: Any, h: Any) -> tuple[int, Any]:
        # The first read shows the card; it was answered on the phone before the check prompt
        # was answered (go-live reads again after it and would stop on a waiting card).
        reads.append(1)
        return 200, doc if len(reads) == 1 else dict(doc, card={"waiting": False, "kind": None, "proposer_id": None})

    gate = FakeGate(fake_cell, {("GET", "/v1/ready"): ready_reply,
                                ("POST", "/v1/check"): lambda b, h: (200, receipt)})
    try:
        rc, term = go(gate, [""])
    finally:
        gate.close()
    out = term.text()
    assert rc == 1
    assert_harmless(out)
    assert "Bob[2J]0;ownedevil" in out  # the text stays readable, the escapes are gone
    assert "The arm is not in its rest pose." in out


def test_good_until_uses_the_gates_clock_difference(fake_cell: Path, link_on: None, tmp_path: Path,
                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    serial = tmp_path / "tty"
    serial.write_text("")
    fixed = 1_800_000_000.0
    monkeypatch.setattr(golive, "now", lambda: fixed)
    # The gate's clock is far off (ts_ms 1000); its receipt is good for 47 more minutes and its
    # statement for 12.
    doc = ready_doc(done={"pair", "enroll", "estop_declare", "baseline", "live_check", "estop_statement"},
                    serial_port=str(serial), ts_ms=1000)
    doc["live_check"].update(valid=True, status="ok", valid_until_ms=1000 + 47 * 60_000)
    doc["estop"]["statement"] = {"current": True, "expires_at_ms": 1000 + 12 * 60_000}
    gate = FakeGate(fake_cell, {("GET", "/v1/ready"): lambda b, h: (200, doc)})
    try:
        rc, term = go(gate, check=True)
    finally:
        gate.close()
    want_check = time.strftime("%H:%M", time.localtime(fixed + 47 * 60))
    want_stmt = time.strftime("%H:%M", time.localtime(fixed + 12 * 60))
    assert f"[ok] Live check good until {want_check}." in term.text()
    assert f"[ok] E-stop statement signed, good until {want_stmt}." in term.text()
    assert golive.until_text(1000, None) is None and golive.until_text(True, 5) is None


def test_api_token_sent_on_posts_only(fake_cell: Path, link_on: None, tmp_path: Path) -> None:
    serial = tmp_path / "tty"
    serial.write_text("")
    state = {"done": {"pair", "enroll", "estop_declare"}}

    def get_ready(b: Any, h: Any) -> tuple[int, Any]:
        doc = ready_doc(done=set(state["done"]), serial_port=str(serial), tier="L1_ATOMIC_ASSIST")
        if "live_check" in state["done"]:
            doc["live_check"].update(valid=True, status="ok", valid_until_ms=doc["ts_ms"] + 3_600_000)
        return 200, doc

    def snapshot(b: Any, h: Any) -> tuple[int, Any]:
        state["done"].add("baseline")
        return 200, {"baseline": {"recorded": True, "source": "live"}}

    def check(b: Any, h: Any) -> tuple[int, Any]:
        state["done"].add("live_check")
        return 200, {"passed": True, "stages": []}

    gate = FakeGate(fake_cell, {("GET", "/v1/ready"): get_ready, ("POST", "/v1/snapshot"): snapshot,
                                ("POST", "/v1/check"): check})
    try:
        rc, term = go(gate, ["", ""], env={"GRAFT_API_TOKEN": "made-up-api-token"})
    finally:
        gate.close()
    assert rc == 0, term.text()
    for method, path, headers, body in gate.requests:
        auth = {k.lower(): v for k, v in headers.items()}.get("authorization")
        if method == "POST":
            assert auth == "Bearer made-up-api-token" and body == {"live": True}, path
        else:
            assert auth is None, path
    assert [p for m, p, _h, _b in gate.requests if m == "POST"] == ["/v1/snapshot", "/v1/check"]
    assert "made-up-api-token" not in term.text()


def test_api_token_needed_is_said(fake_cell: Path, link_on: None, tmp_path: Path) -> None:
    serial = tmp_path / "tty"
    serial.write_text("")
    doc = ready_doc(serial_port=str(serial))
    gate = FakeGate(fake_cell, {("GET", "/v1/ready"): lambda b, h: (200, doc),
                                ("POST", "/v1/snapshot"): lambda b, h: (401, {"detail": "UNAUTHORIZED"})})
    try:
        rc, term = go(gate, [""])
    finally:
        gate.close()
    assert rc == 1
    assert "The gate needs GRAFT_API_TOKEN for this step." in term.text()


def test_older_gate_without_ready_and_other_versions(fake_cell: Path) -> None:
    gate = FakeGate(fake_cell, {})
    try:
        rc, term = go(gate)
        assert rc == 2 and "This gate has no checklist (GET /v1/ready answered 404)." in term.text()
        rc, term = go(gate, json=True)
        doc = json.loads(term.text())
        assert rc == 2 and doc["ok"] is False and "answered 404" in doc["error"]
        gate.routes[("GET", "/v1/health")] = lambda b, h: (200, {"ok": True, "version": "0.0.1",
                                                                 "workspace": str(fake_cell)})
        rc, term = go(gate, check=True)
        assert rc == 2
        assert f"[!!] The running gate is 0.0.1 and this command is {__version__}. Restart the gate." in term.text()
        assert all(m == "GET" for m, _p, _h, _b in gate.requests)
    finally:
        gate.close()


def test_gate_not_running(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import socket

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    monkeypatch.setattr(pc, "user_unit_dir", lambda: tmp_path / "units")
    monkeypatch.setattr(pc, "user_manager_running", lambda: True)
    rc, term = go(SimpleNamespace(port=port), dir=str(tmp_path))
    assert rc == 2
    assert ("[!!] The gate is not running. Start it: robot-gate install-systemd --user-unit "
            f"--dir {tmp_path} --port {port} --now") in term.text()
    assert closing(term.text()) == f"Now, on the Pi: start the gate, then run robot-gate go-live --dir {tmp_path}"


def test_safe_text() -> None:
    assert golive.safe_text("a\x1b[31mb\u202ec\u200bd\x07 é\u2028f") == "a[31mbcd éf"
    assert golive.safe_text(None) == "" and golive.safe_text("x" * 500, 10) == "x" * 10


# --- RS4-01, RS4-06, RS4-V01, RS4-10: estop add signs only what it verified, under the lock ----------


def _md(rig: Any) -> Path:
    return rig.root / "ROBOT.md"


def _sig_ok(rig: Any) -> bool:
    return verify_manifest_signature(_md(rig), rig.root / rig.cell.cfg.public_key_path,
                                     expected_kid=rig.cell.cfg.signing_kid).valid


def test_rs4_01_a_file_without_a_signature_is_never_signed(rig, sent) -> None:
    """The reviewer's case: an edited ROBOT.md with its footer taken off was signed and called
    verified."""
    from robot_gate.manifest import _strip_sig_footer

    body, _, _ = _strip_sig_footer(_md(rig).read_text(encoding="utf-8"))
    tampered = body.replace("organization:", "organization: Changed777  #", 1)
    assert tampered != body
    _md(rig).write_text(tampered, encoding="utf-8")
    before = _md(rig).read_bytes()
    rc, term = estop_add(rig, ["Red E-stop", "bench edge"])
    out = term.text()
    assert rc == 1, out
    assert (f"[!!] ROBOT.md is not signed, so estop add will not sign it: that would sign text nobody checked. "
            f"Check it, then sign it yourself: robot-gate sign --dir {rig.root.resolve()}") in out
    assert term.prompts == [] and _md(rig).read_bytes() == before


def test_rs4_01_the_text_verified_is_the_text_signed(rig, sent, monkeypatch: pytest.MonkeyPatch) -> None:
    """The verifier's case: the file read does not verify, and the good file is put back only
    when 0.8.0 verified the file a second time. Now the one buffer read is the one verified."""
    import robot_gate.manifest as man

    good = _md(rig).read_text(encoding="utf-8")
    bad = good.replace("organization:", "organization: Changed555  #", 1)
    assert bad != good
    _md(rig).write_text(bad, encoding="utf-8")
    assert not _sig_ok(rig)
    real = man.verify_manifest_signature

    def swap_back(path: Any, *a: Any, **k: Any) -> Any:
        import traceback

        if any(f.name == "add_estop" for f in traceback.extract_stack()):  # not the gate's own reads
            Path(path).write_text(good, encoding="utf-8")
        return real(path, *a, **k)

    monkeypatch.setattr(man, "verify_manifest_signature", swap_back)
    rc, term = estop_add(rig, ["Red E-stop", "bench edge"])
    assert rc == 1, term.text()
    assert "ROBOT.md's signature does not verify now" in term.text()
    assert "Changed555" not in _md(rig).read_text() or _md(rig).read_text() == bad
    assert "Declared" not in term.text() and term.prompts == []


def test_rs4_v01_an_enrollment_during_the_prompt_is_not_lost(rig, sent) -> None:
    """The verifier's case: a phone enrolls while "Where is it?" waits. estop add refuses and
    ROBOT.md stays exactly as the enrollment left it."""
    seen: dict[str, Any] = {}

    def on_prompt(p: str) -> None:
        if "Where is it?" in p and not seen:
            pair_phone(rig.cell, Phone("approver-new"), confirm=True)
            seen["after_enroll"] = _md(rig).read_bytes()

    before = ready(rig)["approvers"]["count"]
    rc, term = estop_add(rig, ["Red E-stop", "bench edge"], on_prompt=on_prompt)
    out = term.text()
    assert rc == 1, out
    assert f"[!!] {golive.CHANGED_WHILE_TYPING}" in out
    assert _md(rig).read_bytes() == seen["after_enroll"]
    assert b"approver-new" in _md(rig).read_bytes() and _sig_ok(rig)
    assert ready(rig)["approvers"]["count"] == before + 1
    assert "Declared" not in out


def test_rs4_v01_a_removed_approver_does_not_come_back(rig, sent) -> None:
    seen: dict[str, Any] = {}

    def drop_last(safety: Any) -> None:
        lst = safety.get("hitl_approvers")
        seen["removed"] = lst[-1].get("principal_id") if isinstance(lst[-1], dict) else lst[-1]
        del lst[-1]

    def on_prompt(p: str) -> None:
        if "Where is it?" in p and not seen:
            _md(rig).write_text(pg.edit_manifest_safety_text(_md(rig).read_text(encoding="utf-8"), drop_last),
                                encoding="utf-8")
            sign_manifest(_md(rig), rig.root / rig.cell.cfg.private_key_path, rig.cell.cfg.signing_kid)
            seen["after_removal"] = _md(rig).read_bytes()

    rc, term = estop_add(rig, ["Red E-stop", "bench edge"], on_prompt=on_prompt)
    assert rc == 1 and golive.CHANGED_WHILE_TYPING in term.text()
    assert _md(rig).read_bytes() == seen["after_removal"]
    assert str(seen["removed"]).encode() not in _md(rig).read_bytes()


def test_rs4_06_a_key_that_cannot_sign_leaves_the_file_as_it_was(rig, sent) -> None:
    """The verifier's case, without any patch: the cell key file exists but is not a key."""
    from robot_gate import gate as gate_mod

    _no_estop(rig)
    before = _md(rig).read_bytes()
    key, _src = gate_mod._resolve_signing_key_path(rig.root, rig.cell.cfg.private_key_path)
    Path(key).write_text("{ not a key", encoding="utf-8")
    rc, term = estop_add(rig, ["Red E-stop", "bench edge"])
    out = term.text()
    assert rc == 1, out
    assert "[!!] ROBOT.md was not changed: signing or writing it failed (ValueError)." in out
    assert "Traceback" not in out and "Declared" not in out
    assert _md(rig).read_bytes() == before and _sig_ok(rig)


def test_rs4_06_any_failure_while_writing_leaves_the_file_as_it_was(rig, sent, monkeypatch: pytest.MonkeyPatch) -> None:
    from robot_gate import gate as gate_mod

    _no_estop(rig)
    before = _md(rig).read_bytes()

    def boom(path: Any, text: str) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(gate_mod, "atomic_write_text", boom)
    rc, term = estop_add(rig, ["Red E-stop", "bench edge"])
    assert rc == 1 and "ROBOT.md was not changed: signing or writing it failed (OSError)." in term.text()
    assert _md(rig).read_bytes() == before


def test_rs4_v01_estop_add_writes_under_the_manifest_lock(rig, sent, monkeypatch: pytest.MonkeyPatch) -> None:
    """A cell made by 0.8.0 has no lock file: estop add makes it (0600). It holds the lock while it
    reads again, signs and replaces; another holder makes it wait, then refuse."""
    import fcntl
    import os
    import stat

    lock = rig.root / ".robot-gate" / "manifest.lock"
    if lock.exists():
        lock.unlink()
    _no_estop(rig)
    held: list[bool] = []
    real_sign = golive.sign_manifest_text

    def sign_and_probe(*a: Any, **k: Any) -> str:
        fd = os.open(str(lock), os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            held.append(False)
        except BlockingIOError:
            held.append(True)
        finally:
            os.close(fd)
        return real_sign(*a, **k)

    monkeypatch.setattr(golive, "sign_manifest_text", sign_and_probe)
    rc, term = estop_add(rig, ["Red E-stop", "bench edge"])
    assert rc == 0, term.text()
    assert held == [True]
    assert stat.S_IMODE(lock.stat().st_mode) == 0o600
    # Another writer holds the lock: estop add waits, then refuses and changes nothing.
    monkeypatch.setattr(golive, "MANIFEST_LOCK_WAIT_S", 0.3)
    before = _md(rig).read_bytes()
    fd = os.open(str(lock), os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        rc, term = estop_add(rig, label="Second red button", location="by the door")
    finally:
        os.close(fd)
    assert rc == 1 and "Another program is changing ROBOT.md now (it holds the manifest lock)." in term.text()
    assert _md(rig).read_bytes() == before


def test_rs4_10_says_declared_only_for_an_entry_the_gate_counts(rig, sent) -> None:
    """A placeholder whose id is not a string is not filled in (the gate would not count it);
    a typed location starting with TODO is asked again."""
    md = _md(rig)
    md.write_text(pg.edit_manifest_safety_text(
        md.read_text(), lambda s: s["estop"].__setitem__("devices", [{"id": 1, "label": "x", "location": "TODO: where"}])))
    sign_manifest(md, rig.root / rig.cell.cfg.private_key_path, rig.cell.cfg.signing_kid)
    assert ready(rig)["estop"]["declared"] is False
    rc, term = estop_add(rig, ["Red E-stop", "TODO check later", "bench edge"])
    out = term.text()
    assert rc == 0, out
    assert "[!!] An E-stop location starting with TODO does not count as declared; type where the red button is. " \
           "Type it again." in out
    assert '[ok] Declared the red E-stop estop-1: "Red E-stop", bench edge.' in out
    assert ready(rig)["estop"]["declared"] is True and rig.runtime.hitl.estop_device_ids() == ["estop-1"]
    rc, term = estop_add(rig, label="Another", location="TODO later")
    assert rc == 2 and "starting with TODO does not count as declared" in term.text()


# --- RS4-02, RS4-03, RS4-14: go-live acts only on what is true now, and only on a yes --------------


@pytest.mark.parametrize("answer", ["n", "no", "q", "N"])
def test_rs4_03_no_stops(rig, sent, answer: str) -> None:
    """The verifier's case: "n" and "no" recorded the rest pose."""
    paired(rig)
    rc, term = go(rig, [answer])
    assert rc == 1, term.text()
    assert posts(sent) == []
    assert "Stopped. Nothing more was changed." in term.text()
    assert ready(rig)["baseline"]["recorded"] is False


def test_rs4_03_anything_else_is_asked_again(rig, sent) -> None:
    paired(rig)
    rc, term = go(rig, ["nope", "wait", "n"])
    assert rc == 1 and posts(sent) == []
    assert term.prompts == [golive.BASELINE_PROMPT + ": "] * 3
    assert term.text().count("[--] Press Enter (or type y) to go on, or type n to stop.") == 2
    sent.clear()
    rc, term = go(rig, ["maybe", "y", "yes"])
    assert [x[0] for x in posts(sent)][:2] == ["/v1/snapshot", "/v1/check"]


@pytest.mark.parametrize("what", ["armed", "hold", "full_auto", "card"])
def test_rs4_02_the_state_is_read_again_after_the_check_prompt(rig, sent, monkeypatch: pytest.MonkeyPatch,
                                                               what: str) -> None:
    """The verifier's case: while the check prompt waits, the phone runs its own live check (it
    passes) and the cell is armed. go-live must not send a check that throws that away."""
    paired(rig)
    baseline_recorded(rig)
    seen: dict[str, Any] = {}

    def on_prompt(p: str) -> None:
        if p.startswith(golive.CHECK_PROMPT) and not seen:
            live_check_valid(rig)
            seen["valid"] = ready(rig)["live_check"]["valid"]
            if what == "armed":
                rig.runtime.mode = "armed"
            elif what == "hold":
                assert rig.cell.client.post("/v1/hold", json={"reason": "operator_hold"}).status_code == 200
            elif what == "full_auto":
                monkeypatch.setattr(rig.runtime.full_auto, "session", object())
            else:
                seen["card"] = True  # the next /v1/ready go-live reads shows a waiting card

    if what == "card":
        real_ready = golive._GoLive.ready

        def ready_with_card(self: Any) -> dict[str, Any]:
            doc = real_ready(self)
            if seen.get("card"):
                doc = dict(doc, card={"waiting": True, "kind": "promote", "proposer_id": "agent"})
            return doc

        monkeypatch.setattr(golive._GoLive, "ready", ready_with_card)
    rc, term = go(rig, [""], on_prompt=on_prompt)
    out = term.text()
    try:
        assert rc == 1, out
        assert seen["valid"] is True
        assert "/v1/check" not in [x[0] for x in posts(sent)]
        expect = {"armed": golive.ARMED_SENTENCE, "hold": golive.HOLD_LATCHED, "full_auto": pc.FULL_AUTO_SENTENCE,
                  "card": "A card is waiting on the phone. Approve or reject it there first."}[what]
        assert f"[!!] {expect} No live check was run." in out
        if what != "hold":
            assert ready(rig)["live_check"]["valid"] is True  # what the phone did is kept
    finally:
        rig.runtime.mode = "sim"


def test_rs4_02_the_state_is_read_again_after_the_baseline_prompt(rig, sent) -> None:
    paired(rig)

    def on_prompt(p: str) -> None:
        if p.startswith(golive.BASELINE_PROMPT):
            rig.runtime.mode = "armed"

    try:
        rc, term = go(rig, [""], on_prompt=on_prompt)
    finally:
        rig.runtime.mode = "sim"
    assert rc == 1 and posts(sent) == []
    assert f"[!!] {golive.ARMED_SENTENCE} The rest pose was not recorded." in term.text()


def test_rs4_02_a_drift_while_armed_never_says_move_the_arm(rig, sent, monkeypatch: pytest.MonkeyPatch) -> None:
    paired(rig)
    baseline_recorded(rig)
    monkeypatch.setattr(FeetechSTS3215Bus, "read_all_servos", lambda self, **kw: drifted_servos())
    real_post = golive.Gate.post

    def post_then_arm(self: Any, path: str, body: Any, **kw: Any) -> Any:
        r = real_post(self, path, body, **kw)
        if path == "/v1/check":
            rig.runtime.mode = "armed"  # armed from the phone while the check ran
        return r

    monkeypatch.setattr(golive.Gate, "post", post_then_arm)
    try:
        rc, term = go(rig, [""])
    finally:
        rig.runtime.mode = "sim"
    out = term.text()
    assert rc == 1 and "Live check failed at hardware_drift" in out
    assert "Put it there" not in out
    assert "The motors are on now. On the phone: Drop to L0 and disarm." in out


def test_rs4_14_an_out_of_range_time_never_crashes() -> None:
    for until in (1e300, 2.0 ** 70, 9.2e18, -9.2e18, float("inf"), float("nan")):
        assert golive.until_text(1000, until) is None
    assert golive.until_text(0, 60_000) is not None


# --- RS4-09: the hardened, separate-user setup is told plainly -------------------------------------


def test_rs4_09_a_gate_of_another_user_is_explained(rig, sent, monkeypatch: pytest.MonkeyPatch) -> None:
    """The reviewer's case: a gate run as its own user (the hardened setup the docs recommend)
    was refused with "held by another user" and no word that this setup cannot use the phone
    flow in this release."""
    monkeypatch.setattr(pl, "gate_listener_state", lambda port, uid: "other")
    rc, term = go(rig)
    assert rc == 2
    assert pc.SEPARATE_USER_LINE in term.text().splitlines()
    rc, term = estop_add(rig, label="x", location="y")
    assert rc == 2
    assert pc.SEPARATE_USER_LINE in term.text().splitlines()
    assert pc.SEPARATE_USER_LINE == ("   A gate run as its own user (docs/GATE_HOST_HARDENING.md) takes phone pair, "
                                     "phone on, go-live, estop add and hold release only from that user.")


def test_a_gate_with_its_own_account_names_the_command_for_it(rig, sent, monkeypatch, tmp_path) -> None:
    """After systemd/gate-own-account.sh, `robot-gate go-live` in the person's own account says which
    command to use, in place of a page to read."""
    monkeypatch.setattr(pl, "gate_listener_state", lambda port, uid: "other")
    wrapper = tmp_path / "robot-gate-cell"
    wrapper.write_text("#!/bin/sh\n")
    monkeypatch.setattr(pc, "GATE_ACCOUNT_COMMAND", wrapper)
    line = "   This gate has its own account. Use robot-gate-cell in place of robot-gate."
    rc, term = go(rig)
    assert rc == 2 and line in term.text().splitlines()
    rc, term = estop_add(rig, label="x", location="y")
    assert rc == 2 and line in term.text().splitlines()


# --- The words (contract 3.4, 4.1, 4.2 and FIXLIST-gate-2's shared names) --------------------------


def _fake_go(fake_cell: Path, doc: dict[str, Any], routes: dict | None = None, answers: list[str] | None = None,
             **kw: Any) -> tuple[int, str, FakeGate]:
    gate = FakeGate(fake_cell, {("GET", "/v1/ready"): lambda b, h: (200, doc), **(routes or {})})
    try:
        rc, term = go(gate, answers or [], **kw)
    finally:
        gate.close()
    return rc, term.text(), gate


def test_words_hold_is_latched_says_where_to_clear_it(fake_cell: Path, link_on: None, tmp_path: Path) -> None:
    serial = tmp_path / "tty"
    serial.write_text("")
    doc = ready_doc(hold_latched=True, serial_port=str(serial))
    doc["next"] = "hold_latched"
    rc, out, _gate = _fake_go(fake_cell, doc, check=True)
    assert rc == 1
    assert f"[!!] {golive.HOLD_LATCHED.rstrip('.')}." in out
    release = ("Now, on the Pi: release the HOLD with the red E-stop within reach. "
               f"Run: robot-gate hold release --dir {fake_cell.resolve()}")
    assert out.startswith("[X] ON HOLD  fakecell: HOLD is on. The gate refuses every move.\n") and closing(out) == release
    assert "robot-gate console" not in out
    rc, out, gate = _fake_go(fake_cell, doc)
    assert rc == 1
    assert f"[!!] {golive.HOLD_LATCHED}" in out
    assert closing(out) == release
    assert not [r for r in gate.requests if r[0] == "POST"]


def test_words_manifest_invalid(fake_cell: Path, link_on: None, tmp_path: Path) -> None:
    serial = tmp_path / "tty"
    serial.write_text("")
    doc = ready_doc(serial_port=str(serial), blocked_by="manifest_signature")
    doc["next"] = "manifest_invalid"
    want = (f"ROBOT.md does not verify. Someone changed it after it was signed. Check it, then sign it yourself: "
            f"robot-gate sign --dir {fake_cell.resolve()}")
    rc, out, _gate = _fake_go(fake_cell, doc, check=True)
    assert rc == 1
    assert "[!!] ROBOT.md does not verify. Someone changed it after it was signed.\n" in out
    assert closing(out) == ("Now, on the Pi: ROBOT.md changed after it was signed. Check the change, then sign it. "
                            f"Run: robot-gate sign --dir {fake_cell.resolve()}")
    rc, out, gate = _fake_go(fake_cell, doc)
    assert rc == 1
    assert f"[!!] {want}\n   Nothing was done." in out
    assert not [r for r in gate.requests if r[0] == "POST"]


@pytest.mark.parametrize("code,path,status", [("SNAPSHOT_INCOMPLETE", "/v1/snapshot", 409),
                                              ("CHECK_LOCK_UNAVAILABLE", "/v1/check", 503)])
def test_words_new_codes_get_a_plain_sentence(fake_cell: Path, link_on: None, tmp_path: Path, code: str, path: str,
                                              status: int) -> None:
    serial = tmp_path / "tty"
    serial.write_text("")
    done = {"pair", "enroll", "estop_declare"} | ({"baseline"} if path == "/v1/check" else set())
    doc = ready_doc(done=done, serial_port=str(serial))
    rc, out, _gate = _fake_go(fake_cell, doc, {("POST", path): lambda b, h: (status, {"code": code, "reason": "x"})},
                              answers=[""])
    assert rc == 1
    assert f"[!!] {pc.code_sentence(code, fake_cell.resolve())}" in out


def test_words_every_new_code_has_a_sentence() -> None:
    for code in ("MANIFEST_SIGNATURE_INVALID", "SNAPSHOT_INCOMPLETE", "CHECK_LOCK_UNAVAILABLE",
                 "APPROVALS_UNAVAILABLE", "GATE_ALREADY_SERVING"):
        text = pc.code_sentence(code, Path("/c"))
        assert text and text.endswith(".") is (code != "MANIFEST_SIGNATURE_INVALID") and "\u2014" not in text
        assert "!" not in text
    assert pc.code_sentence("SOMETHING_ELSE", None) is None


def test_words_serial_not_chosen_prints_the_gate_yaml_line(fake_cell: Path, link_on: None, tmp_path: Path) -> None:
    """The gate fell back to its default and says why it did not choose the only device."""
    serial = tmp_path / "ttyACM0"
    serial.write_text("")
    by_id = tmp_path / "by-id"
    by_id.mkdir()
    (by_id / "usb-Some_Board-if00").symlink_to(tmp_path / "nowhere")
    doc = ready_doc(serial_port=str(serial))
    reason = f"{by_id}/usb-Some_Board-if00 does not look like a servo adapter"
    doc["live_check"].update(serial_port_source="fallback", serial_candidates=1, serial_not_chosen_reason=reason)
    rc, out, gate = _fake_go(fake_cell, doc, by_id_dir=by_id)
    assert rc == 1
    assert (f"[!!] Serial port: {serial} (the default). The gate did not choose the serial device by itself: "
            f"{reason}") in out
    assert f"       serial_port: {by_id}/usb-Some_Board-if00" in out
    assert "     Then restart the gate: it reads gate.yaml only when it starts. go-live never restarts it." in out
    assert not [r for r in gate.requests if r[0] == "POST"]


# --- At L3 with the motors off (GET /v1/ready blocked_by: l3_not_offered), real gate ----------


def _at_l3(rig: Any, *, statement: bool = True) -> dict[str, Any]:
    """Every step before arm done, then the cell's level set to L3 with the motors off (as the
    trust file holds it after a restart at L3). Without ``statement`` the E-stop statement is
    voided too, as any disarm does."""
    from test_ready_fixtures_more import _to_ready

    from robot_gate.trust import TrustLevel

    _to_ready(rig.cell)
    tl = rig.runtime.trust_ladder
    rec = tl.get(rig.runtime.hitl.cell_id())
    rec.level = TrustLevel.L3_AUTONOMOUS_FROZEN
    tl._save()
    if not statement:
        rig.runtime.hitl.void_attestation("test: the motors went off")
    rig.runtime._ready_cache.clear()
    doc = ready(rig)
    assert doc["mode"] == "sim" and doc["tier"] == "L3_AUTONOMOUS_FROZEN" and doc["blocked_by"] == "l3_not_offered"
    return doc


L3_CLOSING = ("Now pick up the phone: HearAura, Robot tab, Go live, then Drop to L0 and disarm. "
              "The motors cannot be turned on at L3.")


def test_l3_not_offered_has_its_own_row_and_next_line(rig, sent) -> None:
    doc = _at_l3(rig)
    assert doc["next"] == "l3_not_offered"
    rc, term = go(rig, check=True)
    out = term.text()
    assert rc == 1 and posts(sent) == []
    assert f"[!!] {golive.L3_ROW}." in out
    assert "[  ] Turn on the motors (not offered at L3)." in out
    assert closing(out) == L3_CLOSING
    assert "Next: robot-gate go-live (a person at the robot)" not in out
    rc, term = go(rig, json=True)
    j = json.loads(term.text())
    assert rc == 1 and j["next"] == "l3_not_offered" and j["next_step"] == golive.L3_NEXT
    row = next(r for r in j["rows"] if r["id"] == "l3_not_offered")
    assert row == {"id": "l3_not_offered", "state": "problem", "text": golive.L3_ROW, "where": None}
    assert posts(sent) == []


def test_l3_not_offered_go_live_says_lower_the_level_and_sends_nothing(rig, sent) -> None:
    _at_l3(rig)
    rc, term = go(rig)
    out = term.text()
    assert rc == 1, out
    assert f"[!!] {golive.L3_SENTENCE}" in out
    assert "On the phone, in HearAura" not in out and "Turn on the motors (L3" not in out
    assert posts(sent) == [] and term.prompts == []


def test_l3_with_the_statement_voided_lowers_the_level_first(rig, sent) -> None:
    """A statement signed at L3 is voided by the demotion, so lowering the level comes first."""
    doc = _at_l3(rig, statement=False)
    assert doc["next"] == "estop_statement"
    rc, term = go(rig, check=True)
    assert rc == 1 and closing(term.text()) == L3_CLOSING and next_step(rig) == golive.L3_NEXT
    rc, term = go(rig)
    assert rc == 1 and f"[!!] {golive.L3_SENTENCE}" in term.text()
    assert "Test the red E-stop" not in term.text().split(golive.L3_SENTENCE)[-1]
    assert posts(sent) == []


@pytest.mark.parametrize("how", ["phone", "console"])
def test_the_l3_advice_works(rig, sent, how: str) -> None:
    """Following the sentence: the phone's Drop to L0 and disarm, or the console page's Demote -1,
    as they call the gate. Then go-live names a step that can be done."""
    from test_ready import console

    _at_l3(rig)
    body = ({"target_level": 0, "reason": "phone_drop_to_l0"} if how == "phone"
            else {"operator": "Operator", "reason": "console_operator_freeze_demote"})
    r = console(rig.cell).post("/v1/trust/demote", json=body)
    assert r.status_code == 200, r.text
    rig.runtime._ready_cache.clear()
    doc = ready(rig)
    assert doc["blocked_by"] is None
    assert doc["tier"] == ("L0_OBSERVE" if how == "phone" else "L2_SUPERVISED_CHAIN")
    rc, term = go(rig, check=True)
    assert golive.L3_NEXT not in term.text()
    # The demotion voided the statement; at L0 a check run is needed again before arming.
    assert doc["next"] == "estop_statement"
    assert next_step(rig) == "on the phone, test the red E-stop, then sign the statement"
    assert closing(term.text()).startswith("Now go to the arm: test the red E-stop again. ")
    assert {s["id"]: s["done"] for s in doc["steps"]}["evidence"] is (how == "console")


# --- Each new name from a REAL gate reaches the person as its plain sentence -------------------


def _tamper_real(rig: Any) -> None:
    """Edit a bound after signing, as someone with write access to the folder could."""
    md = _md(rig)
    text = md.read_text(encoding="utf-8")
    assert "max_contact_force_n: 15.0" in text
    md.write_text(text.replace("max_contact_force_n: 15.0", "max_contact_force_n: 999.0", 1), encoding="utf-8")
    rig.runtime._ready_cache.clear()


def test_real_gate_manifest_invalid_in_check_json_and_go_live(rig, sent) -> None:
    paired(rig)
    _tamper_real(rig)
    doc = ready(rig)
    assert doc["next"] == "manifest_invalid" and doc["blocked_by"] == "manifest_signature"
    want = pc.MANIFEST_INVALID_SENTENCE.format(dir=rig.root.resolve())
    rc, term = go(rig, check=True)
    out = term.text()
    assert rc == 1 and "[!!] ROBOT.md does not verify. Someone changed it after it was signed.\n" in out
    assert next_step(rig) == want
    assert closing(out) == ("Now, on the Pi: ROBOT.md changed after it was signed. Check the change, then sign it. "
                            f"Run: robot-gate sign --dir {rig.root.resolve()}")
    rc, term = go(rig, json=True)
    j = json.loads(term.text())
    assert rc == 1 and j["next"] == "manifest_invalid" and j["next_step"] == want
    rc, term = go(rig)
    assert rc == 1 and f"[!!] {want}\n   Nothing was done." in term.text()
    assert posts(sent) == []


def test_real_gate_snapshot_incomplete(rig, sent, monkeypatch: pytest.MonkeyPatch) -> None:
    """The tests' mock servo bus with the last servo not answering: the gate refuses the rest
    pose with SNAPSHOT_INCOMPLETE."""
    paired(rig)

    def one_missing(self: Any, **_kw: Any) -> dict[str, Any]:
        res = _healthy_servos()
        servos = [dict(s) for s in res["servos"]]
        servos[-1].update(online=False, status="OFFLINE", voltage_v=0.0, temp_c=0.0, load_ratio=0.0)
        res.update(servos=servos, online_servos=len(servos) - 1, all_healthy=False)
        return res

    monkeypatch.setattr(FeetechSTS3215Bus, "read_all_servos", one_missing)
    rc, term = go(rig, [""])
    assert rc == 1
    assert f"[!!] {pc.code_sentence('SNAPSHOT_INCOMPLETE', rig.root.resolve())}" in term.text()
    assert [x[0] for x in posts(sent)] == ["/v1/snapshot"] and ready(rig)["baseline"]["recorded"] is False


def test_real_gate_check_lock_unavailable(rig, sent) -> None:
    paired(rig)
    baseline_recorded(rig)
    lock = rig.root / ".robot-gate" / "check.lock"
    lock.unlink(missing_ok=True)
    lock.mkdir()
    rc, term = go(rig, [""])
    assert rc == 1
    assert f"[!!] {pc.code_sentence('CHECK_LOCK_UNAVAILABLE', rig.root.resolve())}" in term.text()
    assert [x[0] for x in posts(sent)] == ["/v1/check"]


def test_real_gate_check_not_now_while_another_check_runs(rig, sent) -> None:
    """A robot-gate check of this cell holds the check lock while go-live asks for the live
    check: the gate answers CHECK_NOT_NOW at once and go-live says to come back."""
    from robot_gate.gate import check_single_flight

    paired(rig)
    baseline_recorded(rig)
    with check_single_flight(rig.root, wait=False):
        rc, term = go(rig, [""])
    out = term.text()
    assert rc == 1
    assert ("[!!] No live check was run, because another check of this cell is running (robot-gate check on this "
            "computer).") in out
    assert "CHECK_NOT_NOW" not in out
    assert own(out).rstrip().splitlines()[-1] == golive.NOT_NOW_NEXT


def test_real_gate_check_not_now_at_the_rest_pose(rig, sent) -> None:
    from robot_gate.gate import check_single_flight

    paired(rig)
    with check_single_flight(rig.root, wait=False):
        rc, term = go(rig, [""])
    out = term.text()
    assert rc == 1
    assert ("[!!] The rest pose was not recorded, because a check of this cell is running; record the baseline "
            "after it.") in out
    assert "CHECK_NOT_NOW" not in out and own(out).rstrip().splitlines()[-1] == golive.NOT_NOW_NEXT
    assert ready(rig)["baseline"]["recorded"] is False
    assert ready(rig)["live_check"]["valid"] is False


def test_real_gate_approvals_key_missing(rig, sent) -> None:
    """The cell's signing key cannot be used: the phone would be refused APPROVALS_UNAVAILABLE
    ("At the robot, run robot-gate go-live"), so go-live says why."""
    from robot_gate import gate as gate_mod

    paired(rig)
    key, _src = gate_mod._resolve_signing_key_path(rig.root, rig.cell.cfg.private_key_path)
    Path(key).write_text("{ not a key", encoding="utf-8")
    rig.runtime._ready_cache.clear()
    doc = ready(rig)
    assert doc["gate"]["approvals_available"] is True and doc["gate"]["approvals_problem"] == "missing"
    rc, term = go(rig, check=True)
    out = term.text()
    assert rc == 1 and "[!!] Approvals are not available at this gate (missing)." in out
    assert next_step(rig) == golive.APPROVALS_NEXT["missing"]
    assert closing(out) == ("Now, on the Pi: make the cell's signing key readable by the gate (the file gate.yaml "
                            "names in private_key_path), then restart the gate.")
    rc, term = go(rig)
    assert rc == 2 and f"[!!] {golive.APPROVALS_KEY_MISSING}" in term.text()
    assert posts(sent) == []


def test_real_gate_approvals_spent_set_failed(rig, sent) -> None:
    """A damaged audit log at start: the gate cannot rebuild its spent approvals and accepts
    none. go-live says to check the log and restart the gate."""
    paired(rig)
    audit = rig.root / ".robot-gate" / "audit_log.jsonl"
    lines = audit.read_text(encoding="utf-8").splitlines()
    assert len(lines) >= 2
    lines[0] = lines[0][: len(lines[0]) // 2] + "#"
    audit.write_text("\n".join(lines) + "\n", encoding="utf-8")
    rig.restart_gate()
    rig.cell.app, rig.cell.runtime = rig.app, rig.runtime
    from fastapi.testclient import TestClient

    rig.cell.client = TestClient(rig.app)
    doc = ready(rig)
    assert doc["gate"]["approvals_problem"] == "failed", doc["gate"]
    rc, term = go(rig, check=True)
    assert rc == 1 and "[!!] Approvals are not available at this gate (failed)." in term.text()
    assert next_step(rig) == golive.APPROVALS_NEXT["failed"]
    assert closing(term.text()) == ("Now, on the Pi: check the audit log, then restart the gate. "
                                    f"Run: robot-gate verify-audit --dir {rig.root.resolve()}")
    rc, term = go(rig)
    assert rc == 2 and f"[!!] {golive.APPROVALS_SPENT_FAILED.format(dir=rig.root.resolve())}" in term.text()
    assert posts(sent) == []


def test_real_gate_serial_not_chosen_reason(rig, sent, tmp_path: Path) -> None:
    """The gate's own choice (choose_servo_port) over a test by-id folder whose only device
    does not look like a servo adapter. The chosen path is a test file, never this computer's."""
    import dataclasses

    from robot_gate.serial_port import choose_servo_port

    by_id = tmp_path / "by-id"
    by_id.mkdir()
    (by_id / "usb-Some_Board-if00").symlink_to(tmp_path / "nowhere")
    choice = choose_servo_port(None, environ={}, by_id_dir=by_id, dev_dir=tmp_path / "no-dev")
    assert choice.not_chosen_reason and choice.source == SOURCE_DEFAULT
    serial = tmp_path / "ttyACM0"
    serial.write_text("")
    rig.runtime.servo_port_choice = dataclasses.replace(choice, port=str(serial), aliases=())
    rig.runtime._ready_cache.clear()
    paired(rig)
    assert ready(rig)["live_check"]["serial_not_chosen_reason"] == choice.not_chosen_reason
    rc, term = go(rig, by_id_dir=by_id)
    out = term.text()
    assert rc == 1
    assert (f"[!!] Serial port: {serial} (the default). The gate did not choose the serial device by itself: "
            f"{choice.not_chosen_reason}") in out
    assert f"       serial_port: {by_id}/usb-Some_Board-if00" in out
    assert posts(sent) == []
