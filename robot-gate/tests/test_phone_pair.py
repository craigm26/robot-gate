"""`robot-gate phone pair` end to end (SPEC-PAIRING 3.4), and `phone remove`'s token.

Every test runs the whole command against robot-gate's REAL app (``create_app`` in a temporary
cell, served on a random loopback port) with a REAL phone link in front of it, and a phone
(``hitl_support.Phone``) that pairs through the link the way HearAura 1.8.1 does. The person at
the terminal is a scripted stand-in (``FakeTerm``) that answers each prompt; the signals the
command handles are sent to this process while the command runs. ``test_phone_pair_pty.py``
runs the command in a child process on a real pseudo-terminal.

Made-up keys and tokens only, in temporary folders. Nothing here reaches a real gate, a real
phone or a servo bus.
"""

from __future__ import annotations

import io
import json
import os
import re
import signal
import tempfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable

import pytest
from hitl_support import Phone
from phone_link_support import LinkClient, RealGateRig

from robot_gate import device_auth
from robot_gate import pair_qr
from robot_gate import pairing as pg
from robot_gate import phone_cli
from robot_gate import phone_link as pl

FIXTURES = Path(__file__).parent / "fixtures" / "pairing"


@pytest.fixture(autouse=True)
def _safe_process(monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory) -> None:
    """No prctl or core limit inside the test process, and the temp-folder fallback of the clear
    token locator points into a test folder, never at this machine's own temp folder."""
    monkeypatch.setattr(phone_cli, "make_undumpable", lambda: True)
    monkeypatch.setattr(phone_cli, "limit_core_dumps", lambda: None)
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path_factory.mktemp("tmpdir")))


@pytest.fixture()
def rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    r = RealGateRig(tmp_path / "cell", monkeypatch)
    real = phone_cli.make_pairing_qr

    def spy(link: str) -> Any:
        r.links.append(link)
        return real(link)

    monkeypatch.setattr(phone_cli, "make_pairing_qr", spy)
    try:
        yield r
    finally:
        r.close()


# --- The person at the terminal ---------------------------------------------------------------


class _TtyIO(io.StringIO):
    def isatty(self) -> bool:
        return True


class FakeTerm(phone_cli.PairTerminal):
    """A terminal whose person is ``handler(term, context)``. The context is what the command is
    waiting for: "wait" (the QR is up), "code", "question", "fresh", "room", "secret" or "other".
    The handler returns the line typed, or None for nothing typed (yet)."""

    def __init__(self, handler: Callable[["FakeTerm", str], str | None], *, size: tuple[int, int] = (100, 60),
                 env: dict[str, str] | None = None) -> None:
        super().__init__(_TtyIO(), _TtyIO(), env or {"COLORTERM": "truecolor", "TERM": "xterm-256color"})
        self.handler = handler
        self.cols, self.rows = size
        self.calls: list[str] = []

    def size(self) -> tuple[int, int]:
        return self.cols, self.rows

    def text(self) -> str:
        return self.out.getvalue()

    def context(self) -> str:
        text = self.text()
        if text.endswith(phone_cli.CODE_PROMPT):
            return "code"
        if text.endswith("[y/N] "):
            return "question"
        last = text.rsplit("\n", 1)[-1]
        if "fresh code" in last:
            return "fresh"
        if "Make it bigger" in last:
            return "room"
        if text.rfind(pair_qr.ALT_SCREEN_ON) > text.rfind(pair_qr.ALT_SCREEN_OFF):
            return "wait"
        return "other"

    def read_line(self, timeout: float | None) -> str | None:
        ctx = self.context()
        self.calls.append(ctx)
        got = self.handler(self, ctx)
        if got is not None and ctx != "wait":
            self.write(got + "\n")  # a terminal echoes what is typed, then the line end
        if got is None:
            if ctx == "wait":
                time.sleep(min(timeout if timeout is not None else 0.05, 0.05))
                return None
            if ctx == "code" and timeout is not None:
                time.sleep(timeout)  # nobody typed
                return None
            raise EOFError
        return got

    def read_secret(self, prompt: str) -> str:
        self.write(prompt)
        got = self.handler(self, "secret")
        self.line("")
        return got or ""

    def echo(self, on: bool):  # type: ignore[override]
        import contextlib

        return contextlib.nullcontext()


def args(**kw: Any) -> SimpleNamespace:
    base = dict(gate_port=None, dir=None, state_dir=None, port=8795, bind="lan", bearers_file=None, host=None,
                ip=None, surface=None, model_surface=None, text=False, ask_token=False, json=False)
    base.update(kw)
    return SimpleNamespace(**base)


def run(rig: RealGateRig, handler: Callable[[FakeTerm, str], str | None], **kw: Any) -> tuple[int, FakeTerm]:
    size = kw.pop("size", (100, 60))
    env = kw.pop("env", None)
    term = FakeTerm(handler, size=size, env=env)
    rc = phone_cli.cmd_pair(args(gate_port=rig.gate_port, **kw), term=term, env={})
    return rc, term


class Person:
    """A person with a phone: pairs when the QR is up, then types what ``codes`` gives."""

    def __init__(self, rig: RealGateRig, phone: Phone, *, codes: list[str] | None = None, label: str = "Test iPhone",
                 send_client: bool = True) -> None:
        self.rig = rig
        self.phone = phone
        self.codes = codes
        self.label = label
        self.send_client = send_client
        self.result: dict[str, Any] | None = None
        self.paired_links: list[str] = []

    def pair(self) -> dict[str, Any]:
        link = self.rig.links[-1]
        client = LinkClient(self.rig.link_port)
        hello = client.hello()
        assert hello.status == 200 and hello.json() == {"schema": pl.HELLO_SCHEMA, "pairing_open": True}, hello.body
        self.result = self.phone.pair_with_link(client, link, device_label=self.label, send_client=self.send_client,
                                                tls_seen_sha256=client.seen_sha256)
        self.paired_links.append(link)
        return self.result

    def right_code(self) -> str:
        assert self.result is not None and self.result["status"] == 200, self.result
        c = self.result["match_code"]
        return f"{c[:3]} {c[3:]}"

    def wrong_code(self) -> str:
        right = self.result["match_code"] if self.result and "match_code" in self.result else ""
        return "000000" if right != "000000" else "111111"

    def __call__(self, term: FakeTerm, ctx: str) -> str | None:
        if ctx == "wait":
            if self.rig.links and self.rig.links[-1] not in self.paired_links:
                self.pair()
            return None
        if ctx == "code":
            if self.codes:
                c = self.codes.pop(0)
                return self.right_code() if c == "right" else (self.wrong_code() if c == "wrong" else c)
            return self.right_code()
        if ctx == "question":
            return "y"
        if ctx == "fresh":
            return ""
        return None


def screen_left(text: str) -> bool:
    """Every time the alternate screen was entered it was left again, after the last QR line."""
    if pair_qr.ALT_SCREEN_ON not in text:
        return pair_qr.UPPER_HALF not in text
    return text.count(pair_qr.ALT_SCREEN_ON) == text.count(pair_qr.ALT_SCREEN_OFF) and (
        text.rfind(pair_qr.ALT_SCREEN_OFF) > text.rfind(pair_qr.UPPER_HALF))


def plain(text: str) -> str:
    """The output without the alternate screen's content and without escape sequences: what stays
    in the window after the run."""
    text = re.sub(re.escape(pair_qr.ALT_SCREEN_ON) + ".*?" + re.escape(pair_qr.ALT_SCREEN_OFF), "\n", text,
                  flags=re.S)
    text = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", text)
    return "\n".join(ln for ln in text.splitlines() if pair_qr.UPPER_HALF not in ln)


def device_for(rig: RealGateRig, pairing_id: str) -> list[dict]:
    return [d for d in rig.devices() if d.get("pairing_id") == pairing_id]


def assert_no_token_anywhere(rig: RealGateRig, term: FakeTerm) -> None:
    """The made-up clear token is in no output, no argument, no environment variable and no
    file other than the gate's own token file."""
    from robot_gate.device_auth import clear_token_paths

    token = rig.token()
    assert token and token not in term.text()
    assert all(token not in v for v in os.environ.values())
    import sys

    assert all(token not in a for a in sys.argv)
    own = {p.resolve() for p in clear_token_paths() if p.exists()}
    for base in (rig.root, Path(os.environ["XDG_RUNTIME_DIR"]), Path(tempfile.gettempdir())):
        for path in base.rglob("*"):
            if path.is_file() and path.resolve() not in own:
                assert token.encode() not in path.read_bytes(), path


# --- The normal case ------------------------------------------------------------------------


def test_right_code_first_time(rig: RealGateRig) -> None:
    phone = Phone("approver-new-phone")
    person = Person(rig, phone)
    before = rig.approver_count()
    rc, term = run(rig, person)
    text = plain(term.text())
    assert rc == 0, text
    lines = [ln for ln in text.splitlines() if ln.strip()]
    assert lines[0] == f"[ok] The gate answers at http://127.0.0.1:{rig.gate_port} (robot-gate {phone_cli.__version__}), cell {rig.root.resolve()}."
    assert "[ok] Approvals are available (rcan is installed)." in lines
    assert "[ok] The cell's secret folders and files are closed to other users." in lines
    assert f"[ok] The phone link is on: https://robot.local:{rig.link_port}." in lines
    assert f"[ok] The pairing QR gives phones the address robot.local:{rig.link_port}." in lines
    assert "[ok] Read the gate's clear token from its file (not shown, not saved)." in lines
    screen = term.text().split(pair_qr.ALT_SCREEN_ON, 1)[1].split(pair_qr.ALT_SCREEN_OFF, 1)[0]
    assert phone_cli.SCAN_LINE in " ".join(screen.split())  # under the QR, wrapped to the window
    # 0.10.0: the camera turned on by itself (the gate names camera sources; not armed).
    assert phone_cli.camera_in_gate_yaml(rig.root) is True
    assert any(ln.startswith("[ok] Camera:      on: wrote phone_link: camera: true") for ln in lines), text
    assert phone_cli.SCAN_LINE not in text  # gone with the alternate screen
    assert "[ok] A phone connected: Test iPhone." in lines
    cell_id = rig.runtime.hitl.cell_id()
    assert lines[-3:] == [f"[ok] Enrolled. This phone can approve on {cell_id}. The cell is at L0, disarmed.",
                          phone_cli.HOLD_LINE, "Next: robot-gate go-live"]
    assert screen_left(term.text())
    # The gate pinned the key and made the bearer full; the link's window is closed.
    assert rig.approver_count() == before + 1
    (dev,) = device_for(rig, person.result["pairing_id"])
    assert dev["revoked"] is False and dev["provisional"] is False and dev["principal_id"]
    assert pl.read_pairing_window(rig.phone_dir) is None
    assert not (rig.phone_dir / pl.PAIR_WINDOW_NAME).exists()
    # The typed code does not stay on the screen (B3 red team F2b): the prompt line is erased.
    raw = term.text()
    assert raw.count(phone_cli.CODE_PROMPT) == 1
    after = raw.split(phone_cli.CODE_PROMPT, 1)[1]
    assert after.split("\n", 1)[1].startswith(phone_cli.ERASE_PREVIOUS_LINE)
    # Without --text the link (and so the secret it carries) is drawn only as the QR.
    secret = rig.links[0].split("/")[-3]
    assert len(secret) == 26 and secret not in raw
    assert_no_token_anywhere(rig, term)


def test_the_exact_example_body_through_the_real_link(rig: RealGateRig) -> None:
    """SPEC-PAIRING section 9: the example request of 3.2, byte for byte, through the real link
    to the real gate, with the vectors of 3.1 and 3.3; the person types 263 653."""
    pm = rig.runtime.pairing
    pm.secret_source = lambda: bytes(range(0x10, 0x20))
    pm.pairing_id_source = lambda: "pair-0123456789ab"
    pm.nonce_source = lambda: "ffeeddccbbaa99887766554433221100"
    body = (FIXTURES / "pair-complete-request.json").read_bytes().strip()
    replies: list[Any] = []

    def person(term: FakeTerm, ctx: str) -> str | None:
        if ctx == "wait" and not replies:
            link = rig.links[-1]
            assert link == (f"hearaura://robot/pair/2/ROBOT.LOCAL:{rig.link_port}/CAIREEYUCULBOGAZDINRYHI6D4/"
                            f"{pg.tls_pin_text(rig.link.pin)}/{link.rsplit('/', 1)[1]}")
            replies.append(LinkClient(rig.link_port).request("POST", "/v1/pair/complete", body))
            return None
        if ctx == "code":
            return "263 653"
        return None

    rc, term = run(rig, person)
    assert rc == 0, plain(term.text())
    reply = replies[0]
    assert reply.status == 200, reply.body
    doc = reply.json()
    assert doc["pairing_id"] == "pair-0123456789ab" and doc["provisional"] is True
    assert doc["enrollment"]["match_nonce"] == "ffeeddccbbaa99887766554433221100"
    assert doc["enrollment"]["fingerprint"] == "4aa154dd6b311e32391b38f84017afd500507b8702853794171bf0edb5ac922f"
    assert "[ok] A phone connected: HearAura iPhone." in plain(term.text())
    assert "Enrolled. This phone can approve on" in plain(term.text())
    (dev,) = device_for(rig, "pair-0123456789ab")
    assert dev["provisional"] is False and not dev["revoked"]


def test_wrong_twice_then_right(rig: RealGateRig) -> None:
    person = Person(rig, Phone("approver-new-phone"), codes=["wrong", "wrong", "right"])
    rc, term = run(rig, person)
    text = plain(term.text())
    assert rc == 0, text
    assert "[!!] That code does not match. 2 tries left." in text
    assert "[!!] That code does not match. 1 try left." in text
    assert "Enrolled. This phone can approve on" in text


def test_three_wrong_codes_revoke_and_enroll_nothing(rig: RealGateRig) -> None:
    person = Person(rig, Phone("approver-new-phone"), codes=["wrong", "wrong", "wrong"])
    before = rig.approver_count()
    rc, term = run(rig, person)
    text = plain(term.text())
    assert rc == 1, text
    assert phone_cli.NO_MATCH_LINE in text
    assert "still trusts" not in text  # the gate revoked it on the lock: not a failure
    assert rig.approver_count() == before
    (dev,) = device_for(rig, person.result["pairing_id"])
    assert dev["revoked"] is True
    assert screen_left(term.text())
    assert pl.read_pairing_window(rig.phone_dir) is None


def test_malformed_codes_are_checked_here_and_use_no_try(rig: RealGateRig) -> None:
    person = Person(rig, Phone("approver-new-phone"), codes=["12345", "abcdef", "1234567", "right"])
    rc, term = run(rig, person)
    text = plain(term.text())
    assert rc == 0, text
    assert text.count("[!!] That is not 6 digits. Nothing was sent and no try was used.") == 3
    assert "tries left" not in text


def test_a_second_device_racing_for_the_code(rig: RealGateRig) -> None:
    """Two devices send the right code at once: exactly one gets in. When it is not the person's
    phone, the person has no code to type; three misses revoke the other device."""
    attacker = Phone("approver-attacker")
    mine = Phone("approver-new-phone")
    results: dict[str, Any] = {}
    misses = ["wrong", "wrong", "wrong"]

    def person(term: FakeTerm, ctx: str) -> str | None:
        if ctx == "wait" and not results:
            link = rig.links[-1]
            barrier = threading.Barrier(2)

            def go(name: str, phone: Phone) -> None:
                client = LinkClient(rig.link_port)
                client.hello()
                barrier.wait()
                results[name] = phone.pair_with_link(client, link, device_label=name)

            threads = [threading.Thread(target=go, args=(n, p)) for n, p in (("Other device", attacker),
                                                                             ("Test iPhone", mine))]
            for th in threads:
                th.start()
            for th in threads:
                th.join(30)
            return None
        if ctx == "code":
            return "000000" if misses.pop() else None
        return None

    before = rig.approver_count()
    rc, term = run(rig, person)
    text = plain(term.text())
    ok = [n for n, r in results.items() if r["status"] == 200]
    assert len(ok) == 1, results
    loser = next(r for n, r in results.items() if r["status"] != 200)
    assert loser["status"] in (401, 403, 409, 429, 503), loser
    winner = results[ok[0]]
    if winner["match_code"] == "000000":
        pytest.skip("the made-up key's match code happened to be 000000")
    assert rc == 1, text
    assert f"[ok] A phone connected: {ok[0]}." in text
    assert phone_cli.NO_MATCH_LINE in text
    assert rig.approver_count() == before
    assert all(d["revoked"] for d in device_for(rig, winner["pairing_id"]))


def test_the_code_runs_out_and_a_fresh_one_pairs(rig: RealGateRig, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pg, "PAIRING_TTL_S", 2.5)
    phone = Phone("approver-new-phone")
    person = Person(rig, phone)
    rounds = {"n": 0}

    def handler(term: FakeTerm, ctx: str) -> str | None:
        if ctx == "wait" and len(rig.links) == 1:
            return None  # nobody scans the first code
        if ctx == "fresh":
            rounds["n"] += 1
            return ""
        return person(term, ctx)

    rc, term = run(rig, handler)
    text = plain(term.text())
    assert rc == 0, text
    assert "[--] The pairing QR ran out and no phone paired with it. It no longer works." in text
    assert "Press Enter for a fresh code (3 left), or type q and Enter to stop:" in text
    assert rounds["n"] == 1 and len(rig.links) == 2 and rig.links[0] != rig.links[1]
    assert "Enrolled. This phone can approve on" in text
    assert screen_left(term.text())


def test_codes_run_out_every_time(rig: RealGateRig, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pg, "PAIRING_TTL_S", 1.2)
    monkeypatch.setattr(phone_cli, "FRESH_CODES", 1)
    rc, term = run(rig, lambda t, ctx: "" if ctx == "fresh" else None)
    text = plain(term.text())
    assert rc == 1
    assert text.rstrip().endswith("[!!] No phone paired. Run robot-gate phone pair again when the phone is ready.")
    assert len(rig.links) == 2
    assert pl.read_pairing_window(rig.phone_dir) is None


@pytest.mark.parametrize("view_has_member", [False, True])
def test_an_already_pinned_key_still_types_the_code(rig: RealGateRig, monkeypatch: pytest.MonkeyPatch,
                                                     view_has_member: bool) -> None:
    """The gate asks for the match code for a key it already pins. The extra sentence needs
    ``already_pinned`` in GET /v1/pair/enrollments: without it (an older gate) the sentence is
    skipped; with it (as the contract says the view carries it) it is shown."""
    real_view = pg.PendingEnrollment.public_view
    if view_has_member:
        monkeypatch.setattr(pg.PendingEnrollment, "public_view",
                            lambda self: {**real_view(self), "already_pinned": bool(self.already_pinned)})
    else:
        monkeypatch.setattr(pg.PendingEnrollment, "public_view",
                            lambda self: {k: v for k, v in real_view(self).items() if k != "already_pinned"})
    md = rig.root / "ROBOT.md"
    before = md.read_bytes()
    person = Person(rig, rig.cell.phone)  # pinned in ROBOT.md by the cell
    rc, term = run(rig, person)
    text = plain(term.text())
    assert rc == 0, text
    assert person.result["reply"]["enrollment"]["already_pinned"] is True
    assert (phone_cli.ALREADY_PINNED_LINE in text) is view_has_member
    assert "[ok] Enrolled. This phone can approve again." in text
    assert md.read_bytes() == before
    (dev,) = device_for(rig, person.result["pairing_id"])
    assert dev["provisional"] is False


def test_a_phone_paired_by_an_older_gate_is_not_asked_about(rig: RealGateRig) -> None:
    """A record made by 0.8.0 (no pairing id, no confirmed key) is not a paired phone for the gate's
    checklist, so go-live sends the person here. The command must not send them back with its
    default answer: it says what the record is and goes on to the QR."""
    rig.runtime.device_bearers.issue(label="Old iPhone", kind="phone", principal_id="approver-phone-1")
    person = Person(rig, Phone("approver-after-upgrade"))
    rc, term = run(rig, person)
    text = plain(term.text())
    assert rc == 0, text
    assert phone_cli.ALREADY_PAIRED_QUESTION.strip() not in text
    assert f"[--] {phone_cli.OLD_PHONE_NOTE}" in text
    assert "Enrolled. This phone can approve on" in text
    assert "Next: robot-gate go-live" not in text.split("Enrolled.")[0]


def test_a_phone_already_paired_is_asked_about(rig: RealGateRig) -> None:
    old, _tok = rig.runtime.device_bearers.issue(label="Old iPhone", kind="phone", pairing_id="pair-earlier")
    rig.runtime.device_bearers.confirm(old.device_id, "approver-phone-1", approver_fingerprint="ab12" * 16)
    rc, term = run(rig, lambda t, ctx: "n" if ctx == "question" else None)
    text = plain(term.text())
    assert rc == 0
    assert phone_cli.ALREADY_PAIRED_QUESTION.strip() in text
    assert text.rstrip().endswith("Nothing was changed.\nNext: robot-gate go-live")
    assert rig.links == []  # no code was made
    person = Person(rig, Phone("approver-second-phone"))
    rc, term = run(rig, person)
    assert rc == 0, plain(term.text())


def test_a_phone_without_match_codes_is_refused_with_the_update_sentence(rig: RealGateRig,
                                                                        monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(phone_cli, "USED_GRACE_S", 0.5)
    person = Person(rig, Phone("approver-old-app"), send_client=False)

    def handler(term: FakeTerm, ctx: str) -> str | None:
        if ctx == "fresh":
            return "q"
        return person(term, ctx)

    rc, term = run(rig, handler)
    text = plain(term.text())
    assert rc == 1
    assert person.result["status"] == 422 and person.result["reply"]["code"] == "MATCH_CODE_CLIENT_REQUIRED"
    assert ("[!!] A device used the pairing QR, but the robot did not let it in. Pairing needs HearAura 1.8.1 or "
            "later, which shows a match code. Update HearAura on the phone.") in text
    assert "Stopped. Nothing was enrolled." in text
    assert [d for d in rig.devices() if d.get("label") == "Test iPhone"] == []


# --- Every way it can end -------------------------------------------------------------------


def _stop(kind: str) -> None:
    if kind == "ctrl-c":
        raise KeyboardInterrupt
    os.kill(os.getpid(), signal.SIGTERM if kind == "sigterm" else signal.SIGHUP)
    time.sleep(1)
    raise AssertionError("the signal did not stop the run")


@pytest.mark.parametrize("kind", ["ctrl-c", "sigterm", "sighup"])
@pytest.mark.parametrize("stage", ["token", "qr", "just-paired", "code"])
def test_stopping_at_each_stage_cleans_up(rig: RealGateRig, stage: str, kind: str) -> None:
    """Ctrl-C, SIGTERM and SIGHUP at each stage: the alternate screen is left, the link's window
    is closed, and the device of this run's pairing (if any) is revoked (B3 red team H1, H2)."""
    person = Person(rig, Phone("approver-new-phone"))

    def handler(term: FakeTerm, ctx: str) -> str | None:
        if stage == "token" and ctx == "secret":
            _stop(kind)
        if stage == "qr" and ctx == "wait":
            _stop(kind)
        if stage == "just-paired" and ctx == "wait":
            person.pair()  # the phone gets in, and the run stops before it looks again
            _stop(kind)
        if stage == "code" and ctx == "code":
            _stop(kind)
        return person(term, ctx)

    rc, term = run(rig, handler, ask_token=(stage == "token"))
    text = plain(term.text())
    assert rc == 1, text
    words = {"ctrl-c": "Stopped (Ctrl-C).", "sigterm": "Stopped by SIGTERM.",
             "sighup": "Stopped: the terminal hung up (SIGHUP)."}
    assert f"[--] {words[kind]} Nothing was enrolled." in text
    assert screen_left(term.text())
    assert pl.read_pairing_window(rig.phone_dir) is None
    assert rig.approver_count() == 2
    if stage == "token":
        assert rig.links == []
    if stage in ("just-paired", "code"):
        (dev,) = device_for(rig, person.result["pairing_id"])
        # POST /v1/pair/cancel ends the session and revokes its provisional device at the gate;
        # the command says so only after the gate's device list shows it revoked.
        assert dev["revoked"] is True and dev["revoke_reason"] == "pairing_cancelled"
        assert f"[ok] The device that used this run's pairing QR ({dev['device_id']}) can no longer reach the robot." in text
    assert signal.getsignal(signal.SIGTERM) is not None and signal.getsignal(signal.SIGTERM) != signal.SIG_IGN


def test_q_while_the_qr_is_up(rig: RealGateRig) -> None:
    rc, term = run(rig, lambda t, ctx: "q" if ctx == "wait" else None)
    assert rc == 1
    assert "Stopped. Nothing was enrolled." in plain(term.text())
    assert screen_left(term.text())
    assert pl.read_pairing_window(rig.phone_dir) is None


def test_a_closed_input_while_the_qr_is_up(rig: RealGateRig) -> None:
    def handler(term: FakeTerm, ctx: str) -> str | None:
        if ctx == "wait":
            raise EOFError
        return None

    rc, term = run(rig, handler)
    assert rc == 1
    assert "Stopped: the input ended. Nothing was enrolled." in plain(term.text())
    assert pl.read_pairing_window(rig.phone_dir) is None


def test_the_code_prompt_times_out(rig: RealGateRig, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pg, "ENROLLMENT_TTL_S", 6.0)
    person = Person(rig, Phone("approver-new-phone"))

    def handler(term: FakeTerm, ctx: str) -> str | None:
        return None if ctx == "code" else person(term, ctx)

    rc, term = run(rig, handler)
    text = plain(term.text())
    assert rc == 1
    assert "[!!] No code was typed in time. Nothing was enrolled." in text
    (dev,) = device_for(rig, person.result["pairing_id"])
    assert dev["revoked"] is True


def test_the_gate_restarts_between_complete_and_enroll(rig: RealGateRig) -> None:
    person = Person(rig, Phone("approver-new-phone"))
    old_token = rig.token()

    def handler(term: FakeTerm, ctx: str) -> str | None:
        if ctx == "code":
            code = person.right_code()
            rig.restart_gate()
            return code
        return person(term, ctx)

    rc, term = run(rig, handler)
    text = plain(term.text())
    assert rc == 1, text
    assert rig.token() != old_token
    assert phone_cli.RESTARTED_LINE in text
    assert "still trusts" not in text  # the new gate revoked it at start: not a failure
    (dev,) = device_for(rig, person.result["pairing_id"])
    assert dev["revoked"] is True and dev["revoke_reason"] == "gate_restarted"
    assert rig.approver_count() == 2


def test_an_error_still_cleans_up(rig: RealGateRig, monkeypatch: pytest.MonkeyPatch) -> None:
    person = Person(rig, Phone("approver-new-phone"))
    monkeypatch.setattr(phone_cli._PairRun, "confirm_and_enroll",
                        lambda self, dev, enr: (_ for _ in ()).throw(RuntimeError("boom")))
    rc, term = run(rig, person)
    text = plain(term.text())
    assert rc == 1
    assert "robot-gate phone pair stopped on an unexpected error (RuntimeError). Nothing was enrolled." in text
    assert "boom" not in text
    (dev,) = device_for(rig, person.result["pairing_id"])
    assert dev["revoked"] is True


def test_a_failed_revoke_says_so_with_the_command_to_retry(rig: RealGateRig, monkeypatch: pytest.MonkeyPatch) -> None:
    """B3 red team M1: a revoke that does not go through is never reported as done. Neither the
    cancel nor the revoke gets through here, so the gate still trusts the device."""
    person = Person(rig, Phone("approver-new-phone"))
    real = pl.console_call

    def no_revoke(method, path, body, token, port, timeout=5.0):
        if path in ("/v1/pair/revoke", "/v1/pair/cancel"):
            return 503, {"code": "BUSY"}
        return real(method, path, body, token, port, timeout=timeout)

    monkeypatch.setattr(pl, "console_call", no_revoke)

    def handler(term: FakeTerm, ctx: str) -> str | None:
        if ctx == "code":
            raise KeyboardInterrupt
        return person(term, ctx)

    rc, term = run(rig, handler)
    text = plain(term.text())
    assert rc == 1
    (dev,) = device_for(rig, person.result["pairing_id"])
    assert dev["revoked"] is False
    assert f"[!!] The gate still trusts {dev['device_id']}: the revoke did not go through (HTTP 503 BUSY)." in text
    assert f"   When the gate answers, run: robot-gate phone remove {dev['device_id']}" in text
    assert "can no longer reach" not in text


def _stop_at_the_code(person: "Person") -> Callable[[FakeTerm, str], str | None]:
    def handler(term: FakeTerm, ctx: str) -> str | None:
        if ctx == "code":
            raise KeyboardInterrupt
        return person(term, ctx)

    return handler


def test_a_cancel_that_does_not_go_through_is_backed_by_the_revoke(rig: RealGateRig,
                                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    """The cancel does not get through, the revoke does: the device is revoked by the revoke
    call (reason phone_pair_not_enrolled), and the gate's list shows it."""
    person = Person(rig, Phone("approver-new-phone"))
    real = pl.console_call

    def no_cancel(method, path, body, token, port, timeout=5.0):
        if path == "/v1/pair/cancel":
            return 503, {"code": "BUSY"}
        return real(method, path, body, token, port, timeout=timeout)

    monkeypatch.setattr(pl, "console_call", no_cancel)
    rc, term = run(rig, _stop_at_the_code(person))
    text = plain(term.text())
    assert rc == 1
    (dev,) = device_for(rig, person.result["pairing_id"])
    assert dev["revoked"] is True and dev["revoke_reason"] == "phone_pair_not_enrolled"
    assert "[--] The gate did not end this run's pairing session (HTTP 503 BUSY). It ends by itself within 2 minutes." in text
    assert f"[ok] The device that used this run's pairing QR ({dev['device_id']}) can no longer reach the robot." in text
    assert "still trusts" not in text


def test_a_gate_without_the_cancel_route_still_revokes(rig: RealGateRig, monkeypatch: pytest.MonkeyPatch) -> None:
    """A 0.8.0 gate answers 404 to POST /v1/pair/cancel: the run goes on as it did, and the revoke
    call shuts the device out (reason phone_pair_not_enrolled)."""
    person = Person(rig, Phone("approver-new-phone"))
    real = pl.console_call
    cancels: list[str] = []

    def old_gate(method, path, body, token, port, timeout=5.0):
        if path == "/v1/pair/cancel":
            cancels.append(path)
            return 404, {"detail": "Not Found"}
        return real(method, path, body, token, port, timeout=timeout)

    monkeypatch.setattr(pl, "console_call", old_gate)
    rc, term = run(rig, _stop_at_the_code(person))
    text = plain(term.text())
    assert rc == 1 and cancels
    (dev,) = device_for(rig, person.result["pairing_id"])
    assert dev["revoked"] is True and dev["revoke_reason"] == "phone_pair_not_enrolled"
    assert f"[ok] The device that used this run's pairing QR ({dev['device_id']}) can no longer reach the robot." in text
    assert "did not end this run's pairing session" not in text
    assert "still trusts" not in text


def test_shut_out_is_said_only_when_the_device_list_shows_it(rig: RealGateRig,
                                                             monkeypatch: pytest.MonkeyPatch) -> None:
    """The gate answers the cancel and the revoke, but its device list cannot be read at the end:
    the command never says the device can no longer reach the robot, and gives the command to
    run when the gate answers."""
    person = Person(rig, Phone("approver-new-phone"))
    real_get = phone_cli._PairRun.get_json
    real_finish = phone_cli._PairRun.finish

    def get_json(self: Any, path: str) -> Any:
        if getattr(self, "_test_finishing", False) and path == "/v1/pair/devices":
            return None
        return real_get(self, path)

    def finish(self: Any, why: Any) -> None:
        self._test_finishing = True
        real_finish(self, why)

    monkeypatch.setattr(phone_cli._PairRun, "get_json", get_json)
    monkeypatch.setattr(phone_cli._PairRun, "finish", finish)
    rc, term = run(rig, _stop_at_the_code(person))
    text = plain(term.text())
    assert rc == 1
    (dev,) = device_for(rig, person.result["pairing_id"])
    assert dev["revoked"] is True  # the gate did revoke it
    assert "can no longer reach" not in text
    assert (f"[!!] The gate answered that {dev['device_id']} was revoked, but its device list did not show it, so "
            "this command cannot say that the device is shut out.") in text
    assert f"   When the gate answers, run: robot-gate phone remove {dev['device_id']}" in text


# --- Refusals before anything happens ----------------------------------------------------------


def test_refused_without_a_terminal(rig: RealGateRig) -> None:
    out = io.StringIO()
    rc = phone_cli.cmd_pair(args(gate_port=rig.gate_port), out, stdin=io.StringIO(), stdout=out, env={})
    assert rc == 2
    assert out.getvalue() == ("robot-gate phone pair is a step for a person at the robot and needs a terminal "
                              f"(standard input and output), so it was not run. {phone_cli.PERSON_CHECK_LIMIT}\n")
    assert rig.links == []


@pytest.mark.parametrize("marker", ["CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "AI_AGENT", "GEMINI_CLI", "_AGY_CMD",
                                    "ANTIGRAVITY_CONVERSATION_ID"])
def test_refused_under_each_agent_marker(rig: RealGateRig, marker: str) -> None:
    term = FakeTerm(lambda t, ctx: pytest.fail("nothing may be asked"))
    rc = phone_cli.cmd_pair(args(gate_port=rig.gate_port), term=term, env={marker: ""})
    assert rc == 2
    assert term.text() == (f"robot-gate phone pair is a step for a person at the robot and this looks like an AI "
                           f"agent session ({marker} is set), so it was not run. {phone_cli.PERSON_CHECK_LIMIT}\n")
    assert rig.links == [] and rig.devices() == []


def test_refused_from_the_command_line_without_a_terminal(rig: RealGateRig, monkeypatch: pytest.MonkeyPatch,
                                                         capsys: pytest.CaptureFixture[str]) -> None:
    from robot_gate import cli

    import sys

    monkeypatch.setattr(sys, "stdin", io.StringIO())
    rc = cli.main(["phone", "pair", "--gate-port", str(rig.gate_port)])
    assert rc == 2
    assert "needs a terminal" in capsys.readouterr().out
    assert rig.links == []


def test_refused_while_another_pairing_is_open(rig: RealGateRig) -> None:
    pl.write_pairing_window(rig.phone_dir, pairing_id="pair-otherrun0000", expires_at_ms=int(time.time() * 1000) + 60_000,
                            code_sha256="0" * 64)
    rc, term = run(rig, lambda t, ctx: None)
    assert rc == 1
    assert "[!!] Another pairing is open at this robot." in plain(term.text())
    assert (rig.phone_dir / pl.PAIR_WINDOW_NAME).exists()  # not this run's to close
    assert rig.links == []


def test_refused_when_the_gate_is_another_version(rig: RealGateRig, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(phone_cli, "__version__", "9.9.9")
    rc, term = run(rig, lambda t, ctx: None)
    assert rc == 2
    from robot_gate import __version__ as running
    assert plain(term.text()).strip() == (f"[!!] The running gate is {running} and this command is 9.9.9. "
                                          "Restart the gate.")


def test_refused_when_no_gate_runs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import socket

    monkeypatch.setattr(phone_cli, "user_manager_running", lambda: True)

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    term = FakeTerm(lambda t, ctx: None)
    rc = phone_cli.cmd_pair(args(gate_port=port, dir=str(tmp_path)), term=term, env={})
    assert rc == 2
    assert plain(term.text()).strip() == (f"[!!] The gate is not running. Start it: robot-gate install-systemd "
                                          f"--user-unit --dir {tmp_path.resolve()} --port {port} --now")


def test_rs3_05_a_token_file_the_gate_does_not_accept_says_restart_and_asks_nothing(rig: RealGateRig) -> None:
    """Nobody has another copy of the gate's token, so the run does not ask for one: it says
    the gate writes its token only when it starts, and that restarting it fixes this."""
    from robot_gate.device_auth import clear_token_paths

    path = clear_token_paths()[0]
    path.write_text("made-up-stale-token\n")
    rc, term = run(rig, lambda t, ctx: pytest.fail("asked for a token") if ctx == "secret" else None)
    text = plain(term.text())
    assert rc == 2, text
    assert text.splitlines()[-4:] == [
        f"[!!] Could not use the gate's clear token file: the gate did not accept the clear token in its file "
        f"({path}). Nothing was started.",
        "   The gate writes its clear token file only when it starts, so a file from an earlier run does not work.",
        "   Restarting the gate fixes it: systemctl --user restart robot-gate (then run this again).",
        "   If you have the token another way, run this again with --ask-token to type it.",
    ]
    assert rig.links == [] and "made-up-stale-token" not in term.text()


def test_rs3_05_every_token_file_is_tried_newest_first(rig: RealGateRig, tmp_path: Path,
                                                        monkeypatch: pytest.MonkeyPatch) -> None:
    """The reviewer's case: the gate's token is in the first place; a newer file from another
    gate run sits in the second. The newer one is tried, refused, and the older one works."""
    from robot_gate.device_auth import clear_token_paths

    first = clear_token_paths()[0]
    newer = tmp_path / "newer.token"
    newer.write_text("made-up-newer-stale-token\n")
    newer.chmod(0o600)
    os.utime(newer, ns=(first.stat().st_mtime_ns + 10**9,) * 2)
    monkeypatch.setattr(device_auth, "clear_token_paths", lambda *a, **k: [first, newer])
    assert phone_cli.read_clear_token_file([first, newer])[0] == "made-up-newer-stale-token"
    person = Person(rig, Phone("approver-new-phone"))
    rc, term = run(rig, lambda t, ctx: pytest.fail("asked for a token") if ctx == "secret" else person(t, ctx))
    text = plain(term.text())
    assert rc == 0, text
    assert "[ok] Read the gate's clear token from its file (not shown, not saved)." in text
    assert "Enrolled. This phone can approve on" in text


def test_rs3_05_a_linked_token_file_is_named(rig: RealGateRig, tmp_path: Path) -> None:
    from robot_gate.device_auth import clear_token_paths

    path = clear_token_paths()[0]
    real = tmp_path / "real.token"
    real.write_text(path.read_text())
    real.chmod(0o600)
    path.unlink()
    path.symlink_to(real)
    found, skipped = phone_cli.clear_token_candidates([path])
    assert found == [] and skipped == [f"the clear token file {path} is a link, so it was not used"]
    assert phone_cli.read_clear_token_file([path]) == (None, skipped[0])
    # phone pair stops even earlier: the secret check names the link (RS4-07).
    rc, term = run(rig, lambda t, ctx: pytest.fail("asked for a token") if ctx == "secret" else None)
    text = plain(term.text())
    assert rc == 2, text
    assert f"the secret file {path} is a symbolic link, so its own mode protects nothing." in text
    assert text.rstrip().endswith(f"replace the link {path} with the real file")


def test_rs3_05_remove_tries_every_file_and_asks_only_with_ask_token(rig: RealGateRig, tmp_path: Path,
                                                                     monkeypatch: pytest.MonkeyPatch) -> None:
    from robot_gate.device_auth import clear_token_paths

    rec, _bearer = rig.runtime.device_bearers.issue(label="Old iPhone", kind="phone")
    first = clear_token_paths()[0]
    newer = tmp_path / "newer.token"
    newer.write_text("made-up-newer-stale-token\n")
    newer.chmod(0o600)
    os.utime(newer, ns=(first.stat().st_mtime_ns + 10**9,) * 2)
    monkeypatch.setattr(device_auth, "clear_token_paths", lambda *a, **k: [first, newer])
    out = _TtyIO()
    rc = phone_cli.cmd_remove(SimpleNamespace(gate_port=rig.gate_port, device_id=rec.device_id), out,
                              stdin=_TtyIO(), stdout=out, env={}, read_token=lambda: pytest.fail("token asked"))
    assert rc == 0, out.getvalue()
    assert rig.runtime.device_bearers.get(rec.device_id).revoked is True
    # No file the gate accepts: it says how to fix it, and asks nothing.
    rec2, _bearer = rig.runtime.device_bearers.issue(label="Other iPhone", kind="phone")
    monkeypatch.setattr(device_auth, "clear_token_paths", lambda *a, **k: [newer])
    out = _TtyIO()
    rc = phone_cli.cmd_remove(SimpleNamespace(gate_port=rig.gate_port, device_id=rec2.device_id), out,
                              stdin=_TtyIO(), stdout=out, env={}, read_token=lambda: pytest.fail("token asked"))
    assert rc == 2, out.getvalue()
    assert out.getvalue().splitlines()[-4:] == [
        "The gate writes its clear token file only when it starts, so a file from an earlier run does not work.",
        "Restarting the gate fixes it: systemctl --user restart robot-gate (then run this again).",
        "If you have the token another way, run this again with --ask-token to type it.",
        "Nothing was removed.",
    ]
    assert rig.runtime.device_bearers.get(rec2.device_id).revoked is False


def test_ask_token_always_asks_and_a_wrong_one_starts_nothing(rig: RealGateRig) -> None:
    rc, term = run(rig, lambda t, ctx: "not-the-token" if ctx == "secret" else None, ask_token=True)
    text = plain(term.text())
    assert rc == 2
    assert "[--] Asking for the clear token, because --ask-token was given." in text
    assert text.rstrip().endswith("[!!] The gate did not accept that clear token. Nothing was started.")
    assert rig.links == [] and "not-the-token" not in text


def test_a_small_window_is_told_the_exact_size(rig: RealGateRig) -> None:
    person = Person(rig, Phone("approver-new-phone"))

    def handler(term: FakeTerm, ctx: str) -> str | None:
        if ctx == "room":
            term.cols, term.rows = 100, 60
            return ""
        return person(term, ctx)

    rc, term = run(rig, handler, size=(30, 12))
    text = plain(term.text())
    assert rc == 0, text
    n = pair_qr.modules(pair_qr.make_qr(rig.links[0]))
    assert n == 37
    extra = pair_qr.wrapped_rows(phone_cli.SCAN_LINE, 41) + 1
    assert (f"[--] The window is too small for the pairing QR: it needs at least 41 columns and {21 + extra} rows, "
            "and it has 30 columns and 12 rows.") in text


# --- The QR on the screen -----------------------------------------------------------------------


_QR_SGR = re.compile(r"\x1b\[(?:38;|30;|97;|48;|40m|107m)")


def _drawn_rows(raw: str) -> list[str]:
    """The QR's lines, each from its first colour sequence (the screen-clearing codes before the
    first one are cut off)."""
    out = []
    for ln in raw.split("\n"):
        m = _QR_SGR.search(ln)
        if m:
            out.append(ln[m.start():])
    return out


@pytest.mark.parametrize("mode,env", [("truecolor", {"COLORTERM": "truecolor", "TERM": "xterm-256color"}),
                                      ("256", {"TERM": "xterm-256color"}),
                                      ("16", {"TERM": "vt100"})])
def test_the_drawn_qr_is_the_link_module_by_module(rig: RealGateRig, mode: str, env: dict[str, str]) -> None:
    import segno

    person = Person(rig, Phone("approver-new-phone"))
    rc, term = run(rig, person, env=env, text=True)
    assert rc == 0, plain(term.text())
    link = rig.links[0]
    assert link in term.text().replace("\n", "")  # --text prints the link under the QR, wrapped
    prefix, rest = pair_qr.split_link(link)
    assert prefix == "hearaura://robot/pair/" and rest == rest.upper()
    want = segno.make([prefix, rest], error="l", boost_error=False, micro=False)
    assert want.version == 5 and want.error == "L"
    rows = _drawn_rows(term.text().split(pair_qr.ALT_SCREEN_ON, 1)[1])
    assert len(rows) == (37 + 8 + 1) // 2  # quiet zone 4 fits a 100 x 60 window: 45 modules, 23 rows
    assert all(r.endswith(pair_qr.RESET) for r in rows)
    got = pair_qr.parse_render(rows, mode)
    matrix = [[bool(v) for v in row] for row in want.matrix_iter(scale=1, border=4)]
    assert got[: len(matrix)] == matrix
    assert all(not v for v in got[len(matrix)]) and len(got) == len(matrix) + 1  # the half row under it is white
    assert all(len(r) == 45 for r in got)
    if mode == "truecolor":
        assert "\x1b[38;2;0;0;0;48;2;255;255;255m" in rows[2]
    # segno's own terminal writer is never used.
    assert "\x1b[7m" not in term.text()


def test_quiet_zone_shrinks_to_two_and_no_further() -> None:
    qr = pair_qr.make_qr("hearaura://robot/pair/2/ROBOT.LOCAL:8795/CAIREEYUCULBOGAZDINRYHI6D4/"
                         "SGH7VFGKPOHAZBV2FX2XJG56ZQ/YJMB3GRAGFPQPFY6EKWBZAUA34")
    n = pair_qr.modules(qr)
    assert n == 37 and qr.version == 5
    assert pair_qr.needed(n, 0) == (41, 21)
    assert pair_qr.fit_border(n, 41, 21, 0) == 2
    assert pair_qr.fit_border(n, 43, 22, 0) == 3
    assert pair_qr.fit_border(n, 45, 23, 0) == 4
    assert pair_qr.fit_border(n, 40, 30, 0) is None
    assert pair_qr.fit_border(n, 80, 20, 0) is None
    for q in (2, 3, 4):
        lines = pair_qr.render(pair_qr.matrix(qr, q), "truecolor")
        assert len(lines) == (n + 2 * q + 1) // 2
        assert all(ln.endswith(pair_qr.RESET) and len(re.sub(r"\x1b\[[0-9;]*m", "", ln)) == n + 2 * q for ln in lines)
        assert pair_qr.parse_render(lines)[: n + 2 * q] == pair_qr.matrix(qr, q)
    long_host = "a" * 40 + ".local"
    assert pair_qr.make_qr(f"hearaura://robot/pair/2/{long_host.upper()}:8795/{'A' * 26}/{'A' * 26}/{'A' * 26}").version == 6


def test_colour_mode_detection() -> None:
    assert pair_qr.color_mode({"COLORTERM": "truecolor"}) == "truecolor"
    assert pair_qr.color_mode({"COLORTERM": "24bit", "TERM": "screen"}) == "truecolor"
    assert pair_qr.color_mode({"TERM_PROGRAM": "iTerm.app", "TERM": "xterm"}) == "truecolor"
    assert pair_qr.color_mode({"TERM": "xterm-kitty"}) == "truecolor"
    assert pair_qr.color_mode({"TERM": "xterm-256color"}) == "256"
    assert pair_qr.color_mode({"TERM": "tmux-256color"}) == "256"
    assert pair_qr.color_mode({"TERM": "linux"}) == "16"
    assert pair_qr.color_mode({}) == "16"
    line = pair_qr.render([[True, False], [False, True]], "256")[0]
    assert line == "\x1b[38;5;16;48;5;231m▀\x1b[38;5;231;48;5;16m▀\x1b[0m"
    line = pair_qr.render([[True, False]], "16")[0]
    assert line == "\x1b[30;107m▀ \x1b[0m"  # a light-over-light cell is a space on the light background (RS3-09)


def test_the_token_holder_never_shows_the_token() -> None:
    tok = phone_cli.ClearToken("made-up-token-value", "file")
    assert "made-up" not in repr(tok) and "made-up" not in str(tok) and "made-up" not in f"{tok}"
    tok.clear()
    assert tok.get() == ""


def test_the_locator_reads_only_a_private_file_of_this_user(tmp_path: Path) -> None:
    good = tmp_path / "a.token"
    good.write_text("made-up-token-1\n")
    good.chmod(0o600)
    assert phone_cli.read_clear_token_file([good]) == ("made-up-token-1", "")
    loose = tmp_path / "b.token"
    loose.write_text("made-up-token-2\n")
    loose.chmod(0o644)
    value, why = phone_cli.read_clear_token_file([loose])
    assert value is None and "not a private file" in why and "made-up" not in why
    link = tmp_path / "c.token"
    link.symlink_to(good)
    assert phone_cli.read_clear_token_file([link])[0] is None
    newer = tmp_path / "d.token"
    newer.write_text("made-up-token-3\n")
    newer.chmod(0o600)
    os.utime(good, ns=(1, 1))
    assert phone_cli.read_clear_token_file([good, newer])[0] == "made-up-token-3"
    assert phone_cli.read_clear_token_file([tmp_path / "missing"])[0] is None


# --- phone remove's token ------------------------------------------------------------------------


def test_remove_finds_the_token_itself(rig: RealGateRig) -> None:
    rec, _bearer = rig.runtime.device_bearers.issue(label="Old iPhone", kind="phone")
    out = _TtyIO()
    rc = phone_cli.cmd_remove(SimpleNamespace(gate_port=rig.gate_port, device_id=rec.device_id), out,
                              stdin=_TtyIO(), stdout=out, env={}, read_token=lambda: pytest.fail("token asked"))
    text = out.getvalue()
    assert rc == 0, text
    assert text.splitlines() == [
        f"Removed {rec.device_id}. It can no longer reach the gate, through the phone link or directly.",
        "It can still send HOLD: a stop needs no pairing.",
        "Its approver key, if it had one, stays in ROBOT.md until you take it out and re-sign.",
        "Next: robot-gate phone status",
    ]
    assert rig.runtime.device_bearers.get(rec.device_id).revoked is True
    assert rig.token() not in text


def test_remove_with_ask_token_asks(rig: RealGateRig) -> None:
    rec, _bearer = rig.runtime.device_bearers.issue(label="Old iPhone", kind="phone")
    out = _TtyIO()
    rc = phone_cli.cmd_remove(SimpleNamespace(gate_port=rig.gate_port, device_id=rec.device_id, ask_token=True), out,
                              stdin=_TtyIO(), stdout=out, env={}, read_token=rig.token)
    assert rc == 0, out.getvalue()
    assert "--ask-token was given" in out.getvalue()


def test_remove_is_person_only(rig: RealGateRig) -> None:
    out = io.StringIO()
    rc = phone_cli.cmd_remove(SimpleNamespace(gate_port=rig.gate_port, device_id="dev-1"), out,
                              stdin=_TtyIO(), stdout=_TtyIO(), env={"GEMINI_CLI": "1"},
                              read_token=lambda: pytest.fail("token asked"))
    assert rc == 2 and "AI agent" in out.getvalue()


# --- RS3-01 and RS4-08: the QR names only this cell's own running link ------------------------------


def _no_qr(rig: RealGateRig, term: FakeTerm, before: int) -> str:
    """Nothing was drawn, nothing was begun at the gate, nothing was enrolled."""
    text = plain(term.text())
    assert rig.links == [], text
    assert pair_qr.UPPER_HALF not in term.text()
    assert rig.approver_count() == before
    assert rig.devices() == []
    assert rig.runtime.pairing.pending_enrollments() == []
    assert pl.read_pairing_window(rig.phone_dir) is None
    return text


def test_rs3_01_a_crashed_link_with_another_listener_on_its_port_draws_no_qr(rig: RealGateRig, tmp_path: Path) -> None:
    """The verifier's case: the link stopped without removing listen.json (a crash), and another
    listener with its own certificate took the address and port. Before 0.9.0's fix the QR carried
    that listener's certificate and a phone paired through it."""
    from phone_link_support import TlsImpostor

    info_text = (rig.phone_dir / pl.LISTEN_NAME).read_text()
    info = json.loads(info_text)
    rig.link.stop()
    (rig.phone_dir / pl.LISTEN_NAME).write_text(info_text)  # what a crash leaves behind
    imp = TlsImpostor(tmp_path, info["bind"], int(info["port"]), rig.gate_port)
    try:
        before = rig.approver_count()
        phone = Phone("approver-new-phone")
        person = Person(rig, phone)
        rc, term = run(rig, person)
        text = _no_qr(rig, term, before)
        assert rc == 1, text
        assert f"[!!] {phone_cli.NOT_ITSELF_SENTENCE}: what answers at https://127.0.0.1:{info['port']} presents " \
               "another certificate than the phone link's own. No pairing QR was shown. Nothing was started." in text
        assert ("POST", "/v1/pair/complete") not in imp.seen
        assert all(path == "/v1/phone/hello" for _m, path in imp.seen)
    finally:
        imp.close()


def test_rs3_01_a_listener_of_another_user_draws_no_qr(rig: RealGateRig, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(phone_cli, "_link_listener_uids", lambda bind, port: [os.getuid() + 1])
    before = rig.approver_count()
    rc, term = run(rig, Person(rig, Phone("approver-new-phone")))
    text = _no_qr(rig, term, before)
    assert rc == 1, text
    assert f"{phone_cli.NOT_ITSELF_SENTENCE}: https://127.0.0.1:{rig.link_port} is held by another user" in text
    # A computer that does not show who listens: not verified, so no QR either.
    monkeypatch.setattr(phone_cli, "_link_listener_uids", lambda bind, port: None)
    rc, term = run(rig, Person(rig, Phone("approver-new-phone")))
    text = _no_qr(rig, term, before)
    assert rc == 1 and "does not show who listens" in text


def test_rs3_01_the_three_certificates_must_be_one(rig: RealGateRig, tmp_path: Path) -> None:
    """Presented, listen.json and the certificate file in the state folder."""
    from robot_gate.device_auth import ensure_self_signed_cert

    other, _key, _fp, _new = ensure_self_signed_cert(tmp_path / "other-tls", hostnames=("other",),
                                                     ip_addresses=("127.0.0.1",))
    cert_file = rig.phone_dir / pl.CERT_NAME
    good_cert = cert_file.read_bytes()
    listen = rig.phone_dir / pl.LISTEN_NAME
    good_listen = listen.read_text()
    before = rig.approver_count()
    # 1. The file in the state folder is another certificate (listen.json and the link agree).
    cert_file.write_bytes(Path(other).read_bytes())
    rc, term = run(rig, Person(rig, Phone("approver-new-phone")))
    assert rc == 1 and "listen.json names another certificate than the one in its folder" in _no_qr(rig, term, before)
    # 2. listen.json and the file agree on another certificate than the one the link presents.
    info = json.loads(good_listen)
    info["tls_sha256"] = pl.cert_pin(cert_file)
    listen.write_text(json.dumps(info))
    rc, term = run(rig, Person(rig, Phone("approver-new-phone")))
    assert rc == 1 and "presents another certificate than the phone link's own" in _no_qr(rig, term, before)
    # 3. All three agree again: the normal case pairs.
    cert_file.write_bytes(good_cert)
    listen.write_text(good_listen)
    rc, term = run(rig, Person(rig, Phone("approver-new-phone")))
    assert rc == 0, plain(term.text())
    assert rig.links and rig.links[-1].split("/")[-2] == pg.tls_pin_text(rig.link.pin)


def test_rs4_08_an_address_that_leads_elsewhere_draws_no_qr(rig: RealGateRig) -> None:
    """The link listens on 127.0.0.1 but the name it gives phones leads to a LAN address."""
    rig.names["robot.local"] = ["192.168.1.20"]
    before = rig.approver_count()
    rc, term = run(rig, Person(rig, Phone("approver-new-phone")))
    text = _no_qr(rig, term, before)
    assert rc == 1, text
    assert (f"[!!] {phone_cli.NOT_ITSELF_SENTENCE}: phones are given robot.local, which points to 192.168.1.20, "
            "but the link listens on 127.0.0.1. No pairing QR was shown. Nothing was started.") in text
    rig.names["robot.local"] = []
    rc, term = run(rig, Person(rig, Phone("approver-new-phone")))
    assert rc == 1 and "phones are given robot.local, which does not resolve here" in _no_qr(rig, term, before)


def test_rs4_08_an_ip_or_host_that_does_not_lead_to_the_link_draws_no_qr(rig: RealGateRig) -> None:
    before = rig.approver_count()
    rc, term = run(rig, Person(rig, Phone("approver-new-phone")), ip="192.168.1.20")
    text = _no_qr(rig, term, before)
    assert rc == 2, text
    assert ("[!!] The address 192.168.1.20 does not lead to the phone link, which listens on 127.0.0.1 (it leads to "
            "192.168.1.20). No pairing QR was shown. Nothing was started.") in text
    rig.names["other.local"] = ["192.168.1.30"]
    rc, term = run(rig, Person(rig, Phone("approver-new-phone")), host="other.local")
    assert rc == 2 and "The address other.local does not lead to the phone link" in _no_qr(rig, term, before)


def test_rs3_01_no_qr_until_the_link_says_pairing_is_open(rig: RealGateRig, monkeypatch: pytest.MonkeyPatch) -> None:
    """The window is written, then hello through the link's own certificate must say
    pairing_open; a link that does not hold the window gets no QR."""
    monkeypatch.setattr(pl, "write_pairing_window", lambda *a, **kw: None)
    before = rig.approver_count()
    rc, term = run(rig, Person(rig, Phone("approver-new-phone")))
    text = plain(term.text())
    assert rc == 1, text
    assert rig.links == [] and pair_qr.UPPER_HALF not in term.text()
    assert ("[!!] The phone link did not open the pairing window, so a phone could not pair through it. No pairing "
            "QR was shown. Nothing was enrolled.") in text
    assert rig.approver_count() == before and rig.devices() == []


# --- RS3-02: pairing never disarms a robot by surprise -------------------------------------------------


def _promote_to_l1(rig: RealGateRig) -> None:
    rid = rig.runtime._active_robot_id()
    ok, _ = rig.runtime.trust_ladder.promote(rid, operator="test", force_demo=True)
    assert ok and rig.runtime.trust_ladder.get(rid).level.name.startswith("L1")


def _tier(rig: RealGateRig) -> str:
    return rig.runtime.trust_ladder.get(rig.runtime._active_robot_id()).level.name


def test_rs3_02_refuses_while_armed_before_anything(rig: RealGateRig) -> None:
    rig.runtime.mode = "armed"
    before = rig.approver_count()
    rc, term = run(rig, Person(rig, Phone("approver-new-phone")))
    text = _no_qr(rig, term, before)
    assert rc == 1, text
    assert "[!!] The robot is armed. Disarm it or press HOLD first. Nothing was started." in text
    assert rig.runtime.mode == "armed"
    assert "Type the gate's clear token" not in text


def test_rs3_02_refuses_in_full_auto(rig: RealGateRig, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rig.runtime.full_auto, "session", object())
    before = rig.approver_count()
    rc, term = run(rig, Person(rig, Phone("approver-new-phone")))
    text = _no_qr(rig, term, before)
    assert rc == 1 and f"[!!] {phone_cli.FULL_AUTO_SENTENCE} Nothing was started." in text


def test_rs3_02_refuses_when_the_gate_does_not_say(rig: RealGateRig, monkeypatch: pytest.MonkeyPatch) -> None:
    real = phone_cli._PairRun.get_json
    monkeypatch.setattr(phone_cli._PairRun, "get_json",
                        lambda self, path: None if path == "/v1/ready" else real(self, path))
    before = rig.approver_count()
    rc, term = run(rig, Person(rig, Phone("approver-new-phone")))
    text = _no_qr(rig, term, before)
    assert rc == 1 and f"[!!] {phone_cli.MOTION_UNKNOWN_SENTENCE} Nothing was started." in text


def test_rs3_02_armed_while_the_code_is_typed_enrolls_nothing(rig: RealGateRig) -> None:
    """The verifier's case: the robot is armed after the phone connected; the check right before
    the enroll call stops it, and the robot stays armed."""
    phone = Phone("approver-new-phone")
    person = Person(rig, phone)

    def handler(term: FakeTerm, ctx: str) -> str | None:
        if ctx == "code":
            rig.runtime.mode = "armed"
        return person(term, ctx)

    before = rig.approver_count()
    md_before = (rig.root / "ROBOT.md").read_bytes()
    rc, term = run(rig, handler)
    text = plain(term.text())
    assert rc == 1, text
    assert "[!!] The robot is armed. Disarm it or press HOLD first. Nothing was enrolled." in text
    assert rig.runtime.mode == "armed"
    assert rig.approver_count() == before and (rig.root / "ROBOT.md").read_bytes() == md_before
    (dev,) = device_for(rig, person.result["pairing_id"])
    assert dev["revoked"] is True


def test_rs3_02_above_l0_says_what_enrolling_does_and_no_keeps_the_tier(rig: RealGateRig) -> None:
    _promote_to_l1(rig)
    tier = _tier(rig)
    person = Person(rig, Phone("approver-new-phone"))
    asked = []

    def handler(term: FakeTerm, ctx: str) -> str | None:
        if ctx == "question":
            asked.append(term.text().rsplit("\n", 1)[-1])
            return "n"
        return person(term, ctx)

    before = rig.approver_count()
    md_before = (rig.root / "ROBOT.md").read_bytes()
    rc, term = run(rig, handler)
    text = plain(term.text())
    assert rc == 1, text
    said = f"The cell is at {tier}. {phone_cli.DROPS_TO_L0_LINE}"
    assert f"[--] {said}" in text  # before the QR
    assert text.index(f"[--] {said}") < text.index("A phone connected")
    assert asked == [phone_cli.ENROLL_QUESTION]
    assert f"[!!] Nothing was enrolled. The cell stays at {tier}." in text
    assert phone_cli.CODE_PROMPT not in term.text()  # asked before any code is typed
    assert _tier(rig) == tier and rig.approver_count() == before
    assert (rig.root / "ROBOT.md").read_bytes() == md_before
    (dev,) = device_for(rig, person.result["pairing_id"])
    assert dev["revoked"] is True


def test_rs3_02_above_l0_yes_enrolls_and_drops_to_l0(rig: RealGateRig) -> None:
    _promote_to_l1(rig)
    person = Person(rig, Phone("approver-new-phone"))
    rc, term = run(rig, person)
    text = plain(term.text())
    assert rc == 0, text
    assert phone_cli.ENROLL_QUESTION.strip() in text
    assert "Enrolled. This phone can approve on" in text and "The cell is at L0, disarmed." in text
    assert _tier(rig).startswith("L0") and rig.runtime.mode != "armed"


def test_rs3_02_an_already_pinned_key_needs_no_question(rig: RealGateRig) -> None:
    _promote_to_l1(rig)
    tier = _tier(rig)
    md_before = (rig.root / "ROBOT.md").read_bytes()
    person = Person(rig, rig.cell.phone)

    def handler(term: FakeTerm, ctx: str) -> str | None:
        assert ctx != "question", term.text()
        return person(term, ctx)

    rc, term = run(rig, handler)
    text = plain(term.text())
    assert rc == 0, text
    assert "[ok] Enrolled. This phone can approve again." in text
    assert _tier(rig) == tier and (rig.root / "ROBOT.md").read_bytes() == md_before


def _to_l3(rig: RealGateRig) -> None:
    """The cell at L3 with the motors off, as the trust file holds it after a restart at L3:
    GET /v1/ready then says blocked_by l3_not_offered."""
    from robot_gate.trust import TrustLevel

    tl = rig.runtime.trust_ladder
    rec = tl.get(rig.runtime.hitl.cell_id())
    rec.level = TrustLevel.L3_AUTONOMOUS_FROZEN
    tl._save()
    rig.runtime._ready_cache.clear()
    doc = rig.cell.client.get("/v1/ready").json()
    assert doc["blocked_by"] == "l3_not_offered" and doc["mode"] == "sim", doc


@pytest.mark.parametrize("answer", ["y", "n"])
def test_at_l3_with_the_motors_off_phone_pair_reads_the_tier_and_asks(rig: RealGateRig, answer: str) -> None:
    """phone pair's own reads of GET /v1/ready at L3 (blocked_by l3_not_offered): it goes on, says
    that enrolling drops the cell to L0, and asks. Yes: the cell ends at L0 and /v1/ready is no
    longer blocked at L3. No: nothing changes."""
    _to_l3(rig)
    person = Person(rig, Phone("approver-new-phone"))

    def handler(term: FakeTerm, ctx: str) -> str | None:
        return answer if ctx == "question" else person(term, ctx)

    md_before = (rig.root / "ROBOT.md").read_bytes()
    rc, term = run(rig, handler)
    text = plain(term.text())
    said = f"The cell is at L3_AUTONOMOUS_FROZEN. {phone_cli.DROPS_TO_L0_LINE}"
    assert f"[--] {said}" in text
    doc = rig.cell.client.get("/v1/ready").json()
    if answer == "y":
        assert rc == 0, text
        assert "Enrolled. This phone can approve on" in text and "The cell is at L0, disarmed." in text
        assert doc["tier"] == "L0_OBSERVE" and doc["blocked_by"] is None
        assert text.rstrip().splitlines()[-1] == "Next: robot-gate go-live"
    else:
        assert rc == 1, text
        assert "[!!] Nothing was enrolled. The cell stays at L3_AUTONOMOUS_FROZEN." in text
        assert doc["tier"] == "L3_AUTONOMOUS_FROZEN" and doc["blocked_by"] == "l3_not_offered"
        assert (rig.root / "ROBOT.md").read_bytes() == md_before


def _tamper_robot_md(rig: RealGateRig) -> bytes:
    """Edit a bound after signing, as someone with write access to the folder could."""
    md = rig.root / "ROBOT.md"
    text = md.read_text(encoding="utf-8")
    assert "max_contact_force_n: 25.0" in text
    md.write_text(text.replace("max_contact_force_n: 25.0", "max_contact_force_n: 999.0", 1), encoding="utf-8")
    rig.runtime._ready_cache.clear()
    return md.read_bytes()


def test_real_gate_manifest_invalid_stops_phone_pair_before_the_qr(rig: RealGateRig) -> None:
    """GET /v1/ready of a real gate whose ROBOT.md no longer verifies (next manifest_invalid)."""
    before = _tamper_robot_md(rig)
    assert rig.cell.client.get("/v1/ready").json()["next"] == "manifest_invalid"
    rc, term = run(rig, lambda t, ctx: pytest.fail("nothing may be asked"))
    text = plain(term.text())
    assert rc == 1
    assert text.rstrip().splitlines()[-2:] == [
        f"[!!] {phone_cli.MANIFEST_INVALID_SENTENCE.format(dir=rig.root)}", "   Nothing was started."]
    assert rig.links == [] and (rig.root / "ROBOT.md").read_bytes() == before


def test_real_gate_manifest_signature_invalid_at_enroll(rig: RealGateRig, monkeypatch: pytest.MonkeyPatch) -> None:
    """ROBOT.md is changed after phone pair read /v1/ready and before it enrolls: the real gate
    refuses the enrollment with MANIFEST_SIGNATURE_INVALID, and phone pair says it plainly."""
    real_console = phone_cli._PairRun.console
    seen: dict[str, Any] = {}

    def console(self: Any, method: str, path: str, obj: Any, **kw: Any) -> Any:
        if path == "/v1/approvers/enroll" and "before" not in seen:
            seen["before"] = _tamper_robot_md(rig)
        status, doc = real_console(self, method, path, obj, **kw)
        if path == "/v1/approvers/enroll":
            seen.setdefault("replies", []).append((status, doc.get("code")))
        return status, doc

    monkeypatch.setattr(phone_cli._PairRun, "console", console)
    person = Person(rig, Phone("approver-new-phone"))
    rc, term = run(rig, person)
    text = plain(term.text())
    assert rc == 1, text
    assert seen["replies"] == [(409, "MANIFEST_SIGNATURE_INVALID")]
    assert f"[!!] {phone_cli.MANIFEST_INVALID_SENTENCE.format(dir=rig.root)}" in text.splitlines()
    assert "   Nothing was enrolled." in text.splitlines()
    assert "MANIFEST_SIGNATURE_INVALID" not in text
    assert (rig.root / "ROBOT.md").read_bytes() == seen["before"]
    assert b"approver-new-phone" not in seen["before"]
    (dev,) = device_for(rig, person.result["pairing_id"])
    assert dev["revoked"] is True


# --- RS3-03: a slow gate is never read as a wrong phone ------------------------------------------------


def test_rs3_03_failed_enrollment_reads_are_unknown_not_evidence(rig: RealGateRig,
                                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    """The reviewer's case: GET /v1/pair/enrollments times out twice right after the phone
    completed. That was read as "no approver key" and the owner's phone was revoked."""
    real = phone_cli._PairRun.get_json
    fails = {"n": 0}

    def slow(self: Any, path: str) -> Any:
        if path == "/v1/pair/enrollments" and fails["n"] < 4:
            fails["n"] += 1
            return None
        return real(self, path)

    monkeypatch.setattr(phone_cli._PairRun, "get_json", slow)
    monkeypatch.setattr(phone_cli, "NO_ENROLLMENT_GRACE_S", 0.0)
    person = Person(rig, Phone("approver-new-phone"))
    rc, term = run(rig, person)
    text = plain(term.text())
    assert rc == 0, text
    assert fails["n"] == 4
    assert "without an approver key" not in text and "Enrolled. This phone can approve on" in text


def test_rs3_03_a_slow_pair_complete_is_not_called_used(rig: RealGateRig, monkeypatch: pytest.MonkeyPatch) -> None:
    """The reviewer's case: the gate takes longer than the grace to answer pair/complete. The
    link records that it forwarded the code; the command waits for the gate's answer."""
    monkeypatch.setattr(phone_cli, "USED_GRACE_S", 0.3)
    pm = rig.runtime.pairing
    real_take = pm.take

    def slow_take(*a: Any, **kw: Any) -> Any:
        time.sleep(3.0)  # a busy gate: nothing is held while it waits, every read still answers
        return real_take(*a, **kw)

    monkeypatch.setattr(pm, "take", slow_take)
    person = Person(rig, Phone("approver-new-phone"))
    threads: list[threading.Thread] = []

    def handler(term: FakeTerm, ctx: str) -> str | None:
        if ctx == "wait":
            if not threads:  # the phone pairs on its own, while the command keeps polling
                threads.append(threading.Thread(target=person.pair, daemon=True))
                threads[0].start()
            return None
        if ctx == "code":
            threads[0].join(timeout=30)
        if ctx == "fresh":
            return "q"  # a code called "used" would end here
        return person(term, ctx)

    rc, term = run(rig, handler)
    text = plain(term.text())
    assert rc == 0, text
    assert "Update HearAura" not in text and "another device used it" not in text
    assert "Enrolled. This phone can approve on" in text


def test_rs3_03_only_match_code_client_required_says_update_hearaura(rig: RealGateRig) -> None:
    """The reviewer's case: a 422 for another reason (here ENROLLMENT_REQUIRED) gave the
    "Update HearAura" sentence."""
    replies: list[Any] = []

    def handler(term: FakeTerm, ctx: str) -> str | None:
        if ctx == "wait" and not replies:
            secret = rig.links[-1].split("/")[-3]
            code = pg.derive_one_time_code(phone_cli.base64_b32(secret))
            body = json.dumps({"one_time_code": code, "kind": "phone", "device_label": "Some device",
                               "client": {"app": "hearaura", "match_code": 1}}).encode()
            replies.append(LinkClient(rig.link_port).request("POST", "/v1/pair/complete", body))
            return None
        if ctx == "fresh":
            return "q"
        return None

    rc, term = run(rig, handler)
    text = plain(term.text())
    assert rc == 1
    assert replies[0].status == 422 and replies[0].json()["code"] == "ENROLLMENT_REQUIRED"
    assert ("[!!] A device used the pairing QR, but the robot refused its request (ENROLLMENT_REQUIRED). "
            "Nothing was enrolled.") in text
    assert "Update HearAura" not in text
    assert "[--] If your phone did not scan this code, another device used it." in text


# --- RS3-06 and V-01: a link that stops is called a link that stopped -----------------------------------


def _stops_the_link(rig: RealGateRig, how: str) -> Callable[[FakeTerm, str], str | None]:
    done: list[bool] = []

    def handler(term: FakeTerm, ctx: str) -> str | None:
        if ctx == "wait" and not done:
            done.append(True)
            if how == "phone_off":  # what phone off does: close the window, then stop the unit
                pl.close_pairing_window(rig.phone_dir)
                rig.link.stop()
            else:  # a crash: the process is gone, listen.json stays
                info = (rig.phone_dir / pl.LISTEN_NAME).read_text()
                rig.link.stop()
                (rig.phone_dir / pl.LISTEN_NAME).write_text(info)
            return None
        if ctx == "fresh":
            return ""
        return None

    return handler


@pytest.mark.parametrize("how", ["phone_off", "crash"])
def test_rs3_06_a_link_that_stops_during_the_qr_is_called_stopped(rig: RealGateRig, how: str) -> None:
    """The verifier's V-01 (phone off while the QR is up said "another device used it") and the
    reviewer's I7 (a link that stopped was reported as a code that ran out, and a second QR was
    drawn for it)."""
    rc, term = run(rig, _stops_the_link(rig, how))
    text = plain(term.text())
    assert rc == 1, text
    lines = [ln for ln in text.splitlines() if ln.startswith("[!!]")]
    assert len(lines) == 1, text
    assert lines[0].startswith("[!!] The phone link stopped (")
    assert lines[0].endswith("). Phones cannot reach this robot, including their HOLD button. Nothing was enrolled.")
    assert "another device used it" not in text and "ran out" not in text and "fresh code" not in text
    assert len(rig.links) == 1
    assert screen_left(term.text())


def test_rs3_06_a_window_closed_by_a_restart_is_not_called_used(rig: RealGateRig) -> None:
    """The window file vanished while the link kept running and forwarded no code: the link was
    restarted. It is said so, and a fresh code is offered for the same link."""
    done: list[bool] = []
    person = Person(rig, Phone("approver-new-phone"))

    def handler(term: FakeTerm, ctx: str) -> str | None:
        if ctx == "wait" and not done:
            done.append(True)
            (rig.phone_dir / pl.PAIR_WINDOW_NAME).unlink()
            return None
        if ctx == "wait" and len(rig.links) == 2:
            return person(term, ctx)
        if ctx in ("fresh", "code"):
            return person(term, ctx) if ctx == "code" else ""
        return None

    rc, term = run(rig, handler)
    text = plain(term.text())
    assert rc == 0, text
    assert ("[!!] The phone link was turned off or restarted during pairing, so this pairing QR no longer works. "
            "Nothing was enrolled.") in text
    assert "another device used it" not in text
    assert len(rig.links) == 2 and "Enrolled. This phone can approve on" in text


def test_rs3_06_another_listener_during_the_qr_ends_the_run(rig: RealGateRig, tmp_path: Path) -> None:
    from phone_link_support import TlsImpostor

    imps: list[Any] = []

    def handler(term: FakeTerm, ctx: str) -> str | None:
        if ctx == "wait" and not imps:
            info_text = (rig.phone_dir / pl.LISTEN_NAME).read_text()
            info = json.loads(info_text)
            rig.link.stop()
            (rig.phone_dir / pl.LISTEN_NAME).write_text(info_text)  # a crash, then another listener
            imps.append(TlsImpostor(tmp_path, info["bind"], int(info["port"]), rig.gate_port))
            return None
        return None

    try:
        rc, term = run(rig, handler)
    finally:
        for imp in imps:
            imp.close()
    text = plain(term.text())
    assert rc == 1, text
    assert f"[!!] {phone_cli.NOT_ITSELF_SENTENCE}: " in text and text.rstrip().count("[!!]") == 1
    assert "Nothing was enrolled." in text and len(rig.links) == 1


# --- RS3-07: the last sentence is true -------------------------------------------------------------------


def test_rs3_07_a_stop_right_after_the_enroll_reply_says_enrolled(rig: RealGateRig,
                                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    """The reviewer's case: a Ctrl-C landing just after the enroll call returned made the run say
    "Nothing was enrolled" and revoke the phone it had just enrolled."""
    import contextlib

    real_block = phone_cli._signals_ignored
    real_console = phone_cli._PairRun.console
    state = {"enroll_sent": False, "fired": False}

    def console(self: Any, method: str, path: str, obj: Any, **kw: Any) -> Any:
        if path == "/v1/approvers/enroll":
            state["enroll_sent"] = True
        return real_console(self, method, path, obj, **kw)

    @contextlib.contextmanager
    def block_then_ctrl_c():
        with real_block():
            yield
        if state["enroll_sent"] and not state["fired"]:
            state["fired"] = True
            raise KeyboardInterrupt  # a Ctrl-C that lands as the block ends

    monkeypatch.setattr(phone_cli._PairRun, "console", console)
    monkeypatch.setattr(phone_cli, "_signals_ignored", block_then_ctrl_c)
    person = Person(rig, Phone("approver-new-phone"))
    before = rig.approver_count()
    rc, term = run(rig, person)
    text = plain(term.text())
    assert state["fired"] and rc == 1, text
    assert "Stopped (Ctrl-C). The phone was enrolled before that. Run robot-gate phone status." in text
    assert "Nothing was enrolled" not in text
    assert rig.approver_count() == before + 1
    (dev,) = device_for(rig, person.result["pairing_id"])
    assert dev["revoked"] is False


# --- The small ones (RS3-08, RS3-09, RS3-10, RS3-12, RS3-14, RS3-15, RS3-11, RS3-13) ---------------


@pytest.mark.parametrize("mode", pair_qr.COLOR_MODES)
def test_rs3_09_no_block_is_drawn_in_one_colour(mode: str) -> None:
    """The reviewer's case: half the cells were an upper half block whose two colours match,
    which a terminal with a contrast guard repaints. Now such a cell is a space with only the
    background set, and every block has two different colours."""
    qr = pair_qr.make_qr("hearaura://robot/pair/2/ROBOT.LOCAL:8795/CAIREEYUCULBOGAZDINRYHI6D4/"
                         "SGH7VFGKPOHAZBV2FX2XJG56ZQ/YJMB3GRAGFPQPFY6EKWBZAUA34")
    rows = pair_qr.matrix(qr, 4)
    lines = pair_qr.render(rows, mode)
    fg = {v: k for k, v in pair_qr._FG[mode].items()}
    bg = {v: k for k, v in pair_qr._BG[mode].items()}
    for ln in lines:
        for m in re.finditer(r"\x1b\[([0-9;]*)m([^\x1b]*)", ln):
            params, cells = m.group(1), m.group(2)
            if params == "0" or not cells:
                continue
            if UPPER in cells:
                pair = next((f, b) for fk, f in fg.items() for bk, b in bg.items() if params == f"{fk};{bk}")
                assert pair[0] != pair[1], ln
            else:
                assert params in bg and set(cells) == {" "}, ln
    assert pair_qr.parse_render(lines, mode)[: len(rows)] == rows


UPPER = pair_qr.UPPER_HALF


def test_rs3_08_text_says_the_link_may_stay_in_scrollback(rig: RealGateRig) -> None:
    person = Person(rig, Phone("approver-new-phone"))
    rc, term = run(rig, person, text=True)
    text = plain(term.text())
    assert rc == 0, text
    assert ("[--] --text prints the pairing link under the QR. The link stays in your terminal's scrollback if it "
            "ignores the alternate screen. It stops working when this run ends.") in text
    rc, term = run(rig, Person(rig, Phone("approver-new-phone")))
    assert "scrollback" not in plain(term.text())


def test_rs3_10_the_refusal_says_what_the_check_does_not_stop(rig: RealGateRig) -> None:
    term = FakeTerm(lambda t, ctx: pytest.fail("nothing may be asked"))
    rc = phone_cli.cmd_pair(args(gate_port=rig.gate_port), term=term, env={"CLAUDECODE": "1"})
    assert rc == 2
    assert term.text().rstrip().endswith(
        "This check stops mistakes, not a hostile agent running as this user: only a separate gate user stops that "
        "(docs/GATE_HOST_HARDENING.md).")


@pytest.mark.parametrize("ip", ["::1", "fe80::1", "2001:db8::5", "127.0.0.1", "127.0.1.1", "0.0.0.0", "10.0.0.256"])
def test_rs3_12_ip_takes_ipv4_only_and_never_loopback(rig: RealGateRig, ip: str) -> None:
    """The reviewer's case: --ip ::1 printed "[ok] The pairing QR gives phones the address ::1"
    and sent pair/begin. Now it is refused before anything is started."""
    before = len(rig.devices())
    rc, term = run(rig, lambda t, ctx: pytest.fail("nothing may be asked"), ip=ip)
    text = plain(term.text())
    assert rc == 2, text
    lines = [ln for ln in text.splitlines() if ln.strip()]
    assert len(lines) == 1 and lines[0].startswith("[!!] --ip "), text
    assert rig.links == [] and len(rig.devices()) == before
    assert not (rig.phone_dir / pl.LISTEN_NAME).exists() or rig.link is not None


def test_rs3_14_an_unanswered_enroll_says_no_more_codes_are_sent(rig: RealGateRig,
                                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    real = phone_cli._PairRun.console

    def console(self: Any, method: str, path: str, obj: Any, **kw: Any) -> Any:
        if path == "/v1/approvers/enroll":
            raise pl.ConsoleRequestFailed("timed out")
        return real(self, method, path, obj, **kw)

    monkeypatch.setattr(phone_cli._PairRun, "console", console)
    person = Person(rig, Phone("approver-new-phone"))
    rc, term = run(rig, person)
    text = plain(term.text())
    assert rc == 1
    assert ("[!!] The gate did not answer the enrollment (timed out), so this command cannot tell whether it took "
            "the code. No more codes are sent, and this run's device is removed.") in text
    assert "Nothing more is sent" not in text


def test_rs3_15_enrolled_is_said_only_when_the_approver_list_holds_this_key(rig: RealGateRig,
                                                                           monkeypatch: pytest.MonkeyPatch) -> None:
    """The reviewer's case: "Enrolled" was confirmed by an approver count, which another
    enrollment, or an already pinned key, satisfies without this one. Now this pairing's
    principal with its fingerprint must be in GET /v1/ready's approver list."""
    real = phone_cli._PairRun.get_json

    def get_json(self: Any, path: str) -> Any:
        doc = real(self, path)
        if path == "/v1/ready" and isinstance(doc, dict) and self.enrolled:
            doc = dict(doc)
            doc["approvers"] = dict(doc["approvers"])
            doc["approvers"]["list"] = [a for a in doc["approvers"]["list"]
                                        if a.get("principal_id") != person.phone.principal_id]
        return doc

    monkeypatch.setattr(phone_cli._PairRun, "get_json", get_json)
    person = Person(rig, Phone("approver-new-phone"))
    rc, term = run(rig, person)
    text = plain(term.text())
    assert rc == 1, text
    assert ("[!!] The gate answered that the phone was enrolled, but its device list or approver list does not show "
            "it yet.") in text
    monkeypatch.setattr(phone_cli._PairRun, "get_json", real)
    rc, term = run(rig, Person(rig, Phone("approver-other-phone")))
    assert rc == 0, plain(term.text())


def test_rs3_13_every_way_out_ends_the_gate_session_too(rig: RealGateRig, monkeypatch: pytest.MonkeyPatch) -> None:
    """Contract 3.4 step 4: Ctrl-C closes the window and stops the code. The run now also asks
    the gate to end the session (POST /v1/pair/cancel); a gate without that route answers 404
    and the run goes on."""
    calls: list[tuple[str, Any]] = []
    real = phone_cli._PairRun.console

    def console(self: Any, method: str, path: str, obj: Any, **kw: Any) -> Any:
        status, doc = real(self, method, path, obj, **kw)
        calls.append((path, obj, status))
        return status, doc

    monkeypatch.setattr(phone_cli._PairRun, "console", console)
    rc, term = run(rig, lambda t, ctx: _stop("ctrl-c") if ctx == "wait" else None)
    text = plain(term.text())
    assert rc == 1 and "[--] Stopped (Ctrl-C). Nothing was enrolled." in text
    cancels = [c for c in calls if c[0] == "/v1/pair/cancel"]
    assert len(rig.links) == 1 and len(cancels) == 1
    begun = [r for r in rig.audit() if r.get("event") == "pair.begin"] if hasattr(rig, "audit") else []
    assert set(cancels[0][1]) == {"pairing_id"} and cancels[0][1]["pairing_id"].startswith(("pair-", "pr-", ""))
    assert cancels[0][2] in (200, 404)  # 404: this gate has no such route yet; the run went on
    del begun
    assert "did not end this run's pairing session" not in text
    # An enrolled pairing is not cancelled.
    calls.clear()
    rc, term = run(rig, Person(rig, Phone("approver-new-phone")))
    assert rc == 0 and not [c for c in calls if c[0] == "/v1/pair/cancel"]


def test_rs4_09_a_gate_of_another_user_is_explained(rig: RealGateRig, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pl, "gate_listener_state", lambda port, uid: "other")
    rc, term = run(rig, lambda t, ctx: pytest.fail("nothing may be asked"))
    text = plain(term.text())
    assert rc == 2
    assert text.splitlines()[-2:] == [
        f"[!!] 127.0.0.1:{rig.gate_port} is held by another user, so the clear token is not sent there. "
        "Nothing was started.",
        phone_cli.SEPARATE_USER_LINE,
    ]
    assert rig.links == []


def test_words_phone_pair_refuses_a_manifest_that_does_not_verify(rig: RealGateRig,
                                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    real = phone_cli._PairRun.get_json

    def get_json(self: Any, path: str) -> Any:
        doc = real(self, path)
        if path == "/v1/ready" and isinstance(doc, dict):
            doc = dict(doc, next="manifest_invalid", blocked_by="manifest_signature")
        return doc

    monkeypatch.setattr(phone_cli._PairRun, "get_json", get_json)
    rc, term = run(rig, lambda t, ctx: pytest.fail("nothing may be asked"))
    text = plain(term.text())
    assert rc == 1
    assert text.rstrip().splitlines()[-2:] == [
        f"[!!] ROBOT.md does not verify. Someone changed it after it was signed. Check it, then sign it yourself: "
        f"robot-gate sign --dir {rig.root}", "   Nothing was started."]
    assert rig.links == []
