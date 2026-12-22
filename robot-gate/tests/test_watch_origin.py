"""``serve --watch-origin``: one named web page may read the status and stop the robot, nothing else."""

from __future__ import annotations

import asyncio
import socket
import threading
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from test_hearaura_cors_pna import _make_client

from robot_gate.gate import GateConfig
from robot_gate.device_auth import STOP_ROUTES
from robot_gate.serial_port import ServoPortChoice
from robot_gate.server import create_app
from robot_gate.watch_origin import WATCH_ROUTES, parse_watch_origin, parse_watch_origins

PAGE = "https://glasses.example"
TOKEN = "t" * 48


def _gate(tmp_path: Path, *origins: str, peer: str = "192.168.1.77") -> TestClient:
    """A gate on a network address, with a token, called from another machine."""
    _make_client(tmp_path)
    app = create_app(
        tmp_path, GateConfig.load(tmp_path / "gate.yaml"), api_token=TOKEN, bind_host="192.168.1.50",
        watch_origins=origins,
    )
    return TestClient(app, client=(peer, 50000))


def _h(origin: str | None = PAGE, token: str | None = TOKEN, **more: str) -> dict[str, str]:
    h = {"Origin": origin} if origin else {}
    if token:
        h["Authorization"] = f"Bearer {token}"
    return {**h, **more}


def test_off_by_default(tmp_path: Path) -> None:
    r = _gate(tmp_path).get("/v1/ready", headers=_h())
    assert "access-control-allow-origin" not in r.headers


def test_the_named_page_reads_the_status_and_sends_hold(tmp_path: Path) -> None:
    gate = _gate(tmp_path, PAGE)
    r = gate.get("/v1/ready", headers=_h())
    assert r.status_code == 200 and r.json()["hold_latched"] is False
    assert r.headers["access-control-allow-origin"] == PAGE
    assert "access-control-allow-credentials" not in r.headers
    h = gate.post("/v1/hold", content='{"reason":"glasses"}', headers=_h(token=None, **{"Content-Type": "text/plain"}))
    assert h.status_code == 200 and h.headers["access-control-allow-origin"] == PAGE
    assert gate.get("/v1/ready", headers=_h()).json()["hold_latched"] is True


def test_it_still_needs_the_token_and_can_read_that_it_does(tmp_path: Path) -> None:
    r = _gate(tmp_path, PAGE).get("/v1/ready", headers=_h(token=None))
    assert r.status_code == 401 and r.headers["access-control-allow-origin"] == PAGE


@pytest.mark.parametrize("peer", ["192.168.1.77", "127.0.0.1"])
def test_every_other_route_refuses_it_even_with_the_token(tmp_path: Path, peer: str) -> None:
    gate = _gate(tmp_path, PAGE, peer=peer)
    tried = 0
    for route in gate.app.routes:
        path = getattr(route, "path", "")
        for method in getattr(route, "methods", None) or ():
            if (method, path) in WATCH_ROUTES or method == "OPTIONS" or not path:
                continue
            url = path.replace("{", "").replace("}", "")
            r = gate.request(method, url, headers=_h(**{"Content-Type": "application/json"}))
            assert r.status_code == 403, (method, path)
            if method != "HEAD":
                assert "WATCH_ORIGIN_REFUSED" in r.text, (method, path)
            tried += 1
    assert tried > 50


def test_preflight_answers_only_for_what_it_may_call(tmp_path: Path) -> None:
    gate = _gate(tmp_path, PAGE)

    def ask(path: str, method: str) -> object:
        return gate.options(path, headers={"Origin": PAGE, "Access-Control-Request-Method": method,
                                           "Access-Control-Request-Private-Network": "true"})

    ok = ask("/v1/ready", "GET")
    assert ok.status_code == 204 and ok.headers["access-control-allow-private-network"] == "true"
    assert ok.headers["access-control-allow-methods"] == "GET"
    for path, method in (("/v1/release", "POST"), ("/v1/ready", "POST"), ("/v1/bob/move", "POST")):
        no = ask(path, method)
        assert no.status_code == 403 and "access-control-allow-private-network" not in no.headers


def test_other_pages_are_not_let_in(tmp_path: Path) -> None:
    gate = _gate(tmp_path, PAGE)
    for other in ("https://evil.example", "null", PAGE + ".evil.example", "http://glasses.example", PAGE + ":8443"):
        assert "access-control-allow-origin" not in gate.get("/v1/ready", headers=_h(other)).headers
    two = gate.get("/v1/status", headers=[("Origin", "https://hearaura.app"), ("Origin", PAGE)])
    assert two.status_code == 403


def test_the_console_and_the_builtin_pages_are_unchanged(tmp_path: Path) -> None:
    gate = _gate(tmp_path, PAGE)
    for origin in (None, "https://hearaura.app"):
        assert gate.get("/v1/status", headers=_h(origin)).status_code == 200


@pytest.mark.parametrize("bad", ["", "*", "https://*.example", "null", "glasses.example", "file://", "https://a.example/x",
                                 "https://a.example?x", "https://a.example#", "https://u:p@a.example", "https://a b.example",
                                 "https://a.example:99999", "http://localhost:8785", "http://127.0.0.1", "ftp://a.example",
                                 # never sent by a browser
                                 "https://a.example\x00", "https://a\x01.example", "\x00https://a.example", "https://a.example\n",
                                 "https://a.example\\b", "https://a.example%2f", "https://a.example,b.example", "https://<b>",
                                 "https://a..example", "https://.", "https://-", "https://a.example:0", "https://a.example:",
                                 "https://b\u00fccher.example", "https://@a.example", "http://[v1.x]", "http://[fe80::1%25eth0]",
                                 "http://192.168.1.050", "http://192.168.1", "http://1.2.3.4.", "http://0xc0a80132",
                                 # this computer, in other spellings
                                 "http://127.0.0.2", "http://127.1", "http://2130706433", "http://0x7f.0.0.1", "http://0.0.0.0",
                                 "http://localhost.", "http://app.localhost:3000", "http://[::1]:3000", "http://[::]",
                                 "http://[0:0:0:0:0:0:0:1]", "http://[::ffff:127.0.0.1]"])
def test_only_one_exact_address_is_taken(bad: str) -> None:
    with pytest.raises(ValueError, match="--watch-origin"):
        parse_watch_origin(bad)


def test_the_address_is_written_as_a_browser_sends_it() -> None:
    assert parse_watch_origin(" https://Glasses.Example:443/ ") == PAGE
    for raw, sent in {
        "http://192.168.1.9:3000": "http://192.168.1.9:3000",
        "HTTP://A.example:0080": "http://a.example",
        "https://a.example.": "https://a.example.",
        "https://xn--bcher-kva.example": "https://xn--bcher-kva.example",
        "https://my_page-1.example:8443": "https://my_page-1.example:8443",
        "http://[FD00::0001]:3000": "http://[fd00::1]:3000",
        "http://[::ffff:192.168.1.9]": "http://[::ffff:c0a8:109]",
    }.items():
        assert parse_watch_origin(raw) == sent


def test_a_page_the_gate_already_answers_is_not_narrowed(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="already"):
        _gate(tmp_path, "https://hearaura.app")


@pytest.mark.parametrize("path", sorted(STOP_ROUTES))
@pytest.mark.parametrize("origins", [[PAGE], [PAGE, PAGE], ["https://hearaura.app", PAGE]])
def test_a_stop_is_never_refused_because_of_this_setting(tmp_path: Path, path: str, origins: list[str]) -> None:
    gate = _gate(tmp_path, PAGE)
    r = gate.post(path, content="", headers=[("Origin", o) for o in origins])
    assert r.status_code == 200 and gate.app.state.runtime.estop_latched is True
    ask = gate.options(path, headers={"Origin": PAGE, "Access-Control-Request-Method": "POST"})
    assert ask.status_code == 204


def test_the_page_reads_what_a_phone_reads(tmp_path: Path) -> None:
    gate = _gate(tmp_path, PAGE)
    rt = gate.app.state.runtime
    port = "/dev/serial/by-id/usb-1a86_USB_Single_Serial_5A46084127-if00"
    rt.servo_port_choice = ServoPortChoice(
        port=port, source="by-id", candidates=1, not_chosen_reason=f"{port} was not chosen",
        by_id=({"path": port, "device": "/dev/ttyACM0", "servo_adapter": True},),
    )
    _rec, phone = rt.device_bearers.issue(label="Glasses", kind="glasses")
    for held in (False, True):
        if held:
            assert gate.post("/v1/hold", headers=_h()).status_code == 200
        full = gate.get("/v1/ready", headers=_h(None)).json()
        page = gate.get("/v1/ready", headers=_h()).json()
        paired = gate.get("/v1/ready", headers=_h(None, phone)).json()
        assert port in str(full) and "5A46084127" not in str(page) and "/dev/" not in str(page)
        assert page["live_check"] == paired["live_check"] and page["live_check"]["serial_port_set"] is True
        # The glasses app draws its screen from these: they arrive whole.
        assert page["glance"]["status"] == ("hold" if held else full["glance"]["status"])
        for key in ("schema", "robot", "gate", "hold_latched", "hold", "stop_means", "steps", "next", "now", "checklist"):
            assert page[key] == full[key], key
        assert {**page["glance"], "hold": None} == {**full["glance"], "hold": None}
        assert (page["glance"].get("hold") or {}).keys() == (full["glance"].get("hold") or {}).keys()
        for key in ("valid", "status", "valid_until_ms", "running"):
            assert page["live_check"][key] == full["live_check"][key]
    health = gate.get("/v1/health", headers=_h()).json()
    assert health == gate.get("/v1/health", headers=_h(None, phone)).json()
    assert health["ok"] is True and "127.0.0.1" not in str(health)


def test_a_refusal_is_recorded_off_the_event_loop(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Its audit row can wait for a file lock. On the event loop a HOLD would wait with it."""
    gate = _gate(tmp_path, PAGE)
    seen = []

    def note(event: str, *_a: object) -> None:
        try:
            asyncio.get_running_loop()
            seen.append((event, "on the loop"))
        except RuntimeError:
            seen.append((event, "off the loop"))

    monkeypatch.setattr(gate.app.state.runtime.refusal_rows, "note", note)
    assert gate.get("/v1/status", headers=_h()).status_code == 403
    assert seen == [("watch_origin.denied", "off the loop")]


def test_a_hold_does_not_wait_for_a_refusal_row(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    free, waiting = threading.Event(), threading.Event()
    with _gate(tmp_path, PAGE) as gate:  # one event loop for both requests
        rows = gate.app.state.runtime.refusal_rows
        monkeypatch.setattr(rows, "note", lambda *_a: (waiting.set(), free.wait(5)))
        t = threading.Thread(target=lambda: gate.get("/v1/status", headers=_h()))
        t.start()
        assert waiting.wait(5)
        assert gate.post("/v1/hold", headers=_h(None, None)).status_code == 200
        assert not free.is_set() and t.is_alive()
        free.set()
        t.join(5)


def test_an_error_inside_a_route_reaches_the_page_as_a_readable_reply(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    gate = _gate(tmp_path, PAGE)

    def broken(*_a: object) -> None:
        raise RuntimeError("secret words")

    monkeypatch.setattr(gate.app.state.runtime, "ready", broken)
    r = gate.get("/v1/ready", headers=_h())
    assert r.status_code == 500 and r.json()["code"] == "GATE_ERROR" and "secret words" not in r.text
    assert r.headers["access-control-allow-origin"] == PAGE


def test_on_the_gate_computer_the_page_reads_without_a_token(tmp_path: Path) -> None:
    """Said in docs/GATE_HOST_HARDENING.md: a caller on the gate's own computer needs none."""
    gate = _gate(tmp_path, PAGE, peer="127.0.0.1")
    r = gate.get("/v1/ready", headers=_h(token=None))
    assert r.status_code == 200 and r.headers["access-control-allow-origin"] == PAGE


def test_the_gate_own_address_is_refused() -> None:
    own = {"own_names": ["192.0.2.50", "bob.lan"], "own_port": 8785}
    host = socket.gethostname().lower()
    for bad in ("http://bob.lan:8785", "https://BOB.lan.:8785", f"http://{host}:8785", f"http://{host}.local:8785"):
        with pytest.raises(ValueError, match="own address"):
            parse_watch_origins([bad], **own)
    for good in ("http://bob.lan:3000", "http://other.lan:8785", "http://192.0.2.9:8785"):
        assert parse_watch_origins([good], **own) == {good}


def test_an_ip_of_this_machine_on_the_gate_port_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    class Sock:
        def __init__(self, *_a: object) -> None: ...
        def __enter__(self) -> "Sock":
            return self
        def __exit__(self, *_a: object) -> None: ...
        def bind(self, addr: tuple[str, int]) -> None:
            if addr[0] != "192.0.2.50":
                raise OSError("not an address of this machine")

    monkeypatch.setattr("robot_gate.watch_origin.socket.socket", Sock)
    with pytest.raises(ValueError, match="own address"):
        parse_watch_origins(["http://192.0.2.50:8785"], own_names=["0.0.0.0"], own_port=8785)
    assert parse_watch_origins(["http://192.0.2.51:8785"], own_names=["0.0.0.0"], own_port=8785)


def test_serve_refuses_its_own_address(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    from robot_gate import cli

    _make_client(tmp_path)
    monkeypatch.setenv("GRAFT_API_TOKEN", TOKEN)
    args = ["serve", "--dir", str(tmp_path), "--host", "bob.lan", "--port", "8785", "--watch-origin", "http://bob.lan:8785"]
    assert cli.main(args) == 2
    assert "this gate's own address" in capsys.readouterr().err
