"""Graft Bench: the signed record, the demo run, command mode and the HTTP layer."""

from __future__ import annotations

import json
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from robot_gate.bench import server as bench_server
from robot_gate.bench.record import RECORD_NAME, verify_dir, write_record
from robot_gate.bench.server import Bench, BenchConfig, make_handler


def wait_for(fn, timeout=30.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if fn():
            return True
        time.sleep(0.05)
    raise AssertionError("timed out")


@pytest.fixture(autouse=True)
def fast_moves(monkeypatch):
    monkeypatch.setattr(bench_server, "MOVE_SECONDS", 0.01)
    monkeypatch.setattr(bench_server, "HOLD_SECONDS", 0.01)


# ------------------------------------------------------------------ record
def _run_dir(tmp_path: Path) -> Path:
    d = tmp_path / "run"
    d.mkdir()
    (d / "camera.webm").write_bytes(b"video bytes")
    (d / "sub").mkdir()
    (d / "sub" / "live.log").write_text("ok\n")
    return d


def test_record_verifies_and_lists_every_file(tmp_path):
    d = _run_dir(tmp_path)
    rec = write_record(d, {"mode": "demo"})
    assert set(rec["files"]) == {"camera.webm", "sub/live.log"}
    ok, findings, _ = verify_dir(d)
    assert ok, findings


@pytest.mark.parametrize("tamper", ["change", "remove", "add", "edit_body"])
def test_record_detects_tampering(tmp_path, tamper):
    d = _run_dir(tmp_path)
    write_record(d, {"mode": "demo", "result": {"allowed": 4}})
    if tamper == "change":
        (d / "camera.webm").write_bytes(b"video bytez")
    elif tamper == "remove":
        (d / "sub" / "live.log").unlink()
    elif tamper == "add":
        (d / "extra.txt").write_text("later")
    else:
        rec = json.loads((d / RECORD_NAME).read_text())
        rec["result"]["allowed"] = 6
        (d / RECORD_NAME).write_text(json.dumps(rec))
    ok, findings, _ = verify_dir(d)
    assert not ok and findings


def test_record_with_provided_key_and_trusted_key(tmp_path):
    d = _run_dir(tmp_path)
    key = Ed25519PrivateKey.generate()
    kp = tmp_path / "k.pem"
    kp.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    pub = tmp_path / "k.pub"
    pub.write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    other = tmp_path / "o.pub"
    other.write_bytes(
        Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    write_record(d, {"mode": "command"}, key_path=kp)
    assert verify_dir(d, pub)[0]
    ok, findings, _ = verify_dir(d, other)
    assert not ok and any("different key" in f for f in findings)


# ------------------------------------------------------------------ demo
def test_demo_run_checks_every_move_and_signs(tmp_path):
    b = Bench(BenchConfig(out_root=tmp_path))
    assert b.start() is None
    wait_for(lambda: b.state == "ready")
    assert b.check_info["home_allowed"] is True
    assert b.go("GO") is None
    wait_for(lambda: b.state in ("done", "failed"))
    assert b.state == "done", b.message
    assert [m["allowed"] for m in b.moves] == [True, True, False, True, False, True]
    assert b.moves[2]["reason"] == "KEEPOUT:parts_tray"
    assert b.moves[4]["reason"] == "WORKSPACE_BOUNDARY"
    # denied moves never change the position; the arm ends at home
    assert b.position == bench_server.DEMO_CELL["home"]
    assert b.record_summary["verified"] is True
    rec = json.loads((b.out / RECORD_NAME).read_text())
    assert rec["simulated"] is True and rec["result"] == {
        "moves_checked": 6,
        "allowed": 4,
        "denied": 2,
        "kernel": b.moves[0]["kernel"],
    }
    assert "cell.json" in rec["files"]


def test_anything_but_go_stops_before_motion(tmp_path):
    b = Bench(BenchConfig(out_root=tmp_path))
    b.start()
    wait_for(lambda: b.state == "ready")
    assert b.go("go now") is not None
    wait_for(lambda: b.state == "failed")
    assert b.moves == []
    assert verify_dir(b.out)[0]


def test_stop_skips_remaining_moves(tmp_path, monkeypatch):
    monkeypatch.setattr(bench_server, "MOVE_SECONDS", 0.3)
    b = Bench(BenchConfig(out_root=tmp_path))
    b.start()
    wait_for(lambda: b.state == "ready")
    b.go("GO")
    wait_for(lambda: len(b.moves) >= 1)
    b.stop()
    wait_for(lambda: b.state in ("done", "failed"))
    assert len(b.moves) < len(bench_server.DEMO_MOVES)


# ------------------------------------------------------------------ command mode
ASKER = (
    "import sys\n"
    "a = input(\"Ready? Type 'YES' to arm: \")\n"
    "print('armed' if a.strip() == 'YES' else 'refused')\n"
    "sys.exit(0 if a.strip() == 'YES' else 2)\n"
)


def _command_bench(tmp_path: Path) -> Bench:
    script = tmp_path / "asker.py"
    script.write_text(ASKER)
    check = f"{sys.executable} -c \"print('check ok, out={{out}}')\""
    return Bench(
        BenchConfig(
            out_root=tmp_path / "runs",
            check_cmd=check,
            run_cmd=f"{sys.executable} -u {script}",
        )
    )


@pytest.mark.parametrize(
    "typed,expect_state,matches", [("YES", "done", True), ("no", "failed", False)]
)
def test_command_mode_forwards_the_typed_answer(tmp_path, typed, expect_state, matches):
    b = _command_bench(tmp_path)
    b.start()
    wait_for(lambda: b.state == "ready")
    assert any("check ok, out=" + str(b.out) in line for line in b.log)
    assert b.answer("YES") == "Nothing is asking for a confirmation."
    b.go("GO")
    wait_for(lambda: b.confirm is not None)
    assert b.confirm["expected"] == "YES"
    assert b.answer(typed) is None
    wait_for(lambda: b.state in ("done", "failed"))
    assert b.state == expect_state
    rec = json.loads((b.out / RECORD_NAME).read_text())
    assert rec["confirmations"][0]["typed_matches_expected"] is matches
    assert rec["commands"]["run"]["exit_code"] == (0 if matches else 2)
    assert {"check.log", "run.log"} <= set(rec["files"])
    assert verify_dir(b.out)[0]


def test_failed_check_never_runs(tmp_path):
    b = Bench(
        BenchConfig(
            out_root=tmp_path,
            check_cmd=f'{sys.executable} -c "raise SystemExit(3)"',
            run_cmd=f"{sys.executable} -c \"open('ran','w')\"",
        )
    )
    b.start()
    wait_for(lambda: b.state == "failed")
    assert "code 3" in b.message
    assert "run" not in b.commands


# ------------------------------------------------------------------ cameras
def test_camera_chunks_in_order_only_while_recording(tmp_path):
    b = Bench(BenchConfig(out_root=tmp_path))
    cam, err = b.camera_register("Phone camera")
    assert err is None
    b.start()
    wait_for(lambda: b.state == "ready")
    assert b.camera_chunk(cam, 0, "video/mp4", b"a") == "Not recording."
    b.go("GO")
    wait_for(lambda: b.record_want)
    b.camera_status(cam, True, "2026-01-01T00:00:00Z")
    assert b.camera_chunk(cam, 1, "video/mp4", b"x") is not None
    assert b.camera_chunk(cam, 0, "video/mp4", b"ab") is None
    assert b.camera_chunk(cam, 1, "video/mp4", b"cd") is None
    wait_for(lambda: not b.record_want)
    b.camera_status(cam, False, "")
    b.camera_done(cam)
    wait_for(lambda: b.state == "done")
    assert (b.out / f"camera-{cam}.mp4").read_bytes() == b"abcd"
    rec = json.loads((b.out / RECORD_NAME).read_text())
    assert rec["files"][f"camera-{cam}.mp4"]["bytes"] == 4
    assert rec["cameras"][0]["name"] == "Phone camera"


def test_missing_camera_stops_before_motion(tmp_path, monkeypatch):
    monkeypatch.setattr(bench_server, "CAMERA_WAIT_SECONDS", 0.3)
    b = Bench(BenchConfig(out_root=tmp_path))
    b.camera_register("Phone camera")
    b.start()
    wait_for(lambda: b.state == "ready")
    b.go("GO")
    wait_for(lambda: b.state == "failed")
    assert "Not recording" in b.message
    assert b.moves == []


# ------------------------------------------------------------------ HTTP
def test_http_requires_the_token(tmp_path):
    b = Bench(BenchConfig(out_root=tmp_path))
    srv = ThreadingHTTPServer(
        ("127.0.0.1", 0), make_handler(b, "secret-token", secure=False)
    )
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        for path in ("/", "/api/state"):
            with pytest.raises(urllib.error.HTTPError) as e:
                urllib.request.urlopen(base + path)
            assert e.value.code == 403
        req = urllib.request.Request(
            base + "/api/state", headers={"X-Bench-Token": "secret-token"}
        )
        state = json.loads(urllib.request.urlopen(req).read())
        assert state["mode"] == "demo" and state["state"] == "idle"
        # the link itself returns the page and the cookie, with no redirect
        resp = urllib.request.urlopen(base + "/?t=secret-token")
        assert resp.status == 200 and resp.url.endswith("/?t=secret-token")
        cookie = resp.headers["Set-Cookie"]
        assert "SameSite=Lax" in cookie and "HttpOnly" in cookie
        page = resp.read().decode()
        assert "Graft Bench" in page and "0 PL/SIL" in page
        # the cookie alone opens the page and the API afterwards
        jar = {"Cookie": cookie.split(";")[0]}
        assert (
            urllib.request.urlopen(
                urllib.request.Request(base + "/", headers=jar)
            ).status
            == 200
        )
        assert (
            urllib.request.urlopen(
                urllib.request.Request(base + "/api/state", headers=jar)
            ).status
            == 200
        )
        # a wrong link gets a readable HTML page, not a download
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(base + "/?t=wrong")
        assert e.value.code == 403 and e.value.headers["Content-Type"].startswith(
            "text/html"
        )
    finally:
        srv.shutdown()


def test_device_camera_labels(tmp_path):
    b = Bench(
        BenchConfig(
            out_root=tmp_path,
            device_cameras=["/dev/video0=Wrist camera", "/dev/video2"],
        )
    )
    assert b.snapshot()["device_cameras"] == ["Wrist camera", "/dev/video2"]


def test_busy_default_port_moves_to_the_next(tmp_path, monkeypatch, capsys):
    import socket

    held = socket.socket()
    held.bind(("127.0.0.1", 0))
    held.listen()
    busy = held.getsockname()[1]
    started = {}

    def fake_forever(self):
        started["port"] = self.server_address[1]
        raise KeyboardInterrupt

    monkeypatch.setattr(ThreadingHTTPServer, "serve_forever", fake_forever)
    try:
        assert (
            bench_server.serve(
                BenchConfig(out_root=tmp_path), port=busy, port_is_default=True
            )
            == 0
        )
        assert started["port"] != busy
        assert (
            bench_server.serve(
                BenchConfig(out_root=tmp_path), port=busy, port_is_default=False
            )
            == 2
        )
    finally:
        held.close()


def test_join_url_prefers_the_home_network():
    urls = [
        "https://127.0.0.1:8765/?t=x",
        "https://100.122.199.6:8765/?t=x",
        "https://192.168.68.94:8765/?t=x",
    ]
    assert bench_server.pick_join_url(urls) == "https://192.168.68.94:8765/?t=x"
    assert bench_server.pick_join_url(urls[:2]) == "https://100.122.199.6:8765/?t=x"
    assert bench_server.pick_join_url(urls[:1]) is None


def test_join_qr_is_served_only_with_a_join_url(tmp_path):
    b = Bench(BenchConfig(out_root=tmp_path))
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(b, "tok", secure=False))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}/api/join.svg"
    req = urllib.request.Request(url, headers={"X-Bench-Token": "tok"})
    try:
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(req)
        assert e.value.code == 404
        b.join_url = "https://192.168.1.5:8765/?t=tok"
        body = urllib.request.urlopen(req).read()
        assert body.startswith(b"<?xml") or b"<svg" in body[:200]
        assert b.snapshot()["join"] == "https://192.168.1.5:8765"
    finally:
        srv.shutdown()


def test_device_camera_size_is_live(tmp_path):
    cam = bench_server.Camera("dev0", "Wrist camera", "device")
    cam.file = tmp_path / "camera-dev0.mkv"
    cam.recording = True
    cam.file.write_bytes(b"x" * 2_500_000)
    assert cam.public()["mb"] == 2.5
