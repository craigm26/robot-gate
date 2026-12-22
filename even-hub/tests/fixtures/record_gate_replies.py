"""Record what a real gate answers to the requests the glasses app sends (gate-replies.json).

In-process gate (`create_app` on a temporary cell, throwaway keys, mock servo bus): no network, no
robot. The replies to GET /v1/ready are recorded elsewhere (robot-gate/tests/fixtures/glance).
Run it from the repository root with the gate's own Python:

    python even-hub/tests/fixtures/record_gate_replies.py
"""
import json, os, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
GATE = HERE.parents[2] / "robot-gate"
sys.path[:0] = [str(GATE / "tests"), str(GATE / "src")]
os.environ["BOB_SERIAL_PORT"] = "/nonexistent/robot-gate-test-serial"
os.environ["BOB_CAMERA_DISABLED"] = "1"
import port_guard  # noqa: E402,F401  refuses the ports of a live gate
import conftest  # noqa: E402,F401  refuses serial and camera devices
import pytest  # noqa: E402
import test_autonomy_runner as tar  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from hitl_support import Cockpit  # noqa: E402
from test_hitl_authorize import make_cell  # noqa: E402
from test_ready import EVIDENCE_PLAN, bearer, console, pair_phone  # noqa: E402

from robot_gate.serial_port import choose_servo_port  # noqa: E402
from robot_gate.server import create_app  # noqa: E402

SRC = "even_hub_g2"
out = {}


def new_cell(mp):
    root = Path(tempfile.mkdtemp(prefix="g2_"))
    c = make_cell(root, mp)
    ports = root / "serial-by-id"
    ports.mkdir()
    c.runtime.servo_port_choice = choose_servo_port(None, by_id_dir=ports, dev_dir=ports)
    return c


def go_ready(c):
    tok = pair_phone(c, c.phone)["bearer"]
    assert console(c).post("/v1/snapshot", json={"live": True}).status_code == 200
    assert c.client.post("/v1/check", json={"live": True}, headers=bearer(tok)).json()["passed"] is True
    Cockpit(c.client, c.phone).attest()
    assert console(c).post("/v1/plan/dry-run", json={**EVIDENCE_PLAN, "expect_tier": "L0_OBSERVE", "expect_no_card": True, "draw_card": False}).status_code == 200
    assert Cockpit(c.client, c.phone).promote(arm=True).json()["armed"] is True


def post(name, client, path, body):
    r = client.post(path, json=body)
    keep(name, path, body, r)
    return r


def keep(name, path, body, r):
    out[name] = {"path": path, "sent": body, "status": r.status_code, "body": r.json()}


with pytest.MonkeyPatch.context() as mp:
    c = new_cell(mp)
    go_ready(c)
    con, phone = console(c), Cockpit(c.client, c.phone)
    keep("ready_before", "/v1/ready", None, con.get("/v1/ready"))
    r = phone.live_move({"pose": "home"})
    keep("execute_moved", "/v1/bob/move", None, r)  # signed on the phone: the one reply that says the arm moved
    r = post("dry_run_ready", con, "/v1/plan/dry-run", {"kind": "bob.move", "args": {"pose": "ready"}, "source": SRC})
    keep("ready_with_card", "/v1/ready", None, con.get("/v1/ready"))
    run = {"plan_hash": r.json()["plan_hash"], "human_confirmed": True, "estop_verified": True, "source": "even_g2_phone_hold"}
    post("execute_not_approved", con, "/v1/plan/execute", run)
    post("dry_run_unknown_pose", con, "/v1/plan/dry-run", {"kind": "bob.move", "args": {"pose": "no_such_pose"}, "source": SRC})
    post("duck_propose", con, "/v1/microduck/propose", {"action": "move", "vx": 0.12, "vy": 0, "vyaw": 0, "duration_s": 2, "source": SRC})
    post("duck_execute", con, "/v1/microduck/execute", {"proposal_id": out["duck_propose"]["body"].get("proposal_id"), "action": "move", "confirmed_by": "even_g2_phone_hold"})
    post("hold_on", con, "/v1/hold", {"reason": "Even G2 glasses, long press", "source": SRC})
    keep("ready_after_hold", "/v1/ready", None, con.get("/v1/ready"))
    post("execute_during_hold", con, "/v1/plan/execute", run)

with pytest.MonkeyPatch.context() as mp:
    c = new_cell(mp)
    go_ready(c)
    c.runtime.watchdog_url = "http://127.0.0.1:9"  # a watchdog that does not answer
    post("hold_incomplete", console(c), "/v1/hold", {"reason": "Even G2 glasses, long press", "source": SRC})

with pytest.MonkeyPatch.context() as mp:
    c = new_cell(mp)
    go_ready(c)
    post("runner_step_no_lease", console(c), "/v1/autonomy/runner", {"action": "step", "dry_run": True, "source": SRC})
    post("fleet_hold_site", console(c), "/v1/swarm/hold", {"scope_uri": "site://hall-a/aisle-a", "reason": "hold", "source": SRC})

with pytest.MonkeyPatch.context() as mp:
    client, *_ = tar._setup_l3_app(Path(tempfile.mkdtemp(prefix="g2_")), mp)
    for action in ("start", "heartbeat", "stop"):
        post(f"runner_{action}", client, "/v1/autonomy/runner", {"action": action, "dry_run": True, "source": SRC})

with pytest.MonkeyPatch.context() as mp:
    c = new_cell(mp)
    app = create_app(c.root, c.cfg, bind_host="0.0.0.0", api_token="throwaway-operator-token")
    far = TestClient(app, client=("192.168.1.77", 50123), base_url="http://192.168.1.50:8785")
    keep("ready_no_token", "/v1/ready", None, far.get("/v1/ready"))
    post("runner_start_no_token", far, "/v1/autonomy/runner", {"action": "start", "dry_run": True, "source": SRC})
    post("dry_run_no_token", far, "/v1/plan/dry-run", {"kind": "bob.move", "args": {"pose": "home"}, "source": SRC})
    # What the app sends for a HOLD: no token, a body any web page may send, an origin not on the list.
    r = far.post("/v1/hold", content=json.dumps({"reason": "Even G2 glasses, long press", "source": SRC}),
                 headers={"Content-Type": "text/plain;charset=UTF-8", "Origin": "https://not-on-the-list.example"})
    keep("hold_no_token", "/v1/hold", {"reason": "Even G2 glasses, long press", "source": SRC}, r)

doc = {"_source": "even-hub/tests/fixtures/record_gate_replies.py: real replies of an in-process gate. Never edited by hand.", "replies": out}
(HERE / "gate-replies.json").write_text(json.dumps(doc, indent=1) + "\n")
for k, v in out.items():
    b = v["body"]
    print(k, v["status"], {f: b.get(f) for f in ("decision", "allowed", "executed", "executed_on_hardware", "running", "code", "estop_latched", "hold_latched", "hold_complete", "error", "scope", "next") if f in b})
