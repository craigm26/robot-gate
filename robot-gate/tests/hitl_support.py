"""Test helpers for human approvals (RCAN AUTHORIZE).

Every key here is a throwaway key generated in the test process. Nothing talks
to a real gate, a real phone or a real servo bus.
"""

from __future__ import annotations

import base64
import re
from pathlib import Path
from typing import Any

import yaml
from rcan import hitl as rh

ESTOP_ID = "estop-1"


class Phone:
    """Stands in for an approver phone: a pinned key that signs AUTHORIZE messages.

    It checks each PENDING_AUTH against the cell key and the plan bytes the way a
    real client must, before it signs.
    """

    def __init__(self, principal_id: str = "approver-phone-1", key: Any = None) -> None:
        self.principal_id = principal_id
        self.key = key or rh.HybridKey.generate()
        self.cell_ml_dsa_public: bytes | None = None
        self.cell_ed25519_public: bytes | None = None

    def entry(self) -> dict[str, str]:
        return rh.approver_entry(
            self.principal_id,
            self.key,
            key_storage=rh.KEY_STORAGE_KEYCHAIN_BIOMETRIC,
            purpose="hitl_approver",
        )

    def pin_cell(self, cell_key: dict[str, Any]) -> None:
        self.cell_ml_dsa_public = base64.b64decode(cell_key["ml_dsa_pub"])
        self.cell_ed25519_public = base64.b64decode(cell_key["ed25519_pub"])

    def check(self, view: dict[str, Any]) -> None:
        pending = view["pending_auth"]
        if self.cell_ml_dsa_public is not None:
            res = rh.verify_pending_auth(
                pending,
                cell_ml_dsa_public=self.cell_ml_dsa_public,
                cell_ed25519_public=self.cell_ed25519_public,
            )
            assert res.accepted, res.reason
        if "canonical_plan_bytes" in view:
            raw = base64.b64decode(view["canonical_plan_bytes"])
            assert rh.plan_bytes_match(raw, view["plan_hash"])

    def sign(self, view_or_pending: dict[str, Any], *, approve: bool = True, timestamp_ms: int | None = None) -> dict[str, Any]:
        view = view_or_pending if "pending_auth" in view_or_pending else {"pending_auth": view_or_pending}
        self.check(view)
        pending = view["pending_auth"]
        msg = rh.build_authorize(
            ruri=pending["ruri"],
            thought_id=pending["thought_id"],
            principal_id=self.principal_id,
            approve=approve,
            timestamp_ms=timestamp_ms,
        )
        return self.key.sign(msg)


def enroll(manifest_path: Path, phones: list[Phone], *, estop_ids: tuple[str, ...] = (ESTOP_ID,)) -> None:
    """Pin ``phones`` in ``safety.hitl_approvers`` and declare the hardwired E-stop. Sign afterwards."""
    text = manifest_path.read_text(encoding="utf-8")
    m = re.match(r"^---\s*\n(.*?)\n---\s*\n?(.*)$", text, re.DOTALL)
    yaml_src, rest = (m.group(1), m.group(2)) if m else (text, None)
    data = yaml.safe_load(yaml_src) or {}
    safety = data.get("safety") if isinstance(data.get("safety"), dict) else {}
    safety["hitl_approvers"] = [p.entry() for p in phones]
    data["safety"] = safety
    estop = safety.get("estop") if isinstance(safety.get("estop"), dict) else {"software": True, "response_ms": 200}
    estop["devices"] = [{"id": i, "label": "red mushroom button", "location": "bench edge"} for i in estop_ids]
    safety["estop"] = estop
    dumped = yaml.safe_dump(data, sort_keys=False)
    manifest_path.write_text(f"---\n{dumped}---\n{rest}" if m else dumped, encoding="utf-8")


class Cockpit:
    """Drives the approval flows through a TestClient with a :class:`Phone`."""

    def __init__(self, client: Any, phone: Phone) -> None:
        self.client = client
        self.phone = phone
        status = client.get("/v1/pending").json()
        if status.get("cell_key"):
            phone.pin_cell(status["cell_key"])

    # When the gate cannot issue the approval card (a hold, a broken latch, a tampered ROBOT.md),
    # the helpers still send the request, without an AUTHORIZE, so a test sees the gate's own refusal.

    def attest(self) -> dict[str, Any]:
        req = self.client.post("/v1/hitl/estop-attest/request", json={"auth_qr_session_id": "qr-test-1"})
        assert req.status_code == 200, req.json()
        auth = self.phone.sign(req.json())
        res = self.client.post("/v1/hitl/estop-attest", json={"authorization": auth})
        assert res.status_code == 200, res.json()
        return res.json()

    def ensure_attested(self, *, strict: bool = True) -> bool:
        if self.client.get("/v1/pending").json().get("estop_attestation") is not None:
            return True
        if strict:
            self.attest()
            return True
        req = self.client.post("/v1/hitl/estop-attest/request", json={"auth_qr_session_id": "qr-test-1"})
        if req.status_code != 200:
            return False
        res = self.client.post("/v1/hitl/estop-attest", json={"authorization": self.phone.sign(req.json())})
        return res.status_code == 200

    def request(self, *, arm: bool, to_level: Any = None, strict: bool = True) -> dict[str, Any] | None:
        if not self.ensure_attested(strict=strict):
            return None
        body: dict[str, Any] = {"arm": arm, "auth_qr_session_id": "qr-test-1"}
        if to_level is not None:
            body["to_level"] = to_level
        r = self.client.post("/v1/trust/request-promotion", json=body)
        if strict:
            assert r.status_code == 200, r.json()
        elif r.status_code != 200:
            return None
        return r.json()

    def promote(self, *, arm: bool = False, **extra: Any) -> Any:
        view = self.request(arm=arm, strict=False)
        if view is None:
            return self.client.post("/v1/trust/promote", json=extra)
        return self.client.post("/v1/trust/promote", json={"authorization": self.phone.sign(view), **extra})

    def arm(self) -> Any:
        view = self.request(arm=True, to_level=_current_level(self.client), strict=False)
        if view is None:
            return self.client.post("/v1/arm")
        return self.client.post("/v1/arm", json={"authorization": self.phone.sign(view)})

    def dry_run(self, kind: str, args: dict[str, Any]) -> dict[str, Any]:
        r = self.client.post("/v1/plan/dry-run", json={"kind": kind, "args": args, "model_id": "test/model"})
        return r.json()

    def live_move(self, args: dict[str, Any]) -> Any:
        """Dry-run ``args`` as a bob.move, sign it, and POST /v1/bob/move live with the AUTHORIZE."""
        self.ensure_attested(strict=False)
        move_args = {k: v for k, v in args.items() if k not in ("live_hardware", "confirm_hardware_estop", "authorization")}
        view = self.dry_run("bob.move", move_args)
        if not view.get("pending_auth"):
            return self.client.post("/v1/bob/move", json={**move_args, "live_hardware": True})
        auth = self.phone.sign(view)
        return self.client.post("/v1/bob/move", json={**move_args, "live_hardware": True, "authorization": auth})

    def live_grip(self, args: dict[str, Any]) -> Any:
        self.ensure_attested(strict=False)
        grip_args = {k: v for k, v in args.items() if k not in ("live_hardware", "confirm_hardware_estop", "authorization")}
        view = self.dry_run("gripper.command", grip_args)
        if not view.get("pending_auth"):
            return self.client.post("/v1/gripper/command", json={**grip_args, "live_hardware": True})
        auth = self.phone.sign(view)
        return self.client.post("/v1/gripper/command", json={**grip_args, "live_hardware": True, "authorization": auth})


def _current_level(client: Any) -> int:
    return int(client.get("/v1/pending").json()["trust_level"])


# A small intent plan the gate's own dry run allows on the demo cells. At L0_OBSERVE an allowed
# dry run is the gate-recorded clean run that counts toward L1 (POST /v1/trust/record-run is
# gate-internal and refuses external posts).
CLEAN_DRY_RUN_PLAN = {"goal": "hover over the mat", "steps": [{"name": "s1", "target_xyz_m": [0.10, 0.0, 0.12]}]}


def gate_clean_dry_run(client: Any) -> dict[str, Any]:
    """Earn the L0 evidence the way the gate records it: one allowed dry run."""
    r = client.post("/v1/plan/dry-run", json=CLEAN_DRY_RUN_PLAN)
    assert r.status_code == 200 and r.json().get("approved") is True, r.json()
    return r.json()


def record_gate_run(client: Any, kind: str = "dry_run") -> dict[str, Any]:
    """Record a clean run the way the gate does internally (``runtime.record_gate_run``), for
    tests whose subject is not the evidence path itself. ``kind`` is ``dry_run`` (counts at L0)
    or ``execute_receipt`` (counts at L1 and above)."""
    rt = client.app.state.runtime
    res = rt.record_gate_run(kind, {"source": "test"})
    if res is None and kind == "dry_run":
        # The gate already holds the one L0 run it counts (an earlier allowed dry run).
        snap = rt.trust_ladder.snapshot()["robots"][rt._active_robot_id()]
        assert snap["level"] == 0 and snap["ready_for_promotion"], snap
        return snap
    assert res is not None, f"a {kind} receipt does not count at this tier"
    return res
