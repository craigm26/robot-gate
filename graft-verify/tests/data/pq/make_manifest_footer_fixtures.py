"""ROBOT.md footer fixtures shared with robot-md and robot-md-gateway (throwaway test keys).

Run from robot-gate/ with the robot-md worktree on the path:
    ROBOT_MD_SRC=~/projects/robot-md-pq-wt/cli/src \
        .venv/bin/python ../graft-verify/tests/data/pq/make_manifest_footer_fixtures.py

Writes manifest/ next to this file:
  robot_md_v3.ROBOT.md        signed by robot-md (robot_md.manifest_sig.signed_manifest_text), v=3
  robot_md_v2.ROBOT.md        signed by robot-md with a bare Ed25519 key, v=2 (classical)
  robot_md_hybrid.pub.json    public key for robot_md_v3 (robot-gate public key file shape)
  robot_md_ed25519.pub.json   public key for robot_md_v2 (Ed25519 only)
  robot_gate_v3.ROBOT.md      signed by robot-gate (robot_gate.manifest.sign_manifest), v=3
  robot_gate_hybrid.pub.json  its public key
  legacy_unversioned.ROBOT.md the old robot-gate footer (no v=, Ed25519 over the bare body)
  legacy_ed25519.pub.json     its public key
The JS test signs its own v=3 manifest and checks these.
"""

from __future__ import annotations

import base64
import json
import os
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, os.path.expanduser(os.environ.get("ROBOT_MD_SRC", "~/projects/robot-md-pq-wt/cli/src")))

from robot_md import manifest_sig, signing  # noqa: E402

from robot_gate import pqsig  # noqa: E402
from robot_gate.manifest import sign_manifest  # noqa: E402

OUT = Path(__file__).resolve().parent / "manifest"
BODY = """---
robot_md_version: "1.1"
rrn: RRN-000000000001
embodiments:
  so_arm101:
    max_tcp_velocity_mps: 0.35
---
# Test cell

Footer fixture shared by robot-gate, robot-md and robot-md-gateway.
"""


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def _pub_json(ed_pub: bytes, ml_pub: bytes | None) -> dict:
    doc = {"kind": pqsig.KEY_KIND_PUBLIC, "ed25519": {"pub": _b64(ed_pub)}}
    if ml_pub is not None:
        doc["ml_dsa"] = {"pub": _b64(ml_pub)}
        doc["pq_kid"] = pqsig.pq_kid_from_pub(ml_pub)
        doc["profile"] = pqsig.PROFILE_HYBRID
    else:
        doc["profile"] = pqsig.PROFILE_ED25519
    return doc


def main() -> None:
    OUT.mkdir(exist_ok=True)
    kp = signing.generate_keypair()
    (OUT / "robot_md_v3.ROBOT.md").write_text(manifest_sig.signed_manifest_text(BODY, kp, kid="robot-md-test-1"))
    (OUT / "robot_md_hybrid.pub.json").write_text(
        json.dumps(_pub_json(kp.ed25519_pub, kp.ml_dsa.public_key_bytes), indent=2) + "\n"
    )
    ed = Ed25519PrivateKey.generate()
    (OUT / "robot_md_v2.ROBOT.md").write_text(manifest_sig.signed_manifest_text(BODY, ed, kid="robot-md-test-2"))
    (OUT / "robot_md_ed25519.pub.json").write_text(
        json.dumps(_pub_json(ed.public_key().public_bytes_raw(), None), indent=2) + "\n"
    )

    with tempfile.TemporaryDirectory() as td:
        priv, pub = Path(td) / "k.key.json", OUT / "robot_gate_hybrid.pub.json"
        pqsig.generate_keypair_files(priv, pub)
        m = OUT / "robot_gate_v3.ROBOT.md"
        m.write_text(BODY)
        sign_manifest(m, priv, "robot-gate-test-1")

    legacy = Ed25519PrivateKey.generate()
    body = BODY.rstrip("\n")
    sig = _b64(legacy.sign(body.encode()))
    (OUT / "legacy_unversioned.ROBOT.md").write_text(f"{body}\n<!-- ROBOT-MD-SIG kid=legacy-test-1 sig={sig} -->\n")
    (OUT / "legacy_ed25519.pub.json").write_text(
        json.dumps(_pub_json(legacy.public_key().public_bytes_raw(), None), indent=2) + "\n"
    )


if __name__ == "__main__":
    main()
