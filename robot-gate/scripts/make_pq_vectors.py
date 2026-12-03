"""Write the pqc-hybrid-v1 cross-implementation vectors signed by Python (robot_gate.pqsig).

Run from robot-gate/: .venv/bin/python scripts/make_pq_vectors.py
Output: ../graft-verify/tests/data/pq/python_vectors.json (read by the Rust, JS and Python tests).
Keys here are throwaway test keys, never used for anything else.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path

from robot_gate import pqsig

OUT = Path(__file__).resolve().parents[2] / "graft-verify" / "tests" / "data" / "pq" / "python_vectors.json"


def main() -> None:
    key = pqsig.generate_signing_key()
    legacy = pqsig.SigningKey(pqsig.generate_signing_key().ed25519)
    msg = b'{"graft":"pqc-hybrid-v1 cross-implementation vector","n":1}'
    hybrid = key.sign(msg)
    ed_part, ml_part = hybrid.split(".")[1:]
    other = pqsig.generate_signing_key().sign(msg)
    tampered_ml = f"pqc-hybrid-v1.{ed_part}.{other.split('.')[2]}"
    tampered_ed = f"pqc-hybrid-v1.{other.split('.')[1]}.{ml_part}"
    stripped = base64.b64encode(key.sign_ed25519_only(msg)).decode()
    legacy_sig = base64.b64encode(legacy.sign_ed25519_only(msg)).decode()
    doc = {
        "profile": "pqc-hybrid-v1",
        "signer": "python robot_gate.pqsig (cryptography OpenSSL ML-DSA-65)",
        "msg_b64": base64.b64encode(msg).decode(),
        "hybrid_public_key": key.public.to_json(),
        "hybrid_public_jwk": key.public.okp_jwk(),
        "legacy_public_key": legacy.public.to_json(),
        "cases": [
            {"name": "hybrid_ok", "key": "hybrid", "alg": "pqc-hybrid-v1", "sig": hybrid, "expect": "ok", "profile": "pqc-hybrid-v1"},
            {"name": "hybrid_tampered_ml_dsa_half", "key": "hybrid", "alg": "pqc-hybrid-v1", "sig": tampered_ml, "expect": "reject"},
            {"name": "hybrid_tampered_ed25519_half", "key": "hybrid", "alg": "pqc-hybrid-v1", "sig": tampered_ed, "expect": "reject"},
            {"name": "hybrid_missing_ml_dsa_half", "key": "hybrid", "alg": "pqc-hybrid-v1", "sig": f"pqc-hybrid-v1.{ed_part}.", "expect": "reject"},
            {"name": "stripped_to_ed25519_from_hybrid_key", "key": "hybrid", "alg": "ed25519", "sig": stripped, "expect": "reject"},
            {"name": "legacy_ed25519_ok", "key": "legacy", "alg": "ed25519", "sig": legacy_sig, "expect": "ok", "profile": "ed25519", "require_pq_expect": "reject"},
            {"name": "hybrid_sig_with_legacy_key", "key": "legacy", "alg": "pqc-hybrid-v1", "sig": hybrid, "expect": "reject"},
        ],
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    print(OUT)


if __name__ == "__main__":
    main()
