"""Re-sign graft-verify's legacy record fixtures with pqc-hybrid-v1 test keys (Python signs).

Run from robot-gate/ (needs its venv):
    .venv/bin/python ../graft-verify/tests/data/pq/make_hybrid_record_fixtures.py

Writes, next to this file:
  cell_passport_hybrid.json      tests/data/cell_passport.json re-signed with a hybrid key
  cell_passport_hybrid_key.json  its public key file (robot-gate-public-key)
  change-chain-hybrid.json       tests/data/change-chain.json records re-signed (cell + approver),
                                 the hash chain recomputed, foreseen_changes.yaml footer re-signed
The keys are throwaway test keys. Signing inputs are exactly the legacy ones:
passport/records = RFC 8785 canonical JSON without "signature"; foreseen footer = body before
the footer line with trailing newlines stripped.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

from bounded_embodiment.canonical import canonicalize

from robot_gate import pqsig

HERE = Path(__file__).resolve().parent
DATA = HERE.parent


def unsigned(doc: dict) -> dict:
    return {k: v for k, v in doc.items() if k != "signature"}


def main() -> None:
    # --- passport
    passport = json.loads((DATA / "cell_passport.json").read_text())
    pkey = pqsig.generate_signing_key()
    base = unsigned(passport)
    signed, _kid = pqsig.sign_doc(base, pkey)
    (HERE / "cell_passport_hybrid.json").write_text(json.dumps(signed, indent=2) + "\n")
    (HERE / "cell_passport_hybrid_key.json").write_text(json.dumps(pkey.public.to_json(), indent=2) + "\n")

    # --- change chain
    chain = json.loads((DATA / "change-chain.json").read_text())
    cell = pqsig.generate_signing_key()
    approver = pqsig.generate_signing_key()
    integrator = pqsig.generate_signing_key()
    yaml_text = chain["foreseen_yaml"]
    body_part, footer = yaml_text.rstrip("\n").rsplit("\n", 1)
    assert footer.startswith("# FORESEEN-SIG ")
    body = body_part.rstrip("\n")
    foreseen_yaml = f"{body}\n# FORESEEN-SIG kid=integrator-eu-1 pq_kid={integrator.pq_kid} sig={integrator.sign(body.encode())}\n"

    new_sha = hashlib.sha256(foreseen_yaml.encode()).hexdigest()
    out_records = []
    prev = "0" * 64
    for rec in chain["records"]:
        r = copy.deepcopy(rec)
        # Bind the re-signed foreseen file (its bytes changed with the new footer).
        if r.get("foreseen_changes_sha256") == chain["foreseen_sha256"]:
            r["foreseen_changes_sha256"] = new_sha
        if isinstance(r.get("foreseen"), dict) and r["foreseen"].get("sha256") == chain["foreseen_sha256"]:
            r["foreseen"]["sha256"] = new_sha
        r["prev_record_sha256"] = prev
        body = canonicalize(unsigned(r))
        sigs = []
        for s in rec["signature"]:
            ns = {k: v for k, v in s.items() if k not in ("alg", "sig")}
            key = approver if s.get("role") == "approver" else cell
            ns["alg"] = pqsig.PROFILE_HYBRID
            ns["pq_kid"] = key.pq_kid
            ns["sig"] = key.sign(body)
            sigs.append(ns)
        r["signature"] = sigs
        prev = hashlib.sha256(canonicalize(r)).hexdigest()
        out_records.append(r)

    doc = {
        "note": "pqc-hybrid-v1 re-signing of change-chain.json; throwaway test keys",
        "cell_pub": cell.public.to_json(),
        "cell_pub_jwk": cell.public.okp_jwk(),
        "approver_id": chain["approver_id"],
        "approver_pub": approver.public.to_json(),
        "foreseen_pub": integrator.public.to_json(),
        "foreseen_yaml": foreseen_yaml,
        "foreseen_sha256": new_sha,
        "records": out_records,
        "record_hashes": [hashlib.sha256(canonicalize(r)).hexdigest() for r in out_records],
        # Cell key's Ed25519 half signing record 1 alone: what a downgrade attack would produce.
        "record_1_ed25519_only_from_hybrid_key": None,
    }
    r1 = copy.deepcopy(out_records[0])
    r1["signature"] = [{"alg": "ed25519", "kid": "cell-eu-1", "sig": pqsig.b64(cell.sign_ed25519_only(canonicalize(unsigned(r1))))}]
    doc["record_1_ed25519_only_from_hybrid_key"] = r1
    (HERE / "change-chain-hybrid.json").write_text(json.dumps(doc, indent=2) + "\n")
    print("wrote", HERE)


if __name__ == "__main__":
    main()
