"""pqc-hybrid-v1 (ML-DSA-65 + Ed25519): sign/verify, tamper, downgrade, legacy, --require-pq,
key upgrade, and cross-implementation vectors written by the Python and JS signers."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from robot_gate import pqsig
from robot_gate.passport import build_cell_passport, sign_cell_passport, verify_cell_passport

VECTORS = Path(__file__).resolve().parents[2] / "graft-verify" / "tests" / "data" / "pq"
MSG = b"graft pqc-hybrid-v1 test message"


def _legacy_pem_pair(tmp_path: Path) -> tuple[Path, Path, Ed25519PrivateKey]:
    key = Ed25519PrivateKey.generate()
    priv = tmp_path / "legacy.key.pem"
    pub = tmp_path / "legacy.pub.pem"
    priv.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    pub.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    return priv, pub, key


def _swap_half(value: str, which: int) -> str:
    parts = value.split(".")
    raw = bytearray(base64.urlsafe_b64decode(parts[which] + "=" * (-len(parts[which]) % 4)))
    raw[5] ^= 0x01
    parts[which] = base64.urlsafe_b64encode(bytes(raw)).decode().rstrip("=")
    return ".".join(parts)


# ---------------------------------------------------------------- primitive


def test_hybrid_sign_verify_and_key_sizes() -> None:
    key = pqsig.generate_signing_key()
    assert key.is_hybrid and len(key.public.ml_dsa_pub) == 1952 and len(key.public.pq_kid) == 8
    value = key.sign(MSG)
    assert value.startswith("pqc-hybrid-v1.") and value.count(".") == 2
    ed, ml = pqsig.split_hybrid(value)
    assert len(ed) == 64 and len(ml) == 3309
    res = pqsig.verify(key.public, MSG, value, alg="pqc-hybrid-v1", pq_kid=key.public.pq_kid)
    assert res.ok and res.profile == "pqc-hybrid-v1" and not res.classical_only
    assert pqsig.verify(key.public, MSG, value, require_pq=True).ok
    assert not pqsig.verify(key.public, MSG + b"x", value).ok


@pytest.mark.parametrize("which", [1, 2], ids=["ed25519_half", "ml_dsa_half"])
def test_tampered_half_rejected(which: int) -> None:
    key = pqsig.generate_signing_key()
    res = pqsig.verify(key.public, MSG, _swap_half(key.sign(MSG), which))
    assert not res.ok


def test_stripped_ml_dsa_half_is_a_rejected_downgrade() -> None:
    key = pqsig.generate_signing_key()
    ed, _ml = pqsig.split_hybrid(key.sign(MSG))
    # Ed25519 half presented on its own, as a legacy signature.
    for alg in ("ed25519", "Ed25519", None):
        res = pqsig.verify(key.public, MSG, base64.b64encode(ed).decode(), alg=alg)
        assert not res.ok and "downgrade" in res.reason
    # Hybrid string with the ML-DSA half dropped.
    assert not pqsig.verify(key.public, MSG, "pqc-hybrid-v1." + pqsig.b64url(ed) + ".").ok
    assert not pqsig.verify(key.public, MSG, "pqc-hybrid-v1." + pqsig.b64url(ed)).ok


def test_wrong_pq_kid_rejected() -> None:
    key = pqsig.generate_signing_key()
    assert not pqsig.verify(key.public, MSG, key.sign(MSG), pq_kid="00000000").ok


def test_legacy_record_verifies_as_classical_only_and_require_pq_rejects(tmp_path: Path) -> None:
    _priv, pub, key = _legacy_pem_pair(tmp_path)
    sig = base64.b64encode(key.sign(MSG)).decode()
    pk = pqsig.load_public_keys(pub)
    res = pqsig.verify(pk, MSG, sig, alg="ed25519")
    assert res.ok and res.profile == "ed25519" and res.classical_only
    assert "classical signature only" in res.note
    strict = pqsig.verify(pk, MSG, sig, alg="ed25519", require_pq=True)
    assert not strict.ok and "require-pq" in strict.reason


def test_legacy_pem_key_cannot_sign_new_records(tmp_path: Path) -> None:
    priv, _pub, _ = _legacy_pem_pair(tmp_path)
    with pytest.raises(pqsig.LegacySigningKeyError):
        pqsig.load_signing_key(priv).sign(MSG)


def test_keys_upgrade_keeps_ed25519_identity_and_adds_ml_dsa(tmp_path: Path) -> None:
    from robot_gate.cli import main

    priv, pub, key = _legacy_pem_pair(tmp_path)
    before = pqsig.jwk_thumbprint(pqsig.b64url(pqsig.load_public_keys(pub).ed25519_raw))
    assert main(["keys", "upgrade", "--key", str(priv)]) == 0
    new_priv = next(tmp_path.glob("*.key.json"))
    upgraded = pqsig.load_signing_key(new_priv)
    assert upgraded.is_hybrid
    assert pqsig.jwk_thumbprint(pqsig.b64url(upgraded.public.ed25519_raw)) == before
    raw = json.loads(new_priv.read_text())
    assert set(raw["ml_dsa"]) >= {"pub", "seed"} and raw["pq_kid"] == upgraded.public.pq_kid
    assert len(base64.b64decode(raw["ml_dsa"]["seed"])) == 32
    assert (new_priv.stat().st_mode & 0o077) == 0


def test_robot_md_expanded_ml_dsa_sec_is_accepted() -> None:
    pytest.importorskip("dilithium_py")
    from dilithium_py.ml_dsa import ML_DSA_65

    pk, sk = ML_DSA_65.keygen()
    ed = Ed25519PrivateKey.generate()
    doc = {
        "ed25519": {
            "pub": base64.b64encode(ed.public_key().public_bytes_raw()).decode(),
            "sec": base64.b64encode(ed.private_bytes_raw()).decode(),
        },
        "ml_dsa": {"pub": base64.b64encode(pk).decode(), "sec": base64.b64encode(sk).decode()},
    }
    key = pqsig.load_signing_key(doc)
    res = pqsig.verify(key.public, MSG, key.sign(MSG))
    assert res.ok and res.profile == "pqc-hybrid-v1"


# ---------------------------------------------------------------- documents


def test_doc_signature_list_hybrid_strip_and_split_forms() -> None:
    key = pqsig.generate_signing_key()
    ring = {pqsig.jwk_thumbprint(pqsig.b64url(key.public.ed25519_raw)): key.public.okp_jwk()}
    signed, kid = pqsig.sign_doc({"a": 1}, key)
    entry = signed["signature"][0]
    assert entry["alg"] == "pqc-hybrid-v1" and entry["pq_kid"] == key.public.pq_kid
    assert pqsig.verify_doc(signed, ring, require_pq=True).ok

    # Strip to an Ed25519-only entry: rejected (downgrade).
    ed, _ = pqsig.split_hybrid(entry["sig"])
    stripped = dict(signed, signature=[{"alg": "Ed25519", "kid": kid, "sig": pqsig.b64url(ed)}])
    assert not pqsig.verify_doc(stripped, ring).ok

    # bounded-embodiment's two-entry form (Envelope 0.2): both entries needed.
    split, _ = pqsig.sign_doc({"a": 1}, key, split=True)
    assert [e["alg"] for e in split["signature"]] == ["Ed25519", "ML-DSA-65"]
    ok = pqsig.verify_doc(split, ring)
    assert ok.ok and ok.profile == "pqc-hybrid-v1"
    assert not pqsig.verify_doc(dict(split, signature=split["signature"][:1]), ring).ok
    assert not pqsig.verify_doc(dict(split, signature=split["signature"][1:]), ring).ok


def test_passport_require_pq_and_strip(tmp_path: Path) -> None:
    priv, pub = tmp_path / "c.key.json", tmp_path / "c.pub.json"
    pqsig.generate_keypair_files(priv, pub)
    signed = sign_cell_passport(build_cell_passport(organization="Shop", embodiment="ur5e", robot_md_sha256="a" * 64), priv)
    res = verify_cell_passport(signed, pub, require_pq=True)
    assert res["valid"] and res["signature_profile"] == "pqc-hybrid-v1", res["errors"]

    ed, _ = pqsig.split_hybrid(signed["signature"][0]["sig"])
    stripped = dict(signed, signature=[{"alg": "Ed25519", "kid": signed["signature"][0]["kid"], "sig": pqsig.b64url(ed)}])
    assert verify_cell_passport(stripped, pub)["valid"] is False


def test_legacy_manifest_signature_classical_only_and_require_pq(tmp_path: Path) -> None:
    from robot_gate.manifest import verify_manifest_signature

    _priv, pub, key = _legacy_pem_pair(tmp_path)
    body = "---\nrobot_md_version: '1.1'\n---\n# cell\n"
    sig = base64.b64encode(key.sign(body.rstrip("\n").encode())).decode()
    manifest = tmp_path / "ROBOT.md"
    manifest.write_text(body + f"<!-- ROBOT-MD-SIG kid=legacy sig={sig} -->\n", encoding="utf-8")
    res = verify_manifest_signature(manifest, pub)
    assert res.valid and res.profile == "ed25519", res.reason
    assert not verify_manifest_signature(manifest, pub, require_pq=True).valid


def test_cli_passport_verify_require_pq_rejects_legacy(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from bounded_embodiment.signing import sign as be_sign

    from robot_gate.cli import main

    _priv, pub, key = _legacy_pem_pair(tmp_path)
    jwk = {
        "kty": "OKP",
        "crv": "Ed25519",
        "x": pqsig.b64url(key.public_key().public_bytes_raw()),
        "d": pqsig.b64url(key.private_bytes_raw()),
    }
    legacy = be_sign(build_cell_passport(organization="Shop", embodiment="ur5e", robot_md_sha256="b" * 64), jwk)
    f = tmp_path / "GRAFT_CELL_PASSPORT.json"
    f.write_text(json.dumps(legacy), encoding="utf-8")
    assert main(["passport", "verify", str(f), "--key", str(pub)]) == 0
    assert "classical signature only" in capsys.readouterr().out.lower()
    assert main(["passport", "verify", str(f), "--key", str(pub), "--require-pq"]) != 0

    hpriv, hpub = tmp_path / "h.key.json", tmp_path / "h.pub.json"
    pqsig.generate_keypair_files(hpriv, hpub)
    g = tmp_path / "hybrid_passport.json"
    g.write_text(json.dumps(sign_cell_passport(build_cell_passport(organization="Shop", embodiment="ur5e", robot_md_sha256="c" * 64), hpriv)))
    assert main(["passport", "verify", str(g), "--key", str(hpub), "--require-pq"]) == 0


# ---------------------------------------------------------------- cross-implementation vectors


@pytest.mark.parametrize("name", ["python_vectors.json", "js_vectors.json"])
def test_cross_implementation_vectors(name: str) -> None:
    path = VECTORS / name
    if not path.is_file():
        pytest.skip(f"{name} not generated")
    doc = json.loads(path.read_text())
    msg = base64.b64decode(doc["msg_b64"])
    keys = {"hybrid": pqsig.load_public_keys(doc["hybrid_public_key"]), "legacy": pqsig.load_public_keys(doc["legacy_public_key"])}
    assert pqsig.load_public_keys(doc["hybrid_public_jwk"]).pq_kid == keys["hybrid"].pq_kid
    for case in doc["cases"]:
        res = pqsig.verify(keys[case["key"]], msg, case["sig"], alg=case["alg"])
        assert res.ok == (case["expect"] == "ok"), (name, case["name"], res.reason)
        if res.ok:
            assert res.profile == case["profile"]
        if case.get("require_pq_expect") == "reject":
            assert not pqsig.verify(keys[case["key"]], msg, case["sig"], alg=case["alg"], require_pq=True).ok
