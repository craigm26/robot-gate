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


# ---------------------------------------------------------------- ROBOT.md footer (robot-md v=3 / v=2)

import os  # noqa: E402
import sys  # noqa: E402

MANIFEST_FX = VECTORS / "manifest"
GATEWAY_SRC = Path(os.path.expanduser(os.environ.get("ROBOT_MD_GATEWAY_SRC", "~/projects/robot-md-gateway-pq-wt/src")))
ROBOT_MD_SRC = Path(os.path.expanduser(os.environ.get("ROBOT_MD_SRC", "~/projects/robot-md-pq-wt/cli/src")))


def _import_from(monkeypatch: pytest.MonkeyPatch, src: Path, module: str):
    """Import ``module`` from the sibling worktree ``src``, not from site-packages.

    The venv may hold an older released robot_md_gateway / robot_md that other tests import first.
    For this test only, the package's cached modules are set aside and ``src`` goes first on
    sys.path (lazy imports inside the package need it too); monkeypatch restores both afterwards.
    """
    import importlib

    top = module.split(".")[0]
    if not (src / top).is_dir():
        pytest.skip(f"{src} not present (set ROBOT_MD_GATEWAY_SRC / ROBOT_MD_SRC)")
    for k in [k for k in sys.modules if k == top or k.startswith(top + ".")]:
        monkeypatch.delitem(sys.modules, k)
    monkeypatch.syspath_prepend(str(src))
    mod = importlib.import_module(module)
    assert Path(mod.__file__).resolve().is_relative_to(src.resolve()), mod.__file__
    return mod


def test_robot_gate_footer_matches_robot_md_byte_for_byte() -> None:
    from robot_gate import manifest as m

    text = (MANIFEST_FX / "robot_gate_v3.ROBOT.md").read_text()
    assert m.MANIFEST_SIG_CONTEXT == b"robot-md/manifest-signature/v2\n"
    match = m.SIG_RE.search(text)
    assert match and match.group("v") == "3" and match.group("pq_kid")
    assert text.endswith(f"\n<!-- ROBOT-MD-SIG v=3 kid={match.group('kid')} pq_kid={match.group('pq_kid')} sig={match.group('sig')} -->\n")


@pytest.mark.parametrize(
    ("manifest", "key", "profile", "version"),
    [
        ("robot_md_v3.ROBOT.md", "robot_md_hybrid.pub.json", "pqc-hybrid-v1", "3"),
        ("robot_gate_v3.ROBOT.md", "robot_gate_hybrid.pub.json", "pqc-hybrid-v1", "3"),
        ("js_v3.ROBOT.md", "js_hybrid.pub.json", "pqc-hybrid-v1", "3"),
        ("robot_md_v2.ROBOT.md", "robot_md_ed25519.pub.json", "ed25519", "2"),
        ("legacy_unversioned.ROBOT.md", "legacy_ed25519.pub.json", "ed25519", "legacy"),
    ],
)
def test_footer_versions_verify_with_profile(manifest: str, key: str, profile: str, version: str) -> None:
    from robot_gate.manifest import verify_manifest_signature

    res = verify_manifest_signature(MANIFEST_FX / manifest, MANIFEST_FX / key)
    assert res.valid, res.reason
    assert res.profile == profile and res.footer_version == version
    strict = verify_manifest_signature(MANIFEST_FX / manifest, MANIFEST_FX / key, require_pq=True)
    assert strict.valid is (profile == "pqc-hybrid-v1")


def test_v2_and_legacy_footers_rejected_from_a_hybrid_key(tmp_path: Path) -> None:
    """No downgrade: an Ed25519-only footer (v=2 or unversioned) by a key with an ML-DSA-65 half."""
    from robot_gate.manifest import MANIFEST_SIG_CONTEXT, sign_manifest, verify_manifest_signature

    priv, pub = tmp_path / "k.key.json", tmp_path / "k.pub.json"
    pqsig.generate_keypair_files(priv, pub)
    key = pqsig.load_signing_key(priv)
    m = tmp_path / "ROBOT.md"
    m.write_text("---\nrobot_md_version: '1.1'\n---\n# cell\n")
    sign_manifest(m, priv, "cell-1")
    assert verify_manifest_signature(m, pub).profile == "pqc-hybrid-v1"
    body = m.read_text().split("\n<!-- ROBOT-MD-SIG")[0]
    ed_v2 = base64.b64encode(key.sign_ed25519_only(MANIFEST_SIG_CONTEXT + body.encode())).decode()
    m.write_text(f"{body}\n<!-- ROBOT-MD-SIG v=2 kid=cell-1 sig={ed_v2} -->\n")
    assert not verify_manifest_signature(m, pub).valid
    ed_legacy = base64.b64encode(key.sign_ed25519_only(body.encode())).decode()
    m.write_text(f"{body}\n<!-- ROBOT-MD-SIG kid=cell-1 sig={ed_legacy} -->\n")
    assert not verify_manifest_signature(m, pub).valid
    # Hybrid value relabelled v=2, or a v=3 footer stripped of pq_kid.
    sign_manifest(m, priv, "cell-1")
    t = m.read_text()
    m.write_text(t.replace("v=3 ", "v=2 "))
    assert not verify_manifest_signature(m, pub).valid
    m.write_text(t.replace(f" pq_kid={key.pq_kid}", ""))
    assert not verify_manifest_signature(m, pub).valid
    # Body tamper.
    m.write_text(t.replace("# cell", "# cel1"))
    assert not verify_manifest_signature(m, pub).valid


@pytest.mark.parametrize(
    ("manifest", "key", "kid"),
    [("robot_gate_v3.ROBOT.md", "robot_gate_hybrid.pub.json", "robot-gate-test-1"), ("js_v3.ROBOT.md", "js_hybrid.pub.json", "js-test-1")],
    ids=["python-signed", "js-signed"],
)
def test_robot_gate_signed_manifest_verifies_in_robot_md_gateway(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, manifest: str, key: str, kid: str
) -> None:
    from robot_gate.manifest import sign_manifest

    gw = _import_from(monkeypatch, GATEWAY_SRC, "robot_md_gateway.manifest_provenance")
    pub = pqsig.load_public_keys(MANIFEST_FX / key)

    class Resolver:
        def __init__(self, kid: str, pub: pqsig.PublicKeys) -> None:
            self.kid, self.pub = kid, pub

        def resolve_public_key_pem(self, k: str) -> bytes | None:
            return self.pub.to_pem() if k == self.kid else None

        def resolve_pq_public_key(self, k: str) -> bytes | None:
            return self.pub.ml_dsa_pub if k == self.kid else None

    res = gw.verify_manifest(MANIFEST_FX / manifest, resolver=Resolver(kid, pub), require_pq=True)
    assert res.accepted and res.profile == "pqc-hybrid-v1", res.reason

    # Live: robot-gate signs now; the gateway accepts it, and refuses a body tamper.
    priv, livepub = tmp_path / "k.key.json", tmp_path / "k.pub.json"
    pqsig.generate_keypair_files(priv, livepub)
    m = tmp_path / "ROBOT.md"
    m.write_text("---\nrobot_md_version: '1.1'\n---\n# live cell\n\n")
    sign_manifest(m, priv, "live-1")
    r = Resolver("live-1", pqsig.load_public_keys(livepub))
    assert gw.verify_manifest(m, resolver=r, require_pq=True).accepted
    m.write_text(m.read_text().replace("live cell", "live ce11"))
    assert not gw.verify_manifest(m, resolver=r).accepted


def test_robot_gate_signed_manifest_verifies_in_robot_md_and_robot_md_signed_in_robot_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    ms = _import_from(monkeypatch, ROBOT_MD_SRC, "robot_md.manifest_sig")
    sg = _import_from(monkeypatch, ROBOT_MD_SRC, "robot_md.signing")
    pub = pqsig.load_public_keys(MANIFEST_FX / "robot_gate_hybrid.pub.json")
    ok, kid = ms.verify_manifest_text(
        (MANIFEST_FX / "robot_gate_v3.ROBOT.md").read_text(),
        Ed25519PublicKey.from_public_bytes(pub.ed25519_raw),
        pub.ml_dsa_pub,
        require_pq=True,
    )
    assert ok and kid == "robot-gate-test-1", kid

    # Live: robot-md signs now, robot-gate verifies.
    from robot_gate.manifest import verify_manifest_signature

    kp = sg.generate_keypair()
    m = tmp_path / "ROBOT.md"
    m.write_text(ms.signed_manifest_text("---\nrobot_md_version: '1.1'\n---\n# live\n", kp, kid="live-1"))
    p = tmp_path / "k.pub.json"
    p.write_text(json.dumps({
        "ed25519": {"pub": base64.b64encode(kp.ed25519_pub).decode()},
        "ml_dsa": {"pub": base64.b64encode(kp.ml_dsa.public_key_bytes).decode()},
        "pq_kid": kp.pq_kid,
    }))
    res = verify_manifest_signature(m, p, require_pq=True)
    assert res.valid and res.profile == "pqc-hybrid-v1" and res.footer_version == "3", res.reason
