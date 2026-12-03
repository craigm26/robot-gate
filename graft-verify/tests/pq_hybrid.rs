//! pqc-hybrid-v1 (Ed25519 + ML-DSA-65): cross-implementation vectors and the no-downgrade policy.
//!
//! `tests/data/pq/python_vectors.json` is signed by robot-gate (Python, `robot_gate.pqsig`,
//! OpenSSL ML-DSA-65); `js_vectors.json` by the Workbench JS (`@noble/post-quantum`).
//! The record fixtures (`cell_passport_hybrid.json`, `change-chain-hybrid.json`) are the legacy
//! fixtures re-signed by Python with throwaway hybrid keys (see make_hybrid_record_fixtures.py).

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use graft_verify::*;
use serde_json::{json, Value};

fn pq_path(name: &str) -> String {
    format!("{}/tests/data/pq/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn pq_data(name: &str) -> Option<Value> {
    std::fs::read_to_string(pq_path(name)).ok().map(|t| serde_json::from_str(&t).unwrap())
}

fn data(name: &str) -> Value {
    let p = format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap()
}

fn key_of(doc: &Value) -> String {
    let mut keys = parse_public_keys_value(doc).unwrap();
    assert_eq!(keys.len(), 1);
    keys.remove(0)
}

fn run_vectors(file: &str) -> usize {
    let Some(v) = pq_data(file) else {
        println!("{file} not present; skipped (the parent re-runs once it is written)");
        return 0;
    };
    assert_eq!(v["profile"], "pqc-hybrid-v1");
    let msg = STANDARD.decode(v["msg_b64"].as_str().unwrap()).unwrap();
    let hybrid = key_of(&v["hybrid_public_key"]);
    let legacy = key_of(&v["legacy_public_key"]);
    assert!(key_has_pq(&hybrid));
    assert!(!key_has_pq(&legacy));
    assert_eq!(key_pq_kid(&hybrid).unwrap(), v["hybrid_public_key"]["pq_kid"].as_str().unwrap());
    // The JWK form of the same key gives the same key string.
    if v.get("hybrid_public_jwk").is_some_and(|j| !j.is_null()) {
        assert_eq!(key_of(&v["hybrid_public_jwk"]), hybrid);
    }
    let cases = v["cases"].as_array().unwrap();
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let key = if c["key"] == "hybrid" { &hybrid } else { &legacy };
        let res = verify_sig(key, c["sig"].as_str().unwrap(), c["alg"].as_str(), None, &msg, false);
        match c["expect"].as_str().unwrap() {
            "ok" => assert_eq!(res.as_deref().ok(), c["profile"].as_str(), "{file} {name}: {res:?}"),
            _ => assert!(res.is_err(), "{file} {name} must be rejected"),
        }
        if let Some(rp) = c.get("require_pq_expect").and_then(Value::as_str) {
            let r = verify_sig(key, c["sig"].as_str().unwrap(), c["alg"].as_str(), None, &msg, true);
            assert_eq!(rp == "ok", r.is_ok(), "{file} {name} with require_pq: {r:?}");
        }
    }
    cases.len()
}

#[test]
fn python_signed_vectors_verify_in_rust() {
    let n = run_vectors("python_vectors.json");
    assert!(n >= 7, "python_vectors.json must be present and complete");
}

#[test]
fn js_signed_vectors_verify_in_rust() {
    run_vectors("js_vectors.json");
}

#[test]
fn stripped_ml_dsa_half_is_a_rejected_downgrade() {
    let v = pq_data("python_vectors.json").unwrap();
    let msg = STANDARD.decode(v["msg_b64"].as_str().unwrap()).unwrap();
    let hybrid = key_of(&v["hybrid_public_key"]);
    let sig = v["cases"][0]["sig"].as_str().unwrap();
    let ed_half = sig.split('.').nth(1).unwrap();
    // The Ed25519 half alone is a valid Ed25519 signature, but the key has an ML-DSA-65 half.
    assert!(ed25519_verify(key_x(&hybrid), ed_half, &msg));
    let e = verify_sig(&hybrid, ed_half, Some("Ed25519"), None, &msg, false).unwrap_err();
    assert!(e.contains("downgrade"), "{e}");
    let e = verify_sig(&hybrid, ed_half, None, None, &msg, false).unwrap_err();
    assert!(e.contains("downgrade"), "{e}");
    // Wrong pq_kid on a hybrid entry is rejected.
    let e = verify_sig(&hybrid, sig, Some("pqc-hybrid-v1"), Some("00000000"), &msg, false).unwrap_err();
    assert!(e.contains("pq_kid"), "{e}");
}

#[test]
fn hybrid_passport_verifies_with_profile() {
    let p = pq_data("cell_passport_hybrid.json").unwrap();
    let key_doc = pq_data("cell_passport_hybrid_key.json").unwrap();
    let jwks = public_jwks(&key_doc).unwrap();
    assert!(jwks[0].get("pqc_public_key").is_some());
    let c = check_passport(&p, &jwks[0]).unwrap();
    assert_eq!(c.profile, "pqc-hybrid-v1");
    assert_eq!(c.pq_kid.as_deref(), key_doc["pq_kid"].as_str());
    assert!(check_passport_opts(&p, &jwks[0], true).is_ok());

    // Tampered ML-DSA half: rejected.
    let mut t = p.clone();
    let sig = t["signature"][0]["sig"].as_str().unwrap().to_string();
    let parts: Vec<&str> = sig.split('.').collect();
    let mut ml = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
    ml[100] ^= 1;
    t["signature"][0]["sig"] = json!(format!("{}.{}.{}", parts[0], parts[1], URL_SAFE_NO_PAD.encode(&ml)));
    let e = check_passport(&t, &jwks[0]).unwrap_err();
    assert!(e[0].contains("ML-DSA-65 half invalid"), "{e:?}");

    // Stripped to its Ed25519 half and relabelled: rejected because the key is hybrid.
    let mut s = p.clone();
    s["signature"][0] = json!({"alg": "Ed25519", "kid": p["signature"][0]["kid"], "sig": parts[1]});
    let e = check_passport(&s, &jwks[0]).unwrap_err();
    assert!(e[0].contains("downgrade"), "{e:?}");

    // A hybrid passport with an Ed25519-only key: rejected (needs the ML-DSA-65 public key).
    let ed_only = json!({"kty": "OKP", "crv": "Ed25519", "x": jwks[0]["x"]});
    let e = check_passport(&p, &ed_only).unwrap_err();
    assert!(e[0].contains("ML-DSA-65 public key"), "{e:?}");
}

#[test]
fn legacy_passport_is_classical_only_and_require_pq_rejects_it() {
    let p = data("cell_passport.json");
    let keys = public_jwks(&data("cell_passport_key.json")).unwrap();
    let c = check_passport(&p, &keys[0]).unwrap();
    assert_eq!(c.profile, "ed25519");
    assert!(c.pq_kid.is_none());
    let e = check_passport_opts(&p, &keys[0], true).unwrap_err();
    assert!(e[0].contains("require-pq"), "{e:?}");
    // The same Ed25519 key, now published with an ML-DSA-65 half: the legacy passport no
    // longer verifies (anti-downgrade), as the signer has moved to hybrid.
    let v = pq_data("python_vectors.json").unwrap();
    let mut k = keys[0].clone();
    k["pqc_public_key"] = v["hybrid_public_jwk"]["pqc_public_key"].clone();
    let e = check_passport(&p, &k).unwrap_err();
    assert!(e[0].contains("downgrade"), "{e:?}");
}

#[test]
fn wasm_op13_applies_the_policy_and_op4_is_unchanged() {
    let p = pq_data("cell_passport_hybrid.json").unwrap();
    let jwk = &public_jwks(&pq_data("cell_passport_hybrid_key.json").unwrap()).unwrap()[0];
    let req = json!({"doc": p, "x": jwk["x"], "pqc_public_key": jwk["pqc_public_key"]});
    let r = wasm::dispatch(13, &req);
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["profile"], "pqc-hybrid-v1");
    // Without the ML-DSA-65 key the hybrid entry cannot verify.
    let r = wasm::dispatch(13, &json!({"doc": p, "x": jwk["x"]}));
    assert_eq!(r["ok"], false, "{r}");

    let legacy = data("cell_passport.json");
    let lk = &public_jwks(&data("cell_passport_key.json")).unwrap()[0];
    let r = wasm::dispatch(13, &json!({"doc": legacy, "x": lk["x"]}));
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["profile"], "ed25519");
    let r = wasm::dispatch(13, &json!({"doc": legacy, "x": lk["x"], "require_pq": true}));
    assert_eq!(r["ok"], false);
    let r = wasm::dispatch(13, &json!({"doc": legacy, "x": lk["x"], "pqc_public_key": jwk["pqc_public_key"]}));
    assert_eq!(r["ok"], false, "downgrade must be rejected: {r}");
    // Op 4 is the old Ed25519-only check.
    let r = wasm::dispatch(4, &json!({"doc": legacy, "x": lk["x"]}));
    assert_eq!(r["ok"], true);
    // Op 1 reports the profile.
    let r = wasm::dispatch(1, &json!({"passport": p, "jwk": jwk}));
    assert_eq!(r["value"]["profile"], "pqc-hybrid-v1", "{r}");
    let r = wasm::dispatch(8, &json!({}));
    assert_eq!(r["version"], env!("CARGO_PKG_VERSION"));
}

fn hybrid_chain_opts(f: &Value) -> ChangeVerifyOptions {
    ChangeVerifyOptions {
        cell_pubkeys: parse_public_keys_value(&f["cell_pub"]).unwrap(),
        approver_pubkeys: vec![(
            Some(f["approver_id"].as_str().unwrap().to_string()),
            key_of(&f["approver_pub"]),
        )],
        foreseen_bytes: Some(f["foreseen_yaml"].as_str().unwrap().as_bytes().to_vec()),
        foreseen_pubkeys: parse_public_keys_value(&f["foreseen_pub"]).unwrap(),
        require_approver_keys: true,
        ..Default::default()
    }
}

#[test]
fn hybrid_change_chain_verifies_and_reports_profile() {
    let f = pq_data("change-chain-hybrid.json").unwrap();
    let records = f["records"].as_array().unwrap();
    let opts = hybrid_chain_opts(&f);
    let c = verify_change_chain(records, &opts).unwrap();
    assert_eq!(c.signature_profile.as_deref(), Some("pqc-hybrid-v1"));
    assert_eq!(c.foreseen_file_signature_valid, Some(true));
    assert_eq!(c.head_sha256, f["record_hashes"].as_array().unwrap().last().unwrap().as_str().unwrap());
    assert!(c.records.iter().all(|r| r.signature_profile.as_deref() == Some("pqc-hybrid-v1")));
    assert_eq!(c.approver_decisions[0].approver_signature_verified, Some(true));
    // require_pq: hybrid passes.
    let strict = ChangeVerifyOptions { require_pq: true, ..hybrid_chain_opts(&f) };
    verify_change_chain(records, &strict).unwrap();
    // The JWK form of the cell key works too.
    let jwk_opts = ChangeVerifyOptions { cell_pubkeys: parse_public_keys_value(&f["cell_pub_jwk"]).unwrap(), ..hybrid_chain_opts(&f) };
    verify_change_chain(records, &jwk_opts).unwrap();
}

#[test]
fn hybrid_change_record_tamper_and_downgrade_are_rejected() {
    let f = pq_data("change-chain-hybrid.json").unwrap();
    let opts = hybrid_chain_opts(&f);
    let r1 = &f["records"][0];
    let checked = verify_change_record(r1, &opts).unwrap();
    assert_eq!(checked.signature_alg, "pqc-hybrid-v1");

    // Tamper the ML-DSA half.
    let mut t = r1.clone();
    let sig = t["signature"][0]["sig"].as_str().unwrap().to_string();
    let parts: Vec<&str> = sig.split('.').collect();
    let mut ml = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
    ml[7] ^= 0x80;
    t["signature"][0]["sig"] = json!(format!("{}.{}.{}", parts[0], parts[1], URL_SAFE_NO_PAD.encode(&ml)));
    let e = verify_change_record(&t, &opts).unwrap_err();
    assert!(e[0].contains("ML-DSA-65 half invalid"), "{e:?}");

    // Drop the ML-DSA half entirely.
    let mut d = r1.clone();
    d["signature"][0]["sig"] = json!(format!("{}.{}.", parts[0], parts[1]));
    assert!(verify_change_record(&d, &opts).is_err());

    // Ed25519-only signature made by the hybrid cell key: downgrade, rejected.
    let e = verify_change_record(&f["record_1_ed25519_only_from_hybrid_key"], &opts).unwrap_err();
    assert!(e[0].contains("downgrade"), "{e:?}");
}

#[test]
fn legacy_change_chain_is_classical_only_and_require_pq_rejects_it() {
    let f = data("change-chain.json");
    let records = f["records"].as_array().unwrap();
    let opts = ChangeVerifyOptions {
        cell_pubkeys: parse_public_keys_text(f["cell_pub_pem"].as_str().unwrap()).unwrap(),
        approver_pubkeys: vec![(
            Some(f["approver_id"].as_str().unwrap().to_string()),
            parse_public_keys_text(f["approver_pub_pem"].as_str().unwrap()).unwrap().remove(0),
        )],
        require_approver_keys: true,
        ..Default::default()
    };
    let c = verify_change_chain(records, &opts).unwrap();
    assert_eq!(c.signature_profile.as_deref(), Some("ed25519"));
    let strict = ChangeVerifyOptions { require_pq: true, ..opts };
    let e = verify_change_chain(records, &strict).unwrap_err();
    assert!(e.errors[0].contains("require-pq"), "{e:?}");
}

#[test]
fn hybrid_foreseen_footer() {
    let f = pq_data("change-chain-hybrid.json").unwrap();
    let keys = parse_public_keys_value(&f["foreseen_pub"]).unwrap();
    let raw = f["foreseen_yaml"].as_str().unwrap().as_bytes();
    let c = verify_foreseen_file(raw, &keys);
    assert_eq!(c.status, "valid");
    assert_eq!(c.profile.as_deref(), Some("pqc-hybrid-v1"));
    assert_eq!(verify_foreseen_file_opts(raw, &keys, true).status, "valid");
    // Tamper the body.
    let t = f["foreseen_yaml"].as_str().unwrap().replacen("kind: task", "kind: tasks", 1);
    assert_eq!(verify_foreseen_file(t.as_bytes(), &keys).status, "invalid_signature");
    // Legacy footer under require_pq.
    let lf = data("change-chain.json");
    let lkeys = parse_public_keys_text(lf["foreseen_pub_pem"].as_str().unwrap()).unwrap();
    let lraw = lf["foreseen_yaml"].as_str().unwrap().as_bytes();
    let lc = verify_foreseen_file(lraw, &lkeys);
    assert_eq!((lc.status.as_str(), lc.profile.as_deref()), ("valid", Some("ed25519")));
    assert_eq!(verify_foreseen_file_opts(lraw, &lkeys, true).status, "invalid_signature");
}

#[test]
fn key_file_private_variant_reads_public_halves_only() {
    let v = pq_data("python_vectors.json").unwrap();
    let mut private = v["hybrid_public_key"].clone();
    private["ed25519"]["sec"] = json!("c2VjcmV0");
    private["ml_dsa"]["seed"] = json!("c2VlZA==");
    assert_eq!(key_of(&private), key_of(&v["hybrid_public_key"]));
    // A wrong pq_kid is refused.
    let mut bad = v["hybrid_public_key"].clone();
    bad["pq_kid"] = json!("deadbeef");
    assert!(parse_public_keys_value(&bad).is_err());
    // Private material inside a passport is still refused.
    let mut p = pq_data("cell_passport_hybrid.json").unwrap();
    p["leak"] = private;
    let jwk = &public_jwks(&pq_data("cell_passport_hybrid_key.json").unwrap()).unwrap()[0];
    let e = check_passport(&p, jwk).unwrap_err();
    assert!(e.iter().any(|m| m.contains("private key")), "{e:?}");
}
