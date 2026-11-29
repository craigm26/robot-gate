//! The Rust verifier must agree with the website (TypeScript) and robot-gate (Python).
//! The fixtures in tests/data are the website's own test fixtures, signed by robot-gate,
//! plus RFC 8785 vectors produced by the website's `canonicalize` and the live sample
//! passport and log.

use graft_verify::*;
use serde_json::{json, Value};

fn data(name: &str) -> Value {
    let p = format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap()
}

#[test]
fn canonical_json_matches_the_website_byte_for_byte() {
    for v in data("jcs-vectors.json").as_array().unwrap() {
        let text = v["text"].as_str().unwrap();
        let parsed: Value = serde_json::from_str(text).unwrap();
        match v["canonical"].as_str() {
            Some(want) => assert_eq!(canonicalize(&parsed).unwrap(), want, "input {text}"),
            None => assert!(canonicalize(&parsed).is_err(), "input {text} must be refused"),
        }
    }
}

#[test]
fn sample_passport_verifies_and_is_in_the_live_log() {
    let p = data("cell_passport.json");
    let keys = public_jwks(&data("cell_passport_key.json")).unwrap();
    let c = check_passport(&p, &keys[0]).unwrap();
    assert_eq!(c.passport_sha256, "sha256:fb0a81251f7f5e94fc5f1054bcb0bf05d11c45d04b78d9322a6248dd9068335b");
    assert_eq!(c.kid, "jOGvTu1ssGooIxV5DDw5xrg-ZDo6aU5Zw48TgYhBicg");
    let log = data("log-entries-2026-11-28.json");
    let entries = log["entries"].as_array().unwrap();
    let head = verify_chain(entries).unwrap();
    assert_eq!(head.head_hash, "sha256:d28b2cbd41b9e9a1158cefa77398d344ced04edfc29c4b6e44ccaf178830badb");
    assert!(find_entry(entries, &c.passport_sha256).is_some());
}

#[test]
fn fixture_passports_and_revision_chain() {
    let f = data("passport-log.json");
    let p1 = check_passport(&f["p1"], &f["jwk"]).unwrap();
    let p2 = check_passport(&f["p2"], &f["jwk"]).unwrap();
    let u = check_passport(&f["unicode"], &f["jwk"]).unwrap();
    assert_eq!(p1.sequence_number, 1);
    assert_eq!(p2.sequence_number, 2);
    assert_eq!(u.sequence_number, 1);
    check_revision(&p1, &p2).unwrap();
    assert!(check_revision(&p2, &p1).is_err());
    // Wrong key: same message as the website.
    let e = check_passport(&f["p1"], &f["other_jwk"]).unwrap_err();
    assert!(e[0].starts_with("no Ed25519 signature by key "), "{e:?}");
}

#[test]
fn tampering_is_caught_with_the_websites_words() {
    let f = data("passport-log.json");
    let mut p = f["p1"].clone();
    p["cell"]["organization"] = json!("Someone Else");
    assert_eq!(check_passport(&p, &f["jwk"]).unwrap_err(), vec!["passport_sha256 does not match the passport; it was changed after it was built"]);

    let mut p = f["p1"].clone();
    let sig = p["signature"][0]["sig"].as_str().unwrap().to_string();
    let flipped = if sig.starts_with('A') { format!("B{}", &sig[1..]) } else { format!("A{}", &sig[1..]) };
    p["signature"][0]["sig"] = json!(flipped);
    assert_eq!(check_passport(&p, &f["jwk"]).unwrap_err(), vec!["the Ed25519 signature does not match this passport and key"]);

    let mut p = f["p1"].clone();
    p["safety_boundary"]["software_pl_sil_credit"] = json!(1);
    let e = check_passport(&p, &f["jwk"]).unwrap_err();
    assert!(e.iter().any(|m| m.starts_with("safety_boundary must state 0 PL/SIL credit")), "{e:?}");

    let mut p = f["p1"].clone();
    p["cell"]["rrn"] = json!("RRN-15");
    assert!(check_passport(&p, &f["jwk"]).unwrap_err().iter().any(|m| m.starts_with("cell.rrn must be")));

    let mut jwk = f["jwk"].clone();
    jwk["d"] = json!("private");
    assert!(check_passport(&f["p1"], &jwk).unwrap_err().iter().any(|m| m.contains("private key material")));
}

#[test]
fn rrn_passport_verifies() {
    let f = data("published.json");
    let c = check_passport(&f["p_rrn"], &f["rrn_jwk"]).unwrap();
    assert_eq!(c.sequence_number, 1);
    check_passport(&f["p1"], &f["jwk"]).unwrap();
}

#[test]
fn signer_files_follow_rcan_8_6() {
    let f = data("signers.json");
    let domain = "valley-cobot.example";
    let keys = parse_signer_file(&f["file"], domain).unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].thumb, "SnLpVxA47aiSO_UQd_xLOJ7OrbgQzeDnYi6T3s6JC2Q");
    // The proof binds the key to one domain.
    let e = parse_signer_file(&f["file"], "attacker.example").unwrap_err();
    assert!(e.contains("domain_proof is missing or is not a signature by this key"), "{e}");
    // Keys may not live more than 365 days.
    assert!(parse_signer_file(&f["toolong"], domain).unwrap_err().contains("more than 365 days"));
    // Other key types are skipped, not fatal.
    assert!(!parse_signer_file(&f["mixed"], domain).unwrap().is_empty());

    // A passport counts if the key was valid when it was signed, even after revocation...
    let revoked = parse_signer_file(&f["revoked"], domain).unwrap();
    let c = check_passport(&f["passport"], &json!({"kty": "OKP", "crv": "Ed25519", "x": revoked[0].x})).unwrap();
    assert!(revoked[0].valid_at(c.issued_at.unwrap()));
    // ...and not if it was signed after the revocation.
    let late = check_passport(&f["passport_after_revocation"], &json!({"kty": "OKP", "crv": "Ed25519", "x": revoked[0].x})).unwrap();
    assert!(!revoked[0].valid_at(late.issued_at.unwrap()));
}

#[test]
fn a_rewritten_log_is_caught() {
    let f = data("log-entries-2026-11-28.json");
    let mut entries = f["entries"].as_array().unwrap().clone();
    entries[0]["logged_at"] = json!("2026-01-01T00:00:00Z");
    assert!(verify_chain(&entries).unwrap_err().contains("entry_hash does not match"));
    let mut entries = f["entries"].as_array().unwrap().clone();
    entries[0]["log_index"] = json!(2);
    assert!(verify_chain(&entries).unwrap_err().contains("missing or out of order"));
}

#[test]
fn times() {
    assert_eq!(parse_time("1970-01-01"), Some(0));
    assert_eq!(parse_time("2026-11-28T06:15:01Z"), Some(1_795_846_501));
    assert_eq!(parse_time("2026-11-28T06:15:01.250Z"), Some(1_795_846_501));
    assert_eq!(parse_time("2026-11-27T22:15:01-08:00"), Some(1_795_846_501));
    assert_eq!(parse_time("2026-13-01"), None);
    assert_eq!(parse_time("yesterday"), None);
}

#[test]
fn private_keys_are_refused_as_key_files() {
    assert!(public_jwks(&json!({"kty": "OKP", "crv": "Ed25519", "x": "a", "d": "b"})).is_err());
    assert!(public_jwks(&json!({"pem": "-----BEGIN PRIVATE KEY-----\nabc"})).is_err());
}
