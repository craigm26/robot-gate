//! Tests for Wave 2 offline verifiers:
//! 1. Compliance Pack verifier (`verify_compliance_pack`, CLI `compliance-pack`, WASM op 11)
//! 2. Product Liability Directive (EU) 2024/2853 Redacted Evidence Bundle verifier
//!    (`verify_pld_bundle`, CLI `pld-bundle`, WASM op 12)

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use graft_verify::pld_bundle::parse_witness_jsonl;
use graft_verify::wasm::{verify_compliance_pack_json, verify_pld_bundle_json};
use graft_verify::*;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::process::Command;

fn change_fixture() -> Value {
    let p = format!("{}/tests/data/change-chain.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap()
}

fn passport_fixture() -> Value {
    let p = format!("{}/tests/data/passport-log.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap()
}

fn sample_hsb_eu() -> Value {
    json!({
        "schema_version": "0.1-draft",
        "status": "complete",
        "cell_id": "eu-cell-01",
        "embodiment": "so_arm101",
        "software_pl_sil_credit": 0,
        "non_safety_component_declaration": "Graft Robotics software is not a safety component under Regulation (EU) 2023/1230 and claims 0 PL/SIL credit.",
        "safety_plc": {
            "manufacturer": "Pilz",
            "model": "PNOZmulti 2 PNOZ m B0"
        },
        "estop_circuit": {
            "circuit_id": "ES-CELL-01",
            "standard": "ISO 13850",
            "stop_category": "0",
            "hardwired_independent_of_host": true,
            "actuators_power_removed": true
        },
        "functional_safety": {
            "standard": "ISO 13849-1:2023",
            "target_pl": "PLd",
            "category": "Cat 3"
        }
    })
}

fn sample_hsb_m5() -> Value {
    json!({
        "schema_version": "0.1-draft",
        "cell_id": "eu-cell-01",
        "declared_at": "2026-12-01T00:00:00Z",
        "declared_by": "Example Integrator GmbH",
        "risk_assessment_ref": "RA-2027-014 rev B",
        "software_layer": {
            "name": "robot-gate",
            "version": "0.4.0",
            "pl_sil_credit": "0",
            "is_safety_component": false,
            "is_iso_13850_estop": false,
            "role": "Deterministic pre-flight boundary check and signed audit record generation",
            "statement": "Software claims 0 PL/SIL credit and is not an ISO 13850 emergency stop."
        },
        "hardware_safety_system": {
            "safety_plc": {
                "manufacturer": "Pilz",
                "model": "PNOZmulti 2",
                "achieved_pl": "PL d"
            },
            "estop_circuits": [
                {
                    "circuit_id": "ES-CELL-01",
                    "standard": "ISO 13850:2015",
                    "stop_category": 0,
                    "channel_architecture": "Dual-channel Cat 3"
                }
            ],
            "protective_stops": []
        },
        "standards_referenced": ["EN ISO 10218-1:2025", "ISO 13850:2015"]
    })
}

fn sample_cyclonedx_sbom() -> Value {
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "components": [
            {"type": "library", "name": "robot-gate", "version": "0.4.0"},
            {"type": "library", "name": "graft-core", "version": "0.2.0"}
        ]
    })
}

fn sample_spdx_sbom() -> Value {
    json!({
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "eu-cell-01-sbom",
        "packages": [
            {"name": "robot-gate", "SPDXID": "SPDXRef-robot-gate"}
        ]
    })
}

fn build_manifest_with_files(
    bundle_files: Map<String, Value>,
    passport_sha: Option<&str>,
    passport_signed: bool,
    cell_jwk: Option<&Value>,
) -> Value {
    let mut m = Map::new();
    m.insert("schema_version".into(), json!("1.0.0"));
    m.insert("bundle_filename".into(), json!("graft-compliance-pack.zip"));
    m.insert("bundle_files".into(), Value::Object(bundle_files));
    if let Some(psha) = passport_sha {
        m.insert(
            "cell_passport".into(),
            json!({"passport_sha256": psha, "signed": passport_signed}),
        );
    }
    if let Some(jwk) = cell_jwk {
        m.insert(
            "clauses".into(),
            json!({
                "iso_10218_2025_cybersecurity": {
                    "controls": {
                        "ed25519_manifest_signature": {
                            "public_key_jwk": jwk
                        }
                    }
                }
            }),
        );
    }
    let body = Value::Object(m.clone());
    let digest = format!("sha256:{}", sha256_hex(canonicalize(&body).unwrap().as_bytes()));
    m.insert("manifest_sha256".into(), json!(digest));
    Value::Object(m)
}

#[test]
fn compliance_pack_verifies_full_eu_bundle_via_api_wasm_and_cli() {
    let cf = change_fixture();
    let pf = passport_fixture();

    let tmp = std::env::temp_dir().join(format!("graft_verify_pack_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let pack_dir = tmp.join("pack");
    std::fs::create_dir_all(pack_dir.join("evidence/.robot-gate/changes")).unwrap();

    let mut raw_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    raw_files.insert(
        "compliance_dossier.html".into(),
        b"<!doctype html><html><body>Graft Dossier</body></html>\n".to_vec(),
    );
    raw_files.insert(
        "GRAFT_CELL_PASSPORT.json".into(),
        serde_json::to_vec_pretty(&pf["p1"]).unwrap(),
    );
    raw_files.insert(
        "hardware_safety_boundary.json".into(),
        serde_json::to_vec_pretty(&sample_hsb_eu()).unwrap(),
    );
    raw_files.insert(
        "sbom.cdx.json".into(),
        serde_json::to_vec_pretty(&sample_cyclonedx_sbom()).unwrap(),
    );
    raw_files.insert(
        "evidence/foreseen_changes.yaml".into(),
        cf["foreseen_yaml"].as_str().unwrap().as_bytes().to_vec(),
    );
    let records = cf["records"].as_array().unwrap();
    let states = cf["states"].as_array().unwrap();
    for (i, rec) in records.iter().enumerate() {
        let seq = i + 1;
        raw_files.insert(
            format!("evidence/.robot-gate/changes/{seq}.json"),
            serde_json::to_vec_pretty(rec).unwrap(),
        );
        raw_files.insert(
            format!("evidence/.robot-gate/changes/{seq}.state.json"),
            serde_json::to_vec_pretty(&states[i]).unwrap(),
        );
    }

    let mut bundle_files_map = Map::new();
    let mut wasm_files_map = Map::new();
    for (rel, bytes) in &raw_files {
        let full_path = pack_dir.join(rel);
        if let Some(parent) = full_path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&full_path, bytes).unwrap();
        let sha = sha256_hex(bytes);
        bundle_files_map.insert(
            rel.clone(),
            json!({"sha256": sha, "size_bytes": bytes.len()}),
        );
        wasm_files_map.insert(
            rel.clone(),
            json!({"sha256": sha, "size_bytes": bytes.len()}),
        );
    }

    let manifest = build_manifest_with_files(
        bundle_files_map,
        pf["p1"]["passport_sha256"].as_str(),
        true,
        Some(&pf["jwk"]),
    );
    std::fs::write(
        pack_dir.join("compliance_manifest.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();

    // Write keys outside pack_dir (never inside pack_dir!)
    let passport_pub_path = tmp.join("passport_jwk.json");
    let cell_pub_path = tmp.join("cell.pub");
    let approver_pub_path = tmp.join("approver.pub");
    let foreseen_pub_path = tmp.join("integrator.pub");
    std::fs::write(&passport_pub_path, serde_json::to_vec_pretty(&pf["jwk"]).unwrap()).unwrap();
    std::fs::write(&cell_pub_path, cf["cell_pub_pem"].as_str().unwrap()).unwrap();
    std::fs::write(&approver_pub_path, cf["approver_pub_pem"].as_str().unwrap()).unwrap();
    std::fs::write(&foreseen_pub_path, cf["foreseen_pub_pem"].as_str().unwrap()).unwrap();

    // 1. CLI verification (human-readable + --json)
    let bin = env!("CARGO_BIN_EXE_graft-verify");
    let out = Command::new(bin)
        .args([
            "compliance-pack",
            pack_dir.to_str().unwrap(),
            "--pubkey",
            passport_pub_path.to_str().unwrap(),
            "--pubkey",
            cell_pub_path.to_str().unwrap(),
            "--approver-pubkey",
            &format!("role:cell_tech_shift_a={}", approver_pub_path.display()),
            "--foreseen-pubkey",
            foreseen_pub_path.to_str().unwrap(),
            "--require-approver-keys",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("PASS  compliance pack intact (13 file(s) hashed"));
    assert!(stdout.contains("PASS  private-key scan clean"));
    assert!(stdout.contains("PASS  cell passport verified"));
    assert!(stdout.contains("PASS  change chain intact (4 record(s)"));
    assert!(stdout.contains("PASS  hardware safety boundary valid"));
    assert!(stdout.contains("PASS  SBOM valid (CycloneDX 1.5, 2 component(s))"));
    assert!(!stdout.contains('\u{2014}'));

    // 2. WASM op 11 verification
    let mut states_obj = Map::new();
    for (i, st) in states.iter().enumerate() {
        states_obj.insert((i + 1).to_string(), st.clone());
    }
    let wasm_req = json!({
        "manifest": manifest,
        "files": Value::Object(wasm_files_map),
        "passport": pf["p1"],
        "change_records": records,
        "change_states": Value::Object(states_obj),
        "foreseen_yaml": cf["foreseen_yaml"],
        "hardware_safety_boundary": sample_hsb_m5(),
        "sbom": sample_spdx_sbom(),
        "sbom_path": "sbom.spdx.json",
        "pubkeys": [pf["jwk"], cf["cell_pub_pem"]],
        "approver_pubkeys": {"role:cell_tech_shift_a": cf["approver_pub_pem"]},
        "foreseen_pubkey": cf["foreseen_pub_pem"],
        "require_approver_keys": true,
    });
    let wasm_reply_text = verify_compliance_pack_json(&wasm_req.to_string());
    assert!(!wasm_reply_text.contains('\u{2014}'));
    assert!(!wasm_reply_text.to_lowercase().contains("not a substantial modification"));
    let wasm_reply: Value = serde_json::from_str(&wasm_reply_text).unwrap();
    assert_eq!(wasm_reply["ok"], true, "reply={wasm_reply}");
    assert_eq!(wasm_reply["pack_valid"], true);
    assert_eq!(wasm_reply["files_verified"], 13);
    assert_eq!(wasm_reply["passport_verified"], true);
    assert_eq!(wasm_reply["change_chain"]["record_count"], 4);
    assert_eq!(wasm_reply["change_state_files_verified"], 4);
    assert_eq!(wasm_reply["hardware_safety_boundary"]["schema_style"], "m5-0.1");
    assert_eq!(wasm_reply["sbom"]["format"], "SPDX");

    // 3. Tampered file hash fails CLI with exit code 1
    std::fs::write(pack_dir.join("compliance_dossier.html"), b"TAMPERED").unwrap();
    let out_tamper = Command::new(bin)
        .args([
            "compliance-pack",
            pack_dir.to_str().unwrap(),
            "--pubkey",
            passport_pub_path.to_str().unwrap(),
            "--pubkey",
            cell_pub_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out_tamper.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out_tamper.stderr).contains("SHA-256 mismatch"));

    // Restore dossier and test leaked private key refusal
    std::fs::write(
        pack_dir.join("compliance_dossier.html"),
        raw_files.get("compliance_dossier.html").unwrap(),
    )
    .unwrap();
    std::fs::write(
        pack_dir.join("leaked.key"),
        b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
    )
    .unwrap();
    let out_leak = Command::new(bin)
        .args([
            "compliance-pack",
            pack_dir.to_str().unwrap(),
            "--pubkey",
            passport_pub_path.to_str().unwrap(),
            "--pubkey",
            cell_pub_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out_leak.status.code(), Some(1));
    let leak_err = String::from_utf8_lossy(&out_leak.stderr);
    assert!(leak_err.contains("SECURITY VIOLATION"), "{leak_err}");

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn compliance_pack_rejects_bad_hsb_bad_sbom_and_broken_change_chain() {
    let cf = change_fixture();
    let dossier_bytes = b"<html>ok</html>";
    let dossier_sha = sha256_hex(dossier_bytes);
    let mut bf = Map::new();
    bf.insert(
        "compliance_dossier.html".into(),
        json!({"sha256": dossier_sha, "size_bytes": dossier_bytes.len()}),
    );
    let manifest = build_manifest_with_files(bf, None, false, None);

    // 1. Non-zero PL/SIL credit in hardware_safety_boundary.json rejected
    let mut bad_hsb = sample_hsb_eu();
    bad_hsb["software_pl_sil_credit"] = json!(1);
    let r1: Value = serde_json::from_str(&verify_compliance_pack_json(
        &json!({
            "manifest": manifest,
            "files": {"compliance_dossier.html": {"sha256": dossier_sha, "size_bytes": dossier_bytes.len()}},
            "hardware_safety_boundary": bad_hsb,
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(r1["ok"], false);
    assert!(r1["error"].as_str().unwrap().contains("software_pl_sil_credit"));

    // 2. Invalid SBOM rejected
    let r2: Value = serde_json::from_str(&verify_compliance_pack_json(
        &json!({
            "manifest": manifest,
            "files": {"compliance_dossier.html": {"sha256": dossier_sha, "size_bytes": dossier_bytes.len()}},
            "sbom": {"hello": "world"},
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(r2["ok"], false);
    assert!(r2["error"].as_str().unwrap().contains("CycloneDX"));

    // 3. Broken change chain inside pack rejected
    let mut bad_records = cf["records"].as_array().unwrap().clone();
    bad_records[1]["verdict_note"] = json!("tampered inside pack");
    let r3: Value = serde_json::from_str(&verify_compliance_pack_json(
        &json!({
            "manifest": manifest,
            "files": {"compliance_dossier.html": {"sha256": dossier_sha, "size_bytes": dossier_bytes.len()}},
            "change_records": bad_records,
            "pubkey": cf["cell_pub_pem"],
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(r3["ok"], false);
    assert!(r3["error"].as_str().unwrap().contains("change chain"));

    // 4. Tampered manifest_sha256 rejected
    let mut bad_manifest = manifest.clone();
    bad_manifest["schema_version"] = json!("9.9.9");
    let r4: Value = serde_json::from_str(&verify_compliance_pack_json(
        &json!({
            "manifest": bad_manifest,
            "files": {"compliance_dossier.html": {"sha256": dossier_sha, "size_bytes": dossier_bytes.len()}},
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(r4["ok"], false);
    assert!(r4["error"].as_str().unwrap().contains("manifest_sha256 mismatch"));
}

fn build_signed_pld_bundle() -> (Value, String, String, String) {
    // Deterministic test Ed25519 keypair (test-only!)
    let sk = SigningKey::from_bytes(&[0x42u8; 32]);
    let vk = sk.verifying_key();
    let pub_x = URL_SAFE_NO_PAD.encode(vk.to_bytes());
    let pub_jwk = json!({"kty": "OKP", "crv": "Ed25519", "x": pub_x});

    let secret_prompt = "Proprietary pick-and-place prompt v42 for customer line 7";
    let secret_prompt_sha = sha256_hex(secret_prompt.as_bytes());
    let secret_cad_sha = sha256_hex(b"CAD-GEOMETRY-HASH-REF");

    let make_entry = |seq: u64, prev: &str, payload: Value| -> (Value, String) {
        let mut obj = Map::new();
        obj.insert("seq".into(), json!(seq));
        obj.insert("at".into(), json!(format!("2026-12-10T09:0{seq}:00Z")));
        obj.insert("prev_sha256".into(), json!(prev));
        obj.insert("payload".into(), payload);
        let c_sha = sha256_hex(canonicalize(&Value::Object(obj.clone())).unwrap().as_bytes());
        obj.insert("content_sha256".into(), json!(c_sha));
        let sign_msg = canonicalize(&Value::Object(obj.clone())).unwrap();
        let sig = STANDARD.encode(sk.sign(sign_msg.as_bytes()).to_bytes());
        obj.insert(
            "signature".into(),
            json!([{"alg": "ed25519", "kid": "cell-eu-1", "sig": sig}]),
        );
        (Value::Object(obj), c_sha)
    };

    let (e1, h1) = make_entry(
        1,
        CHANGE_RECORD_GENESIS,
        json!({
            "decision": "ALLOW",
            "system_prompt": {
                "redacted": true,
                "sha256": secret_prompt_sha,
                "reason": "Trade secret under Directive (EU) 2024/2853 Art. 9(4)"
            }
        }),
    );
    let (e2, h2) = make_entry(
        2,
        &h1,
        json!({
            "decision": "DENY",
            "reason": "KEEPOUT:operator_zone",
            "part_geometry": {
                "redacted": true,
                "sha256": secret_cad_sha,
                "reason": "Customer CAD IP redacted under PLD Art. 9(4)"
            }
        }),
    );
    let (e3, h3) = make_entry(
        3,
        &h2,
        json!({"decision": "ALLOW", "encoder_delta_rad": 0.0}),
    );

    let mut bundle_obj = Map::new();
    bundle_obj.insert("schema".into(), json!("graft.pld_evidence_bundle/0.1"));
    bundle_obj.insert("bundle_id".into(), json!("pld-incident-2026-12-10-01"));
    bundle_obj.insert("directive".into(), json!("Directive (EU) 2024/2853"));
    bundle_obj.insert("entries".into(), json!([e1, e2, e3]));
    let b_msg = canonicalize(&Value::Object(bundle_obj.clone())).unwrap();
    let b_sig = STANDARD.encode(sk.sign(b_msg.as_bytes()).to_bytes());
    bundle_obj.insert(
        "signature".into(),
        json!([{"alg": "ed25519", "kid": "cell-eu-1", "sig": b_sig}]),
    );

    let witness_jsonl = format!(
        "{{\"size\": 2, \"head_sha256\": \"{h2}\"}}\n{{\"size\": 3, \"head_sha256\": \"sha256:{h3}\"}}\n"
    );
    (
        Value::Object(bundle_obj),
        serde_json::to_string(&pub_jwk).unwrap(),
        witness_jsonl,
        secret_prompt.to_string(),
    )
}

#[test]
fn pld_bundle_verifies_redacted_chain_witness_and_selective_disclosure() {
    let (bundle, pub_jwk_str, witness_jsonl, secret_prompt) = build_signed_pld_bundle();
    let pubkeys = parse_public_keys_text(&pub_jwk_str).unwrap();
    let witness_heads = parse_witness_jsonl(&witness_jsonl).unwrap();

    // 1. Rust API verification with witness + selective disclosure
    let mut disclosed = BTreeMap::new();
    disclosed.insert("1:/payload/system_prompt".into(), json!(secret_prompt));
    let opts = PldBundleOptions {
        pubkeys: pubkeys.clone(),
        witness_heads,
        disclosed_values: disclosed,
        require_witness_match: true,
        require_pq: false,
    };
    let checked = verify_pld_bundle(&bundle, &opts).unwrap();
    assert_eq!(checked.entry_count, 3);
    assert_eq!(checked.redacted_field_count, 2);
    assert_eq!(checked.entry_signatures_verified, 3);
    assert_eq!(checked.bundle_signature_verified, Some(true));
    assert!(checked.witness_checked);
    assert_eq!(checked.witness_matched_count, 2);
    assert_eq!(checked.redacted_fields[0].path, "/payload/system_prompt");
    assert_eq!(checked.redacted_fields[0].disclosure_verified, Some(true));

    // 2. WASM op 12 verification
    let wasm_req = json!({
        "bundle": bundle,
        "pubkey": serde_json::from_str::<Value>(&pub_jwk_str).unwrap(),
        "witness_jsonl": witness_jsonl,
        "disclosed_values": {"1:/payload/system_prompt": secret_prompt},
        "require_witness_match": true,
    });
    let reply_text = verify_pld_bundle_json(&wasm_req.to_string());
    assert!(!reply_text.contains('\u{2014}'));
    assert!(!reply_text.to_lowercase().contains("not a substantial modification"));
    let reply: Value = serde_json::from_str(&reply_text).unwrap();
    assert_eq!(reply["ok"], true);
    assert_eq!(reply["bundle_valid"], true);
    assert_eq!(reply["redacted_field_count"], 2);
    assert_eq!(reply["witness_matched_count"], 2);

    // 3. CLI pld-bundle verification (file + --witness + --disclose)
    let tmp = std::env::temp_dir().join(format!("graft_verify_pld_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let b_path = tmp.join("pld_bundle.json");
    let k_path = tmp.join("pub.jwk.json");
    let w_path = tmp.join("heads.jsonl");
    std::fs::write(&b_path, serde_json::to_vec_pretty(&bundle).unwrap()).unwrap();
    std::fs::write(&k_path, &pub_jwk_str).unwrap();
    std::fs::write(&w_path, &witness_jsonl).unwrap();

    let bin = env!("CARGO_BIN_EXE_graft-verify");
    let out = Command::new(bin)
        .args([
            "pld-bundle",
            b_path.to_str().unwrap(),
            "--pubkey",
            k_path.to_str().unwrap(),
            "--witness",
            w_path.to_str().unwrap(),
            "--disclose",
            &format!("1:/payload/system_prompt={secret_prompt}"),
            "--require-witness-match",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("PASS  PLD evidence bundle intact (3 entries"));
    assert!(stdout.contains("redacted fields: 2"));
    assert!(stdout.contains("matches 2 witnessed head(s)"));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn pld_bundle_catches_tampering_bad_redaction_and_witness_mismatch() {
    let (bundle, pub_jwk_str, witness_jsonl, _) = build_signed_pld_bundle();
    let pubkeys = parse_public_keys_text(&pub_jwk_str).unwrap();

    // 1. Tampered payload breaks bundle signature / content_sha256
    let mut tampered = bundle.clone();
    tampered["entries"][2]["payload"]["encoder_delta_rad"] = json!(0.5);
    tampered.as_object_mut().unwrap().remove("signature");
    let e1 = verify_pld_bundle(
        &tampered,
        &PldBundleOptions {
            pubkeys: pubkeys.clone(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(
        e1[0].contains("content_sha256 mismatch"),
        "{e1:?}"
    );

    // 2. Broken prev_sha256 link caught
    let mut broken_prev = bundle.clone();
    broken_prev.as_object_mut().unwrap().remove("signature");
    broken_prev["entries"][1]["prev_sha256"] = json!("b".repeat(64));
    let e2 = verify_pld_bundle(
        &broken_prev,
        &PldBundleOptions {
            pubkeys: pubkeys.clone(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(e2[0].contains("chain broken"), "{e2:?}");

    // 3. Malformed redaction tombstone (missing sha256) caught
    let mut bad_red = bundle.clone();
    bad_red.as_object_mut().unwrap().remove("signature");
    bad_red["entries"][0]["payload"]["system_prompt"] =
        json!({"redacted": true, "reason": "Trade secret"});
    let e3 = verify_pld_bundle(
        &bad_red,
        &PldBundleOptions {
            pubkeys: pubkeys.clone(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(e3[0].contains("missing or invalid 64-hex sha256"), "{e3:?}");

    // 4. Witness head mismatch caught (bundle rewritten after witnessing)
    let bad_witness = parse_witness_jsonl("{\"size\": 2, \"head_sha256\": \"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\"}\n").unwrap();
    let e4 = verify_pld_bundle(
        &bundle,
        &PldBundleOptions {
            pubkeys: pubkeys.clone(),
            witness_heads: bad_witness,
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(e4[0].contains("witness head mismatch"), "{e4:?}");

    // 5. Wrong selective disclosure value rejected
    let mut bad_disc = BTreeMap::new();
    bad_disc.insert("1:/payload/system_prompt".into(), json!("WRONG PROMPT"));
    let e5 = verify_pld_bundle(
        &bundle,
        &PldBundleOptions {
            pubkeys: pubkeys.clone(),
            witness_heads: parse_witness_jsonl(&witness_jsonl).unwrap(),
            disclosed_values: bad_disc,
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(e5[0].contains("does not match committed redaction sha256"), "{e5:?}");

    // 6. Windowed bundle starting at seq > 1 without anchor_prev_sha256 fails closed
    let windowed_no_anchor = json!({
        "entries": [bundle["entries"][1].clone(), bundle["entries"][2].clone()]
    });
    let e6 = verify_pld_bundle(
        &windowed_no_anchor,
        &PldBundleOptions {
            pubkeys: pubkeys.clone(),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(e6[0].contains("requires anchor_prev_sha256"), "{e6:?}");

    // 7. Same windowed bundle WITH exact anchor_prev_sha256 passes!
    let windowed_with_anchor = json!({
        "anchor_prev_sha256": bundle["entries"][0]["content_sha256"],
        "entries": [bundle["entries"][1].clone(), bundle["entries"][2].clone()]
    });
    let ok_win = verify_pld_bundle(
        &windowed_with_anchor,
        &PldBundleOptions {
            pubkeys,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(ok_win.start_seq, 2);
    assert_eq!(ok_win.head_seq, 3);
    assert_eq!(ok_win.entry_count, 2);
}
