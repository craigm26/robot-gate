//! Offline verification tests for `graft.cell_memory/0.1` packs:
//! - RFC 8785 JCS `pack_sha256` + signing preimage (pack without `signature`)
//! - `pqc-hybrid-v1` (ML-DSA-65 + Ed25519) verification, anti-downgrade, and `--require-pq`
//! - Both canonical single-object `signature` and array `[...]` compatibility
//! - Adapter SHA-256 digest checks (in-memory and on-disk)
//! - Safety notice (`0 PL/SIL` + `ISO 13850`), `safety_credit: "0_PL_SIL"`, and private-key exclusion
//! - WASM op 14 (`verify_cell_memory_json`) and CLI `graft-verify memory` binary execution

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ed25519_dalek::{Signer as EdSigner, SigningKey as EdSigningKey};
use graft_verify::*;
use ml_dsa::{Keypair as MlKeypair, MlDsa65, Signer as MlSigner, SigningKey as MlSigningKey};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::Command;

struct TestHybridKey {
    ed_sk: EdSigningKey,
    ml_sk: MlSigningKey<MlDsa65>,
    x_b64url: String,
    kid: String,
    pq_kid: String,
    key_str: String,
    pub_json: Value,
}

fn make_hybrid_key(seed_byte: u8) -> TestHybridKey {
    let ed_seed = [seed_byte; 32];
    let ml_seed_bytes = [seed_byte.wrapping_add(17); 32];
    let ed_sk = EdSigningKey::from_bytes(&ed_seed);
    let ed_pub_raw = ed_sk.verifying_key().to_bytes();
    let x_b64url = URL_SAFE_NO_PAD.encode(ed_pub_raw);

    let ml_sk = MlSigningKey::<MlDsa65>::from_seed(&ml_seed_bytes.into());
    let ml_pub_raw = ml_sk.verifying_key().encode().to_vec();
    assert_eq!(ml_pub_raw.len(), pq::MLDSA65_PUB_BYTES);

    let kid = thumbprint(&x_b64url);
    let pq_kid = pq_kid_from_pub(&ml_pub_raw);
    let key_str = key_string(&x_b64url, Some(&ml_pub_raw));

    let pub_json = json!({
        "kind": "robot-gate-public-key",
        "profile": "pqc-hybrid-v1",
        "pq_kid": pq_kid,
        "ed25519": { "pub": STANDARD.encode(ed_pub_raw) },
        "ml_dsa": { "pub": STANDARD.encode(&ml_pub_raw) },
    });

    TestHybridKey {
        ed_sk,
        ml_sk,
        x_b64url,
        kid,
        pq_kid,
        key_str,
        pub_json,
    }
}

impl TestHybridKey {
    fn sign_hybrid(&self, msg: &[u8]) -> String {
        let ed_sig = self.ed_sk.sign(msg).to_bytes();
        let ml_sig = self.ml_sk.sign(msg).encode();
        format!(
            "pqc-hybrid-v1.{}.{}",
            URL_SAFE_NO_PAD.encode(ed_sig),
            URL_SAFE_NO_PAD.encode(ml_sig.as_slice())
        )
    }

    fn sign_ed_only(&self, msg: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(self.ed_sk.sign(msg).to_bytes())
    }
}

fn build_signed_memory_pack(
    key: &TestHybridKey,
    adapters: Value,
    as_array_sig: bool,
    prefix_pack_sha: bool,
) -> Value {
    let mut doc = json!({
        "schema": CELL_MEMORY_SCHEMA,
        "pack_id": "so101-bench-default",
        "cell_id": "bench-cell-01",
        "preset_id": "so-arm101",
        "robot_md_sha256": "a".repeat(64),
        "updated_at": "2026-12-07T16:00:00Z",
        "safety_notice": "Software memory pack only (0 PL/SIL credit). Never replaces hardware safety controllers or hardwired ISO 13850 emergency stops.",
        "embedding_spec": { "kind": "deterministic_v1", "dim": 16 },
        "entries": [
            {
                "id": "entry-brick-01",
                "label": "red_lego_brick",
                "role": "object",
                "policy": "allow",
                "hazard_tags": [],
                "size_mm": [16.0, 32.0, 10.0],
                "xyz_m": [0.12, -0.04, 0.04]
            }
        ],
        "adapters": adapters,
        "cascade_policy": {
            "t1_confidence_threshold": 0.82,
            "t2_local_vlm": false,
            "t3_escalation_enabled": false
        },
        "cascade_stats": { "t0": 12, "t1_memory": 10, "t2_vlm": 2, "t3_frontier": 0 }
    });

    let obj = doc.as_object_mut().unwrap();
    let pack_hash = cell_memory_pack_hash(obj).unwrap();
    obj.insert(
        "pack_sha256".into(),
        Value::String(if prefix_pack_sha {
            format!("sha256:{pack_hash}")
        } else {
            pack_hash
        }),
    );

    let signed_bytes = cell_memory_signed_bytes(obj).unwrap();
    let signed_sha = sha256_hex(&signed_bytes);
    let sig_val = key.sign_hybrid(&signed_bytes);
    let sig_obj = json!({
        "alg": "pqc-hybrid-v1",
        "canonicalization": "RFC8785-JCS",
        "kid": key.kid,
        "pq_kid": key.pq_kid,
        "sha256": signed_sha,
        "sig": sig_val,
        "signed_at": "2026-12-07T16:00:01Z"
    });
    obj.insert(
        "signature".into(),
        if as_array_sig { json!([sig_obj]) } else { sig_obj },
    );
    doc
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "graft_verify_cell_mem_{tag}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn hybrid_memory_pack_verifies_canonical_and_array_forms() {
    let key = make_hybrid_key(11);
    let adapter_sha = "b".repeat(64);
    let adapters = json!([
        {
            "id": "cell-micro-head-v1",
            "kind": "onnx_grasp_head",
            "base_model": "graft-micro-head-mlp-37x64x32",
            "backend": "onnxruntime",
            "path_or_ref": "ollama:gemma4:e2b",
            "sha256": adapter_sha,
            "size_mb": 0.02,
            "active": true,
            "safety_credit": "0_PL_SIL"
        }
    ]);

    // 1. Locked canonical object signature + bare 64-hex pack_sha256
    let pack = build_signed_memory_pack(&key, adapters.clone(), false, false);
    let parsed_keys = parse_public_keys_value(&key.pub_json).unwrap();
    assert_eq!(parsed_keys, vec![key.key_str.clone()]);

    let opts = CellMemoryOptions {
        pubkeys: parsed_keys.clone(),
        require_pq: true,
        ..Default::default()
    };
    let checked = verify_cell_memory(&pack, &opts).unwrap();
    assert_eq!(checked.pack_id, "so101-bench-default");
    assert_eq!(checked.profile, PROFILE_HYBRID);
    assert_eq!(checked.entry_count, 1);
    assert_eq!(checked.adapter_count, 1);
    assert_eq!(checked.pq_kid.as_deref(), Some(key.pq_kid.as_str()));
    assert!(checked.signature_verified);

    // 2. Array signature + sha256: prefix compatibility
    let pack_arr = build_signed_memory_pack(&key, adapters, true, true);
    let checked_arr = verify_cell_memory(&pack_arr, &opts).unwrap();
    assert_eq!(checked_arr.pack_sha256, checked.pack_sha256);
    assert_eq!(checked_arr.profile, PROFILE_HYBRID);
}

#[test]
fn tampering_downgrade_and_policy_violations_fail_closed() {
    let key = make_hybrid_key(23);
    let pack = build_signed_memory_pack(&key, json!([]), false, false);
    let opts = CellMemoryOptions {
        pubkeys: vec![key.key_str.clone()],
        require_pq: true,
        ..Default::default()
    };

    // 1. 1-byte tamper in entry label -> fails closed
    let mut tampered = pack.clone();
    tampered["entries"][0]["label"] = json!("red_lego_bricK");
    let errs = verify_cell_memory(&tampered, &opts).unwrap_err();
    assert!(errs.iter().any(|e| e.contains("pack_sha256")), "{errs:?}");

    // 2. Recompute pack_sha256 without re-signing -> signature fails closed
    let mut rehashed = tampered.clone();
    let new_hash = cell_memory_pack_hash(rehashed.as_object().unwrap()).unwrap();
    rehashed["pack_sha256"] = json!(new_hash);
    let new_signed_sha = sha256_hex(&cell_memory_signed_bytes(rehashed.as_object().unwrap()).unwrap());
    rehashed["signature"]["sha256"] = json!(new_signed_sha);
    let errs = verify_cell_memory(&rehashed, &opts).unwrap_err();
    assert!(errs.iter().any(|e| e.contains("signature[0] does not verify")), "{errs:?}");

    // 3. Tamper 1 bit in ML-DSA-65 half -> rejected
    let mut bad_ml = pack.clone();
    let sig_str = bad_ml["signature"]["sig"].as_str().unwrap().to_string();
    let parts: Vec<&str> = sig_str.split('.').collect();
    let mut ml_bytes = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
    ml_bytes[42] ^= 1;
    bad_ml["signature"]["sig"] = json!(format!(
        "{}.{}.{}",
        parts[0],
        parts[1],
        URL_SAFE_NO_PAD.encode(&ml_bytes)
    ));
    let errs = verify_cell_memory(&bad_ml, &opts).unwrap_err();
    assert!(errs.iter().any(|e| e.contains("ML-DSA-65 half invalid")), "{errs:?}");

    // 4. Downgrade to Ed25519-only against hybrid key -> rejected even with require_pq=false
    let mut downgraded = pack.clone();
    downgraded["signature"]["alg"] = json!("Ed25519");
    downgraded["signature"]["sig"] = json!(parts[1]);
    downgraded["signature"].as_object_mut().unwrap().remove("pq_kid");
    let opts_no_req = CellMemoryOptions {
        pubkeys: vec![key.key_str.clone()],
        require_pq: false,
        ..Default::default()
    };
    let errs = verify_cell_memory(&downgraded, &opts_no_req).unwrap_err();
    assert!(errs.iter().any(|e| e.contains("downgrade")), "{errs:?}");

    // 5. Classical Ed25519-only key verifies without require_pq, fails with require_pq=true
    let legacy_key_str = key.x_b64url.clone();
    let signed_bytes = cell_memory_signed_bytes(pack.as_object().unwrap()).unwrap();
    let mut legacy_pack = pack.clone();
    legacy_pack["signature"] = json!({
        "alg": "Ed25519",
        "kid": key.kid,
        "sig": key.sign_ed_only(&signed_bytes)
    });
    let ok_legacy = verify_cell_memory(
        &legacy_pack,
        &CellMemoryOptions {
            pubkeys: vec![legacy_key_str.clone()],
            require_pq: false,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(ok_legacy.profile, PROFILE_ED25519);
    let err_req_pq = verify_cell_memory(
        &legacy_pack,
        &CellMemoryOptions {
            pubkeys: vec![legacy_key_str],
            require_pq: true,
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(err_req_pq.iter().any(|e| e.contains("require-pq")), "{err_req_pq:?}");

    // 6. Tampered signature.sha256 -> rejected
    let mut bad_sig_sha = pack.clone();
    bad_sig_sha["signature"]["sha256"] = json!("0".repeat(64));
    let errs = verify_cell_memory(&bad_sig_sha, &opts).unwrap_err();
    assert!(errs.iter().any(|e| e.contains("signature[0].sha256")), "{errs:?}");

    // 7. Missing 0 PL/SIL safety notice -> rejected
    let mut bad_notice = pack.clone();
    bad_notice["safety_notice"] = json!("Hardware note omitted");
    let errs = verify_cell_memory(&bad_notice, &opts).unwrap_err();
    assert!(errs.iter().any(|e| e.contains("0 PL/SIL")), "{errs:?}");

    // 8. Private key embedded in pack -> rejected immediately
    let mut leaked = pack.clone();
    leaked["entries"][0]["leaked"] = json!("-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----");
    let errs = verify_cell_memory(&leaked, &opts).unwrap_err();
    assert!(errs.iter().any(|e| e.contains("private key")), "{errs:?}");
}

#[test]
fn adapter_digest_checks_and_cli_memory_subcommand_work() {
    let key = make_hybrid_key(37);
    let dir = temp_dir("cli");
    let adapters_dir = dir.join("adapters");
    std::fs::create_dir_all(&adapters_dir).unwrap();

    let adapter_file = adapters_dir.join("graft_micro_head.json");
    let adapter_bytes = br#"{"schema":"graft.micro_head_weights/0.1","weights":[1,2,3]}"#;
    std::fs::write(&adapter_file, adapter_bytes).unwrap();
    let adapter_sha = sha256_hex(adapter_bytes);

    let adapters = json!([
        {
            "id": "micro-head-pi5",
            "kind": "onnx_grasp_head",
            "base_model": "graft-micro-head-mlp-37x64x32",
            "backend": "onnxruntime",
            "path_or_ref": "adapters/graft_micro_head.json",
            "sha256": adapter_sha,
            "size_mb": 0.017,
            "active": true,
            "safety_credit": "0_PL_SIL"
        }
    ]);
    let pack = build_signed_memory_pack(&key, adapters, false, false);
    let pack_path = dir.join("cell_memory.graftmem.json");
    let pub_path = dir.join("robot_gate.pub.json");
    std::fs::write(&pack_path, serde_json::to_string_pretty(&pack).unwrap()).unwrap();
    std::fs::write(&pub_path, serde_json::to_string_pretty(&key.pub_json).unwrap()).unwrap();

    // 1. Library API verifies on-disk adapter digest
    let opts = CellMemoryOptions {
        pubkeys: vec![key.key_str.clone()],
        adapters_search_dirs: vec![dir.clone()],
        require_adapter_files: true,
        require_pq: true,
        ..Default::default()
    };
    let checked = verify_cell_memory(&pack, &opts).unwrap();
    assert!(checked.adapters[0].file_checked);
    assert_eq!(checked.adapters[0].file_sha256_matched, Some(true));

    // 2. WASM op 14 dispatch verifies with in-memory adapter_file_digests
    let wasm_req = json!({
        "pack": pack,
        "pubkey": key.pub_json,
        "adapter_file_digests": { "micro-head-pi5": adapter_sha },
        "require_pq": true
    });
    let wasm_res = wasm::dispatch(14, &wasm_req);
    assert_eq!(wasm_res["ok"], true, "{wasm_res}");
    assert_eq!(wasm_res["profile"], "pqc-hybrid-v1");
    assert_eq!(wasm_res["adapters"][0]["file_sha256_matched"], true);

    // 3. CLI `graft-verify memory` succeeds with --require-pq --json
    let bin = env!("CARGO_BIN_EXE_graft-verify");
    let out = Command::new(bin)
        .args([
            "memory",
            pack_path.to_str().unwrap(),
            "--pubkey",
            pub_path.to_str().unwrap(),
            "--adapters-dir",
            adapters_dir.to_str().unwrap(),
            "--require-adapter-files",
            "--require-pq",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let cli_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(cli_json["ok"], true);
    assert_eq!(cli_json["profile"], "pqc-hybrid-v1");
    assert_eq!(cli_json["adapters"][0]["file_sha256_matched"], true);

    // 4. Tamper 1 byte in adapter file on disk -> CLI MUST FAIL CLOSED (exit 1)
    std::fs::write(&adapter_file, b"{\"schema\":\"graft.micro_head_weights/0.1\",\"weights\":[1,2,4]}").unwrap();
    let bad_out = Command::new(bin)
        .args([
            "memory",
            pack_path.to_str().unwrap(),
            "--pubkey",
            pub_path.to_str().unwrap(),
            "--adapters-dir",
            adapters_dir.to_str().unwrap(),
            "--require-pq",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_out.status.code(), Some(1));
    let bad_json: Value = serde_json::from_slice(&bad_out.stdout).unwrap();
    assert_eq!(bad_json["ok"], false);
    assert!(bad_json["error"].as_str().unwrap().contains("SHA-256 mismatch"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn adapter_missing_safety_credit_is_rejected() {
    let key = make_hybrid_key(51);
    let bad_adapters = json!([
        {
            "id": "bad-adapter",
            "kind": "lora_vlm",
            "path_or_ref": "ollama:gemma4:e2b",
            "sha256": "c".repeat(64),
            "safety_credit": "SIL2"
        }
    ]);
    let pack = build_signed_memory_pack(&key, bad_adapters, false, false);
    let opts = CellMemoryOptions {
        pubkeys: vec![key.key_str.clone()],
        require_pq: true,
        ..Default::default()
    };
    let errs = verify_cell_memory(&pack, &opts).unwrap_err();
    assert!(errs.iter().any(|e| e.contains("0_PL_SIL")), "{errs:?}");
}
