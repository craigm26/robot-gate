//! WebAssembly interface: JSON in, JSON out, no JavaScript glue library needed.
//!
//! The host writes a JSON request into the buffer from `gv_in(len)`, calls `gv_call(op)`,
//! which returns the length of the JSON reply, and reads that many bytes at `gv_out()`.
//! Requests are text, so numbers reach the verifier exactly as written in the file.
//!
//! `dispatch` is also what graft-core exposes to Python as `verify_json(op, request)`.
//!
//! ops: 1 check_passport {passport, jwk}      2 canonicalize {value}
//!      3 entry_hash {entry}                  4 verify_signed {doc, x}
//!      5 passport_hash {passport}            6 verify_chain {entries}
//!      7 signer_file {doc, domain}           8 version {}
//!      9 verify_change_record {record, ...} 10 verify_change_chain {records, ...}
//!     11 verify_compliance_pack {...}       12 verify_pld_bundle {bundle, ...}
//!     13 verify_doc_signature {doc, kid?, x, pqc_public_key?, require_pq?}
//!     14 verify_cell_memory {pack, pubkey|pubkeys, adapter_file_digests?, require_pq?}
//!
//! Op 4 stays Ed25519-only for old callers. Op 13 applies the pqc-hybrid-v1 policy: a hybrid
//! entry needs both halves; an Ed25519 entry is rejected when the key has an ML-DSA-65 half or
//! `require_pq` is set. Ops 1, 9, 10, 11 and 12 accept `require_pq` too.

use crate::*;
use serde_json::{json, Value};

#[cfg(target_arch = "wasm32")]
static mut IN: Vec<u8> = Vec::new();
#[cfg(target_arch = "wasm32")]
static mut OUT: Vec<u8> = Vec::new();

#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn gv_in(len: usize) -> *mut u8 {
    // SAFETY: WebAssembly here is single-threaded; the host uses one call at a time.
    unsafe {
        let buf = &mut *std::ptr::addr_of_mut!(IN);
        buf.clear();
        buf.resize(len, 0);
        buf.as_mut_ptr()
    }
}

#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn gv_out() -> *const u8 {
    unsafe { (*std::ptr::addr_of!(OUT)).as_ptr() }
}

#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn gv_call(op: u32) -> usize {
    unsafe {
        let reply = dispatch_text(op, &*std::ptr::addr_of!(IN));
        let out = &mut *std::ptr::addr_of_mut!(OUT);
        *out = reply.into_bytes();
        out.len()
    }
}

/// Convenience WebAssembly export for op 10 (`verify_change_chain`): writes JSON reply to `gv_out()`
/// and returns its byte length after the host loads the JSON request via `gv_in(len)`.
#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn gv_verify_change_chain_json() -> usize {
    gv_call(10)
}

/// Convenience WebAssembly export for op 11 (`verify_compliance_pack`).
#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn gv_verify_compliance_pack_json() -> usize {
    gv_call(11)
}

/// Convenience WebAssembly export for op 12 (`verify_pld_bundle`).
#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn gv_verify_pld_bundle_json() -> usize {
    gv_call(12)
}

/// Offline change-chain verification entrypoint (JSON request in, structured factual JSON out).
/// Same dispatcher used by WebAssembly (`gv_call(10)` / `gv_verify_change_chain_json`) and
/// `graft-core` (`verify_json(10, ...)`).
pub fn verify_change_chain_json(request_json: &str) -> String {
    dispatch_text(10, request_json.as_bytes())
}

/// Offline compliance-pack verification entrypoint (op 11).
pub fn verify_compliance_pack_json(request_json: &str) -> String {
    dispatch_text(11, request_json.as_bytes())
}

/// Offline PLD (EU) 2024/2853 redacted evidence bundle verification entrypoint (op 12).
pub fn verify_pld_bundle_json(request_json: &str) -> String {
    dispatch_text(12, request_json.as_bytes())
}

/// Offline `graft.cell_memory/0.1` pack verification entrypoint (op 14).
pub fn verify_cell_memory_json(request_json: &str) -> String {
    dispatch_text(14, request_json.as_bytes())
}

/// A JSON request in, a JSON reply out. Used by the WebAssembly exports and by graft-core's
/// Python binding.
pub fn dispatch_text(op: u32, request: &[u8]) -> String {
    let reply = match serde_json::from_slice::<Value>(request) {
        Ok(req) => dispatch(op, &req),
        Err(e) => json!({"ok": false, "error": format!("request is not valid JSON: {e}")}),
    };
    reply.to_string()
}

fn err(e: impl ToString) -> Value {
    json!({"ok": false, "error": e.to_string()})
}

pub fn checked_change_record_to_json(c: &CheckedChangeRecord) -> Value {
    json!({
        "seq": c.seq,
        "verdict": c.verdict,
        "record_sha256": c.record_sha256,
        "body_sha256": c.body_sha256,
        "prev_record_sha256": c.prev_record_sha256,
        "foreseen_changes_sha256": c.foreseen_changes_sha256,
        "foreseen_status": c.foreseen_status,
        "foreseen_declared_by": c.foreseen_declared_by,
        "foreseen_declared_on": c.foreseen_declared_on,
        "foreseen_risk_assessment_ref": c.foreseen_risk_assessment_ref,
        "signature_alg": c.signature_alg,
        "signature_kid": c.signature_kid,
        "cell_signature_verified": c.cell_signature_verified,
        "approver_signature_present": c.approver_signature_present,
        "approver_signature_verified": c.approver_signature_verified,
        "decision": c.decision.as_ref().map(approver_decision_to_json),
        "signature_profile": c.signature_profile,
    })
}

fn approver_decision_to_json(d: &ApproverDecisionSummary) -> Value {
    json!({
        "seq": d.seq,
        "decides_seq": d.decides_seq,
        "verdict": d.verdict,
        "by": d.by,
        "approver_id": d.approver_id,
        "signed_with": d.signed_with,
        "approver_signature_present": d.approver_signature_present,
        "approver_signature_verified": d.approver_signature_verified,
    })
}

pub fn checked_change_chain_to_json(c: &CheckedChangeChain) -> Value {
    json!({
        "ok": true,
        "chain_valid": true,
        "record_count": c.record_count,
        "head_seq": c.head_seq,
        "head_sha256": c.head_sha256,
        "latest_verdict": c.latest_verdict,
        "verdict_counts": {
            "baseline": c.verdict_counts.baseline,
            "inside": c.verdict_counts.inside,
            "review": c.verdict_counts.review,
            "blocked": c.verdict_counts.blocked,
            "confirmed": c.verdict_counts.confirmed,
            "rejected": c.verdict_counts.rejected,
        },
        "open_reviews_count": c.open_reviews_count,
        "open_review_seqs": c.open_review_seqs,
        "declared_foreseen_sha256": c.declared_foreseen_sha256,
        "declared_foreseen_by": c.declared_foreseen_by,
        "declared_foreseen_on": c.declared_foreseen_on,
        "declared_risk_assessment_ref": c.declared_risk_assessment_ref,
        "foreseen_binding_checked": c.foreseen_binding_checked,
        "foreseen_binding_matched": c.foreseen_binding_matched,
        "foreseen_file_signature_valid": c.foreseen_file_signature_valid,
        "approver_decisions": c.approver_decisions.iter().map(approver_decision_to_json).collect::<Vec<_>>(),
        "records": c.records.iter().map(checked_change_record_to_json).collect::<Vec<_>>(),
        "signature_profile": c.signature_profile,
        "statement": CHANGE_VERIFICATION_STATEMENT,
    })
}

fn parse_change_options(req: &Value) -> Result<ChangeVerifyOptions, String> {
    let mut opts = ChangeVerifyOptions::default();
    if let Some(v) = req.get("pubkey") {
        opts.cell_pubkeys.extend(parse_public_keys_value(v)?);
    }
    if let Some(v) = req.get("pubkeys") {
        opts.cell_pubkeys.extend(parse_public_keys_value(v)?);
    }
    if let Some(v) = req.get("foreseen_pubkey") {
        opts.foreseen_pubkeys.extend(parse_public_keys_value(v)?);
    }
    if let Some(v) = req.get("foreseen_pubkeys") {
        opts.foreseen_pubkeys.extend(parse_public_keys_value(v)?);
    }
    if let Some(v) = req.get("approver_pubkeys") {
        match v {
            Value::Null => {}
            Value::Object(map) => {
                // Distinguish a single JWK/JWKS object from an {approver_id: key} mapping.
                let is_key_doc = map.contains_key("kty") || map.contains_key("keys");
                if is_key_doc {
                    for x in parse_public_keys_value(v)? {
                        opts.approver_pubkeys.push((None, x));
                    }
                } else {
                    for (id, kv) in map {
                        for x in parse_public_keys_value(kv)? {
                            opts.approver_pubkeys.push((Some(id.clone()), x));
                        }
                    }
                }
            }
            other => {
                for x in parse_public_keys_value(other)? {
                    opts.approver_pubkeys.push((None, x));
                }
            }
        }
    }
    if let Some(s) = req.get("expected_foreseen_sha256").and_then(Value::as_str) {
        if !s.trim().is_empty() {
            opts.expected_foreseen_sha256 = Some(s.to_string());
        }
    }
    if let Some(s) = req.get("foreseen_yaml").and_then(Value::as_str) {
        opts.foreseen_bytes = Some(s.as_bytes().to_vec());
    }
    if let Some(b) = req.get("require_approver_keys").and_then(Value::as_bool) {
        opts.require_approver_keys = b;
    }
    if let Some(b) = req.get("require_pq").and_then(Value::as_bool) {
        opts.require_pq = b;
    }
    Ok(opts)
}

pub fn dispatch(op: u32, req: &Value) -> Value {
    let null = Value::Null;
    let f = |k: &str| req.get(k).unwrap_or(&null);
    match op {
        1 => match check_passport_opts(f("passport"), f("jwk"), f("require_pq").as_bool().unwrap_or(false)) {
            Ok(c) => json!({"ok": true, "value": {
                "passport_sha256": c.passport_sha256, "kid": c.kid, "sequence_number": c.sequence_number,
                "supersedes_passport_sha256": c.supersedes_passport_sha256, "chain_root_sha256": c.chain_root_sha256,
                "profile": c.profile, "pq_kid": c.pq_kid}}),
            Err(errors) => json!({"ok": false, "errors": errors}),
        },
        2 => canonicalize(f("value")).map_or_else(err, |c| json!({"ok": true, "canonical": c})),
        3 => entry_hash(f("entry")).map_or_else(err, |h| json!({"ok": true, "hash": h})),
        4 => {
            let (doc, x) = (f("doc"), f("x").as_str().unwrap_or(""));
            let Some(o) = doc.as_object() else { return err("doc must be a JSON object") };
            let kid = thumbprint(x);
            let sig = o.get("signature").and_then(Value::as_array).and_then(|s| {
                s.iter().find(|e| {
                    e.get("alg").and_then(Value::as_str).is_some_and(|a| a.eq_ignore_ascii_case("ed25519"))
                        && e.get("kid").and_then(Value::as_str) == Some(kid.as_str())
                })
            });
            let Some(sig) = sig.and_then(|e| e.get("sig")).and_then(Value::as_str) else {
                return json!({"ok": false, "kid": kid, "error": format!("no Ed25519 signature by key {kid}")});
            };
            let body: serde_json::Map<String, Value> = o.iter().filter(|(k, _)| k.as_str() != "signature").map(|(k, v)| (k.clone(), v.clone())).collect();
            match canonicalize(&Value::Object(body)) {
                Ok(c) => json!({"ok": ed25519_verify(x, sig, c.as_bytes()), "kid": kid}),
                Err(e) => err(e),
            }
        }
        5 => match f("passport").as_object() {
            Some(p) => passport_hash(p).map_or_else(err, |h| json!({"ok": true, "hash": h})),
            None => err("passport must be a JSON object"),
        },
        6 => match f("entries").as_array() {
            Some(a) => verify_chain(a).map_or_else(err, |h| json!({"ok": true, "size": h.size, "head": h.head_hash})),
            None => err("entries must be a list"),
        },
        7 => match parse_signer_file(f("doc"), f("domain").as_str().unwrap_or("")) {
            Ok(keys) => json!({"ok": true, "keys": keys.iter().map(|k| json!({
                "thumb": k.thumb, "x": k.x, "iat": k.iat, "exp": k.exp, "revoked_at": k.revoked_at,
                "pq_kid": k.pq_kid(), "profile": k.profile})).collect::<Vec<_>>()}),
            Err(e) => err(e),
        },
        8 => json!({"ok": true, "version": env!("CARGO_PKG_VERSION"), "profiles": [crate::pq::PROFILE_HYBRID, crate::pq::PROFILE_ED25519]}),
        13 => verify_doc_signature(req),
        9 => {
            let opts = match parse_change_options(req) {
                Ok(o) => o,
                Err(e) => return json!({"ok": false, "error": e, "errors": [e]}),
            };
            match verify_change_record(f("record"), &opts) {
                Ok(c) => json!({
                    "ok": true,
                    "record": checked_change_record_to_json(&c),
                    "statement": CHANGE_VERIFICATION_STATEMENT,
                }),
                Err(errors) => {
                    let first = errors.first().cloned().unwrap_or_else(|| "verification failed".into());
                    json!({"ok": false, "error": first, "errors": errors})
                }
            }
        }
        10 => {
            let (records_val, opts) = if req.is_array() {
                (req, ChangeVerifyOptions::default())
            } else {
                let opts = match parse_change_options(req) {
                    Ok(o) => o,
                    Err(e) => return json!({"ok": false, "chain_valid": false, "error": e, "errors": [e], "verified_count": 0}),
                };
                let recs = req.get("records").or_else(|| req.get("changes")).unwrap_or(&null);
                (recs, opts)
            };
            let Some(records) = records_val.as_array() else {
                return json!({
                    "ok": false,
                    "chain_valid": false,
                    "error": "records must be a JSON list",
                    "errors": ["records must be a JSON list"],
                    "verified_count": 0,
                });
            };
            match verify_change_chain(records, &opts) {
                Ok(c) => checked_change_chain_to_json(&c),
                Err(e) => {
                    let first = e.errors.first().cloned().unwrap_or_else(|| "chain verification failed".into());
                    json!({
                        "ok": false,
                        "chain_valid": false,
                        "error": first,
                        "errors": e.errors,
                        "verified_count": e.verified_count,
                    })
                }
            }
        }
        11 => dispatch_compliance_pack(req),
        12 => dispatch_pld_bundle(req),
        14 => dispatch_cell_memory(req),
        _ => err(format!("unknown op {op}")),
    }
}

pub fn checked_compliance_pack_to_json(c: &CheckedCompliancePack) -> Value {
    json!({
        "ok": true,
        "pack_valid": true,
        "manifest_sha256": c.manifest_sha256,
        "files_verified": c.files_verified,
        "private_key_scan_clean": c.private_key_scan_clean,
        "passport_verified": c.passport_verified,
        "passport_sha256": c.passport_sha256,
        "passport_signed": c.passport_signed,
        "passport_profile": c.passport_profile,
        "change_chain": c.change_chain.as_ref().map(checked_change_chain_to_json),
        "change_state_files_verified": c.change_state_files_verified,
        "hardware_safety_boundary": c.hardware_safety_boundary.as_ref().map(|h| json!({
            "schema_style": h.schema_style,
            "zero_pl_sil_credit": h.zero_pl_sil_credit,
            "has_non_safety_component_declaration": h.has_non_safety_component_declaration,
            "safety_plc": h.safety_plc,
            "estop_circuit_id": h.estop_circuit_id,
            "estop_standard": h.estop_standard,
            "target_pl": h.target_pl,
            "is_draft_template": h.is_draft_template,
            "placeholder_fields": h.placeholder_fields,
        })),
        "sbom": c.sbom.as_ref().map(|s| json!({
            "format": s.format,
            "spec_version": s.spec_version,
            "component_count": s.component_count,
            "sha256": s.sha256,
            "path": s.path,
        })),
        "warnings": c.warnings,
        "statement": crate::compliance_pack::COMPLIANCE_PACK_STATEMENT,
    })
}

pub fn checked_pld_bundle_to_json(c: &CheckedPldBundle) -> Value {
    json!({
        "ok": true,
        "bundle_valid": true,
        "bundle_id": c.bundle_id,
        "entry_count": c.entry_count,
        "start_seq": c.start_seq,
        "head_seq": c.head_seq,
        "head_content_sha256": c.head_content_sha256,
        "head_full_sha256": c.head_full_sha256,
        "anchor_prev_sha256": c.anchor_prev_sha256,
        "redacted_field_count": c.redacted_field_count,
        "redacted_fields": c.redacted_fields.iter().map(|r| json!({
            "seq": r.seq,
            "path": r.path,
            "sha256": r.sha256,
            "reason": r.reason,
            "disclosure_verified": r.disclosure_verified,
        })).collect::<Vec<_>>(),
        "entry_signatures_verified": c.entry_signatures_verified,
        "bundle_signature_verified": c.bundle_signature_verified,
        "witness_checked": c.witness_checked,
        "witness_matched_count": c.witness_matched_count,
        "entries": c.entries.iter().map(|e| json!({
            "seq": e.seq,
            "content_sha256": e.content_sha256,
            "full_sha256": e.full_sha256,
            "prev_sha256": e.prev_sha256,
            "signature_verified": e.signature_verified,
            "redacted_field_count": e.redacted_field_count,
        })).collect::<Vec<_>>(),
        "statement": crate::pld_bundle::PLD_BUNDLE_STATEMENT,
    })
}

fn dispatch_compliance_pack(req: &Value) -> Value {
    let Some(obj) = req.as_object() else {
        return json!({"ok": false, "pack_valid": false, "error": "request must be a JSON object", "errors": ["request must be a JSON object"]});
    };
    let ch_opts = match parse_change_options(req) {
        Ok(o) => o,
        Err(e) => return json!({"ok": false, "pack_valid": false, "error": e, "errors": [e]}),
    };
    let mut input = CompliancePackInput {
        manifest: obj.get("manifest").cloned().unwrap_or(Value::Null),
        check_unexpected_files: obj
            .get("check_unexpected_files")
            .and_then(Value::as_bool)
            .unwrap_or(true),
        ..Default::default()
    };
    if let Some(files_map) = obj.get("files").or_else(|| obj.get("file_hashes")).and_then(Value::as_object) {
        for (rel, val) in files_map {
            let info = match val {
                Value::String(s) => CompliancePackFileInfo {
                    sha256: s.clone(),
                    size_bytes: None,
                    contains_private_key: false,
                },
                Value::Object(m) => CompliancePackFileInfo {
                    sha256: m.get("sha256").and_then(Value::as_str).unwrap_or("").to_string(),
                    size_bytes: m.get("size_bytes").and_then(Value::as_u64),
                    contains_private_key: m
                        .get("contains_private_key")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                },
                _ => CompliancePackFileInfo::default(),
            };
            input.files.insert(rel.clone(), info);
        }
    }
    if let Some(p) = obj.get("passport").filter(|v| !v.is_null()) {
        input.passport = Some(p.clone());
    }
    if let Some(recs) = obj.get("change_records").and_then(Value::as_array) {
        input.change_records = recs.clone();
    }
    if let Some(states) = obj.get("change_states").and_then(Value::as_object) {
        for (k, v) in states {
            if let Ok(seq) = k.parse::<u64>() {
                input.change_states.insert(seq, v.clone());
            }
        }
    }
    if let Some(fy) = obj.get("foreseen_yaml").and_then(Value::as_str) {
        input.foreseen_bytes = Some(fy.as_bytes().to_vec());
    }
    if let Some(hsb) = obj.get("hardware_safety_boundary").filter(|v| !v.is_null()) {
        input.hardware_safety_boundary = Some(hsb.clone());
    }
    if let Some(sbom) = obj.get("sbom").filter(|v| !v.is_null()) {
        let sbom_path = obj.get("sbom_path").and_then(Value::as_str).map(str::to_string);
        let sbom_sha = obj
            .get("sbom_sha256")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| {
                sbom_path
                    .as_ref()
                    .and_then(|p| input.files.get(p))
                    .map(|fi| fi.sha256.clone())
            });
        input.sbom = Some((sbom_path, sbom_sha, sbom.clone()));
    }

    let opts = CompliancePackOptions {
        cell_pubkeys: ch_opts.cell_pubkeys,
        approver_pubkeys: ch_opts.approver_pubkeys,
        foreseen_pubkeys: ch_opts.foreseen_pubkeys,
        require_approver_keys: ch_opts.require_approver_keys,
        require_pq: ch_opts.require_pq,
    };
    match verify_compliance_pack(&input, &opts) {
        Ok(c) => checked_compliance_pack_to_json(&c),
        Err(errors) => {
            let first = errors.first().cloned().unwrap_or_else(|| "compliance pack verification failed".into());
            json!({"ok": false, "pack_valid": false, "error": first, "errors": errors})
        }
    }
}

fn dispatch_pld_bundle(req: &Value) -> Value {
    let mut opts = PldBundleOptions::default();
    let bundle_val = if req.is_array() {
        req
    } else if let Some(b) = req.get("bundle") {
        b
    } else {
        req
    };

    if req.is_object() {
        if let Some(v) = req.get("pubkey") {
            match parse_public_keys_value(v) {
                Ok(ks) => opts.pubkeys.extend(ks),
                Err(e) => return json!({"ok": false, "bundle_valid": false, "error": e, "errors": [e]}),
            }
        }
        if let Some(v) = req.get("pubkeys") {
            match parse_public_keys_value(v) {
                Ok(ks) => opts.pubkeys.extend(ks),
                Err(e) => return json!({"ok": false, "bundle_valid": false, "error": e, "errors": [e]}),
            }
        }
        if let Some(wl) = req.get("witness_jsonl").and_then(Value::as_str) {
            match crate::pld_bundle::parse_witness_jsonl(wl) {
                Ok(ws) => opts.witness_heads.extend(ws),
                Err(e) => return json!({"ok": false, "bundle_valid": false, "error": e, "errors": [e]}),
            }
        }
        if let Some(whs) = req.get("witness_heads").and_then(Value::as_array) {
            for (idx, w) in whs.iter().enumerate() {
                let size = w.get("size").or_else(|| w.get("seq")).and_then(Value::as_u64);
                let hash_raw = w
                    .get("head_sha256")
                    .or_else(|| w.get("head_entry_hash"))
                    .or_else(|| w.get("head"))
                    .and_then(Value::as_str);
                if let (Some(sz), Some(hr)) = (size, hash_raw) {
                    if sz > 0 {
                        let Some(norm) = normalize_sha256_hex(hr) else {
                            let e = format!("witness_heads[{idx}] has invalid SHA-256 hash");
                            return json!({"ok": false, "bundle_valid": false, "error": e, "errors": [e]});
                        };
                        opts.witness_heads.push(WitnessHead {
                            size: sz,
                            head_sha256: norm,
                            label: Some(format!("witness_heads[{idx}]")),
                        });
                    }
                }
            }
        }
        if let Some(dm) = req.get("disclosed_values").and_then(Value::as_object) {
            for (k, v) in dm {
                opts.disclosed_values.insert(k.clone(), v.clone());
            }
        }
        if let Some(b) = req.get("require_witness_match").and_then(Value::as_bool) {
            opts.require_witness_match = b;
        }
        if let Some(b) = req.get("require_pq").and_then(Value::as_bool) {
            opts.require_pq = b;
        }
    }

    match verify_pld_bundle(bundle_val, &opts) {
        Ok(c) => checked_pld_bundle_to_json(&c),
        Err(errors) => {
            let first = errors.first().cloned().unwrap_or_else(|| "PLD bundle verification failed".into());
            json!({"ok": false, "bundle_valid": false, "error": first, "errors": errors})
        }
    }
}


/// Op 13: verify a `{alg, kid, sig}` signature-list entry on a whole JSON document (passport,
/// Envelope 0.2) with the pqc-hybrid-v1 policy. Every entry by the key must verify.
fn verify_doc_signature(req: &Value) -> Value {
    let null = Value::Null;
    let f = |k: &str| req.get(k).unwrap_or(&null);
    let x = f("x").as_str().unwrap_or("");
    let Some(o) = f("doc").as_object() else { return err("doc must be a JSON object") };
    let kid = f("kid").as_str().map(str::to_string).unwrap_or_else(|| thumbprint(x));
    if kid != thumbprint(x) {
        return json!({"ok": false, "kid": kid, "error": "kid does not match the RFC 7638 thumbprint of x"});
    }
    let ml = match f("pqc_public_key").as_str() {
        None => None,
        Some(s) => match crate::pq::ml_pub_from_json(&json!({"pqc_public_key": s})) {
            Ok(m) => m,
            Err(e) => return json!({"ok": false, "kid": kid, "error": e}),
        },
    };
    let key = crate::pq::key_string(x, ml.as_deref());
    let require_pq = f("require_pq").as_bool().unwrap_or(false);
    let entries: Vec<&Value> = o
        .get("signature")
        .and_then(Value::as_array)
        .map(|s| s.iter().filter(|e| e.get("kid").and_then(Value::as_str) == Some(kid.as_str())).collect())
        .unwrap_or_default();
    if entries.is_empty() {
        return json!({"ok": false, "kid": kid, "error": format!("no signature by key {kid}")});
    }
    let body: serde_json::Map<String, Value> =
        o.iter().filter(|(k, _)| k.as_str() != "signature").map(|(k, v)| (k.clone(), v.clone())).collect();
    let canon = match canonicalize(&Value::Object(body)) {
        Ok(c) => c,
        Err(e) => return err(e),
    };
    let mut profile = crate::pq::PROFILE_HYBRID;
    for e in entries {
        let Some(sig) = e.get("sig").and_then(Value::as_str) else {
            return json!({"ok": false, "kid": kid, "error": "signature entry has no sig"});
        };
        let alg = e.get("alg").and_then(Value::as_str);
        let pq_kid = e.get("pq_kid").and_then(Value::as_str);
        match crate::pq::verify_sig(&key, sig, alg, pq_kid, canon.as_bytes(), require_pq) {
            Ok(p) => profile = crate::pq::weaker(profile, p),
            Err(e) => return json!({"ok": false, "kid": kid, "error": e}),
        }
    }
    json!({"ok": true, "kid": kid, "profile": profile})
}

pub fn checked_cell_memory_to_json(c: &CheckedCellMemory) -> Value {
    let adapters: Vec<Value> = c
        .adapters
        .iter()
        .map(|a| {
            json!({
                "id": a.id,
                "kind": a.kind,
                "path_or_ref": a.path_or_ref,
                "sha256": a.sha256,
                "safety_credit": a.safety_credit,
                "active": a.active,
                "file_checked": a.file_checked,
                "file_sha256_matched": a.file_sha256_matched,
            })
        })
        .collect();
    json!({
        "ok": true,
        "pack_valid": true,
        "schema": CELL_MEMORY_SCHEMA,
        "pack_id": c.pack_id,
        "cell_id": c.cell_id,
        "preset_id": c.preset_id,
        "robot_md_sha256": c.robot_md_sha256,
        "pack_sha256": c.pack_sha256,
        "signed_body_sha256": c.signed_body_sha256,
        "entry_count": c.entry_count,
        "adapter_count": c.adapter_count,
        "signature_verified": c.signature_verified,
        "profile": c.profile,
        "kid": c.kid,
        "pq_kid": c.pq_kid,
        "adapters": adapters,
        "warnings": c.warnings,
        "statement": CELL_MEMORY_STATEMENT,
    })
}

fn dispatch_cell_memory(req: &Value) -> Value {
    let mut opts = CellMemoryOptions::default();
    let pack_val = req.get("pack").unwrap_or(req);
    if req.is_object() {
        for field in ["pubkey", "pubkeys", "key"] {
            if let Some(v) = req.get(field) {
                match parse_public_keys_value(v) {
                    Ok(ks) => opts.pubkeys.extend(ks),
                    Err(e) => return json!({"ok": false, "pack_valid": false, "error": e, "errors": [e]}),
                }
            }
        }
        if let Some(digs) = req.get("adapter_file_digests").and_then(Value::as_object) {
            for (k, v) in digs {
                if let Some(s) = v.as_str() {
                    opts.adapter_file_digests.insert(k.clone(), s.to_string());
                }
            }
        }
        if let Some(b) = req.get("require_pq").and_then(Value::as_bool) {
            opts.require_pq = b;
        }
        if let Some(b) = req.get("require_adapter_files").and_then(Value::as_bool) {
            opts.require_adapter_files = b;
        }
    }
    match verify_cell_memory(pack_val, &opts) {
        Ok(c) => checked_cell_memory_to_json(&c),
        Err(errors) => {
            let first = errors
                .first()
                .cloned()
                .unwrap_or_else(|| "cell memory verification failed".into());
            json!({"ok": false, "pack_valid": false, "error": first, "errors": errors})
        }
    }
}
