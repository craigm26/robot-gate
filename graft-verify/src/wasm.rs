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

/// Offline change-chain verification entrypoint (JSON request in, structured factual JSON out).
/// Same dispatcher used by WebAssembly (`gv_call(10)` / `gv_verify_change_chain_json`) and
/// `graft-core` (`verify_json(10, ...)`).
pub fn verify_change_chain_json(request_json: &str) -> String {
    dispatch_text(10, request_json.as_bytes())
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
    Ok(opts)
}

pub fn dispatch(op: u32, req: &Value) -> Value {
    let null = Value::Null;
    let f = |k: &str| req.get(k).unwrap_or(&null);
    match op {
        1 => match check_passport(f("passport"), f("jwk")) {
            Ok(c) => json!({"ok": true, "value": {
                "passport_sha256": c.passport_sha256, "kid": c.kid, "sequence_number": c.sequence_number,
                "supersedes_passport_sha256": c.supersedes_passport_sha256, "chain_root_sha256": c.chain_root_sha256}}),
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
                "thumb": k.thumb, "x": k.x, "iat": k.iat, "exp": k.exp, "revoked_at": k.revoked_at})).collect::<Vec<_>>()}),
            Err(e) => err(e),
        },
        8 => json!({"ok": true, "version": env!("CARGO_PKG_VERSION")}),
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
        _ => err(format!("unknown op {op}")),
    }
}
