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
        _ => err(format!("unknown op {op}")),
    }
}
