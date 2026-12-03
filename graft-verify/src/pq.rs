//! Hybrid signature profile `pqc-hybrid-v1` (Ed25519 + ML-DSA-65), the same rules as
//! robot-gate's `robot_gate/pqsig.py`.
//!
//! A signature value is either a legacy Ed25519 signature (base64url or standard base64) or
//! `pqc-hybrid-v1.<ed25519 b64url>.<ml-dsa-65 b64url>`. Both halves are made over the SAME
//! bytes and both must verify (ML-DSA-65 is FIPS 204 pure mode with an empty context).
//!
//! Keys travel through graft-verify as *key strings*: the base64url Ed25519 `x` alone for a
//! classical key, or `<x>.<ML-DSA-65 public key b64url>` for a hybrid key. `.` never occurs in
//! base64url, so the two forms cannot be confused.
//!
//! Policy (no downgrade):
//! - hybrid signature: both halves must verify, else reject;
//! - Ed25519-only signature: verifies with profile `ed25519` ("classical signature only");
//! - `require_pq` rejects Ed25519-only signatures;
//! - if the signer's key has an ML-DSA-65 half, an Ed25519-only signature from it is rejected.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature as MlSignature, VerifyingKey as MlVerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub const PROFILE_HYBRID: &str = "pqc-hybrid-v1";
pub const PROFILE_ED25519: &str = "ed25519";
pub const HYBRID_NOTE: &str = "signed with ML-DSA-65 (FIPS 204) and Ed25519; both verified";
pub const CLASSICAL_NOTE: &str = "classical signature only (Ed25519); no ML-DSA-65 half";
pub const ED25519_SIG_BYTES: usize = 64;
pub const MLDSA65_SIG_BYTES: usize = 3309;
pub const MLDSA65_PUB_BYTES: usize = 1952;

/// Human-facing label for a verified profile.
pub fn describe(profile: &str) -> &'static str {
    match profile {
        PROFILE_HYBRID => "pqc-hybrid-v1 (ML-DSA-65 + Ed25519)",
        PROFILE_ED25519 => "ed25519 (classical signature only)",
        _ => "unsigned",
    }
}

/// The weaker of two profiles (used when a check combines several signatures).
pub fn weaker(a: &'static str, b: &'static str) -> &'static str {
    if a == PROFILE_ED25519 || b == PROFILE_ED25519 {
        PROFILE_ED25519
    } else {
        PROFILE_HYBRID
    }
}

/// RCAN pq_kid: first 8 lowercase hex characters of SHA-256 over the raw ML-DSA-65 public key.
pub fn pq_kid_from_pub(ml_pub: &[u8]) -> String {
    Sha256::digest(ml_pub).iter().take(4).map(|b| format!("{b:02x}")).collect()
}

fn b64_any(s: &str) -> Option<Vec<u8>> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    URL_SAFE_NO_PAD.decode(t.trim_end_matches('=')).ok().or_else(|| STANDARD.decode(t).ok())
}

/// Build a key string from an Ed25519 `x` (base64url) and an optional raw ML-DSA-65 public key.
pub fn key_string(x: &str, ml_pub: Option<&[u8]>) -> String {
    match ml_pub {
        Some(ml) => format!("{x}.{}", URL_SAFE_NO_PAD.encode(ml)),
        None => x.to_string(),
    }
}

/// Split a key string into its Ed25519 `x` and optional raw ML-DSA-65 public key.
pub fn split_key(key: &str) -> (&str, Option<Vec<u8>>) {
    match key.split_once('.') {
        Some((x, ml)) => (x, URL_SAFE_NO_PAD.decode(ml).ok()),
        None => (key, None),
    }
}

/// Ed25519 `x` part of a key string.
pub fn key_x(key: &str) -> &str {
    key.split_once('.').map_or(key, |(x, _)| x)
}

/// Does this key string carry an ML-DSA-65 half?
pub fn key_has_pq(key: &str) -> bool {
    key.contains('.')
}

/// pq_kid of a key string, if it is hybrid.
pub fn key_pq_kid(key: &str) -> Option<String> {
    split_key(key).1.map(|ml| pq_kid_from_pub(&ml))
}

/// ML-DSA-65 verification (FIPS 204 pure mode, empty context).
pub fn mldsa65_verify(ml_pub: &[u8], sig: &[u8], msg: &[u8]) -> bool {
    let Ok(enc) = EncodedVerifyingKey::<MlDsa65>::try_from(ml_pub) else { return false };
    let vk = MlVerifyingKey::<MlDsa65>::decode(&enc);
    let Ok(s) = MlSignature::<MlDsa65>::try_from(sig) else { return false };
    vk.verify_with_context(msg, &[], &s)
}

/// Is this value a `pqc-hybrid-v1.` combined string?
pub fn is_hybrid_value(sig: &str) -> bool {
    sig.starts_with("pqc-hybrid-v1.")
}

/// Split `pqc-hybrid-v1.<ed>.<ml>` into raw halves. Both halves are required.
pub fn split_hybrid(sig: &str) -> Result<(Vec<u8>, Vec<u8>), String> {
    let parts: Vec<&str> = sig.trim().split('.').collect();
    if parts.len() != 3 || parts[0] != PROFILE_HYBRID {
        return Err("not a pqc-hybrid-v1 signature (expected pqc-hybrid-v1.<ed25519>.<ml_dsa>)".into());
    }
    if parts[1].is_empty() || parts[2].is_empty() {
        return Err("pqc-hybrid-v1 signature is missing a half; both halves are required".into());
    }
    let ed = b64_any(parts[1]).ok_or("Ed25519 half is not valid base64url")?;
    let ml = b64_any(parts[2]).ok_or("ML-DSA-65 half is not valid base64url")?;
    if ed.len() != ED25519_SIG_BYTES {
        return Err(format!("Ed25519 half is {} bytes, expected {ED25519_SIG_BYTES}", ed.len()));
    }
    if ml.len() != MLDSA65_SIG_BYTES {
        return Err(format!("ML-DSA-65 half is {} bytes, expected {MLDSA65_SIG_BYTES}", ml.len()));
    }
    Ok((ed, ml))
}

/// Raw Ed25519 verification over `msg` with base64url `x` and raw signature bytes.
fn ed_verify_raw(x: &str, sig: &[u8], msg: &[u8]) -> bool {
    use ed25519_dalek::{Signature, VerifyingKey};
    let Some(pk) = URL_SAFE_NO_PAD.decode(x.trim_end_matches('=')).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()) else {
        return false;
    };
    let Ok(key) = VerifyingKey::from_bytes(&pk) else { return false };
    let Ok(sb) = <[u8; 64]>::try_from(sig) else { return false };
    key.verify_strict(msg, &Signature::from_bytes(&sb)).is_ok()
}

/// Verify `sig` over `msg` with the no-downgrade policy. `alg` is the record's declared
/// algorithm (`pqc-hybrid-v1`, `ed25519`/`Ed25519`, or `None` for slots with no alg field).
/// `pq_kid`, when the record carries one, must match the key's. Returns the verified profile.
pub fn verify_sig(
    key: &str,
    sig: &str,
    alg: Option<&str>,
    pq_kid: Option<&str>,
    msg: &[u8],
    require_pq: bool,
) -> Result<&'static str, String> {
    let (x, ml_pub) = split_key(key);
    if key_has_pq(key) && ml_pub.as_ref().is_none_or(|m| m.len() != MLDSA65_PUB_BYTES) {
        return Err("the signer's ML-DSA-65 public key is malformed".into());
    }
    let declared_hybrid = alg == Some(PROFILE_HYBRID);
    if declared_hybrid || is_hybrid_value(sig) {
        if declared_hybrid && !is_hybrid_value(sig) {
            return Err("alg is pqc-hybrid-v1 but the value is not a pqc-hybrid-v1 string".into());
        }
        if let Some(a) = alg {
            if a != PROFILE_HYBRID {
                return Err(format!("alg {a:?} does not match a pqc-hybrid-v1 value"));
            }
        }
        let (ed, ml) = split_hybrid(sig).map_err(|e| format!("pqc-hybrid-v1 signature malformed: {e}"))?;
        let Some(ml_pub) = ml_pub else {
            return Err("pqc-hybrid-v1 signature needs the signer's ML-DSA-65 public key; the key given is Ed25519 only".into());
        };
        if let Some(k) = pq_kid {
            let have = pq_kid_from_pub(&ml_pub);
            if k != have {
                return Err(format!("pq_kid {k:?} does not match the key ({have})"));
            }
        }
        if !ed_verify_raw(x, &ed, msg) {
            return Err("Ed25519 half invalid (tampering detected)".into());
        }
        if !mldsa65_verify(&ml_pub, &ml, msg) {
            return Err("ML-DSA-65 half invalid (tampering detected)".into());
        }
        return Ok(PROFILE_HYBRID);
    }
    if let Some(a) = alg {
        if !matches!(a, "ed25519" | "Ed25519" | "EdDSA") {
            return Err(format!("unsupported signature alg {a:?}"));
        }
    }
    if require_pq {
        return Err("Ed25519-only signature rejected: --require-pq needs pqc-hybrid-v1 (ML-DSA-65 + Ed25519)".into());
    }
    if ml_pub.is_some() {
        return Err(
            "downgrade rejected: the signer's key has an ML-DSA-65 half, so an Ed25519-only signature from it is not accepted"
                .into(),
        );
    }
    let raw = b64_any(sig).ok_or("Ed25519 signature malformed base64 (tampering detected)")?;
    if raw.len() != ED25519_SIG_BYTES {
        return Err(format!("Ed25519 signature is {} bytes, expected 64", raw.len()));
    }
    if !ed_verify_raw(x, &raw, msg) {
        return Err("Ed25519 signature invalid (tampering detected)".into());
    }
    Ok(PROFILE_ED25519)
}

/// Verify against any of several keys; the first key that verifies wins. On failure the error
/// from the first key is returned (or a "no key" error).
pub fn verify_sig_any(
    keys: &[String],
    sig: &str,
    alg: Option<&str>,
    pq_kid: Option<&str>,
    msg: &[u8],
    require_pq: bool,
) -> Result<&'static str, String> {
    let mut first: Option<String> = None;
    for k in keys {
        match verify_sig(k, sig, alg, pq_kid, msg, require_pq) {
            Ok(p) => return Ok(p),
            Err(e) => {
                first.get_or_insert(e);
            }
        }
    }
    Err(first.unwrap_or_else(|| "no public key given".into()))
}

/// ML-DSA-65 public key carried by a JSON key object, if any: an OKP JWK's `pqc_public_key`
/// (base64url) or a key file's `ml_dsa.pub` (standard base64). Checks length and `pq_kid`.
pub fn ml_pub_from_json(obj: &Value) -> Result<Option<Vec<u8>>, String> {
    let raw = if let Some(s) = obj.get("pqc_public_key").and_then(Value::as_str) {
        Some(s)
    } else {
        obj.get("ml_dsa").and_then(|m| m.get("pub")).and_then(Value::as_str)
    };
    let Some(raw) = raw else { return Ok(None) };
    let bytes = b64_any(raw).ok_or("ML-DSA-65 public key is not valid base64")?;
    if bytes.len() != MLDSA65_PUB_BYTES {
        return Err(format!("ML-DSA-65 public key is {} bytes, expected {MLDSA65_PUB_BYTES}", bytes.len()));
    }
    if let Some(k) = obj.get("pq_kid").and_then(Value::as_str) {
        let have = pq_kid_from_pub(&bytes);
        if k != have {
            return Err(format!("pq_kid {k:?} does not match the ML-DSA-65 public key ({have})"));
        }
    }
    Ok(Some(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_rejects_missing_half() {
        assert!(split_hybrid("pqc-hybrid-v1.AAAA.").is_err());
        assert!(split_hybrid("pqc-hybrid-v1.AAAA").is_err());
        assert!(split_hybrid("pqc-hybrid-v2.AAAA.BBBB").is_err());
    }

    #[test]
    fn key_string_roundtrip() {
        let ml = vec![7u8; MLDSA65_PUB_BYTES];
        let k = key_string("abc", Some(&ml));
        assert!(key_has_pq(&k));
        assert_eq!(key_x(&k), "abc");
        assert_eq!(split_key(&k).1.unwrap(), ml);
        assert_eq!(key_pq_kid(&k).unwrap(), pq_kid_from_pub(&ml));
        assert!(!key_has_pq("abc"));
    }

    #[test]
    fn require_pq_rejects_before_any_crypto() {
        let e = verify_sig("x", "AAAA", Some("ed25519"), None, b"m", true).unwrap_err();
        assert!(e.contains("require-pq"));
    }
}
