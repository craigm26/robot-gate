//! Offline verifier for Graft Robotics signed records.
//!
//! One implementation of the checks that the website (TypeScript), the browser checker and
//! robot-gate (Python) each make, so a buyer, insurer or auditor can check a record with a
//! single binary and no network:
//!
//! - **Cell passports** (`graft.cell_passport/0.1`): the hash over the passport without
//!   `passport_sha256` and `signature`, and the Ed25519 signature over the passport without
//!   `signature`, both on RFC 8785 canonical JSON. `kid` is the RFC 7638 thumbprint.
//! - **The public passport log**: every entry's hash, and the chain from the genesis value.
//! - **Change-record chains** (`change_record_version` `"0.1-draft"`): each record's RFC 8785
//!   canonical JSON digest, Ed25519 signature(s) (cell key and optional per-approver key),
//!   unbroken `prev_record_sha256` linkage from genesis, and `foreseen_changes_sha256` binding.
//! - **Signer key files** (RCAN §5.8 `/.well-known/rcan-keys.json`): each key's
//!   `domain_proof`, its validity dates, and whether it was valid when a passport was signed.
//!
//! Error messages match the website's word for word, so all three tell a user the same thing.
//! Every signature slot accepts the hybrid profile `pqc-hybrid-v1` (see [`pq`]): signed with
//! ML-DSA-65 (FIPS 204) and Ed25519; both must verify. Ed25519-only signatures still verify but
//! are reported as profile `ed25519` (classical signature only), a `require_pq` option rejects
//! them, and an Ed25519-only signature from a key that has an ML-DSA-65 half is rejected.
//!
//! A passing check says the record is intact and was signed by the key. It says nothing about
//! whether a robot cell is safe.

pub mod cell_memory;
pub mod compliance_pack;
pub mod pld_bundle;
pub mod pq;
pub mod wasm;

pub use cell_memory::{
    cell_memory_pack_hash, cell_memory_signed_bytes, verify_cell_memory, CellMemoryOptions,
    CheckedAdapter, CheckedCellMemory, CELL_MEMORY_SCHEMA, CELL_MEMORY_STATEMENT,
};
pub use compliance_pack::{
    validate_hardware_safety_boundary, validate_sbom_json, verify_compliance_pack,
    CheckedCompliancePack, CompliancePackFileInfo, CompliancePackInput, CompliancePackOptions,
    HardwareBoundarySummary, SbomSummary,
};
pub use pq::{
    key_has_pq, key_pq_kid, key_string, key_x, pq_kid_from_pub, verify_sig, verify_sig_any, PROFILE_ED25519,
    PROFILE_HYBRID,
};
pub use pld_bundle::{
    verify_pld_bundle, CheckedPldBundle, CheckedPldEntry, PldBundleOptions, RedactedFieldRef,
    WitnessHead,
};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

pub const PASSPORT_SCHEMA: &str = "graft.cell_passport/0.1";
pub const LOG_SCHEMA: &str = "graft.passport_log_entry/0.1";
pub const PROOF_PREFIX: &str = "rcan-keys domain-proof/1";
pub const MAX_KEY_LIFETIME_S: i64 = 365 * 24 * 3600;
pub const MAX_KEYS_PER_DOMAIN: usize = 20;

pub fn genesis_prev() -> String {
    format!("sha256:{}", "0".repeat(64))
}

// ---------------------------------------------------------------------------------------------
// RFC 8785 JSON Canonicalization Scheme
// ---------------------------------------------------------------------------------------------

/// RFC 8785 canonical JSON, byte-identical to `JSON.stringify` with sorted keys.
pub fn canonicalize(v: &Value) -> Result<String, String> {
    let mut out = String::new();
    write_canonical(v, &mut out)?;
    Ok(out)
}

fn write_canonical(v: &Value, out: &mut String) -> Result<(), String> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&number_to_js(n)?),
        Value::String(s) => write_string(s, out),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(x, out)?;
            }
            out.push(']');
        }
        Value::Object(o) => {
            // RFC 8785 §3.2.3: sort by UTF-16 code units, as JavaScript's default sort does.
            let mut keys: Vec<&String> = o.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(k, out);
                out.push(':');
                write_canonical(&o[k.as_str()], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// ECMAScript Number-to-String, which is what RFC 8785 requires for numbers.
///
/// An integer written without a fraction or exponent must fit in 2^53, as robot-gate (the
/// signer) requires: beyond that a JavaScript reader would silently round it, and two readers
/// could hash the same file differently.
fn number_to_js(n: &serde_json::Number) -> Result<String, String> {
    const MAX_SAFE: i128 = 9_007_199_254_740_992; // 2^53
    let text = n.to_string(); // the literal as written (serde_json arbitrary_precision)
    if !text.contains(['.', 'e', 'E']) {
        let i: i128 = text.parse().map_err(|_| format!("integer {text} is too large"))?;
        if i.abs() > MAX_SAFE {
            return Err(format!("integer {text} is larger than 2**53 in magnitude and cannot be represented exactly as an IEEE 754 double"));
        }
        return Ok(if i == 0 { "0".into() } else { i.to_string() });
    }
    let f: f64 = text.parse().map_err(|_| format!("number {text} cannot be read"))?;
    if !f.is_finite() {
        return Err("non-finite number".into());
    }
    if f == 0.0 {
        return Ok("0".into()); // -0 prints as 0
    }
    Ok(ryu_js::Buffer::new().format_finite(f).to_string())
}

/// JSON string escaping as `JSON.stringify` does it (RFC 8785 §3.2.2.2).
fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// RFC 7638 thumbprint of an Ed25519 public JWK, base64url without padding.
pub fn thumbprint(x: &str) -> String {
    let d = Sha256::digest(format!("{{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"{x}\"}}").as_bytes());
    URL_SAFE_NO_PAD.encode(d)
}

fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).ok()
}

/// Ed25519 verification. `x` is the base64url public key, `sig` base64url (or standard base64).
/// This is the raw classical primitive; record checks go through [`pq::verify_sig`], which
/// applies the hybrid and no-downgrade rules.
pub fn ed25519_verify(x: &str, sig: &str, msg: &[u8]) -> bool {
    let x = pq::key_x(x);
    let Some(pk) = b64url_decode(x).and_then(|b| <[u8; 32]>::try_from(b).ok()) else { return false };
    let Ok(key) = VerifyingKey::from_bytes(&pk) else { return false };
    let raw = b64url_decode(sig).or_else(|| STANDARD.decode(sig).ok());
    let Some(sb) = raw.and_then(|b| <[u8; 64]>::try_from(b).ok()) else { return false };
    key.verify_strict(msg, &Signature::from_bytes(&sb)).is_ok()
}

// ---------------------------------------------------------------------------------------------
// Cell passports
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct CheckedPassport {
    pub passport_sha256: String,
    pub kid: String,
    pub sequence_number: i64,
    pub supersedes_passport_sha256: Option<String>,
    pub chain_root_sha256: Option<String>,
    pub issued_at: Option<i64>,
    /// `pqc-hybrid-v1` or `ed25519` (classical signature only).
    pub profile: String,
    /// RCAN pq_kid of the signing key, when the key is hybrid.
    pub pq_kid: Option<String>,
}

fn is_sha(v: &Value) -> bool {
    v.as_str().is_some_and(|s| {
        s.len() == 71 && s.starts_with("sha256:") && s[7..].bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

fn is_rrn(s: &str) -> bool {
    s.len() == 16 && s.starts_with("RRN-") && s[4..].bytes().all(|b| b.is_ascii_digit())
}

pub(crate) fn has_private_key(v: &Value) -> bool {
    match v {
        Value::String(s) => {
            // /-----BEGIN [A-Z ]*PRIVATE KEY-----/
            let mut rest = s.as_str();
            while let Some(i) = rest.find("-----BEGIN ") {
                let after = &rest[i + 11..];
                let n = after.bytes().take_while(|b| b.is_ascii_uppercase() || *b == b' ').count();
                let head = &after[..n];
                if head.ends_with("PRIVATE KEY") && after[n..].starts_with("-----") {
                    return true;
                }
                rest = after;
            }
            false
        }
        Value::Array(a) => a.iter().any(has_private_key),
        Value::Object(o) => {
            if o.get("kty").is_some_and(Value::is_string)
                && (o.get("d").is_some_and(Value::is_string) || o.get("priv").is_some_and(Value::is_string))
            {
                return true;
            }
            // pqc-hybrid-v1 key files: {"ed25519": {"sec"}, "ml_dsa": {"seed" | "sec"}}
            let has = |k: &str, f: &str| o.get(k).and_then(|v| v.get(f)).is_some_and(Value::is_string);
            if has("ed25519", "sec") || has("ml_dsa", "seed") || has("ml_dsa", "sec") {
                return true;
            }
            o.values().any(has_private_key)
        }
        _ => false,
    }
}

pub(crate) fn without(o: &Map<String, Value>, drop: &[&str]) -> Value {
    Value::Object(o.iter().filter(|(k, _)| !drop.contains(&k.as_str())).map(|(k, v)| (k.clone(), v.clone())).collect())
}

/// The passport's hash as it should be: SHA-256 over the passport without
/// `passport_sha256` and `signature`.
pub fn passport_hash(p: &Map<String, Value>) -> Result<String, String> {
    Ok(format!("sha256:{}", sha256_hex(canonicalize(&without(p, &["passport_sha256", "signature"]))?.as_bytes())))
}

/// Check a signed passport against a public Ed25519 JWK. Same rules and messages as the
/// website's `checkPassport`.
pub fn check_passport(passport: &Value, jwk: &Value) -> Result<CheckedPassport, Vec<String>> {
    check_passport_opts(passport, jwk, false)
}

/// [`check_passport`] with the `require_pq` option: when true, a passport signed with Ed25519
/// only (classical signature only) is rejected.
pub fn check_passport_opts(passport: &Value, jwk: &Value, require_pq: bool) -> Result<CheckedPassport, Vec<String>> {
    let Some(p) = passport.as_object() else { return Err(vec!["passport must be a JSON object".into()]) };
    let mut errors: Vec<String> = Vec::new();
    if p.get("schema").and_then(Value::as_str) != Some(PASSPORT_SCHEMA) {
        errors.push(format!("schema must be {PASSPORT_SCHEMA}"));
    }
    if has_private_key(passport) || has_private_key(jwk) {
        errors.push("private key material found; never send a private key".into());
    }
    let empty = Value::Object(Map::new());
    let sb = p.get("safety_boundary").filter(|v| v.is_object()).unwrap_or(&empty);
    let credit_zero = sb.get("software_pl_sil_credit").and_then(Value::as_f64) == Some(0.0);
    if !credit_zero || sb.get("replaces_iso_13850_estop") != Some(&Value::Bool(false)) {
        errors.push("safety_boundary must state 0 PL/SIL credit and that it does not replace the ISO 13850 emergency stop".into());
    }
    let ln = p.get("lineage").filter(|v| v.is_object()).unwrap_or(&empty);
    let seq = ln.get("sequence_number").and_then(|v| {
        v.as_i64().or_else(|| v.as_f64().filter(|f| f.fract() == 0.0 && f.abs() < 9e15).map(|f| f as i64))
    });
    if !seq.is_some_and(|s| s >= 1) {
        errors.push("lineage.sequence_number must be an integer >= 1".into());
    }
    let retention = match ln.get("retention_years") {
        Some(Value::Number(n)) => n.as_f64(),
        Some(Value::String(s)) => s.trim().parse::<f64>().ok(),
        _ => None,
    };
    if !retention.is_some_and(|r| r >= 10.0) {
        errors.push("lineage.retention_years must be at least 10".into());
    }
    let sup = ln.get("supersedes_passport_sha256").filter(|v| !v.is_null());
    let root = ln.get("chain_root_sha256").filter(|v| !v.is_null());
    if seq == Some(1) && sup.is_some() {
        errors.push("a first passport (sequence_number 1) cannot replace another".into());
    }
    if seq.is_some_and(|s| s > 1) && !(sup.is_some_and(is_sha) && root.is_some_and(is_sha)) {
        errors.push("a revision must give supersedes_passport_sha256 and chain_root_sha256".into());
    }
    if !p.get("passport_sha256").is_some_and(is_sha) {
        errors.push("passport_sha256 missing or malformed".into());
    }
    if let Some(rrn) = p.get("cell").and_then(|c| c.get("rrn")) {
        let s = match rrn {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        if !is_rrn(&s) {
            errors.push("cell.rrn must be an RRF Robot Registration Number like RRN-000000000015".into());
        }
    }
    let x = jwk
        .as_object()
        .filter(|k| k.get("kty").and_then(Value::as_str) == Some("OKP") && k.get("crv").and_then(Value::as_str) == Some("Ed25519"))
        .and_then(|k| k.get("x"))
        .and_then(Value::as_str);
    if x.is_none() {
        errors.push("public_jwk must be an Ed25519 JWK {kty, crv, x}".into());
    }
    let ml_pub = match pq::ml_pub_from_json(jwk) {
        Ok(m) => m,
        Err(e) => {
            errors.push(format!("public_jwk: {e}"));
            None
        }
    };
    if !errors.is_empty() {
        return Err(errors);
    }
    let x = x.unwrap();
    let key = pq::key_string(x, ml_pub.as_deref());

    let computed = passport_hash(p).map_err(|e| vec![format!("passport cannot be canonicalized: {e}")])?;
    let claimed = p["passport_sha256"].as_str().unwrap();
    if computed != claimed {
        return Err(vec!["passport_sha256 does not match the passport; it was changed after it was built".into()]);
    }

    let kid = thumbprint(x);
    let by_kid: Vec<&Value> = p
        .get("signature")
        .and_then(Value::as_array)
        .map(|sigs| {
            sigs.iter()
                .filter(|s| {
                    matches!(s.get("alg").and_then(Value::as_str), Some("Ed25519" | "ed25519" | pq::PROFILE_HYBRID))
                        && s.get("kid").and_then(Value::as_str) == Some(kid.as_str())
                        && s.get("sig").is_some_and(Value::is_string)
                })
                .collect()
        })
        .unwrap_or_default();
    if by_kid.is_empty() {
        return Err(vec![format!("no Ed25519 signature by key {kid} on this passport")]);
    }
    let signed = canonicalize(&without(p, &["signature"])).map_err(|e| vec![e])?;
    // Every entry by this key must verify (a stripped or tampered extra entry is not ignored).
    let mut profile = pq::PROFILE_HYBRID;
    for entry in &by_kid {
        let alg = entry.get("alg").and_then(Value::as_str);
        let pq_kid = entry.get("pq_kid").and_then(Value::as_str);
        match pq::verify_sig(&key, entry["sig"].as_str().unwrap(), alg, pq_kid, signed.as_bytes(), require_pq) {
            Ok(pr) => profile = pq::weaker(profile, pr),
            Err(e) => {
                let legacy_plain = alg != Some(pq::PROFILE_HYBRID) && ml_pub.is_none() && !require_pq;
                return Err(vec![if legacy_plain {
                    "the Ed25519 signature does not match this passport and key".into()
                } else {
                    format!("the passport signature does not verify: {e}")
                }]);
            }
        }
    }
    Ok(CheckedPassport {
        passport_sha256: claimed.to_string(),
        kid,
        sequence_number: seq.unwrap(),
        supersedes_passport_sha256: sup.and_then(Value::as_str).map(str::to_string),
        chain_root_sha256: root.and_then(Value::as_str).map(str::to_string),
        issued_at: p.get("issued_at_utc").and_then(Value::as_str).and_then(parse_time),
        profile: profile.to_string(),
        pq_kid: ml_pub.as_deref().map(pq::pq_kid_from_pub),
    })
}

/// Check that `next` is a revision of `prev`: it names `prev` as the passport it replaces,
/// carries the same chain root, and its sequence number is one higher.
pub fn check_revision(prev: &CheckedPassport, next: &CheckedPassport) -> Result<(), String> {
    if next.supersedes_passport_sha256.as_deref() != Some(prev.passport_sha256.as_str()) {
        return Err("the later passport does not name the earlier one as the passport it replaces".into());
    }
    let root = prev.chain_root_sha256.clone().unwrap_or_else(|| prev.passport_sha256.clone());
    if next.chain_root_sha256.as_deref() != Some(root.as_str()) {
        return Err("the two passports have different chain roots".into());
    }
    if next.sequence_number != prev.sequence_number + 1 {
        return Err(format!("sequence numbers go from {} to {}, not up by one", prev.sequence_number, next.sequence_number));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Dates
// ---------------------------------------------------------------------------------------------

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Seconds since 1970 for `YYYY-MM-DD` or an RFC 3339 time (`Z` or `±HH:MM`).
pub fn parse_time(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        let t = s.get(r)?;
        t.bytes().all(|c| c.is_ascii_digit()).then(|| t.parse().ok())?
    };
    if b.len() < 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let (y, mo, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) {
        return None;
    }
    let mut secs = days_from_civil(y, mo, d) * 86_400;
    if b.len() == 10 {
        return Some(secs);
    }
    if !matches!(b[10], b'T' | b't' | b' ') || b.len() < 19 || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let (h, mi, se) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if h > 23 || mi > 59 || se > 60 {
        return None;
    }
    secs += h * 3600 + mi * 60 + se;
    let mut i = 19;
    if b.get(i) == Some(&b'.') {
        i += 1;
        let start = i;
        while b.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        if i == start {
            return None;
        }
    }
    match b.get(i) {
        Some(b'Z' | b'z') if i + 1 == b.len() => Some(secs),
        Some(sign @ (b'+' | b'-')) if b.len() == i + 6 && b[i + 3] == b':' => {
            let off = num(i + 1..i + 3)? * 3600 + num(i + 4..i + 6)? * 60;
            Some(if *sign == b'+' { secs - off } else { secs + off })
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------------
// The public passport log
// ---------------------------------------------------------------------------------------------

pub fn entry_hash(e: &Value) -> Result<String, String> {
    let mut m = Map::new();
    for k in [
        "log_index",
        "passport_sha256",
        "kid",
        "sequence_number",
        "supersedes_passport_sha256",
        "chain_root_sha256",
        "logged_at",
        "prev_entry_hash",
    ] {
        m.insert(k.into(), e.get(k).cloned().unwrap_or(Value::Null));
    }
    Ok(format!("sha256:{}", sha256_hex(canonicalize(&Value::Object(m))?.as_bytes())))
}

#[derive(Debug, Clone, PartialEq)]
pub struct ChainHead {
    pub size: u64,
    pub head_hash: String,
}

/// Recompute the whole log from the genesis value. `entries` must start at log_index 1.
pub fn verify_chain(entries: &[Value]) -> Result<ChainHead, String> {
    let mut prev = genesis_prev();
    for (i, e) in entries.iter().enumerate() {
        let want = (i + 1) as u64;
        let at = format!("entry {want}");
        if e.get("log_index").and_then(Value::as_u64) != Some(want) {
            return Err(format!("{at}: log_index is {}, expected {want}; an entry is missing or out of order", e.get("log_index").unwrap_or(&Value::Null)));
        }
        if e.get("prev_entry_hash").and_then(Value::as_str) != Some(prev.as_str()) {
            return Err(format!("{at}: prev_entry_hash does not match the entry before it; the log was changed"));
        }
        let h = entry_hash(e)?;
        if e.get("entry_hash").and_then(Value::as_str) != Some(h.as_str()) {
            return Err(format!("{at}: entry_hash does not match its contents; the entry was changed"));
        }
        prev = h;
    }
    Ok(ChainHead { size: entries.len() as u64, head_hash: prev })
}

/// Find a passport's entry in a verified log.
pub fn find_entry<'a>(entries: &'a [Value], passport_sha256: &str) -> Option<&'a Value> {
    entries.iter().find(|e| e.get("passport_sha256").and_then(Value::as_str) == Some(passport_sha256))
}

// ---------------------------------------------------------------------------------------------
// RCAN §5.8 signer key files
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct SignerKey {
    pub thumb: String,
    pub x: String,
    pub iat: Option<i64>,
    pub exp: Option<i64>,
    pub revoked_at: Option<i64>,
    /// Raw ML-DSA-65 public key (`pqc_public_key`), when the signer key is hybrid.
    pub ml_dsa_pub: Option<Vec<u8>>,
    /// `pqc-hybrid-v1` or `ed25519`: the profile of the verified `domain_proof`.
    pub profile: String,
}

impl SignerKey {
    /// Key string (see [`pq`]) for this signer.
    pub fn key(&self) -> String {
        pq::key_string(&self.x, self.ml_dsa_pub.as_deref())
    }

    /// RCAN pq_kid, when hybrid.
    pub fn pq_kid(&self) -> Option<String> {
        self.ml_dsa_pub.as_deref().map(pq::pq_kid_from_pub)
    }

    /// Was the key valid at `when`? Signed while valid counts, forever; revocation does not.
    pub fn valid_at(&self, when: i64) -> bool {
        !(self.iat.is_some_and(|t| when < t) || self.exp.is_some_and(|t| when > t) || self.revoked_at.is_some_and(|t| when >= t))
    }
}

pub fn proof_message(domain: &str, thumb: &str) -> String {
    format!("{PROOF_PREFIX} domain={domain} kid={thumb}")
}

enum Epoch {
    None,
    At(i64),
    Bad,
}

fn to_epoch(v: Option<&Value>) -> Epoch {
    match v {
        None | Some(Value::Null) => Epoch::None,
        Some(Value::Number(n)) => match n.as_f64() {
            Some(f) if f.is_finite() && f > 0.0 => Epoch::At(f.floor() as i64),
            _ => Epoch::Bad,
        },
        Some(Value::String(s)) if s.len() >= 10 && parse_time(&s[..10]).is_some() => match parse_time(s) {
            Some(t) => Epoch::At(t),
            None => Epoch::Bad,
        },
        _ => Epoch::Bad,
    }
}

fn is_b64url_key(x: &str) -> bool {
    x.len() == 43 && x.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Parse and check a domain's `rcan-keys.json`. Same rules and messages as the website.
pub fn parse_signer_file(doc: &Value, domain: &str) -> Result<Vec<SignerKey>, String> {
    let keys = doc.get("keys").and_then(Value::as_array).filter(|k| !k.is_empty());
    let Some(keys) = keys else { return Err("the file must be a JWK set with a non-empty \"keys\" list".into()) };
    if keys.len() > MAX_KEYS_PER_DOMAIN {
        return Err(format!("at most {MAX_KEYS_PER_DOMAIN} keys"));
    }
    let mut out = Vec::new();
    let mut skipped = 0;
    for (i, k) in keys.iter().enumerate() {
        let Some(ko) = k.as_object() else { return Err(format!("keys[{i}] is not an object")) };
        let is01 = ko.get("key_version").and_then(Value::as_str) == Some("0.1");
        let jwk = if is01 { ko.get("public_jwk") } else { Some(k) };
        let has_d = |v: Option<&Value>| v.and_then(|j| j.get("d")).is_some_and(Value::is_string);
        if jwk.is_some() && (has_d(jwk) || has_d(Some(k))) {
            return Err(format!("keys[{i}] contains a private key; remove it from your website now"));
        }
        let Some(jwk) = jwk.filter(|j| {
            j.get("kty").and_then(Value::as_str) == Some("OKP") && j.get("crv").and_then(Value::as_str) == Some("Ed25519")
        }) else {
            skipped += 1;
            continue;
        };
        let Some(x) = jwk.get("x").and_then(Value::as_str).filter(|x| is_b64url_key(x)) else {
            return Err(format!("keys[{i}].x is not a 32-byte Ed25519 public key"));
        };
        if !is01 && jwk.get("use").is_some_and(|u| u.as_str() != Some("sig")) {
            skipped += 1;
            continue;
        }
        let thumb = thumbprint(x);
        if is01 && ko.get("kid").and_then(Value::as_str) != Some(thumb.as_str()) {
            return Err(format!("keys[{i}].kid does not match its key (expected {thumb})"));
        }
        let iat = to_epoch(ko.get(if is01 { "added" } else { "iat" }));
        let exp = if is01 { Epoch::None } else { to_epoch(ko.get("exp")) };
        let rev = to_epoch(ko.get(if is01 { "revoked" } else { "revoked_at" }));
        let opt = |e: &Epoch| match e {
            Epoch::At(t) => Some(*t),
            _ => None,
        };
        if matches!(iat, Epoch::Bad) || matches!(exp, Epoch::Bad) || matches!(rev, Epoch::Bad) {
            return Err(format!("keys[{i}] has an unreadable iat, exp or revoked date"));
        }
        if !is01 && matches!(exp, Epoch::None) {
            return Err(format!("keys[{i}].exp is required (RCAN §5.8)"));
        }
        if let (Some(a), Some(b)) = (opt(&iat), opt(&exp)) {
            if b - a > MAX_KEY_LIFETIME_S {
                return Err(format!("keys[{i}].exp is more than 365 days after iat (RCAN §5.8)"));
            }
        }
        let ml_dsa_pub = pq::ml_pub_from_json(jwk).map_err(|e| format!("keys[{i}]: {e}"))?;
        let key = pq::key_string(x, ml_dsa_pub.as_deref());
        let msg = proof_message(domain, &thumb);
        let proof = ko.get("domain_proof").and_then(Value::as_str).map(|s| pq::verify_sig(&key, s, None, None, msg.as_bytes(), false));
        let profile = match proof {
            Some(Ok(pr)) => pr,
            Some(Err(e)) if ml_dsa_pub.is_some() => {
                return Err(format!("keys[{i}].domain_proof is not a pqc-hybrid-v1 signature by this key over \"{msg}\": {e}"));
            }
            _ => {
                return Err(format!("keys[{i}].domain_proof is missing or is not a signature by this key over \"{msg}\""));
            }
        };
        out.push(SignerKey {
            thumb,
            x: x.to_string(),
            iat: opt(&iat),
            exp: opt(&exp),
            revoked_at: opt(&rev),
            ml_dsa_pub,
            profile: profile.to_string(),
        });
    }
    if out.is_empty() {
        return Err(format!(
            "no Ed25519 signing keys found{}",
            if skipped > 0 { format!(" ({skipped} other keys ignored)") } else { String::new() }
        ));
    }
    Ok(out)
}

/// Public Ed25519 JWKs from any key file we accept: a bare JWK, a JWK set (RCAN rcan-keys.json),
/// or a Bounded Embodiment key-0.1 file (`{"keys": [{"key_version": "0.1", "public_jwk": ...}]}`).
/// Private keys are refused.
pub fn public_jwks(doc: &Value) -> Result<Vec<Value>, String> {
    // A robot-gate key file (`{"ed25519": {"pub"}, "ml_dsa": {"pub"}, "pq_kid"}`). The private
    // variant is accepted: only the public halves are read, `sec` and `seed` are never used.
    if let Some(ed_pub) = doc.get("ed25519").and_then(|e| e.get("pub")).and_then(Value::as_str) {
        let raw = decode_base64_any(ed_pub).ok_or("ed25519.pub is not valid base64")?;
        let x = validate_raw_ed25519_x(&raw)?;
        let mut jwk = serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": x});
        if let Some(ml) = pq::ml_pub_from_json(doc)? {
            jwk["pq_kid"] = Value::String(pq::pq_kid_from_pub(&ml));
            jwk["pqc_public_key"] = Value::String(URL_SAFE_NO_PAD.encode(&ml));
        }
        return Ok(vec![jwk]);
    }
    if has_private_key(doc) {
        return Err("this key file contains a private key; use the public key only".into());
    }
    let is_ed = |j: &Value| {
        j.get("kty").and_then(Value::as_str) == Some("OKP")
            && j.get("crv").and_then(Value::as_str) == Some("Ed25519")
            && j.get("x").is_some_and(Value::is_string)
    };
    let pick = |j: &Value| -> Result<Value, String> {
        let mut out = serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": j["x"]});
        if let Some(ml) = pq::ml_pub_from_json(j)? {
            out["pq_kid"] = Value::String(pq::pq_kid_from_pub(&ml));
            out["pqc_public_key"] = Value::String(URL_SAFE_NO_PAD.encode(&ml));
        }
        Ok(out)
    };
    if is_ed(doc) {
        return Ok(vec![pick(doc)?]);
    }
    let mut out = Vec::new();
    if let Some(keys) = doc.get("keys").and_then(Value::as_array) {
        for k in keys {
            let j = if k.get("key_version").and_then(Value::as_str) == Some("0.1") { &k["public_jwk"] } else { k };
            if is_ed(j) {
                out.push(pick(j)?);
            }
        }
    }
    if out.is_empty() {
        return Err("no Ed25519 public key found in the key file".into());
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Change records and change-record chains (M4)
// ---------------------------------------------------------------------------------------------

pub const CHANGE_RECORD_GENESIS: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

pub const CHANGE_VERIFICATION_STATEMENT: &str =
    "Cryptographic verification checks record integrity, signatures, chain linkage, and declared foreseen-change hashes. It does not decide whether a change is a substantial modification or whether a robot cell is safe.";

const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

pub(crate) fn has_private_key_str(s: &str) -> bool {
    let mut rest = s;
    while let Some(i) = rest.find("-----BEGIN ") {
        let after = &rest[i + 11..];
        let n = after
            .bytes()
            .take_while(|b| b.is_ascii_uppercase() || *b == b' ')
            .count();
        let head = &after[..n];
        if head.ends_with("PRIVATE KEY") && after[n..].starts_with("-----") {
            return true;
        }
        rest = after;
    }
    false
}

pub(crate) fn decode_base64_any(s: &str) -> Option<Vec<u8>> {
    b64url_decode(s).or_else(|| STANDARD.decode(s).ok())
}

pub(crate) fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Accept either raw 64-char lowercase hex or `sha256:<64-char lowercase hex>`.
pub fn normalize_sha256_hex(s: &str) -> Option<String> {
    let trimmed = s.trim();
    let hex = trimmed.strip_prefix("sha256:").unwrap_or(trimmed);
    let lower = hex.to_ascii_lowercase();
    is_hex64(&lower).then_some(lower)
}

fn validate_raw_ed25519_x(raw: &[u8]) -> Result<String, String> {
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| "Ed25519 public key must be 32 bytes".to_string())?;
    VerifyingKey::from_bytes(&arr)
        .map_err(|_| "bytes are not a valid Ed25519 public key".to_string())?;
    Ok(URL_SAFE_NO_PAD.encode(arr))
}

/// Parse one or more Ed25519 SubjectPublicKeyInfo PEM blocks (`-----BEGIN PUBLIC KEY-----`).
/// Refuses private keys. Returns base64url-no-pad 32-byte `x` strings.
pub fn parse_ed25519_public_pem(pem: &str) -> Result<Vec<String>, String> {
    if has_private_key_str(pem) {
        return Err("this key file contains a private key; use the public key only".into());
    }
    let mut keys = Vec::new();
    let mut rest = pem;
    const BEGIN: &str = "-----BEGIN PUBLIC KEY-----";
    const END: &str = "-----END PUBLIC KEY-----";
    while let Some(start) = rest.find(BEGIN) {
        let after = &rest[start + BEGIN.len()..];
        let Some(end) = after.find(END) else {
            return Err("unterminated PEM PUBLIC KEY block".into());
        };
        let b64: String = after[..end]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let der = STANDARD
            .decode(&b64)
            .map_err(|_| "PEM PUBLIC KEY block is not valid base64".to_string())?;
        if der.len() != 44 || der[..12] != ED25519_SPKI_PREFIX {
            return Err("PEM PUBLIC KEY is not an Ed25519 SubjectPublicKeyInfo key".into());
        }
        keys.push(validate_raw_ed25519_x(&der[12..44])?);
        rest = &after[end + END.len()..];
    }
    if keys.is_empty() {
        return Err("no PEM PUBLIC KEY block found".into());
    }
    Ok(keys)
}

/// Parse Ed25519 public key(s) from text: SPKI PEM, JWK/JWKS/key-0.1 JSON, or raw 32-byte base64url/base64.
/// Always refuses private keys.
pub fn parse_public_keys_text(text: &str) -> Result<Vec<String>, String> {
    if has_private_key_str(text) {
        return Err("this key file contains a private key; use the public key only".into());
    }
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("public key input is empty".into());
    }
    if trimmed.contains("-----BEGIN PUBLIC KEY-----") {
        return parse_ed25519_public_pem(trimmed);
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        let doc: Value = serde_json::from_str(trimmed)
            .map_err(|e| format!("public key JSON cannot be parsed: {e}"))?;
        return parse_public_keys_value(&doc);
    }
    let raw = decode_base64_any(trimmed)
        .ok_or_else(|| "unrecognized Ed25519 public key format".to_string())?;
    Ok(vec![validate_raw_ed25519_x(&raw)?])
}

/// Parse public key(s) from a JSON value (PEM string, raw key string, JWK, JWKS, key-0.1,
/// robot-gate key file, or array). Returns key strings (see [`pq`]): hybrid keys keep their
/// ML-DSA-65 half. Refuses private keys, except that a robot-gate key file is read for its
/// public halves only.
pub fn parse_public_keys_value(v: &Value) -> Result<Vec<String>, String> {
    let is_key_file = v.get("ed25519").and_then(|e| e.get("pub")).is_some_and(Value::is_string);
    if !is_key_file && has_private_key(v) {
        return Err("this key file contains a private key; use the public key only".into());
    }
    match v {
        Value::Null => Ok(Vec::new()),
        Value::String(s) => {
            if s.trim().is_empty() {
                Ok(Vec::new())
            } else {
                parse_public_keys_text(s)
            }
        }
        Value::Object(_) => {
            let jwks = public_jwks(v)?;
            let mut out = Vec::with_capacity(jwks.len());
            for j in jwks {
                let x = j["x"]
                    .as_str()
                    .ok_or_else(|| "JWK missing x field".to_string())?;
                let raw = decode_base64_any(x)
                    .ok_or_else(|| "JWK x field is not valid base64url".to_string())?;
                let x = validate_raw_ed25519_x(&raw)?;
                let ml = pq::ml_pub_from_json(&j)?;
                out.push(pq::key_string(&x, ml.as_deref()));
            }
            Ok(out)
        }
        Value::Array(arr) => {
            let mut out = Vec::new();
            for item in arr {
                out.extend(parse_public_keys_value(item)?);
            }
            Ok(out)
        }
        _ => Err("public key must be a PEM string, JWK, JWKS, key-0.1 object, or list".into()),
    }
}

/// SHA-256 hex digest (64 lowercase hex chars) of the FULL change record (including `signature`),
/// matching Python `changes.record_sha256(record)`.
pub fn change_record_hash(record: &Value) -> Result<String, String> {
    if !record.is_object() {
        return Err("change record must be a JSON object".into());
    }
    Ok(sha256_hex(canonicalize(record)?.as_bytes()))
}

/// SHA-256 hex digest (64 lowercase hex chars) of the change record body (excluding `signature`),
/// matching the RFC 8785 JCS payload signed by `changes._sign`.
pub fn change_record_body_hash(record: &Value) -> Result<String, String> {
    let Some(obj) = record.as_object() else {
        return Err("change record must be a JSON object".into());
    };
    Ok(sha256_hex(
        canonicalize(&without(obj, &["signature"]))?.as_bytes(),
    ))
}

/// Result of checking a `foreseen_changes.yaml` file's raw SHA-256 and optional `# FORESEEN-SIG` footer.
#[derive(Debug, Clone, PartialEq)]
pub struct ForeseenFileCheck {
    pub sha256: String,
    pub footer_present: bool,
    pub kid: Option<String>,
    pub signature_valid: Option<bool>,
    pub status: String,
    /// `pqc-hybrid-v1` or `ed25519` when the footer signature verified.
    pub profile: Option<String>,
}

/// Verify a `foreseen_changes.yaml` file's SHA-256 and `# FORESEEN-SIG kid=... sig=...` footer,
/// matching `robot_gate.foreseen.load`.
pub fn verify_foreseen_file(raw: &[u8], pubkeys: &[String]) -> ForeseenFileCheck {
    verify_foreseen_file_opts(raw, pubkeys, false)
}

/// [`verify_foreseen_file`] with `require_pq` (rejects an Ed25519-only footer signature).
/// The footer is `# FORESEEN-SIG kid=<kid> [pq_kid=<8 hex>] sig=<value>`.
pub fn verify_foreseen_file_opts(raw: &[u8], pubkeys: &[String], require_pq: bool) -> ForeseenFileCheck {
    let sha256 = sha256_hex(raw);
    let Ok(text) = std::str::from_utf8(raw) else {
        return ForeseenFileCheck {
            sha256,
            footer_present: false,
            kid: None,
            signature_valid: Some(false),
            status: "invalid_utf8".into(),
            profile: None,
        };
    };
    let trimmed_end = text.trim_end_matches(|c: char| c.is_ascii_whitespace());
    let Some(last_nl) = trimmed_end.rfind('\n') else {
        return ForeseenFileCheck {
            sha256,
            footer_present: false,
            kid: None,
            signature_valid: Some(false),
            status: "unsigned".into(),
            profile: None,
        };
    };
    let footer_line = &trimmed_end[last_nl + 1..];
    let Some(rest) = footer_line.strip_prefix("# FORESEEN-SIG ") else {
        return ForeseenFileCheck {
            sha256,
            footer_present: false,
            kid: None,
            signature_valid: Some(false),
            status: "unsigned".into(),
            profile: None,
        };
    };
    let mut kid: Option<&str> = None;
    let mut sig: Option<&str> = None;
    let mut fpq_kid: Option<&str> = None;
    for tok in rest.split_ascii_whitespace() {
        if let Some(v) = tok.strip_prefix("kid=") {
            kid = Some(v);
        } else if let Some(v) = tok.strip_prefix("pq_kid=") {
            fpq_kid = Some(v);
        } else if let Some(v) = tok.strip_prefix("sig=") {
            sig = Some(v);
        } else {
            return ForeseenFileCheck {
                sha256,
                footer_present: true,
                kid: None,
                signature_valid: Some(false),
                status: "invalid_footer".into(),
                profile: None,
            };
        }
    }
    let (Some(kid_str), Some(sig_str)) = (kid, sig) else {
        return ForeseenFileCheck {
            sha256,
            footer_present: true,
            kid: kid.map(str::to_string),
            signature_valid: Some(false),
            status: "invalid_footer".into(),
            profile: None,
        };
    };
    if kid_str.is_empty()
        || sig_str.is_empty()
        || !sig_str
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_' | b'.'))
    {
        return ForeseenFileCheck {
            sha256,
            footer_present: true,
            kid: Some(kid_str.to_string()),
            signature_valid: Some(false),
            status: "invalid_footer".into(),
            profile: None,
        };
    }
    if pubkeys.is_empty() {
        return ForeseenFileCheck {
            sha256,
            footer_present: true,
            kid: Some(kid_str.to_string()),
            signature_valid: None,
            status: "signature_not_checked_no_key".into(),
            profile: None,
        };
    }
    // Python foreseen.py: body = text[:m.start()].rstrip("\n")
    let body = text[..last_nl].trim_end_matches('\n');
    let res = pq::verify_sig_any(pubkeys, sig_str, None, fpq_kid, body.as_bytes(), require_pq);
    let ok = res.is_ok();
    ForeseenFileCheck {
        sha256,
        footer_present: true,
        kid: Some(kid_str.to_string()),
        signature_valid: Some(ok),
        status: if ok {
            "valid".into()
        } else {
            "invalid_signature".into()
        },
        profile: res.ok().map(str::to_string),
    }
}

/// Options controlling offline change-record and change-chain verification.
#[derive(Debug, Clone, Default)]
pub struct ChangeVerifyOptions {
    /// Cell Ed25519 public key(s) as base64url-no-pad 32-byte `x` strings.
    pub cell_pubkeys: Vec<String>,
    /// Optional per-approver Ed25519 public keys as `(optional approver_id/kid label, base64url x)`.
    pub approver_pubkeys: Vec<(Option<String>, String)>,
    /// Optional expected `foreseen_changes.yaml` SHA-256 (64 lowercase hex).
    pub expected_foreseen_sha256: Option<String>,
    /// Optional raw UTF-8 bytes of `foreseen_changes.yaml`.
    pub foreseen_bytes: Option<Vec<u8>>,
    /// Optional public key(s) for verifying `foreseen_changes.yaml`'s `# FORESEEN-SIG` footer.
    /// Defaults to `cell_pubkeys` when empty.
    pub foreseen_pubkeys: Vec<String>,
    /// If true, fail when an approver signature is present on a decision record and no approver
    /// public key is supplied to verify it.
    pub require_approver_keys: bool,
    /// If true, reject Ed25519-only (classical) signatures: every signature must be pqc-hybrid-v1.
    pub require_pq: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ApproverDecisionSummary {
    pub seq: u64,
    pub decides_seq: u64,
    pub verdict: String,
    pub by: String,
    pub approver_id: Option<String>,
    pub signed_with: Option<String>,
    pub approver_signature_present: bool,
    pub approver_signature_verified: Option<bool>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CheckedChangeRecord {
    pub seq: u64,
    pub verdict: String,
    pub record_sha256: String,
    pub body_sha256: String,
    pub prev_record_sha256: String,
    pub foreseen_changes_sha256: Option<String>,
    pub foreseen_status: Option<String>,
    pub foreseen_declared_by: Option<String>,
    pub foreseen_declared_on: Option<String>,
    pub foreseen_risk_assessment_ref: Option<String>,
    pub signature_alg: String,
    pub signature_kid: Option<String>,
    pub cell_signature_verified: bool,
    pub approver_signature_present: bool,
    pub approver_signature_verified: Option<bool>,
    pub decision: Option<ApproverDecisionSummary>,
    /// Weakest verified signature profile on the record: `pqc-hybrid-v1` or `ed25519`
    /// (`None` for an unsigned sha256-digest record in an unsigned cell).
    pub signature_profile: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct VerdictCounts {
    pub baseline: u64,
    pub inside: u64,
    pub review: u64,
    pub blocked: u64,
    pub confirmed: u64,
    pub rejected: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CheckedChangeChain {
    pub record_count: u64,
    pub head_seq: u64,
    pub head_sha256: String,
    pub latest_verdict: String,
    pub verdict_counts: VerdictCounts,
    pub open_reviews_count: u64,
    pub open_review_seqs: Vec<u64>,
    pub declared_foreseen_sha256: Option<String>,
    pub declared_foreseen_by: Option<String>,
    pub declared_foreseen_on: Option<String>,
    pub declared_risk_assessment_ref: Option<String>,
    pub foreseen_binding_checked: bool,
    pub foreseen_binding_matched: Option<bool>,
    pub foreseen_file_signature_valid: Option<bool>,
    pub approver_decisions: Vec<ApproverDecisionSummary>,
    pub records: Vec<CheckedChangeRecord>,
    /// Weakest signature profile across the chain: `pqc-hybrid-v1`, `ed25519`, or `None` if no
    /// record carries a key signature.
    pub signature_profile: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ChangeChainError {
    pub verified_count: u64,
    pub errors: Vec<String>,
}

fn parse_positive_seq(v: Option<&Value>) -> Option<u64> {
    let val = v?;
    let n = val.as_u64().or_else(|| {
        val.as_f64()
            .filter(|f| f.is_finite() && f.fract() == 0.0 && *f >= 1.0 && *f <= 9_007_199_254_740_992.0)
            .map(|f| f as u64)
    })?;
    (n >= 1).then_some(n)
}

fn extract_foreseen_sha_checked(
    obj: &Map<String, Value>,
    label: &str,
) -> Result<Option<String>, String> {
    let top = match obj.get("foreseen_changes_sha256") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            if !is_hex64(s) {
                return Err(format!("{label}: foreseen_changes_sha256 is not a 64-char lowercase hex SHA-256"));
            }
            Some(s.clone())
        }
        Some(_) => {
            return Err(format!("{label}: foreseen_changes_sha256 must be a string or null"));
        }
    };
    let nested = match obj.get("foreseen") {
        None | Some(Value::Null) => None,
        Some(Value::Object(f)) => match f.get("sha256") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => {
                if !is_hex64(s) {
                    return Err(format!("{label}: foreseen.sha256 is not a 64-char lowercase hex SHA-256"));
                }
                Some(s.clone())
            }
            Some(_) => {
                return Err(format!("{label}: foreseen.sha256 must be a string or null"));
            }
        },
        Some(_) => return Err(format!("{label}: foreseen must be an object or null")),
    };
    match (top, nested) {
        (Some(a), Some(b)) if a != b => Err(format!(
            "{label}: foreseen_changes_sha256 ({a}) does not match foreseen.sha256 ({b})"
        )),
        (Some(a), _) => Ok(Some(a)),
        (None, Some(b)) => Ok(Some(b)),
        (None, None) => Ok(None),
    }
}

/// Error text for a signature that did not verify: the legacy message for a plain Ed25519
/// mismatch against classical keys (so existing tooling keeps matching), otherwise the
/// hybrid / policy reason.
fn sig_mismatch(label: &str, legacy: &str, is_hybrid: bool, keys: &[&String], require_pq: bool, reason: &str) -> String {
    let plain = !is_hybrid && !require_pq && keys.iter().all(|k| !pq::key_has_pq(k));
    if plain {
        format!("{label}: {legacy}")
    } else {
        format!("{label}: {legacy}: {reason}")
    }
}

fn verify_change_record_inner(
    record: &Value,
    opts: &ChangeVerifyOptions,
    check_expected_foreseen: bool,
) -> Result<CheckedChangeRecord, Vec<String>> {
    if has_private_key(record) {
        return Err(vec![
            "private key material found; never include a private key in a change record".into(),
        ]);
    }
    let Some(obj) = record.as_object() else {
        return Err(vec!["change record must be a JSON object".into()]);
    };

    let mut errors: Vec<String> = Vec::new();
    let seq = parse_positive_seq(obj.get("seq"));
    let label = match seq {
        Some(n) => format!("record {n}"),
        None => {
            errors.push("change record seq must be an integer >= 1".into());
            "record ?".into()
        }
    };

    let verdict = obj.get("verdict").and_then(Value::as_str);
    match verdict {
        Some(v)
            if matches!(
                v,
                "baseline" | "inside" | "review" | "blocked" | "confirmed" | "rejected"
            ) => {}
        Some(other) => errors.push(format!("{label}: unknown verdict {other:?}")),
        None => errors.push(format!("{label}: verdict is missing")),
    }

    let prev_sha = obj.get("prev_record_sha256").and_then(Value::as_str);
    match prev_sha {
        Some(s) if is_hex64(s) => {}
        _ => errors.push(format!(
            "{label}: prev_record_sha256 missing or not a 64-char lowercase hex SHA-256"
        )),
    }

    let foreseen_sha = match extract_foreseen_sha_checked(obj, &label) {
        Ok(s) => s,
        Err(e) => {
            errors.push(e);
            None
        }
    };

    let sigs = match obj.get("signature").and_then(Value::as_array) {
        Some(a) if !a.is_empty() => Some(a),
        _ => {
            errors.push(format!("{label}: no signature"));
            None
        }
    };

    // Canonicalize both body (signed payload) and full record (hash-chain digest) per RFC 8785.
    let body_canon = match canonicalize(&without(obj, &["signature"])) {
        Ok(c) => Some(c),
        Err(e) => {
            errors.push(format!("{label}: record body cannot be canonicalized: {e}"));
            None
        }
    };
    let full_canon = match canonicalize(record) {
        Ok(c) => Some(c),
        Err(e) => {
            errors.push(format!("{label}: record cannot be canonicalized: {e}"));
            None
        }
    };

    if !errors.is_empty() {
        return Err(errors);
    }

    let seq = seq.unwrap();
    let verdict = verdict.unwrap().to_string();
    let prev_sha = prev_sha.unwrap().to_string();
    let body_canon = body_canon.unwrap();
    let body_bytes = body_canon.as_bytes();
    let body_sha256 = sha256_hex(body_bytes);
    let record_sha256 = sha256_hex(full_canon.unwrap().as_bytes());
    let sigs = sigs.unwrap();

    let has_non_approver_sig = sigs
        .iter()
        .any(|s| s.get("role").and_then(Value::as_str) != Some("approver"));

    let mut cell_sig_verified = false;
    let mut approver_sig_present = false;
    let mut approver_sig_verified: Option<bool> = None;
    let mut primary_alg = String::new();
    let mut primary_kid: Option<String> = None;
    let mut rec_profile: Option<&'static str> = None;
    let mut note_profile = |p: &'static str| {
        rec_profile = Some(match rec_profile {
            Some(prev) => pq::weaker(prev, p),
            None => p,
        });
    };

    for (idx, s) in sigs.iter().enumerate() {
        let Some(so) = s.as_object() else {
            errors.push(format!("{label}: signature[{idx}] must be an object"));
            continue;
        };
        let Some(alg) = so.get("alg").and_then(Value::as_str) else {
            errors.push(format!("{label}: signature[{idx}] missing alg"));
            continue;
        };
        let Some(sig_str) = so.get("sig").and_then(Value::as_str) else {
            errors.push(format!("{label}: signature[{idx}] missing sig"));
            continue;
        };
        let kid = so.get("kid").and_then(Value::as_str).map(str::to_string);
        let role = so.get("role").and_then(Value::as_str);
        let is_approver = role == Some("approver");
        let sig_approver_id = so.get("approver_id").and_then(Value::as_str);

        if idx == 0 {
            primary_alg = alg.to_ascii_lowercase();
            primary_kid = kid.clone();
        }

        let alg_lower = alg.to_ascii_lowercase();
        let is_hybrid = alg_lower == pq::PROFILE_HYBRID;
        let raw = if is_hybrid {
            Vec::new()
        } else {
            let Some(raw) = decode_base64_any(sig_str) else {
                errors.push(format!("{label}: signature[{idx}] is not valid base64"));
                continue;
            };
            raw
        };
        let entry_pq_kid = so.get("pq_kid").and_then(Value::as_str);
        let alg_arg = if is_hybrid { Some(pq::PROFILE_HYBRID) } else { Some("ed25519") };
        let verify_with = |keys: &[&String]| -> Result<&'static str, String> {
            let owned: Vec<String> = keys.iter().map(|k| (*k).clone()).collect();
            pq::verify_sig_any(&owned, sig_str, alg_arg, entry_pq_kid, body_bytes, opts.require_pq)
        };

        if alg_lower == "ed25519" || is_hybrid {
            if !is_hybrid && raw.len() != 64 {
                errors.push(format!(
                    "{label}: signature[{idx}] Ed25519 signature must be 64 bytes"
                ));
                continue;
            }
            if is_approver {
                approver_sig_present = true;
                if !opts.approver_pubkeys.is_empty() {
                    let mut matching_keys: Vec<&String> = Vec::new();
                    for (label_opt, x) in &opts.approver_pubkeys {
                        match label_opt {
                            None => matching_keys.push(x),
                            Some(lbl) => {
                                let matches_id = sig_approver_id == Some(lbl.as_str())
                                    || kid.as_deref() == Some(lbl.as_str())
                                    || obj
                                        .get("decision")
                                        .and_then(|d| d.get("approver_id"))
                                        .and_then(Value::as_str)
                                        == Some(lbl.as_str())
                                    || kid.as_deref() == Some(thumbprint(pq::key_x(x)).as_str());
                                if matches_id {
                                    matching_keys.push(x);
                                }
                            }
                        }
                    }
                    match verify_with(&matching_keys) {
                        Ok(p) => {
                            approver_sig_verified = Some(true);
                            note_profile(p);
                        }
                        Err(e) => {
                            approver_sig_verified = Some(false);
                            errors.push(sig_mismatch(&label, "approver Ed25519 signature does not match", is_hybrid, &matching_keys, opts.require_pq, &e));
                        }
                    }
                } else if !has_non_approver_sig {
                    // Approver-key-only record: allow verifying with cell_pubkeys if caller passed the key via --pubkey.
                    let cell_refs: Vec<&String> = opts.cell_pubkeys.iter().collect();
                    if opts.cell_pubkeys.is_empty() {
                        approver_sig_verified = Some(false);
                        errors.push(format!("{label}: approver Ed25519 public key missing"));
                    } else {
                        match verify_with(&cell_refs) {
                            Ok(p) => {
                                approver_sig_verified = Some(true);
                                note_profile(p);
                            }
                            Err(e) => {
                                approver_sig_verified = Some(false);
                                errors.push(sig_mismatch(&label, "approver Ed25519 signature does not match", is_hybrid, &cell_refs, opts.require_pq, &e));
                            }
                        }
                    }
                } else if opts.require_approver_keys {
                    approver_sig_verified = Some(false);
                    errors.push(format!(
                        "{label}: approver Ed25519 public key required but not provided"
                    ));
                }
            } else if opts.cell_pubkeys.is_empty() {
                errors.push(format!("{label}: Ed25519 public key missing"));
            } else {
                let cell_refs: Vec<&String> = opts.cell_pubkeys.iter().collect();
                match verify_with(&cell_refs) {
                    Ok(p) => {
                        cell_sig_verified = true;
                        note_profile(p);
                    }
                    Err(e) => errors.push(sig_mismatch(
                        &label,
                        "signature does not match (record changed)",
                        is_hybrid,
                        &cell_refs,
                        opts.require_pq,
                        &e,
                    )),
                }
            }
        } else if alg_lower == "sha256" {
            if !opts.cell_pubkeys.is_empty() {
                errors.push(format!(
                    "{label}: unsigned record in a signed cell (downgrade)"
                ));
            } else {
                let expected_digest = Sha256::digest(body_bytes);
                if raw.as_slice() == expected_digest.as_slice() {
                    cell_sig_verified = true;
                } else {
                    errors.push(format!("{label}: digest does not match (record changed)"));
                }
            }
        } else {
            errors.push(format!("{label}: unknown signature algorithm {alg:?}"));
        }
    }

    if errors.is_empty() && !cell_sig_verified && approver_sig_verified != Some(true) {
        errors.push(format!("{label}: no signature could be verified"));
    }

    // Validate decision metadata on confirmed/rejected records.
    let mut decision_summary = None;
    if verdict == "confirmed" || verdict == "rejected" {
        match obj.get("decision").and_then(Value::as_object) {
            None => errors.push(format!("{label}: {verdict} record missing decision object")),
            Some(dec) => {
                let decides_seq = parse_positive_seq(dec.get("decides_seq"));
                let by = dec
                    .get("by")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if !decides_seq.is_some_and(|ds| ds < seq) {
                    errors.push(format!(
                        "{label}: decision.decides_seq must be an integer between 1 and {}",
                        seq.saturating_sub(1)
                    ));
                }
                if by.is_none() {
                    errors.push(format!("{label}: decision.by is missing"));
                }
                let signed_with = dec
                    .get("signed_with")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                if matches!(
                    signed_with.as_deref(),
                    Some("cell+approver") | Some("approver key")
                ) && !approver_sig_present
                {
                    errors.push(format!(
                        "{label}: decision.signed_with is {:?} but no approver signature is present",
                        signed_with.as_deref().unwrap_or("")
                    ));
                }
                if let (Some(ds), Some(by_str)) = (decides_seq, by) {
                    decision_summary = Some(ApproverDecisionSummary {
                        seq,
                        decides_seq: ds,
                        verdict: verdict.clone(),
                        by: by_str.to_string(),
                        approver_id: dec
                            .get("approver_id")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                        signed_with,
                        approver_signature_present: approver_sig_present,
                        approver_signature_verified: approver_sig_verified,
                    });
                }
            }
        }
    }

    if check_expected_foreseen {
        let eff_expected = match (&opts.foreseen_bytes, &opts.expected_foreseen_sha256) {
            (Some(raw), Some(exp)) => {
                let computed = sha256_hex(raw);
                let Some(norm) = normalize_sha256_hex(exp) else {
                    return Err(vec!["expected_foreseen_sha256 is not a valid SHA-256 hex digest".into()]);
                };
                if computed != norm {
                    errors.push(format!(
                        "foreseen_changes.yaml hash ({computed}) does not match expected_foreseen_sha256 ({norm})"
                    ));
                }
                Some(computed)
            }
            (Some(raw), None) => Some(sha256_hex(raw)),
            (None, Some(exp)) => match normalize_sha256_hex(exp) {
                Some(norm) => Some(norm),
                None => {
                    errors.push("expected_foreseen_sha256 is not a valid SHA-256 hex digest".into());
                    None
                }
            },
            (None, None) => None,
        };
        if let Some(exp) = eff_expected {
            match foreseen_sha.as_deref() {
                Some(got) if got == exp => {}
                Some(got) => errors.push(format!(
                    "{label}: foreseen_changes_sha256 mismatch (record has {got}, expected {exp})"
                )),
                None => errors.push(format!(
                    "{label}: record has no foreseen_changes_sha256 (expected {exp})"
                )),
            }
        }
    }

    if !errors.is_empty() {
        return Err(errors);
    }

    let foreseen_obj = obj.get("foreseen").and_then(Value::as_object);
    Ok(CheckedChangeRecord {
        seq,
        verdict,
        record_sha256,
        body_sha256,
        prev_record_sha256: prev_sha,
        foreseen_changes_sha256: foreseen_sha,
        foreseen_status: foreseen_obj
            .and_then(|f| f.get("status"))
            .and_then(Value::as_str)
            .map(str::to_string),
        foreseen_declared_by: foreseen_obj
            .and_then(|f| f.get("declared_by"))
            .and_then(Value::as_str)
            .map(str::to_string),
        foreseen_declared_on: foreseen_obj
            .and_then(|f| f.get("declared_on"))
            .and_then(Value::as_str)
            .map(str::to_string),
        foreseen_risk_assessment_ref: foreseen_obj
            .and_then(|f| f.get("risk_assessment_ref"))
            .and_then(Value::as_str)
            .map(str::to_string),
        signature_alg: primary_alg,
        signature_kid: primary_kid,
        cell_signature_verified: cell_sig_verified,
        approver_signature_present: approver_sig_present,
        approver_signature_verified: approver_sig_verified,
        decision: decision_summary,
        signature_profile: rec_profile.map(str::to_string),
    })
}

/// Verify a single signed change record: RFC 8785 JCS canonicalization, SHA-256 digest,
/// Ed25519 signature(s), and optional `foreseen_changes_sha256` binding.
pub fn verify_change_record(
    record: &Value,
    opts: &ChangeVerifyOptions,
) -> Result<CheckedChangeRecord, Vec<String>> {
    verify_change_record_inner(record, opts, true)
}

/// Verify an entire hash-chained sequence of change records from genesis (`00..00`) through head,
/// including RFC 8785 JCS digests, Ed25519 signatures (cell + optional per-approver), unbroken
/// `prev_record_sha256` linkage, open review tracking, and optional `foreseen_changes.yaml` binding.
pub fn verify_change_chain(
    records: &[Value],
    opts: &ChangeVerifyOptions,
) -> Result<CheckedChangeChain, ChangeChainError> {
    if records.is_empty() {
        return Err(ChangeChainError {
            verified_count: 0,
            errors: vec!["no change records provided".into()],
        });
    }

    // Check supplied foreseen_changes.yaml (if any) before walking the chain.
    let mut foreseen_file_check: Option<ForeseenFileCheck> = None;
    let expected_foreseen: Option<String> =
        match (&opts.foreseen_bytes, &opts.expected_foreseen_sha256) {
            (Some(raw), maybe_exp) => {
                let fkeys = if opts.foreseen_pubkeys.is_empty() {
                    &opts.cell_pubkeys
                } else {
                    &opts.foreseen_pubkeys
                };
                let fc = verify_foreseen_file_opts(raw, fkeys, opts.require_pq);
                if let Some(exp_str) = maybe_exp {
                    let Some(norm) = normalize_sha256_hex(exp_str) else {
                        return Err(ChangeChainError {
                            verified_count: 0,
                            errors: vec![
                                "expected_foreseen_sha256 is not a valid SHA-256 hex digest".into(),
                            ],
                        });
                    };
                    if fc.sha256 != norm {
                        return Err(ChangeChainError {
                            verified_count: 0,
                            errors: vec![format!(
                                "foreseen_changes.yaml hash ({}) does not match expected_foreseen_sha256 ({norm})",
                                fc.sha256
                            )],
                        });
                    }
                }
                if fc.footer_present && fc.signature_valid == Some(false) {
                    return Err(ChangeChainError {
                        verified_count: 0,
                        errors: vec![format!(
                            "foreseen_changes.yaml signature verification failed ({})",
                            fc.status
                        )],
                    });
                }
                let sha = fc.sha256.clone();
                foreseen_file_check = Some(fc);
                Some(sha)
            }
            (None, Some(exp_str)) => match normalize_sha256_hex(exp_str) {
                Some(norm) => Some(norm),
                None => {
                    return Err(ChangeChainError {
                        verified_count: 0,
                        errors: vec![
                            "expected_foreseen_sha256 is not a valid SHA-256 hex digest".into(),
                        ],
                    });
                }
            },
            (None, None) => None,
        };

    let mut prev_sha = CHANGE_RECORD_GENESIS.to_string();
    let mut checked_records = Vec::with_capacity(records.len());
    let mut counts = VerdictCounts::default();
    let mut review_seqs = std::collections::BTreeSet::new();
    let mut open_reviews = std::collections::BTreeSet::new();
    let mut approver_decisions = Vec::new();
    let mut latest_foreseen_sha: Option<String> = None;
    let mut latest_foreseen_status: Option<String> = None;
    let mut latest_foreseen_by: Option<String> = None;
    let mut latest_foreseen_on: Option<String> = None;
    let mut latest_foreseen_ref: Option<String> = None;

    for (i, rec) in records.iter().enumerate() {
        let want_seq = (i + 1) as u64;
        let checked = verify_change_record_inner(rec, opts, false).map_err(|errors| {
            ChangeChainError {
                verified_count: i as u64,
                errors,
            }
        })?;

        if checked.seq != want_seq {
            return Err(ChangeChainError {
                verified_count: i as u64,
                errors: vec![format!(
                    "record {want_seq}: sequence number is {}, expected {want_seq}",
                    checked.seq
                )],
            });
        }
        if checked.prev_record_sha256 != prev_sha {
            return Err(ChangeChainError {
                verified_count: i as u64,
                errors: vec![format!(
                    "record {want_seq}: chain broken (prev_record_sha256 does not match previous record)"
                )],
            });
        }

        match checked.verdict.as_str() {
            "baseline" => counts.baseline += 1,
            "inside" => counts.inside += 1,
            "review" => {
                counts.review += 1;
                review_seqs.insert(checked.seq);
                open_reviews.insert(checked.seq);
            }
            "blocked" => counts.blocked += 1,
            "confirmed" | "rejected" => {
                if checked.verdict == "confirmed" {
                    counts.confirmed += 1;
                } else {
                    counts.rejected += 1;
                }
                if let Some(dec) = &checked.decision {
                    if !review_seqs.contains(&dec.decides_seq) {
                        return Err(ChangeChainError {
                            verified_count: i as u64,
                            errors: vec![format!(
                                "record {want_seq}: decision.decides_seq ({}) does not refer to an earlier review record",
                                dec.decides_seq
                            )],
                        });
                    }
                    open_reviews.remove(&dec.decides_seq);
                    approver_decisions.push(dec.clone());
                }
            }
            _ => {}
        }

        if checked.verdict != "confirmed" && checked.verdict != "rejected" {
            latest_foreseen_sha = checked.foreseen_changes_sha256.clone();
            latest_foreseen_status = checked.foreseen_status.clone();
            latest_foreseen_by = checked.foreseen_declared_by.clone();
            latest_foreseen_on = checked.foreseen_declared_on.clone();
            latest_foreseen_ref = checked.foreseen_risk_assessment_ref.clone();
        }

        prev_sha = checked.record_sha256.clone();
        checked_records.push(checked);
    }

    // Verify foreseen_changes_sha256 binding when expected hash / file was supplied.
    let mut foreseen_binding_checked = false;
    let mut foreseen_binding_matched: Option<bool> = None;
    if let Some(exp) = &expected_foreseen {
        foreseen_binding_checked = true;
        match latest_foreseen_sha.as_deref() {
            Some(got) if got == exp.as_str() => {
                // If foreseen_changes.yaml was unsigned, reject if the record claimed status "valid".
                if let Some(fc) = &foreseen_file_check {
                    if !fc.footer_present && latest_foreseen_status.as_deref() == Some("valid") {
                        return Err(ChangeChainError {
                            verified_count: checked_records.len() as u64,
                            errors: vec![
                                "foreseen_changes.yaml is unsigned, but the change chain claims foreseen status 'valid'".into(),
                            ],
                        });
                    }
                }
                foreseen_binding_matched = Some(true);
            }
            Some(got) => {
                return Err(ChangeChainError {
                    verified_count: checked_records.len() as u64,
                    errors: vec![format!(
                        "foreseen_changes_sha256 mismatch: chain declares {got}, supplied foreseen_changes.yaml hashes to {exp}"
                    )],
                });
            }
            None => {
                return Err(ChangeChainError {
                    verified_count: checked_records.len() as u64,
                    errors: vec![format!(
                        "foreseen_changes_sha256 mismatch: supplied foreseen file ({exp}), but chain declares no foreseen_changes_sha256"
                    )],
                });
            }
        }
    }

    let head = checked_records.last().unwrap();
    let mut chain_profile: Option<&'static str> = None;
    for r in &checked_records {
        if let Some(p) = r.signature_profile.as_deref() {
            let p: &'static str = if p == pq::PROFILE_HYBRID { pq::PROFILE_HYBRID } else { pq::PROFILE_ED25519 };
            chain_profile = Some(chain_profile.map_or(p, |c| pq::weaker(c, p)));
        }
    }
    let open_review_seqs: Vec<u64> = open_reviews.into_iter().collect();
    Ok(CheckedChangeChain {
        record_count: checked_records.len() as u64,
        head_seq: head.seq,
        head_sha256: head.record_sha256.clone(),
        latest_verdict: head.verdict.clone(),
        verdict_counts: counts,
        open_reviews_count: open_review_seqs.len() as u64,
        open_review_seqs,
        declared_foreseen_sha256: latest_foreseen_sha,
        declared_foreseen_by: latest_foreseen_by,
        declared_foreseen_on: latest_foreseen_on,
        declared_risk_assessment_ref: latest_foreseen_ref,
        foreseen_binding_checked,
        foreseen_binding_matched,
        foreseen_file_signature_valid: foreseen_file_check.and_then(|fc| fc.signature_valid),
        approver_decisions,
        records: checked_records,
        signature_profile: chain_profile.map(str::to_string),
    })
}
