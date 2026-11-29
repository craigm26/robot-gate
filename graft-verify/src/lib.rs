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
//! - **Signer key files** (RCAN §8.6 `/.well-known/rcan-keys.json`): each key's
//!   `domain_proof`, its validity dates, and whether it was valid when a passport was signed.
//!
//! Error messages match the website's word for word, so all three tell a user the same thing.
//! A passing check says the record is intact and was signed by the key. It says nothing about
//! whether a robot cell is safe.

pub mod wasm;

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
pub fn ed25519_verify(x: &str, sig: &str, msg: &[u8]) -> bool {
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
}

fn is_sha(v: &Value) -> bool {
    v.as_str().is_some_and(|s| {
        s.len() == 71 && s.starts_with("sha256:") && s[7..].bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

fn is_rrn(s: &str) -> bool {
    s.len() == 16 && s.starts_with("RRN-") && s[4..].bytes().all(|b| b.is_ascii_digit())
}

fn has_private_key(v: &Value) -> bool {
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
            if o.get("kty").is_some_and(Value::is_string) && o.get("d").is_some_and(Value::is_string) {
                return true;
            }
            o.values().any(has_private_key)
        }
        _ => false,
    }
}

fn without(o: &Map<String, Value>, drop: &[&str]) -> Value {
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
    if !errors.is_empty() {
        return Err(errors);
    }
    let x = x.unwrap();

    let computed = passport_hash(p).map_err(|e| vec![format!("passport cannot be canonicalized: {e}")])?;
    let claimed = p["passport_sha256"].as_str().unwrap();
    if computed != claimed {
        return Err(vec!["passport_sha256 does not match the passport; it was changed after it was built".into()]);
    }

    let kid = thumbprint(x);
    let entry = p.get("signature").and_then(Value::as_array).and_then(|sigs| {
        sigs.iter().find(|s| {
            s.get("alg").and_then(Value::as_str) == Some("Ed25519")
                && s.get("kid").and_then(Value::as_str) == Some(kid.as_str())
                && s.get("sig").is_some_and(Value::is_string)
        })
    });
    let Some(entry) = entry else { return Err(vec![format!("no Ed25519 signature by key {kid} on this passport")]) };
    let signed = canonicalize(&without(p, &["signature"])).map_err(|e| vec![e])?;
    if !ed25519_verify(x, entry["sig"].as_str().unwrap(), signed.as_bytes()) {
        return Err(vec!["the Ed25519 signature does not match this passport and key".into()]);
    }
    Ok(CheckedPassport {
        passport_sha256: claimed.to_string(),
        kid,
        sequence_number: seq.unwrap(),
        supersedes_passport_sha256: sup.and_then(Value::as_str).map(str::to_string),
        chain_root_sha256: root.and_then(Value::as_str).map(str::to_string),
        issued_at: p.get("issued_at_utc").and_then(Value::as_str).and_then(parse_time),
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
// RCAN §8.6 signer key files
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct SignerKey {
    pub thumb: String,
    pub x: String,
    pub iat: Option<i64>,
    pub exp: Option<i64>,
    pub revoked_at: Option<i64>,
}

impl SignerKey {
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
            return Err(format!("keys[{i}].exp is required (RCAN §8.6)"));
        }
        if let (Some(a), Some(b)) = (opt(&iat), opt(&exp)) {
            if b - a > MAX_KEY_LIFETIME_S {
                return Err(format!("keys[{i}].exp is more than 365 days after iat (RCAN §8.6)"));
            }
        }
        let msg = proof_message(domain, &thumb);
        let proof_ok = ko.get("domain_proof").and_then(Value::as_str).is_some_and(|s| ed25519_verify(x, s, msg.as_bytes()));
        if !proof_ok {
            return Err(format!("keys[{i}].domain_proof is missing or is not a signature by this key over \"{msg}\""));
        }
        out.push(SignerKey { thumb, x: x.to_string(), iat: opt(&iat), exp: opt(&exp), revoked_at: opt(&rev) });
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
    if has_private_key(doc) {
        return Err("this key file contains a private key; use the public key only".into());
    }
    let is_ed = |j: &Value| {
        j.get("kty").and_then(Value::as_str) == Some("OKP")
            && j.get("crv").and_then(Value::as_str) == Some("Ed25519")
            && j.get("x").is_some_and(Value::is_string)
    };
    let pick = |j: &Value| serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": j["x"]});
    if is_ed(doc) {
        return Ok(vec![pick(doc)]);
    }
    let mut out = Vec::new();
    if let Some(keys) = doc.get("keys").and_then(Value::as_array) {
        for k in keys {
            let j = if k.get("key_version").and_then(Value::as_str) == Some("0.1") { &k["public_jwk"] } else { k };
            if is_ed(j) {
                out.push(pick(j));
            }
        }
    }
    if out.is_empty() {
        return Err("no Ed25519 public key found in the key file".into());
    }
    Ok(out)
}
