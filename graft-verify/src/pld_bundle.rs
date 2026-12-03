//! Product Liability Directive (EU) 2024/2853 Redacted Evidence Bundle Verifier
//! (`pld-bundle` CLI and WASM op 12).
//!
//! Verifies hash-chained RFC 8785 receipts prepared for court-ordered disclosure with
//! trade-secret redaction under Directive (EU) 2024/2853 Article 9(4) (applies 9 December 2026):
//! - Sensitive prompt/IP fields may be replaced by structured redaction tombstones
//!   `{"redacted": true, "sha256": "<64-hex>", "reason": "..."}` while preserving the
//!   committed `content_sha256` and unbroken `prev_sha256` chain.
//! - Verifies optional signatures (pqc-hybrid-v1 or Ed25519) (per-entry and/or bundle-level).
//! - Verifies optional external witness heads (`heads.jsonl` or structured witness list).
//! - Supports optional selective disclosure checks proving a disclosed raw value hashes to a
//!   redacted field's committed `sha256`.

use crate::{
    canonicalize, decode_base64_any, has_private_key, normalize_sha256_hex,
    parse_public_keys_value, sha256_hex, without, CHANGE_RECORD_GENESIS,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const PLD_BUNDLE_STATEMENT: &str =
    "Offline PLD evidence verification checks RFC 8785 content hashes, unbroken prev_sha256 chain linkage, structured trade-secret redaction tombstones, signatures, and optional witness heads. It states cryptographic facts only and is not legal advice.";

#[derive(Debug, Clone, PartialEq)]
pub struct WitnessHead {
    pub size: u64,
    pub head_sha256: String,
    pub label: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct PldBundleOptions {
    /// Public key strings (see `crate::pq`): Ed25519 `x`, plus the ML-DSA-65 half for hybrid keys.
    pub pubkeys: Vec<String>,
    /// Optional external witness heads to cross-check against the bundle chain.
    pub witness_heads: Vec<WitnessHead>,
    /// Optional selective disclosure map: `"<seq>:<json_pointer>"` or `"<json_pointer>"` -> raw value.
    pub disclosed_values: BTreeMap<String, Value>,
    /// If true and witness heads were provided, fail if zero witness heads fell within the bundle range.
    pub require_witness_match: bool,
    /// Reject Ed25519-only (classical) signatures; every entry must be pqc-hybrid-v1.
    pub require_pq: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RedactedFieldRef {
    pub seq: u64,
    pub path: String,
    pub sha256: String,
    pub reason: String,
    pub disclosure_verified: Option<bool>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CheckedPldEntry {
    pub seq: u64,
    pub content_sha256: String,
    pub full_sha256: String,
    pub prev_sha256: String,
    pub signature_verified: Option<bool>,
    pub redacted_field_count: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CheckedPldBundle {
    pub bundle_id: Option<String>,
    pub entry_count: u64,
    pub start_seq: u64,
    pub head_seq: u64,
    pub head_content_sha256: String,
    pub head_full_sha256: String,
    pub anchor_prev_sha256: String,
    pub redacted_field_count: u64,
    pub redacted_fields: Vec<RedactedFieldRef>,
    pub entry_signatures_verified: u64,
    pub bundle_signature_verified: Option<bool>,
    pub witness_checked: bool,
    pub witness_matched_count: u64,
    pub entries: Vec<CheckedPldEntry>,
}

/// Parse JSONL witness heads (same format as `graft-verify log --witness heads.jsonl`).
pub fn parse_witness_jsonl(text: &str) -> Result<Vec<WitnessHead>, String> {
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let rec: Value = serde_json::from_str(trimmed)
            .map_err(|e| format!("witness line {}: invalid JSON: {e}", idx + 1))?;
        let size = rec
            .get("size")
            .or_else(|| rec.get("count"))
            .or_else(|| rec.get("seq"))
            .and_then(Value::as_u64);
        let hash_raw = rec
            .get("head_entry_hash")
            .or_else(|| rec.get("head_sha256"))
            .or_else(|| rec.get("head"))
            .or_else(|| rec.get("entry_hash"))
            .or_else(|| rec.get("content_sha256"))
            .and_then(Value::as_str);
        let (Some(size), Some(hash_raw)) = (size, hash_raw) else {
            continue;
        };
        if size == 0 {
            continue;
        }
        let Some(norm) = normalize_sha256_hex(hash_raw) else {
            return Err(format!(
                "witness line {}: invalid SHA-256 head hash {hash_raw:?}",
                idx + 1
            ));
        };
        out.push(WitnessHead {
            size,
            head_sha256: norm,
            label: Some(format!("line {}", idx + 1)),
        });
    }
    Ok(out)
}

fn parse_seq(v: Option<&Value>) -> Option<u64> {
    let val = v?;
    let n = val.as_u64().or_else(|| {
        val.as_f64()
            .filter(|f| {
                f.is_finite() && f.fract() == 0.0 && *f >= 1.0 && *f <= 9_007_199_254_740_992.0
            })
            .map(|f| f as u64)
    })?;
    (n >= 1).then_some(n)
}

fn escape_pointer_token(tok: &str) -> String {
    tok.replace('~', "~0").replace('/', "~1")
}

fn collect_redacted_fields(
    seq: u64,
    v: &Value,
    path: &str,
    out: &mut Vec<RedactedFieldRef>,
    errors: &mut Vec<String>,
) {
    match v {
        Value::Object(map) => {
            if let Some(red) = map.get("redacted") {
                match red {
                    Value::Bool(true) => {
                        let sha = map
                            .get("sha256")
                            .and_then(Value::as_str)
                            .and_then(normalize_sha256_hex);
                        let reason = map
                            .get("reason")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty());
                        let loc = if path.is_empty() { "/" } else { path };
                        match (sha, reason) {
                            (Some(h), Some(r)) => {
                                out.push(RedactedFieldRef {
                                    seq,
                                    path: loc.to_string(),
                                    sha256: h,
                                    reason: r.to_string(),
                                    disclosure_verified: None,
                                });
                            }
                            (None, _) => {
                                errors.push(format!(
                                    "entry {seq} redacted field at {loc}: missing or invalid 64-hex sha256"
                                ));
                            }
                            (_, None) => {
                                errors.push(format!(
                                    "entry {seq} redacted field at {loc}: missing non-empty reason"
                                ));
                            }
                        }
                        return;
                    }
                    Value::Bool(false) => {}
                    _ => {
                        let loc = if path.is_empty() { "/" } else { path };
                        errors.push(format!(
                            "entry {seq} at {loc}: 'redacted' field must be a boolean"
                        ));
                        return;
                    }
                }
            }
            for (k, child) in map {
                let child_path = format!("{path}/{}", escape_pointer_token(k));
                collect_redacted_fields(seq, child, &child_path, out, errors);
            }
        }
        Value::Array(arr) => {
            for (i, child) in arr.iter().enumerate() {
                let child_path = format!("{path}/{i}");
                collect_redacted_fields(seq, child, &child_path, out, errors);
            }
        }
        _ => {}
    }
}

fn verify_sigs_on_object(
    obj: &serde_json::Map<String, Value>,
    sigs: &[Value],
    pubkeys: &[String],
    require_pq: bool,
    label: &str,
) -> Result<bool, String> {
    if sigs.is_empty() {
        return Err(format!("{label}: signature list is empty"));
    }
    let body = without(obj, &["signature"]);
    let canon = canonicalize(&body).map_err(|e| format!("{label}: cannot canonicalize: {e}"))?;
    let bytes = canon.as_bytes();
    let mut verified_any = false;
    for (i, s) in sigs.iter().enumerate() {
        let Some(so) = s.as_object() else {
            return Err(format!("{label}: signature[{i}] must be an object"));
        };
        let Some(alg) = so.get("alg").and_then(Value::as_str) else {
            return Err(format!("{label}: signature[{i}] missing alg"));
        };
        let Some(sig_str) = so.get("sig").and_then(Value::as_str) else {
            return Err(format!("{label}: signature[{i}] missing sig"));
        };
        let alg_low = alg.to_ascii_lowercase();
        if alg_low == crate::pq::PROFILE_HYBRID {
            if pubkeys.is_empty() {
                return Err(format!("{label}: public key missing"));
            }
            let pq_kid = so.get("pq_kid").and_then(Value::as_str);
            crate::pq::verify_sig_any(pubkeys, sig_str, Some(crate::pq::PROFILE_HYBRID), pq_kid, bytes, require_pq)
                .map_err(|e| format!("{label}: signature does not match: {e}"))?;
            verified_any = true;
            continue;
        }
        let Some(raw) = decode_base64_any(sig_str) else {
            return Err(format!("{label}: signature[{i}] is not valid base64"));
        };
        if alg_low == "ed25519" {
            if raw.len() != 64 {
                return Err(format!("{label}: signature[{i}] Ed25519 signature must be 64 bytes"));
            }
            if pubkeys.is_empty() {
                return Err(format!("{label}: Ed25519 public key missing"));
            }
            if let Err(e) = crate::pq::verify_sig_any(pubkeys, sig_str, Some("ed25519"), None, bytes, require_pq) {
                let plain = !require_pq && pubkeys.iter().all(|k| !crate::pq::key_has_pq(k));
                return Err(if plain {
                    format!("{label}: Ed25519 signature does not match")
                } else {
                    format!("{label}: Ed25519 signature does not match: {e}")
                });
            }
            verified_any = true;
        } else if alg_low == "sha256" {
            if !pubkeys.is_empty() {
                return Err(format!(
                    "{label}: unsigned sha256 signature in a signed bundle (downgrade)"
                ));
            }
            if raw.as_slice() != Sha256::digest(bytes).as_slice() {
                return Err(format!("{label}: sha256 digest does not match"));
            }
            verified_any = true;
        } else {
            return Err(format!("{label}: unknown signature algorithm {alg:?}"));
        }
    }
    Ok(verified_any)
}

fn disclosed_matches_hash(val: &Value, expected_hex: &str) -> bool {
    // Allow matching raw UTF-8 string bytes (e.g. prompt text) OR canonical JSON bytes.
    if let Some(s) = val.as_str() {
        if sha256_hex(s.as_bytes()) == expected_hex {
            return true;
        }
    }
    canonicalize(val).is_ok_and(|c| sha256_hex(c.as_bytes()) == expected_hex)
}

/// Verify a Product Liability Directive (EU) 2024/2853 redacted evidence bundle.
pub fn verify_pld_bundle(
    doc: &Value,
    opts: &PldBundleOptions,
) -> Result<CheckedPldBundle, Vec<String>> {
    if has_private_key(doc) {
        return Err(vec![
            "SECURITY VIOLATION: private key material found in PLD evidence bundle".into(),
        ]);
    }

    let (bundle_obj_opt, entries_slice) = match doc {
        Value::Array(arr) => (None, arr.as_slice()),
        Value::Object(obj) => {
            let arr = obj
                .get("entries")
                .or_else(|| obj.get("records"))
                .and_then(Value::as_array);
            let Some(arr) = arr else {
                return Err(vec![
                    "PLD bundle must be a JSON array or an object with an 'entries' (or 'records') list"
                        .into(),
                ]);
            };
            (Some(obj), arr.as_slice())
        }
        _ => {
            return Err(vec![
                "PLD bundle must be a JSON object or array of entries".into(),
            ]);
        }
    };

    if entries_slice.is_empty() {
        return Err(vec!["PLD bundle contains no entries".into()]);
    }

    // Merge pubkeys (explicit opts + optional embedded bundle pubkey)
    let mut pubkeys = opts.pubkeys.clone();
    if let Some(bo) = bundle_obj_opt {
        if let Some(pk) = bo.get("pubkey") {
            match parse_public_keys_value(pk) {
                Ok(ks) => pubkeys.extend(ks),
                Err(e) => return Err(vec![format!("bundle pubkey invalid: {e}")]),
            }
        }
    }

    // Optional top-level bundle signature
    let mut bundle_sig_verified: Option<bool> = None;
    if let Some(bo) = bundle_obj_opt {
        if let Some(sigs) = bo.get("signature").and_then(Value::as_array) {
            if !sigs.is_empty() {
                match verify_sigs_on_object(bo, sigs, &pubkeys, opts.require_pq, "bundle") {
                    Ok(v) => bundle_sig_verified = Some(v),
                    Err(e) => return Err(vec![e]),
                }
            }
        }
    }

    // Determine anchor_prev_sha256 for the first entry
    let explicit_anchor = bundle_obj_opt
        .and_then(|bo| bo.get("anchor_prev_sha256"))
        .and_then(Value::as_str);
    let anchor_norm = match explicit_anchor {
        Some(s) => match normalize_sha256_hex(s) {
            Some(h) => Some(h),
            None => {
                return Err(vec![
                    "bundle anchor_prev_sha256 is not a valid 64-hex SHA-256".into(),
                ]);
            }
        },
        None => None,
    };

    let first_seq = match entries_slice[0].as_object().and_then(|o| parse_seq(o.get("seq"))) {
        Some(s) => s,
        None => return Err(vec!["entry 1: seq must be an integer >= 1".into()]),
    };
    let anchor_prev = match (first_seq, anchor_norm) {
        (1, None) => CHANGE_RECORD_GENESIS.to_string(),
        (1, Some(h)) => h,
        (_, Some(h)) => h,
        (s, None) => {
            return Err(vec![format!(
                "windowed PLD bundle starting at seq {s} requires anchor_prev_sha256"
            )]);
        }
    };

    let mut errors: Vec<String> = Vec::new();
    let mut checked_entries: Vec<CheckedPldEntry> = Vec::with_capacity(entries_slice.len());
    let mut all_redacted: Vec<RedactedFieldRef> = Vec::new();
    let mut entry_sigs_verified: u64 = 0;

    let mut expected_prev_candidates: Vec<String> = vec![anchor_prev.clone()];

    for (i, entry) in entries_slice.iter().enumerate() {
        let want_seq = first_seq + (i as u64);
        let Some(eo) = entry.as_object() else {
            errors.push(format!("entry {want_seq}: must be a JSON object"));
            break;
        };
        let Some(seq) = parse_seq(eo.get("seq")) else {
            errors.push(format!("entry {want_seq}: seq must be an integer >= 1"));
            break;
        };
        if seq != want_seq {
            errors.push(format!(
                "entry {want_seq}: sequence number is {seq}, expected {want_seq}"
            ));
            break;
        }

        // Check prev_sha256 (or prev_record_sha256)
        let prev_raw = eo
            .get("prev_sha256")
            .or_else(|| eo.get("prev_record_sha256"))
            .and_then(Value::as_str);
        let Some(prev_hex) = prev_raw.and_then(normalize_sha256_hex) else {
            errors.push(format!(
                "entry {seq}: prev_sha256 missing or not a valid 64-hex SHA-256"
            ));
            break;
        };
        if !expected_prev_candidates.iter().any(|c| c == &prev_hex) {
            errors.push(format!(
                "entry {seq}: prev_sha256 ({prev_hex}) does not match previous entry (chain broken)"
            ));
            break;
        }

        // Collect and validate redaction tombstones
        let red_start = all_redacted.len();
        collect_redacted_fields(seq, entry, "", &mut all_redacted, &mut errors);
        if !errors.is_empty() {
            break;
        }
        let entry_red_count = (all_redacted.len() - red_start) as u64;

        // Check any selective disclosures matching this entry's redacted fields
        for rf in &mut all_redacted[red_start..] {
            let scoped_key = format!("{seq}:{}", rf.path);
            let disclosed = opts
                .disclosed_values
                .get(&scoped_key)
                .or_else(|| opts.disclosed_values.get(&rf.path));
            if let Some(raw_val) = disclosed {
                if disclosed_matches_hash(raw_val, &rf.sha256) {
                    rf.disclosure_verified = Some(true);
                } else {
                    rf.disclosure_verified = Some(false);
                    errors.push(format!(
                        "entry {seq} disclosed value at {} does not match committed redaction sha256 {}",
                        rf.path, rf.sha256
                    ));
                }
            }
        }
        if !errors.is_empty() {
            break;
        }

        // Compute RFC 8785 content_sha256 and full_sha256
        let body_for_content = without(eo, &["content_sha256", "entry_sha256", "record_sha256", "signature"]);
        let content_canon = match canonicalize(&body_for_content) {
            Ok(c) => c,
            Err(e) => {
                errors.push(format!("entry {seq}: cannot canonicalize body: {e}"));
                break;
            }
        };
        let computed_content_sha = sha256_hex(content_canon.as_bytes());

        let full_canon = match canonicalize(entry) {
            Ok(c) => c,
            Err(e) => {
                errors.push(format!("entry {seq}: cannot canonicalize entry: {e}"));
                break;
            }
        };
        let computed_full_sha = sha256_hex(full_canon.as_bytes());

        let claimed_content = eo
            .get("content_sha256")
            .or_else(|| eo.get("entry_sha256"))
            .or_else(|| eo.get("record_sha256"))
            .and_then(Value::as_str);
        match claimed_content {
            Some(raw_c) => match normalize_sha256_hex(raw_c) {
                Some(claimed_hex) => {
                    if claimed_hex != computed_content_sha {
                        errors.push(format!(
                            "entry {seq}: content_sha256 mismatch (tampering detected): claimed {claimed_hex}, computed {computed_content_sha}"
                        ));
                        break;
                    }
                }
                None => {
                    errors.push(format!(
                        "entry {seq}: content_sha256 is not a valid 64-hex SHA-256"
                    ));
                    break;
                }
            },
            None => {
                let has_sig = eo
                    .get("signature")
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty());
                if !has_sig {
                    errors.push(format!(
                        "entry {seq}: missing content_sha256 (and no signature present)"
                    ));
                    break;
                }
            }
        }

        // Verify optional per-entry signature(s)
        let mut sig_verified = None;
        if let Some(sigs) = eo.get("signature").and_then(Value::as_array) {
            if !sigs.is_empty() {
                match verify_sigs_on_object(eo, sigs, &pubkeys, opts.require_pq, &format!("entry {seq}")) {
                    Ok(v) => {
                        sig_verified = Some(v);
                        if v {
                            entry_sigs_verified += 1;
                        }
                    }
                    Err(e) => {
                        errors.push(e);
                        break;
                    }
                }
            }
        }

        expected_prev_candidates = vec![computed_content_sha.clone(), computed_full_sha.clone()];
        checked_entries.push(CheckedPldEntry {
            seq,
            content_sha256: computed_content_sha,
            full_sha256: computed_full_sha,
            prev_sha256: prev_hex,
            signature_verified: sig_verified,
            redacted_field_count: entry_red_count,
        });
    }

    if !errors.is_empty() {
        return Err(errors);
    }

    // Witness head verification (combining opts.witness_heads + any embedded bundle.witness_heads)
    let mut all_witnesses = opts.witness_heads.clone();
    if let Some(bo) = bundle_obj_opt {
        if let Some(whs) = bo.get("witness_heads").and_then(Value::as_array) {
            for (idx, w) in whs.iter().enumerate() {
                let size = w
                    .get("size")
                    .or_else(|| w.get("seq"))
                    .and_then(Value::as_u64);
                let hash_raw = w
                    .get("head_sha256")
                    .or_else(|| w.get("head_entry_hash"))
                    .or_else(|| w.get("head"))
                    .and_then(Value::as_str);
                if let (Some(sz), Some(hr)) = (size, hash_raw) {
                    if sz > 0 {
                        let Some(norm) = normalize_sha256_hex(hr) else {
                            return Err(vec![format!(
                                "bundle witness_heads[{idx}] has invalid SHA-256 hash"
                            )]);
                        };
                        all_witnesses.push(WitnessHead {
                            size: sz,
                            head_sha256: norm,
                            label: Some(format!("bundle witness_heads[{idx}]")),
                        });
                    }
                }
            }
        }
    }

    let witness_checked = !all_witnesses.is_empty();
    let mut witness_matched_count: u64 = 0;
    let head_seq = checked_entries.last().unwrap().seq;
    for wh in &all_witnesses {
        if wh.size < first_seq || wh.size > head_seq {
            continue;
        }
        let target = &checked_entries[(wh.size - first_seq) as usize];
        if target.content_sha256 != wh.head_sha256 && target.full_sha256 != wh.head_sha256 {
            let lbl = wh.label.as_deref().unwrap_or("witness");
            return Err(vec![format!(
                "witness head mismatch ({lbl}) at seq {}: witnessed {}, bundle has content_sha256 {}",
                wh.size, wh.head_sha256, target.content_sha256
            )]);
        }
        witness_matched_count += 1;
    }
    if witness_checked && opts.require_witness_match && witness_matched_count == 0 {
        return Err(vec![
            "witness heads were provided, but none matched any entry seq in this bundle".into(),
        ]);
    }

    let head = checked_entries.last().unwrap();
    Ok(CheckedPldBundle {
        bundle_id: bundle_obj_opt
            .and_then(|bo| bo.get("bundle_id"))
            .and_then(Value::as_str)
            .map(str::to_string),
        entry_count: checked_entries.len() as u64,
        start_seq: first_seq,
        head_seq: head.seq,
        head_content_sha256: head.content_sha256.clone(),
        head_full_sha256: head.full_sha256.clone(),
        anchor_prev_sha256: anchor_prev,
        redacted_field_count: all_redacted.len() as u64,
        redacted_fields: all_redacted,
        entry_signatures_verified: entry_sigs_verified,
        bundle_signature_verified: bundle_sig_verified,
        witness_checked,
        witness_matched_count,
        entries: checked_entries,
    })
}
