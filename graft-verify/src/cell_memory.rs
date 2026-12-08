//! Offline verifier for Graft Robotics Signed Cell Swap Memory packs (`graft.cell_memory/0.1`).
//!
//! Verifies:
//! - Schema `"graft.cell_memory/0.1"` and required metadata (`pack_id`, `cell_id`, `preset_id`).
//! - Private-key exclusion (`has_private_key`).
//! - Hardware safety boundary notice (`0 PL/SIL` and `ISO 13850`) and per-adapter `safety_credit: "0_PL_SIL"`.
//! - `pack_sha256`: SHA-256 over RFC 8785 canonical JSON without `pack_sha256` and `signature`
//!   (bare 64 lowercase hex canonical, tolerating optional `sha256:` prefix).
//! - Signature(s) over RFC 8785 canonical JSON without `signature` (so `pack_sha256` is covered),
//!   accepting both single-object `{alg, kid, pq_kid, sha256?, sig}` and non-empty array `[{...}]`,
//!   enforcing `pqc-hybrid-v1` (ML-DSA-65 + Ed25519) no-downgrade and optional `--require-pq`.
//! - Adapter SHA-256 digest format and on-disk file SHA-256 checks when adapter files are present
//!   (or required via `require_adapter_files`).

use crate::{
    canonicalize, has_private_key, normalize_sha256_hex, pq, sha256_hex, thumbprint, without,
};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const CELL_MEMORY_SCHEMA: &str = "graft.cell_memory/0.1";
pub const CELL_MEMORY_STATEMENT: &str =
    "Offline cell memory verification checks RFC 8785 pack_sha256, pqc-hybrid-v1 (ML-DSA-65 + Ed25519) or legacy Ed25519 signatures, adapter SHA-256 digests, private-key exclusion, and 0 PL/SIL safety notices. It states cryptographic facts only and grants 0 PL/SIL credit.";

#[derive(Debug, Clone, Default)]
pub struct CellMemoryOptions {
    /// Public key strings (see `crate::pq`): Ed25519 `x`, plus the ML-DSA-65 half for hybrid keys.
    pub pubkeys: Vec<String>,
    /// Ordered directories searched when resolving local adapter `path_or_ref` files on disk.
    pub adapters_search_dirs: Vec<PathBuf>,
    /// Optional precomputed adapter file SHA-256 digests keyed by adapter `id` or `path_or_ref`
    /// (useful for WASM or in-memory verification without filesystem access).
    pub adapter_file_digests: BTreeMap<String, String>,
    /// If true, fail when a local adapter file referenced by `path_or_ref` is missing on disk.
    pub require_adapter_files: bool,
    /// Reject Ed25519-only (classical) signatures; require `pqc-hybrid-v1`.
    pub require_pq: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CheckedAdapter {
    pub id: String,
    pub kind: String,
    pub path_or_ref: String,
    pub sha256: String,
    pub safety_credit: String,
    pub active: bool,
    pub file_checked: bool,
    pub file_sha256_matched: Option<bool>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CheckedCellMemory {
    pub pack_id: String,
    pub cell_id: String,
    pub preset_id: String,
    pub robot_md_sha256: Option<String>,
    pub pack_sha256: String,
    pub signed_body_sha256: String,
    pub entry_count: u64,
    pub adapter_count: u64,
    pub signature_verified: bool,
    pub profile: String,
    pub kid: Option<String>,
    pub pq_kid: Option<String>,
    pub adapters: Vec<CheckedAdapter>,
    pub warnings: Vec<String>,
}

/// Compute the 64-char lowercase hex SHA-256 of the pack without `pack_sha256` and `signature`.
pub fn cell_memory_pack_hash(obj: &Map<String, Value>) -> Result<String, String> {
    let body = without(obj, &["pack_sha256", "signature"]);
    let canon = canonicalize(&body)?;
    Ok(sha256_hex(canon.as_bytes()))
}

/// Compute the RFC 8785 canonical JSON UTF-8 signing preimage (pack without `signature`).
pub fn cell_memory_signed_bytes(obj: &Map<String, Value>) -> Result<Vec<u8>, String> {
    let body = without(obj, &["signature"]);
    let canon = canonicalize(&body)?;
    Ok(canon.into_bytes())
}

fn looks_like_remote_ref(path_or_ref: &str) -> bool {
    let t = path_or_ref.trim();
    if t.is_empty() {
        return true;
    }
    let low = t.to_ascii_lowercase();
    if low.starts_with("http://")
        || low.starts_with("https://")
        || low.starts_with("hf://")
        || low.starts_with("s3://")
        || low.starts_with("ollama:")
        || low.starts_with("vllm:")
        || low.starts_with("oci://")
    {
        return true;
    }
    // Model tags like `gemma4:e2b` or `qwen3.5:2b` without path separators.
    if t.contains(':') && !t.contains('/') && !t.contains('\\') {
        return true;
    }
    false
}

fn looks_like_local_file_path(path_or_ref: &str) -> bool {
    let t = path_or_ref.trim();
    if looks_like_remote_ref(t) {
        return false;
    }
    if t.starts_with('/')
        || t.starts_with("./")
        || t.starts_with("../")
        || t.starts_with(".robot-gate/")
    {
        return true;
    }
    let low = t.to_ascii_lowercase();
    [
        ".onnx",
        ".json",
        ".safetensors",
        ".gguf",
        ".bin",
        ".pt",
        ".pth",
        ".task",
        ".litertlm",
    ]
    .iter()
    .any(|ext| low.ends_with(ext))
}

fn resolve_local_adapter_file(path_or_ref: &str, search_dirs: &[PathBuf]) -> Option<PathBuf> {
    let trimmed = path_or_ref.trim();
    if looks_like_remote_ref(trimmed) {
        return None;
    }
    let direct = Path::new(trimmed);
    if direct.is_absolute() && direct.is_file() {
        return Some(direct.to_path_buf());
    }
    for base in search_dirs {
        let joined = base.join(trimmed);
        if joined.is_file() {
            return Some(joined);
        }
        if let Some(fname) = direct.file_name() {
            let by_name = base.join(fname);
            if by_name.is_file() {
                return Some(by_name);
            }
        }
    }
    None
}

fn extract_sig_entries<'a>(sig_val: Option<&'a Value>) -> Result<Vec<&'a Map<String, Value>>, String> {
    match sig_val {
        None | Some(Value::Null) => Err("cell memory pack is unsigned (missing signature)".into()),
        Some(Value::Object(map)) => {
            if map.is_empty() {
                Err("cell memory pack signature object is empty".into())
            } else {
                Ok(vec![map])
            }
        }
        Some(Value::Array(arr)) => {
            if arr.is_empty() {
                return Err("cell memory pack signature list is empty".into());
            }
            let mut out = Vec::with_capacity(arr.len());
            for (i, item) in arr.iter().enumerate() {
                let Some(m) = item.as_object() else {
                    return Err(format!("signature[{i}] must be a JSON object"));
                };
                out.push(m);
            }
            Ok(out)
        }
        Some(_) => Err("signature must be a JSON object or non-empty list of signature objects".into()),
    }
}

/// Verify a `graft.cell_memory/0.1` pack offline (fail-closed on any integrity, signature,
/// anti-downgrade, safety-notice, or adapter-digest error).
pub fn verify_cell_memory(
    pack: &Value,
    opts: &CellMemoryOptions,
) -> Result<CheckedCellMemory, Vec<String>> {
    if has_private_key(pack) {
        return Err(vec![
            "private key material found; never include a private key in a cell memory pack".into(),
        ]);
    }
    let Some(obj) = pack.as_object() else {
        return Err(vec!["cell memory pack must be a JSON object".into()]);
    };

    let mut errors: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    if obj.get("schema").and_then(Value::as_str) != Some(CELL_MEMORY_SCHEMA) {
        errors.push(format!("schema must be {CELL_MEMORY_SCHEMA}"));
    }

    let req_str = |field: &str, errs: &mut Vec<String>| -> String {
        match obj.get(field).and_then(Value::as_str).map(str::trim) {
            Some(s) if !s.is_empty() => s.to_string(),
            _ => {
                errs.push(format!("{field} must be a non-empty string"));
                String::new()
            }
        }
    };

    let pack_id = req_str("pack_id", &mut errors);
    let cell_id = req_str("cell_id", &mut errors);
    let preset_id = req_str("preset_id", &mut errors);

    let robot_md_sha256 = match obj.get("robot_md_sha256") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.trim().is_empty() => None,
        Some(Value::String(s)) => match normalize_sha256_hex(s) {
            Some(norm) => Some(norm),
            None => {
                errors.push("robot_md_sha256 must be a valid 64-char hex SHA-256".into());
                None
            }
        },
        Some(_) => {
            errors.push("robot_md_sha256 must be a string or null".into());
            None
        }
    };

    let notice = obj
        .get("safety_notice")
        .and_then(Value::as_str)
        .unwrap_or("");
    let notice_low = notice.to_ascii_lowercase();
    if !(notice_low.contains("0 pl/sil") && notice_low.contains("13850")) {
        errors.push(
            "safety_notice must explicitly state 0 PL/SIL credit and that it does not replace hardwired ISO 13850 emergency stops"
                .into(),
        );
    }

    let entry_count = match obj.get("entries").and_then(Value::as_array) {
        Some(arr) => arr.len() as u64,
        None => {
            errors.push("entries must be a JSON array".into());
            0
        }
    };

    let mut checked_adapters: Vec<CheckedAdapter> = Vec::new();
    match obj.get("adapters").and_then(Value::as_array) {
        Some(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                let Some(ao) = item.as_object() else {
                    errors.push(format!("adapters[{idx}] must be a JSON object"));
                    continue;
                };
                let id = ao
                    .get("id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let Some(id) = id else {
                    errors.push(format!("adapters[{idx}] missing non-empty id"));
                    continue;
                };
                let kind = ao
                    .get("kind")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_string();
                let path_or_ref = ao
                    .get("path_or_ref")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let active = ao.get("active").and_then(Value::as_bool).unwrap_or(false);
                let safety_credit = ao
                    .get("safety_credit")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                if safety_credit != "0_PL_SIL" {
                    errors.push(format!(
                        "adapter {id:?}: safety_credit must be \"0_PL_SIL\" (got {safety_credit:?})"
                    ));
                }
                let claimed_sha = ao
                    .get("sha256")
                    .and_then(Value::as_str)
                    .and_then(normalize_sha256_hex);
                let Some(claimed_sha) = claimed_sha else {
                    errors.push(format!(
                        "adapter {id:?}: sha256 missing or not a valid 64-char hex digest"
                    ));
                    continue;
                };

                let mut file_checked = false;
                let mut file_matched: Option<bool> = None;

                // 1. Check optional precomputed digest map first (for WASM / memory-only callers)
                let precomputed = opts
                    .adapter_file_digests
                    .get(id)
                    .or_else(|| opts.adapter_file_digests.get(&path_or_ref));
                if let Some(raw_have) = precomputed {
                    file_checked = true;
                    match normalize_sha256_hex(raw_have) {
                        Some(have) if have == claimed_sha => {
                            file_matched = Some(true);
                        }
                        Some(have) => {
                            file_matched = Some(false);
                            errors.push(format!(
                                "adapter {id:?} SHA-256 mismatch: declared {claimed_sha}, computed {have}"
                            ));
                        }
                        None => {
                            file_matched = Some(false);
                            errors.push(format!(
                                "adapter {id:?}: supplied file digest is not a valid SHA-256"
                            ));
                        }
                    }
                } else if let Some(resolved) =
                    resolve_local_adapter_file(&path_or_ref, &opts.adapters_search_dirs)
                {
                    file_checked = true;
                    match std::fs::read(&resolved) {
                        Ok(bytes) => {
                            let have = sha256_hex(&bytes);
                            if have == claimed_sha {
                                file_matched = Some(true);
                            } else {
                                file_matched = Some(false);
                                errors.push(format!(
                                    "adapter {id:?} file {} SHA-256 mismatch: declared {claimed_sha}, computed {have}",
                                    resolved.display()
                                ));
                            }
                        }
                        Err(e) => {
                            file_matched = Some(false);
                            errors.push(format!(
                                "adapter {id:?}: cannot read {}: {e}",
                                resolved.display()
                            ));
                        }
                    }
                } else if opts.require_adapter_files && looks_like_local_file_path(&path_or_ref) {
                    errors.push(format!(
                        "adapter {id:?}: local file {path_or_ref:?} not found (required by --require-adapter-files)"
                    ));
                }

                checked_adapters.push(CheckedAdapter {
                    id: id.to_string(),
                    kind,
                    path_or_ref,
                    sha256: claimed_sha,
                    safety_credit,
                    active,
                    file_checked,
                    file_sha256_matched: file_matched,
                });
            }
        }
        None => errors.push("adapters must be a JSON array".into()),
    }

    // Recompute pack_sha256 over RFC 8785 JCS without pack_sha256 & signature
    let computed_pack_sha = match cell_memory_pack_hash(obj) {
        Ok(h) => Some(h),
        Err(e) => {
            errors.push(format!("cell memory pack cannot be canonicalized: {e}"));
            None
        }
    };

    let claimed_pack_sha = obj
        .get("pack_sha256")
        .and_then(Value::as_str)
        .and_then(normalize_sha256_hex);

    match (&claimed_pack_sha, &computed_pack_sha) {
        (None, _) => errors.push("pack_sha256 missing or not a valid 64-char hex SHA-256".into()),
        (Some(claimed), Some(computed)) if claimed != computed => {
            errors.push(
                "pack_sha256 does not match the cell memory pack; it was changed after it was built"
                    .into(),
            );
        }
        _ => {}
    }

    // Recompute signing preimage (RFC 8785 JCS without signature; pack_sha256 IS covered)
    let signed_bytes = match cell_memory_signed_bytes(obj) {
        Ok(b) => Some(b),
        Err(e) => {
            errors.push(format!(
                "cell memory pack signed body cannot be canonicalized: {e}"
            ));
            None
        }
    };

    let sig_entries = match extract_sig_entries(obj.get("signature")) {
        Ok(list) => Some(list),
        Err(e) => {
            errors.push(e);
            None
        }
    };

    if opts.pubkeys.is_empty() {
        errors.push("public key missing; supply --pubkey <file> to verify the signature".into());
    }

    if !errors.is_empty() {
        return Err(errors);
    }

    let signed_bytes = signed_bytes.unwrap();
    let signed_body_sha256 = sha256_hex(&signed_bytes);
    let sig_entries = sig_entries.unwrap();

    let mut weakest_profile: &'static str = pq::PROFILE_HYBRID;
    let mut verified_kid: Option<String> = None;
    let mut verified_pq_kid: Option<String> = None;

    for (idx, so) in sig_entries.iter().enumerate() {
        let alg = so
            .get("alg")
            .or_else(|| so.get("algorithm"))
            .and_then(Value::as_str);
        let Some(alg) = alg else {
            errors.push(format!("signature[{idx}] missing alg"));
            continue;
        };
        let sig_str = so
            .get("sig")
            .or_else(|| so.get("value_b64"))
            .and_then(Value::as_str);
        let Some(sig_str) = sig_str else {
            errors.push(format!("signature[{idx}] missing sig"));
            continue;
        };
        if let Some(sig_sha_raw) = so.get("sha256").and_then(Value::as_str) {
            match normalize_sha256_hex(sig_sha_raw) {
                Some(norm) if norm == signed_body_sha256 => {}
                Some(_) => {
                    errors.push(format!(
                        "signature[{idx}].sha256 does not match the canonical signed body"
                    ));
                    continue;
                }
                None => {
                    errors.push(format!(
                        "signature[{idx}].sha256 is not a valid 64-char hex SHA-256"
                    ));
                    continue;
                }
            }
        }
        let kid = so.get("kid").and_then(Value::as_str);
        let pq_kid = so.get("pq_kid").and_then(Value::as_str);

        // If kid matches an RFC 7638 thumbprint among supplied pubkeys, prioritize matching keys.
        let matching_keys: Vec<String> = if let Some(k_id) = kid {
            let filtered: Vec<String> = opts
                .pubkeys
                .iter()
                .filter(|pk| thumbprint(pq::key_x(pk)) == k_id)
                .cloned()
                .collect();
            if filtered.is_empty() {
                opts.pubkeys.clone()
            } else {
                filtered
            }
        } else {
            opts.pubkeys.clone()
        };

        match pq::verify_sig_any(
            &matching_keys,
            sig_str,
            Some(alg),
            pq_kid,
            &signed_bytes,
            opts.require_pq,
        ) {
            Ok(profile) => {
                weakest_profile = pq::weaker(weakest_profile, profile);
                if verified_kid.is_none() {
                    verified_kid = kid.map(str::to_string).or_else(|| {
                        matching_keys
                            .first()
                            .map(|k| thumbprint(pq::key_x(k)))
                    });
                }
                if verified_pq_kid.is_none() {
                    verified_pq_kid = pq_kid.map(str::to_string).or_else(|| {
                        matching_keys.first().and_then(|k| pq::key_pq_kid(k))
                    });
                }
            }
            Err(e) => {
                errors.push(format!("signature[{idx}] does not verify: {e}"));
            }
        }
    }

    if !errors.is_empty() {
        return Err(errors);
    }

    if weakest_profile == pq::PROFILE_ED25519 {
        warnings.push(pq::CLASSICAL_NOTE.to_string());
    }

    Ok(CheckedCellMemory {
        pack_id,
        cell_id,
        preset_id,
        robot_md_sha256,
        pack_sha256: computed_pack_sha.unwrap(),
        signed_body_sha256,
        entry_count,
        adapter_count: checked_adapters.len() as u64,
        signature_verified: true,
        profile: weakest_profile.to_string(),
        kid: verified_kid,
        pq_kid: verified_pq_kid,
        adapters: checked_adapters,
        warnings,
    })
}
