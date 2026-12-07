//! Offline Compliance Pack Verifier (`compliance-pack` CLI and WASM op 11).
//!
//! Verifies a `robot-gate` compliance pack directory (or manifest + file-hashes JSON in WASM)
//! offline with zero Python:
//! - `compliance_manifest.json` RFC 8785 JCS canonical `manifest_sha256`
//! - Every `bundle_files` entry SHA-256 and byte size (failing closed on missing or unlisted files)
//! - Private-key contamination scan across manifest, paths, raw files, and JSON artifacts
//! - `GRAFT_CELL_PASSPORT.json` signature (pqc-hybrid-v1 or Ed25519) and RFC 8785 digest (if present)
//! - Bundled Change Check chain + `foreseen_changes.yaml` + companion `.state.json` (if present)
//! - `hardware_safety_boundary.json` 0-PL/SIL demarcation and ISO 13850 E-stop checks (if present)
//! - CycloneDX or SPDX SBOM JSON SHA-256 and top-level structure (if present)

use crate::{
    canonicalize, check_passport_opts, has_private_key, has_private_key_str, normalize_sha256_hex,
    parse_public_keys_value, passport_hash, sha256_hex, verify_change_chain, without,
    ChangeVerifyOptions, CheckedChangeChain,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

pub const COMPLIANCE_PACK_STATEMENT: &str =
    "Offline compliance-pack verification checks manifest hashes, file digests, private-key exclusion, signatures, change chains, hardware safety boundary demarcation, and SBOM structure. It claims 0 PL/SIL credit and does not replace a risk assessment or conformity assessment.";

/// Per-file digest and optional size/raw bytes supplied for a compliance pack member.
#[derive(Debug, Clone, Default)]
pub struct CompliancePackFileInfo {
    pub sha256: String,
    pub size_bytes: Option<u64>,
    pub contains_private_key: bool,
}

/// Inputs to `verify_compliance_pack` (populated from disk on CLI or from JSON in WASM).
#[derive(Debug, Clone, Default)]
pub struct CompliancePackInput {
    pub manifest: Value,
    /// Map of relative POSIX path -> actual SHA-256 (and optional size/private-key flag).
    pub files: BTreeMap<String, CompliancePackFileInfo>,
    /// Optional parsed `GRAFT_CELL_PASSPORT.json`.
    pub passport: Option<Value>,
    /// Optional bundled Change Check records (sorted by seq).
    pub change_records: Vec<Value>,
    /// Optional companion `<seq>.state.json` files mapped by seq.
    pub change_states: BTreeMap<u64, Value>,
    /// Optional raw bytes of bundled `foreseen_changes.yaml`.
    pub foreseen_bytes: Option<Vec<u8>>,
    /// Optional parsed `hardware_safety_boundary.json`.
    pub hardware_safety_boundary: Option<Value>,
    /// Optional parsed CycloneDX/SPDX SBOM JSON + its relative path and raw SHA-256.
    pub sbom: Option<(Option<String>, Option<String>, Value)>,
    /// Whether to fail closed on files present in `files` that are not listed in `manifest.bundle_files`.
    pub check_unexpected_files: bool,
}

/// Verification options for `verify_compliance_pack`.
#[derive(Debug, Clone, Default)]
pub struct CompliancePackOptions {
    pub cell_pubkeys: Vec<String>,
    pub approver_pubkeys: Vec<(Option<String>, String)>,
    pub foreseen_pubkeys: Vec<String>,
    pub require_approver_keys: bool,
    /// Reject Ed25519-only (classical) signatures on the passport, change records and foreseen file.
    pub require_pq: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HardwareBoundarySummary {
    pub schema_style: String,
    pub zero_pl_sil_credit: bool,
    pub has_non_safety_component_declaration: bool,
    pub safety_plc: Option<String>,
    pub estop_circuit_id: Option<String>,
    pub estop_standard: Option<String>,
    pub target_pl: Option<String>,
    pub is_draft_template: bool,
    pub placeholder_fields: Vec<String>,
}

fn collect_hsb_placeholders(val: &Value, prefix: &str, out: &mut Vec<String>) {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let path = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                collect_hsb_placeholders(v, &path, out);
            }
        }
        Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                collect_hsb_placeholders(item, &format!("{prefix}[{idx}]"), out);
            }
        }
        Value::String(s) => {
            if s.contains("REPLACE:") {
                out.push(if prefix.is_empty() {
                    "value".into()
                } else {
                    prefix.to_string()
                });
            }
        }
        _ => {}
    }
}

fn detect_hsb_draft(doc: &Value) -> (bool, Vec<String>) {
    let mut fields = Vec::new();
    let status_is_draft = doc
        .get("status")
        .and_then(Value::as_str)
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("draft_template"));
    if status_is_draft {
        fields.push("status=draft_template".into());
    }
    collect_hsb_placeholders(doc, "", &mut fields);
    (!fields.is_empty(), fields)
}

#[derive(Debug, Clone, PartialEq)]
pub struct SbomSummary {
    pub format: String,
    pub spec_version: String,
    pub component_count: u64,
    pub sha256: Option<String>,
    pub path: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CheckedCompliancePack {
    pub manifest_sha256: String,
    pub files_verified: u64,
    pub private_key_scan_clean: bool,
    pub passport_verified: Option<bool>,
    pub passport_sha256: Option<String>,
    pub passport_signed: Option<bool>,
    /// `pqc-hybrid-v1` or `ed25519` (classical signature only) when the passport signature verified.
    pub passport_profile: Option<String>,
    pub change_chain: Option<CheckedChangeChain>,
    pub change_state_files_verified: u64,
    pub hardware_safety_boundary: Option<HardwareBoundarySummary>,
    pub sbom: Option<SbomSummary>,
    pub warnings: Vec<String>,
}

/// Return true if a relative POSIX path looks like a private key or `.pem` artifact
/// (matching `robot_gate.compliance_pack._is_prohibited_key_artifact`).
pub fn is_prohibited_key_path(rel_posix: &str) -> bool {
    let lower = rel_posix.to_ascii_lowercase();
    if lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".key.pem")
        || lower.ends_with(".p12")
        || lower.ends_with(".pfx")
        || lower.ends_with(".jks")
    {
        return true;
    }
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    if matches!(name, "id_ed25519" | "id_rsa" | "id_ecdsa") {
        return true;
    }
    for token in name.split(|c: char| matches!(c, '.' | '_' | '-' | '/')) {
        if matches!(token, "private" | "privkey" | "secret") {
            return true;
        }
    }
    false
}

/// Return true if raw bytes contain PEM private key markers or a JSON JWK with private scalar `"d"`.
pub fn contains_private_key_bytes(raw: &[u8]) -> bool {
    if let Ok(s) = std::str::from_utf8(raw) {
        if has_private_key_str(s) {
            return true;
        }
        if s.contains("\"kty\"") && s.contains("\"d\"") {
            if let Ok(v) = serde_json::from_str::<Value>(s) {
                if has_private_key(&v) {
                    return true;
                }
            }
        }
    } else if raw
        .windows(b"PRIVATE KEY-----".len())
        .any(|w| w == b"PRIVATE KEY-----")
    {
        return true;
    }
    false
}

fn has_unsafe_path_segment(rel_posix: &str) -> bool {
    if rel_posix.starts_with('/') || rel_posix.starts_with('\\') {
        return true;
    }
    rel_posix
        .split(['/', '\\'])
        .any(|seg| seg == ".." || seg.is_empty())
}

/// Validate `hardware_safety_boundary.json` against both `robot_gate.eu_compliance` and
/// M5 `hardware-safety-boundary-0.1.schema.json` (plus compact `zero_pl_sil_credit` form).
/// Fails closed if software PL/SIL credit is non-zero or required demarcation fields are missing.
pub fn validate_hardware_safety_boundary(doc: &Value) -> Result<HardwareBoundarySummary, Vec<String>> {
    if has_private_key(doc) {
        return Err(vec![
            "hardware_safety_boundary.json contains private key material".into(),
        ]);
    }
    let Some(obj) = doc.as_object() else {
        return Err(vec![
            "hardware_safety_boundary.json root must be a JSON object".into(),
        ]);
    };

    let mut errors = Vec::new();

    // Layout A: M5 upstream schema (`software_layer` + `hardware_safety_system`)
    if obj.contains_key("software_layer") || obj.contains_key("hardware_safety_system") {
        let Some(sw) = obj.get("software_layer").and_then(Value::as_object) else {
            return Err(vec![
                "hardware_safety_boundary.json missing software_layer object".into(),
            ]);
        };
        let pl_zero = sw.get("pl_sil_credit").and_then(Value::as_str) == Some("0")
            || sw.get("pl_sil_credit").and_then(Value::as_i64) == Some(0);
        if !pl_zero {
            errors.push(
                "hardware_safety_boundary.json: software_layer.pl_sil_credit must be \"0\"".into(),
            );
        }
        if sw.get("is_safety_component") != Some(&Value::Bool(false)) {
            errors.push(
                "hardware_safety_boundary.json: software_layer.is_safety_component must be false"
                    .into(),
            );
        }
        if sw.get("is_iso_13850_estop") != Some(&Value::Bool(false)) {
            errors.push(
                "hardware_safety_boundary.json: software_layer.is_iso_13850_estop must be false"
                    .into(),
            );
        }
        let stmt_ok = sw
            .get("statement")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty());
        if !stmt_ok {
            errors.push(
                "hardware_safety_boundary.json: software_layer.statement must be non-empty".into(),
            );
        }

        let mut safety_plc = None;
        let mut estop_circuit_id = None;
        let mut estop_standard = None;
        let mut target_pl = None;

        match obj.get("hardware_safety_system").and_then(Value::as_object) {
            None => errors.push(
                "hardware_safety_boundary.json: hardware_safety_system object is required".into(),
            ),
            Some(hw) => {
                if let Some(plc) = hw.get("safety_plc").and_then(Value::as_object) {
                    let mfg = plc.get("manufacturer").and_then(Value::as_str).unwrap_or("").trim();
                    let mdl = plc.get("model").and_then(Value::as_str).unwrap_or("").trim();
                    if mfg.is_empty() || mdl.is_empty() {
                        errors.push(
                            "hardware_safety_boundary.json: hardware_safety_system.safety_plc needs manufacturer and model"
                                .into(),
                        );
                    } else {
                        safety_plc = Some(format!("{mfg} {mdl}"));
                    }
                    target_pl = plc
                        .get("achieved_pl")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                } else {
                    errors.push(
                        "hardware_safety_boundary.json: hardware_safety_system.safety_plc is required"
                            .into(),
                    );
                }

                match hw.get("estop_circuits").and_then(Value::as_array) {
                    Some(arr) if !arr.is_empty() => {
                        let first = arr[0].as_object();
                        let cid = first
                            .and_then(|e| e.get("circuit_id"))
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty());
                        let std_s = first
                            .and_then(|e| e.get("standard"))
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty());
                        if cid.is_none() {
                            errors.push(
                                "hardware_safety_boundary.json: estop_circuits[0].circuit_id must be non-empty"
                                    .into(),
                            );
                        }
                        if !std_s.is_some_and(|s| s.contains("13850")) {
                            errors.push(
                                "hardware_safety_boundary.json: estop_circuits[0].standard must reference ISO 13850"
                                    .into(),
                            );
                        }
                        estop_circuit_id = cid.map(str::to_string);
                        estop_standard = std_s.map(str::to_string);
                    }
                    _ => errors.push(
                        "hardware_safety_boundary.json: hardware_safety_system.estop_circuits must be a non-empty list"
                            .into(),
                    ),
                }
            }
        }

        if !errors.is_empty() {
            return Err(errors);
        }
        let (is_draft_template, placeholder_fields) = detect_hsb_draft(doc);
        return Ok(HardwareBoundarySummary {
            schema_style: "m5-0.1".into(),
            zero_pl_sil_credit: true,
            has_non_safety_component_declaration: true,
            safety_plc,
            estop_circuit_id,
            estop_standard,
            target_pl,
            is_draft_template,
            placeholder_fields,
        });
    }

    // Layout B: robot-gate `eu_compliance.py` / compact demarcation layout
    let credit_zero = match (obj.get("software_pl_sil_credit"), obj.get("zero_pl_sil_credit")) {
        (Some(Value::Number(n)), _) => n.as_i64() == Some(0) || n.as_f64() == Some(0.0),
        (Some(Value::Bool(_)), _) => false,
        (None, Some(Value::Bool(b))) => *b,
        _ => false,
    };
    if !credit_zero {
        errors.push(
            "hardware_safety_boundary.json: must state software_pl_sil_credit: 0 or zero_pl_sil_credit: true"
                .into(),
        );
    }
    if obj.get("zero_pl_sil_credit") == Some(&Value::Bool(false)) {
        errors.push("hardware_safety_boundary.json: zero_pl_sil_credit must be true".into());
    }
    if obj.get("is_safety_component") == Some(&Value::Bool(true)) {
        errors.push(
            "hardware_safety_boundary.json: is_safety_component cannot be true for Graft software"
                .into(),
        );
    }

    let decl_str = obj
        .get("non_safety_component_declaration")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let has_decl = match decl_str {
        Some(s) => {
            let low = s.to_ascii_lowercase();
            low.contains('0') && (low.contains("pl") || low.contains("sil"))
                || low.contains("not a safety component")
        }
        None => obj.get("is_safety_component") == Some(&Value::Bool(false)),
    };
    if !has_decl {
        errors.push(
            "hardware_safety_boundary.json: missing non_safety_component_declaration stating 0 PL/SIL credit"
                .into(),
        );
    }

    let mut safety_plc = None;
    if let Some(plc) = obj.get("safety_plc").and_then(Value::as_object) {
        let mfg = plc.get("manufacturer").and_then(Value::as_str).unwrap_or("").trim();
        let mdl = plc.get("model").and_then(Value::as_str).unwrap_or("").trim();
        if mfg.is_empty() || mdl.is_empty() {
            errors.push(
                "hardware_safety_boundary.json: safety_plc.manufacturer and safety_plc.model must be non-empty"
                    .into(),
            );
        } else {
            safety_plc = Some(format!("{mfg} {mdl}"));
        }
    }

    let mut estop_circuit_id = None;
    let mut estop_standard = None;
    if let Some(estop) = obj.get("estop_circuit").and_then(Value::as_object) {
        let cid = estop
            .get("circuit_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let std_s = estop
            .get("standard")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if cid.is_none() {
            errors.push("hardware_safety_boundary.json: estop_circuit.circuit_id must be non-empty".into());
        }
        if !std_s.is_some_and(|s| s.contains("13850")) {
            errors.push("hardware_safety_boundary.json: estop_circuit.standard must reference ISO 13850".into());
        }
        if estop.get("hardwired_independent_of_host") == Some(&Value::Bool(false))
            || estop.get("hardwired_independent_of_host").is_none()
        {
            errors.push(
                "hardware_safety_boundary.json: estop_circuit.hardwired_independent_of_host must be true"
                    .into(),
            );
        }
        if estop.get("actuators_power_removed") == Some(&Value::Bool(false)) {
            errors.push(
                "hardware_safety_boundary.json: estop_circuit.actuators_power_removed must be true"
                    .into(),
            );
        }
        estop_circuit_id = cid.map(str::to_string);
        estop_standard = std_s.map(str::to_string);
    } else if let Some(ref_s) = obj
        .get("iso_13850_estop_ref")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        estop_circuit_id = Some(ref_s.to_string());
        estop_standard = Some("ISO 13850".into());
    } else {
        errors.push(
            "hardware_safety_boundary.json: missing hardwired ISO 13850 estop_circuit reference"
                .into(),
        );
    }

    let target_pl = obj
        .get("functional_safety")
        .and_then(|fs| fs.get("target_pl"))
        .and_then(Value::as_str)
        .map(str::to_string);

    if !errors.is_empty() {
        return Err(errors);
    }

    let (is_draft_template, placeholder_fields) = detect_hsb_draft(doc);
    Ok(HardwareBoundarySummary {
        schema_style: "eu-compliance-0.1".into(),
        zero_pl_sil_credit: true,
        has_non_safety_component_declaration: true,
        safety_plc,
        estop_circuit_id,
        estop_standard,
        target_pl,
        is_draft_template,
        placeholder_fields,
    })
}

/// Validate a CycloneDX or SPDX SBOM JSON document.
pub fn validate_sbom_json(
    doc: &Value,
    sha256: Option<String>,
    path: Option<String>,
) -> Result<SbomSummary, Vec<String>> {
    if has_private_key(doc) {
        return Err(vec!["SBOM JSON contains private key material".into()]);
    }
    let Some(obj) = doc.as_object() else {
        return Err(vec!["SBOM JSON root must be a JSON object".into()]);
    };

    if obj.get("bomFormat").and_then(Value::as_str) == Some("CycloneDX") {
        let Some(spec_version) = obj
            .get("specVersion")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err(vec!["CycloneDX SBOM missing specVersion".into()]);
        };
        let count = match obj.get("components") {
            None => 0,
            Some(Value::Array(arr)) => arr.len() as u64,
            Some(_) => return Err(vec!["CycloneDX SBOM components must be a JSON array".into()]),
        };
        return Ok(SbomSummary {
            format: "CycloneDX".into(),
            spec_version: spec_version.to_string(),
            component_count: count,
            sha256,
            path,
        });
    }

    if let Some(spdx_ver) = obj.get("spdxVersion").and_then(Value::as_str) {
        if !spdx_ver.starts_with("SPDX-") {
            return Err(vec![format!(
                "SPDX SBOM spdxVersion must start with 'SPDX-', got {spdx_ver:?}"
            )]);
        }
        let has_id = obj
            .get("SPDXID")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty());
        if !has_id {
            return Err(vec!["SPDX SBOM missing SPDXID".into()]);
        }
        let count = match obj.get("packages") {
            None => 0,
            Some(Value::Array(arr)) => arr.len() as u64,
            Some(_) => return Err(vec!["SPDX SBOM packages must be a JSON array".into()]),
        };
        return Ok(SbomSummary {
            format: "SPDX".into(),
            spec_version: spdx_ver.to_string(),
            component_count: count,
            sha256,
            path,
        });
    }

    Err(vec![
        "SBOM JSON must declare CycloneDX (bomFormat: \"CycloneDX\") or SPDX (spdxVersion: \"SPDX-...\")"
            .into(),
    ])
}

fn manifest_embedded_pubkeys(manifest: &Value) -> Vec<String> {
    let jwk = manifest
        .get("clauses")
        .and_then(|c| c.get("iso_10218_2025_cybersecurity"))
        .and_then(|c| c.get("controls"))
        .and_then(|c| c.get("ed25519_manifest_signature"))
        .and_then(|c| c.get("public_key_jwk"));
    match jwk {
        Some(v) if !v.is_null() => parse_public_keys_value(v).unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// Verify an offline Graft Robotics compliance pack.
pub fn verify_compliance_pack(
    input: &CompliancePackInput,
    opts: &CompliancePackOptions,
) -> Result<CheckedCompliancePack, Vec<String>> {
    let mut errors: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    if has_private_key(&input.manifest) {
        errors.push("SECURITY VIOLATION: private key material detected in compliance_manifest.json".into());
    }
    let Some(manifest_obj) = input.manifest.as_object() else {
        return Err(vec!["compliance_manifest.json must be a JSON object".into()]);
    };

    // 1. Canonical RFC 8785 manifest_sha256 check
    let recorded_digest_raw = manifest_obj.get("manifest_sha256").and_then(Value::as_str);
    let manifest_sha256 = match recorded_digest_raw.and_then(normalize_sha256_hex) {
        None => {
            errors.push("compliance_manifest.json missing valid SHA-256 manifest_sha256".into());
            String::new()
        }
        Some(expected_hex) => {
            let body = without(manifest_obj, &["manifest_sha256"]);
            match canonicalize(&body) {
                Ok(c) => {
                    let computed_hex = sha256_hex(c.as_bytes());
                    if computed_hex != expected_hex {
                        errors.push(format!(
                            "manifest_sha256 mismatch (tampering detected): expected {expected_hex}, computed {computed_hex}"
                        ));
                    }
                    recorded_digest_raw.unwrap().to_string()
                }
                Err(e) => {
                    errors.push(format!("compliance_manifest.json cannot be canonicalized: {e}"));
                    String::new()
                }
            }
        }
    };

    // 2. Private key contamination scan across all supplied paths and file contents
    let mut private_key_clean = errors.is_empty();
    for (rel, info) in &input.files {
        if has_unsafe_path_segment(rel) {
            errors.push(format!("unsafe path traversal member in compliance pack: {rel}"));
            continue;
        }
        if rel == "compliance_manifest.json" {
            if info.contains_private_key {
                private_key_clean = false;
                errors.push(format!("SECURITY VIOLATION: private key material detected in {rel}"));
            }
            continue;
        }
        if is_prohibited_key_path(rel) || info.contains_private_key {
            private_key_clean = false;
            errors.push(format!(
                "SECURITY VIOLATION: private key or .pem file found in bundle: {rel}"
            ));
        }
    }

    // 3. Verify every entry in bundle_files against supplied file hashes
    let bundle_filename = manifest_obj
        .get("bundle_filename")
        .and_then(Value::as_str)
        .unwrap_or("graft-compliance-pack.zip");

    let bundle_files = match manifest_obj.get("bundle_files").and_then(Value::as_object) {
        Some(map) if !map.is_empty() => map,
        _ => {
            errors.push("compliance_manifest.json missing non-empty bundle_files map".into());
            return Err(errors);
        }
    };

    let mut files_verified: u64 = 0;
    let mut expected_paths: BTreeSet<String> = BTreeSet::new();
    expected_paths.insert("compliance_manifest.json".into());

    for (rel, meta) in bundle_files {
        expected_paths.insert(rel.clone());
        if has_unsafe_path_segment(rel) {
            errors.push(format!("unsafe path in bundle_files: {rel}"));
            continue;
        }
        if is_prohibited_key_path(rel) {
            private_key_clean = false;
            errors.push(format!(
                "SECURITY VIOLATION: prohibited key file listed in bundle_files: {rel}"
            ));
            continue;
        }
        let expected_sha_raw = meta
            .get("sha256")
            .and_then(Value::as_str)
            .or_else(|| meta.as_str());
        let Some(expected_sha) = expected_sha_raw.and_then(normalize_sha256_hex) else {
            errors.push(format!("bundle_files['{rel}'] missing valid SHA-256"));
            continue;
        };
        let expected_size = meta.get("size_bytes").and_then(Value::as_u64);

        let Some(actual) = input.files.get(rel) else {
            errors.push(format!("missing bundle file: {rel}"));
            continue;
        };
        let Some(actual_sha) = normalize_sha256_hex(&actual.sha256) else {
            errors.push(format!("invalid computed SHA-256 for '{rel}'"));
            continue;
        };
        if actual_sha != expected_sha {
            errors.push(format!(
                "SHA-256 mismatch for '{rel}' (tampering detected): expected {expected_sha}, got {actual_sha}"
            ));
            continue;
        }
        if let (Some(want_sz), Some(got_sz)) = (expected_size, actual.size_bytes) {
            if want_sz != got_sz {
                errors.push(format!(
                    "size mismatch for '{rel}': expected {want_sz}, got {got_sz}"
                ));
                continue;
            }
        }
        files_verified += 1;
    }

    // 4. Fail closed on unexpected unlisted files
    if input.check_unexpected_files {
        for rel in input.files.keys() {
            if rel == bundle_filename {
                continue;
            }
            if !expected_paths.contains(rel) {
                errors.push(format!("unexpected unlisted file in compliance pack: {rel}"));
            }
        }
    }

    // Resolve effective cell public keys (CLI/opts override + manifest embedded JWK)
    let mut cell_pubkeys = opts.cell_pubkeys.clone();
    if cell_pubkeys.is_empty() {
        cell_pubkeys = manifest_embedded_pubkeys(&input.manifest);
    }

    // 5. Verify GRAFT_CELL_PASSPORT.json if present
    let mut passport_verified: Option<bool> = None;
    let mut passport_sha256: Option<String> = None;
    let mut passport_signed: Option<bool> = None;
    let mut passport_profile: Option<String> = None;
    if let Some(passport) = &input.passport {
        let has_sig = passport
            .get("signature")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty());
        let manifest_says_signed = manifest_obj
            .get("cell_passport")
            .and_then(|cp| cp.get("signed"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let require_sig = has_sig || manifest_says_signed;
        passport_signed = Some(has_sig);

        if require_sig {
            if cell_pubkeys.is_empty() {
                passport_verified = Some(false);
                errors.push(
                    "GRAFT_CELL_PASSPORT.json is signed, but no Ed25519 public key was provided or embedded in manifest"
                        .into(),
                );
            } else {
                let mut ok_res = None;
                let mut last_errs = Vec::new();
                for key in &cell_pubkeys {
                    let mut jwk = json!({"kty": "OKP", "crv": "Ed25519", "x": crate::pq::key_x(key)});
                    if let Some(ml) = crate::pq::split_key(key).1 {
                        use base64::Engine;
                        jwk["pqc_public_key"] =
                            Value::String(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(ml));
                    }
                    match check_passport_opts(passport, &jwk, opts.require_pq) {
                        Ok(c) => {
                            ok_res = Some(c);
                            break;
                        }
                        Err(e) => last_errs = e,
                    }
                }
                match ok_res {
                    Some(c) => {
                        passport_sha256 = Some(c.passport_sha256.clone());
                        passport_profile = Some(c.profile.clone());
                        let expected_p = manifest_obj
                            .get("cell_passport")
                            .and_then(|cp| cp.get("passport_sha256"))
                            .and_then(Value::as_str);
                        if let Some(exp_p) = expected_p {
                            if exp_p != c.passport_sha256 {
                                passport_verified = Some(false);
                                errors.push(format!(
                                    "GRAFT_CELL_PASSPORT.json: passport_sha256 ({}) does not match manifest cell_passport.passport_sha256 ({exp_p})",
                                    c.passport_sha256
                                ));
                            } else {
                                passport_verified = Some(true);
                            }
                        } else {
                            passport_verified = Some(true);
                        }
                    }
                    None => {
                        passport_verified = Some(false);
                        for e in last_errs {
                            errors.push(format!("GRAFT_CELL_PASSPORT.json: {e}"));
                        }
                    }
                }
            }
        } else if let Some(po) = passport.as_object() {
            // Unsigned passport: still verify canonical hash and 0-PL/SIL boundary
            if has_private_key(passport) {
                errors.push("GRAFT_CELL_PASSPORT.json contains private key material".into());
                passport_verified = Some(false);
            } else {
                match passport_hash(po) {
                    Ok(h) => {
                        let claimed = po.get("passport_sha256").and_then(Value::as_str);
                        if claimed != Some(h.as_str()) {
                            passport_verified = Some(false);
                            errors.push(
                                "GRAFT_CELL_PASSPORT.json: passport_sha256 does not match contents"
                                    .into(),
                            );
                        } else {
                            passport_sha256 = Some(h);
                            passport_verified = Some(true);
                            warnings.push("GRAFT_CELL_PASSPORT.json is unsigned".into());
                        }
                    }
                    Err(e) => {
                        passport_verified = Some(false);
                        errors.push(format!("GRAFT_CELL_PASSPORT.json: {e}"));
                    }
                }
            }
        } else {
            passport_verified = Some(false);
            errors.push("GRAFT_CELL_PASSPORT.json must be a JSON object".into());
        }
    }

    // 6. Verify bundled Change Check chain + foreseen_changes.yaml + companion states
    let mut change_chain = None;
    let mut change_state_files_verified: u64 = 0;
    if !input.change_records.is_empty() {
        let ch_opts = ChangeVerifyOptions {
            cell_pubkeys: cell_pubkeys.clone(),
            approver_pubkeys: opts.approver_pubkeys.clone(),
            expected_foreseen_sha256: None,
            foreseen_bytes: input.foreseen_bytes.clone(),
            foreseen_pubkeys: opts.foreseen_pubkeys.clone(),
            require_approver_keys: opts.require_approver_keys,
            require_pq: opts.require_pq,
        };
        match verify_change_chain(&input.change_records, &ch_opts) {
            Ok(ch) => {
                // Verify any bundled companion <seq>.state.json files against after.state_sha256
                for (rec_val, rec_checked) in input.change_records.iter().zip(ch.records.iter()) {
                    if let Some(st_val) = input.change_states.get(&rec_checked.seq) {
                        match canonicalize(st_val) {
                            Ok(c) => {
                                let got = sha256_hex(c.as_bytes());
                                let want = rec_val
                                    .get("after")
                                    .and_then(|af| af.get("state_sha256"))
                                    .and_then(Value::as_str);
                                if want != Some(got.as_str()) {
                                    errors.push(format!(
                                        "change chain record {}: companion state file hash ({got}) does not match after.state_sha256",
                                        rec_checked.seq
                                    ));
                                } else {
                                    change_state_files_verified += 1;
                                }
                            }
                            Err(e) => errors.push(format!(
                                "change chain record {}: companion state file cannot be canonicalized: {e}",
                                rec_checked.seq
                            )),
                        }
                    }
                }
                change_chain = Some(ch);
            }
            Err(e) => {
                for m in e.errors {
                    errors.push(format!("change chain: {m}"));
                }
            }
        }
    }

    // 7. Validate hardware_safety_boundary.json if present
    let mut hardware_safety_boundary = None;
    if let Some(hsb) = &input.hardware_safety_boundary {
        match validate_hardware_safety_boundary(hsb) {
            Ok(summary) => {
                if summary.is_draft_template {
                    warnings.push(format!(
                        "hardware_safety_boundary.json is an unfilled draft_template ({})",
                        summary
                            .placeholder_fields
                            .iter()
                            .take(4)
                            .cloned()
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
                hardware_safety_boundary = Some(summary);
            }
            Err(errs) => errors.extend(errs),
        }
    }

    // 8. Validate CycloneDX / SPDX SBOM JSON if present
    let mut sbom = None;
    if let Some((path_opt, sha_opt, sbom_doc)) = &input.sbom {
        match validate_sbom_json(sbom_doc, sha_opt.clone(), path_opt.clone()) {
            Ok(summary) => sbom = Some(summary),
            Err(errs) => errors.extend(errs),
        }
    }

    if !errors.is_empty() {
        return Err(errors);
    }

    Ok(CheckedCompliancePack {
        manifest_sha256,
        files_verified,
        private_key_scan_clean: private_key_clean,
        passport_verified,
        passport_sha256,
        passport_signed,
        passport_profile,
        change_chain,
        change_state_files_verified,
        hardware_safety_boundary,
        sbom,
        warnings,
    })
}
