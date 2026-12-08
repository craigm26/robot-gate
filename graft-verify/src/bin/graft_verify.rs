//! graft-verify: check Graft Robotics records offline, with no Python and no network.
//!
//!   graft-verify passport <passport.json> --key <key file>
//!                [--signer <domain> --keys <rcan-keys.json>] [--log <entries.json>]
//!                [--previous <earlier passport.json>] [--require-pq]
//!   graft-verify log <entries.json> [--witness <heads.jsonl>]
//!   graft-verify change-chain <dir-or-file> [--pubkey <file>] [--approver-pubkey <file|id=file>]
//!                [--foreseen <foreseen_changes.yaml>] [--foreseen-sha256 <hex>]
//!                [--foreseen-pubkey <file>] [--require-approver-keys] [--require-pq] [--json]
//!   graft-verify compliance-pack <dir> [--pubkey <file>] [--approver-pubkey <file|id=file>]
//!                [--foreseen-pubkey <file>] [--require-approver-keys] [--require-pq] [--json]
//!   graft-verify pld-bundle <file-or-dir> [--pubkey <file>] [--witness <heads.jsonl>]
//!                [--require-witness-match] [--require-pq] [--json]
//!   graft-verify memory <pack.graftmem.json> --pubkey <file> [--adapters-dir <dir>]
//!                [--require-adapter-files] [--require-pq] [--json]
//!   graft-verify signer <domain> <rcan-keys.json>
//!   graft-verify canon <file.json>
//!
//! Exit status: 0 every check passed, 1 a check failed, 2 the command or a file could not be read.

use graft_verify as gv;
use serde_json::Value;
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "graft-verify: check Graft Robotics records offline.

  graft-verify passport <passport.json> --key <key file>
               [--signer <domain> --keys <rcan-keys.json>]
               [--log <entries.json>] [--previous <earlier passport.json>] [--require-pq]
      Checks the passport's hash and signature. --key takes a public JWK, a JWK set,
      a key-0.1 file or a robot-gate key file (public halves only are read). --signer/--keys also check that the key was published by
      that website, with a valid domain proof, and was valid when the passport was
      signed (--key can then be left out). --log checks the passport is in a
      downloaded copy of the public log (https://graftrobotics.ai/api/log/entries).
      --previous checks this passport is the next revision of an earlier one.

  graft-verify log <entries.json> [--witness <heads.jsonl>]
      Recomputes every entry hash and the whole chain. --witness also checks the
      log against heads recorded by the public witness repository.

  graft-verify change-chain <dir-or-file> [--pubkey <file>]
               [--approver-pubkey <file|id=file>]
               [--foreseen <foreseen_changes.yaml>] [--foreseen-sha256 <hex>]
               [--foreseen-pubkey <file>] [--require-approver-keys] [--require-pq] [--json]
      Verifies a cell's change-record chain (a directory of <seq>.json files or a
      JSON array/bundle): RFC 8785 digests, signatures (cell key and optional
      per-approver key), unbroken prev_record_sha256 linkage, open reviews, and
      foreseen_changes.yaml hash/signature binding.

  graft-verify compliance-pack <dir> [--pubkey <file>]
               [--approver-pubkey <file|id=file>] [--foreseen-pubkey <file>]
               [--require-approver-keys] [--require-pq] [--json]
      Verifies an extracted compliance-pack directory offline: compliance_manifest.json
      RFC 8785 digest, every file SHA-256, private-key exclusion, cell passport,
      bundled change chain, hardware_safety_boundary.json, and CycloneDX/SPDX SBOM.

  graft-verify pld-bundle <file-or-dir> [--pubkey <file>] [--witness <heads.jsonl>]
               [--require-witness-match] [--require-pq] [--json]
      Verifies a Directive (EU) 2024/2853 redacted evidence bundle: RFC 8785 content
      hashes, unbroken prev_sha256 linkage, structured trade-secret redaction tombstones,
      optional signatures (pqc-hybrid-v1 or Ed25519), and optional witness heads.

  graft-verify memory <pack.graftmem.json> --pubkey <file> [--adapters-dir <dir>]
               [--require-adapter-files] [--require-pq] [--json]
      Verifies a signed graft.cell_memory/0.1 swap pack offline: RFC 8785 pack_sha256,
      pqc-hybrid-v1 (ML-DSA-65 + Ed25519) or legacy Ed25519 signature (no downgrade),
      private-key exclusion, 0 PL/SIL safety notice, and adapter SHA-256 digests.

  graft-verify signer <domain> <rcan-keys.json>
      Checks a website's RCAN key file (RCAN §5.8): each key's domain proof and dates.

  graft-verify canon <file.json>
      Prints the RFC 8785 canonical form, for comparing implementations.

Exit status: 0 all checks passed, 1 a check failed, 2 bad command or unreadable file.
Signatures: pqc-hybrid-v1 records are signed with ML-DSA-65 (FIPS 204) and Ed25519;
both must verify. Ed25519-only records still verify and are reported as \"classical
signature only\"; --require-pq (every record command) rejects them. If the signer's
key has an ML-DSA-65 half, an Ed25519-only signature from it is rejected.

A passing check means the record is intact and was signed by the key. It does not
decide whether a change is a substantial modification or whether a robot cell is safe.";

struct Fail(u8, String);

fn read_json(path: &str) -> Result<Value, Fail> {
    let text = std::fs::read_to_string(path).map_err(|e| Fail(2, format!("cannot read {path}: {e}")))?;
    serde_json::from_str(&text).map_err(|e| Fail(2, format!("{path} is not valid JSON: {e}")))
}

fn log_entries(doc: Value, path: &str) -> Result<Vec<Value>, Fail> {
    match doc {
        Value::Array(a) => Ok(a),
        Value::Object(mut o) => match o.remove("entries") {
            Some(Value::Array(a)) => Ok(a),
            _ => Err(Fail(2, format!("{path} has no \"entries\" list"))),
        },
        _ => Err(Fail(2, format!("{path} is not a log download"))),
    }
}

fn day(t: i64) -> String {
    // Days since 1970 back to a calendar date (inverse of days_from_civil).
    let z = t.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

struct Args {
    pos: Vec<String>,
    opts: Vec<(String, String)>,
    flags: Vec<String>,
}

fn parse_args_with_flags(raw: &[String], allowed: &[&str], flags: &[&str]) -> Result<Args, Fail> {
    let mut a = Args { pos: vec![], opts: vec![], flags: vec![] };
    let mut i = 0;
    while i < raw.len() {
        let s = &raw[i];
        if let Some(name) = s.strip_prefix("--") {
            if flags.contains(&name) {
                a.flags.push(name.to_string());
                i += 1;
                continue;
            }
            if !allowed.contains(&name) {
                return Err(Fail(2, format!("unknown option --{name}\n\n{USAGE}")));
            }
            let v = raw.get(i + 1).ok_or_else(|| Fail(2, format!("--{name} needs a value")))?;
            a.opts.push((name.to_string(), v.clone()));
            i += 2;
        } else {
            a.pos.push(s.clone());
            i += 1;
        }
    }
    Ok(a)
}

fn parse_args(raw: &[String], allowed: &[&str]) -> Result<Args, Fail> {
    parse_args_with_flags(raw, allowed, &[])
}

impl Args {
    fn get(&self, k: &str) -> Option<&str> {
        self.opts.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str())
    }

    fn get_all(&self, k: &str) -> Vec<&str> {
        self.opts.iter().filter(|(n, _)| n == k).map(|(_, v)| v.as_str()).collect()
    }

    fn has_flag(&self, k: &str) -> bool {
        self.flags.iter().any(|f| f == k)
    }
}

fn ok(msg: impl AsRef<str>) {
    println!("PASS  {}", msg.as_ref());
}

/// Plain-language line for a verified signature profile.
fn profile_line(profile: &str) -> String {
    match profile {
        gv::PROFILE_HYBRID => "signature profile pqc-hybrid-v1: signed with ML-DSA-65 (FIPS 204) and Ed25519; both verified".into(),
        gv::PROFILE_ED25519 => "signature profile ed25519: classical signature only (no ML-DSA-65 half)".into(),
        other => format!("signature profile {other}"),
    }
}

fn cmd_passport(raw: &[String]) -> Result<(), Fail> {
    let a = parse_args_with_flags(raw, &["key", "signer", "keys", "log", "previous"], &["require-pq"])?;
    let require_pq = a.has_flag("require-pq");
    let [path] = a.pos.as_slice() else { return Err(Fail(2, USAGE.into())) };
    let passport = read_json(path)?;

    let signer = match (a.get("signer"), a.get("keys")) {
        (Some(d), Some(k)) => Some((d.to_ascii_lowercase(), gv::parse_signer_file(&read_json(k)?, &d.to_ascii_lowercase()).map_err(|e| Fail(1, format!("FAIL  key file for {d}: {e}")))?)),
        (None, None) => None,
        _ => return Err(Fail(2, "--signer and --keys go together".into())),
    };
    let mut candidates: Vec<Value> = match a.get("key") {
        Some(k) => gv::public_jwks(&read_json(k)?).map_err(|e| Fail(2, format!("{k}: {e}")))?,
        None => vec![],
    };
    if let Some((_, keys)) = &signer {
        candidates.extend(keys.iter().map(|k| {
            let mut j = serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": k.x});
            if let Some(ml) = &k.ml_dsa_pub {
                use base64::Engine;
                j["pqc_public_key"] = Value::String(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(ml));
            }
            j
        }));
    }
    if candidates.is_empty() {
        return Err(Fail(2, "give the signer's public key with --key, or its website with --signer and --keys".into()));
    }
    // Use the key that signed it: the first candidate whose thumbprint appears in the signature list.
    let sig_kids: Vec<&str> = passport.get("signature").and_then(Value::as_array).map(|s| s.iter().filter_map(|e| e.get("kid").and_then(Value::as_str)).collect()).unwrap_or_default();
    let jwk = candidates.iter().find(|j| sig_kids.contains(&gv::thumbprint(j["x"].as_str().unwrap_or("")).as_str())).unwrap_or(&candidates[0]);

    let checked = gv::check_passport_opts(&passport, jwk, require_pq).map_err(|errs| Fail(1, errs.iter().map(|e| format!("FAIL  {e}")).collect::<Vec<_>>().join("\n")))?;
    ok(format!("hash matches: {}", checked.passport_sha256));
    ok(format!("signed by key {}", checked.kid));
    println!("      {}", profile_line(&checked.profile));
    println!("      revision {} of this cell's passport", checked.sequence_number);

    if let Some((domain, keys)) = &signer {
        let Some(k) = keys.iter().find(|k| k.thumb == checked.kid) else {
            return Err(Fail(1, format!("FAIL  {domain} does not publish the key that signed this passport")));
        };
        let Some(when) = checked.issued_at else { return Err(Fail(1, "FAIL  the passport has no readable issued_at_utc, so the key's dates cannot be checked".into())) };
        if !k.valid_at(when) {
            let why = match (k.iat, k.exp, k.revoked_at) {
                (_, _, Some(r)) if when >= r => format!("it was revoked on {}", day(r)),
                (Some(i), _, _) if when < i => format!("it was not valid until {}", day(i)),
                (_, Some(e), _) => format!("it expired on {}", day(e)),
                _ => "it was not valid then".into(),
            };
            return Err(Fail(1, format!("FAIL  {domain} publishes this key, but it was not valid when the passport was signed ({}): {why}", day(when))));
        }
        ok(format!("key published by {domain} with a valid domain proof, and valid when signed ({})", day(when)));
        if k.revoked_at.is_some() {
            println!("      note: {domain} has since revoked this key; passports signed before then still count");
        }
    }

    if let Some(prev_path) = a.get("previous") {
        let prev_doc = read_json(prev_path)?;
        let prev = gv::check_passport_opts(&prev_doc, jwk, require_pq)
            .or_else(|_| {
                // The earlier passport may be signed by an older key; try every candidate.
                candidates.iter().find_map(|j| gv::check_passport_opts(&prev_doc, j, require_pq).ok()).ok_or(())
            })
            .map_err(|_| Fail(1, format!("FAIL  the earlier passport ({prev_path}) does not verify with the keys given")))?;
        gv::check_revision(&prev, &checked).map_err(|e| Fail(1, format!("FAIL  {e}")))?;
        ok(format!("revision of {} (revision {})", prev.passport_sha256, prev.sequence_number));
    }

    if let Some(log_path) = a.get("log") {
        let entries = log_entries(read_json(log_path)?, log_path)?;
        let head = gv::verify_chain(&entries).map_err(|e| Fail(1, format!("FAIL  log: {e}")))?;
        ok(format!("log chain intact ({} entr{}, head {})", head.size, if head.size == 1 { "y" } else { "ies" }, head.head_hash));
        let Some(e) = gv::find_entry(&entries, &checked.passport_sha256) else {
            return Err(Fail(1, "FAIL  this passport is not in the log download".into()));
        };
        if e.get("kid").and_then(Value::as_str) != Some(checked.kid.as_str()) {
            return Err(Fail(1, "FAIL  the log records a different signing key for this passport".into()));
        }
        ok(format!("in the public log as entry {}, logged {}", e["log_index"], e.get("logged_at").and_then(Value::as_str).unwrap_or("?")));
    }
    Ok(())
}

fn cmd_log(raw: &[String]) -> Result<(), Fail> {
    let a = parse_args(raw, &["witness"])?;
    let [path] = a.pos.as_slice() else { return Err(Fail(2, USAGE.into())) };
    let entries = log_entries(read_json(path)?, path)?;
    let head = gv::verify_chain(&entries).map_err(|e| Fail(1, format!("FAIL  {e}")))?;
    ok(format!("{} entr{}, every hash and link recomputed", head.size, if head.size == 1 { "y" } else { "ies" }));
    println!("      head {}", head.head_hash);
    if let Some(w) = a.get("witness") {
        let text = std::fs::read_to_string(w).map_err(|e| Fail(2, format!("cannot read {w}: {e}")))?;
        let mut checked = 0;
        for (n, line) in text.lines().enumerate().filter(|(_, l)| !l.trim().is_empty()) {
            let rec: Value = serde_json::from_str(line).map_err(|e| Fail(2, format!("{w} line {}: {e}", n + 1)))?;
            let size = rec.get("size").or_else(|| rec.get("count")).and_then(Value::as_u64);
            let hash = rec.get("head_entry_hash").or_else(|| rec.get("head")).or_else(|| rec.get("entry_hash")).and_then(Value::as_str);
            let (Some(size), Some(hash)) = (size, hash) else { continue };
            if size == 0 {
                continue;
            }
            if size > head.size {
                println!("      witness line {} saw {size} entries; this download has {} (newer witness, skipped)", n + 1, head.size);
                continue;
            }
            let ours = entries[(size - 1) as usize].get("entry_hash").and_then(Value::as_str);
            if ours != Some(hash) {
                return Err(Fail(1, format!("FAIL  witness line {} recorded entry {size} as {hash}, but this log has {}: the log was rewritten", n + 1, ours.unwrap_or("?"))));
            }
            checked += 1;
        }
        ok(format!("matches {checked} witnessed head(s) in {w}"));
    }
    Ok(())
}

fn cmd_signer(raw: &[String]) -> Result<(), Fail> {
    let a = parse_args(raw, &[])?;
    let [domain, path] = a.pos.as_slice() else { return Err(Fail(2, USAGE.into())) };
    let domain = domain.to_ascii_lowercase();
    let keys = gv::parse_signer_file(&read_json(path)?, &domain).map_err(|e| Fail(1, format!("FAIL  {e}")))?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    for k in &keys {
        let state = if k.revoked_at.is_some_and(|r| now >= r) {
            "revoked"
        } else if k.exp.is_some_and(|e| now > e) {
            "expired (still checks older passports)"
        } else {
            "active"
        };
        let span = format!(
            "{} to {}",
            k.iat.map(day).unwrap_or_else(|| "?".into()),
            k.exp.map(day).unwrap_or_else(|| "no end date".into())
        );
        ok(format!("key {} proves {domain}; {state}; valid {span}", k.thumb));
        println!("      {}", profile_line(&k.profile));
    }
    Ok(())
}

fn read_pubkeys_file(path: &str) -> Result<Vec<String>, Fail> {
    let text = std::fs::read_to_string(path).map_err(|e| Fail(2, format!("cannot read {path}: {e}")))?;
    gv::parse_public_keys_text(&text).map_err(|e| Fail(2, format!("{path}: {e}")))
}

fn load_change_chain_input(
    path_str: &str,
) -> Result<(Vec<Value>, Option<std::path::PathBuf>, Option<Value>), Fail> {
    let p = Path::new(path_str);
    if p.is_dir() {
        let mut recs: Vec<(u64, String, Value)> = Vec::new();
        let entries = std::fs::read_dir(p)
            .map_err(|e| Fail(2, format!("cannot read directory {path_str}: {e}")))?;
        for entry in entries {
            let entry = entry.map_err(|e| Fail(2, format!("cannot read directory entry in {path_str}: {e}")))?;
            let ep = entry.path();
            let Some(name) = ep.file_name().and_then(|n| n.to_str()) else { continue };
            if !name.ends_with(".json") || name.ends_with(".state.json") {
                continue;
            }
            let text = std::fs::read_to_string(&ep)
                .map_err(|e| Fail(2, format!("cannot read {}: {e}", ep.display())))?;
            let val: Value = serde_json::from_str(&text)
                .map_err(|e| Fail(2, format!("{} is not valid JSON: {e}", ep.display())))?;
            let seq = val
                .get("seq")
                .and_then(|v| v.as_u64().or_else(|| v.as_f64().map(|f| f as u64)))
                .unwrap_or(u64::MAX);
            recs.push((seq, name.to_string(), val));
        }
        recs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let list = recs.into_iter().map(|(_, _, v)| v).collect();
        return Ok((list, Some(p.to_path_buf()), None));
    }

    let doc = read_json(path_str)?;
    match &doc {
        Value::Array(arr) => Ok((arr.clone(), None, None)),
        Value::Object(obj) => {
            if let Some(Value::Array(arr)) = obj.get("records").or_else(|| obj.get("changes")) {
                Ok((arr.clone(), None, Some(doc)))
            } else if obj.contains_key("seq") && obj.contains_key("prev_record_sha256") {
                Ok((vec![doc], None, None))
            } else {
                Err(Fail(
                    2,
                    format!("{path_str} is not a change record, JSON array, or bundle with \"records\""),
                ))
            }
        }
        _ => Err(Fail(
            2,
            format!("{path_str} must be a directory of change records or a JSON array/bundle"),
        )),
    }
}

fn cmd_change_chain(raw: &[String]) -> Result<(), Fail> {
    let a = parse_args_with_flags(
        raw,
        &[
            "pubkey",
            "key",
            "approver-pubkey",
            "foreseen",
            "foreseen-sha256",
            "foreseen-pubkey",
        ],
        &["require-approver-keys", "require-pq", "json"],
    )?;
    let [path] = a.pos.as_slice() else { return Err(Fail(2, USAGE.into())) };
    let json_out = a.has_flag("json");

    let (records, dir_opt, bundle_opt) = load_change_chain_input(path)?;
    let mut opts = gv::ChangeVerifyOptions { require_pq: a.has_flag("require-pq"), ..Default::default() };

    // Load optional embedded fields from a JSON bundle if present.
    if let Some(bundle) = &bundle_opt {
        if let Some(pk) = bundle.get("pubkey") {
            opts.cell_pubkeys
                .extend(gv::parse_public_keys_value(pk).map_err(|e| Fail(2, format!("{path} pubkey: {e}")))?);
        }
        if let Some(pks) = bundle.get("pubkeys") {
            opts.cell_pubkeys
                .extend(gv::parse_public_keys_value(pks).map_err(|e| Fail(2, format!("{path} pubkeys: {e}")))?);
        }
        if let Some(fy) = bundle.get("foreseen_yaml").and_then(Value::as_str) {
            opts.foreseen_bytes = Some(fy.as_bytes().to_vec());
        }
        if let Some(fsha) = bundle.get("expected_foreseen_sha256").and_then(Value::as_str) {
            if !fsha.trim().is_empty() {
                opts.expected_foreseen_sha256 = Some(fsha.to_string());
            }
        }
        if let Some(ap) = bundle.get("approver_pubkeys") {
            match ap {
                Value::Object(m) if !m.contains_key("kty") && !m.contains_key("keys") => {
                    for (id, kv) in m {
                        for x in gv::parse_public_keys_value(kv)
                            .map_err(|e| Fail(2, format!("{path} approver_pubkeys[{id}]: {e}")))?
                        {
                            opts.approver_pubkeys.push((Some(id.clone()), x));
                        }
                    }
                }
                other => {
                    for x in gv::parse_public_keys_value(other)
                        .map_err(|e| Fail(2, format!("{path} approver_pubkeys: {e}")))?
                    {
                        opts.approver_pubkeys.push((None, x));
                    }
                }
            }
        }
    }

    for kpath in a.get_all("pubkey").into_iter().chain(a.get_all("key")) {
        opts.cell_pubkeys.extend(read_pubkeys_file(kpath)?);
    }
    for fkpath in a.get_all("foreseen-pubkey") {
        opts.foreseen_pubkeys.extend(read_pubkeys_file(fkpath)?);
    }
    for apspec in a.get_all("approver-pubkey") {
        // Accept either `<file>` or `<approver_id>=<file>` (only split on '=' if path doesn't exist directly).
        if !Path::new(apspec).exists() {
            if let Some((id, fpath)) = apspec.split_once('=') {
                for x in read_pubkeys_file(fpath)? {
                    opts.approver_pubkeys.push((Some(id.to_string()), x));
                }
                continue;
            }
        }
        for x in read_pubkeys_file(apspec)? {
            opts.approver_pubkeys.push((None, x));
        }
    }
    if let Some(fpath) = a.get("foreseen") {
        let bytes = std::fs::read(fpath)
            .map_err(|e| Fail(2, format!("cannot read {fpath}: {e}")))?;
        opts.foreseen_bytes = Some(bytes);
    }
    if let Some(fsha) = a.get("foreseen-sha256") {
        opts.expected_foreseen_sha256 = Some(fsha.to_string());
    }
    if a.has_flag("require-approver-keys") {
        opts.require_approver_keys = true;
    }

    let checked = match gv::verify_change_chain(&records, &opts) {
        Ok(c) => c,
        Err(e) => {
            if json_out {
                let first = e.errors.first().cloned().unwrap_or_else(|| "chain verification failed".into());
                let out = serde_json::json!({
                    "ok": false,
                    "chain_valid": false,
                    "error": first,
                    "errors": e.errors,
                    "verified_count": e.verified_count,
                });
                println!("{out}");
                return Err(Fail(1, String::new()));
            }
            let msg = e
                .errors
                .iter()
                .map(|m| format!("FAIL  {m}"))
                .collect::<Vec<_>>()
                .join("\n");
            return Err(Fail(1, msg));
        }
    };

    // If reading from a directory, also verify any companion `<seq>.state.json` files present.
    let mut state_files_checked: u64 = 0;
    if let Some(dir) = dir_opt {
        for (rec_val, rec_checked) in records.iter().zip(checked.records.iter()) {
            let state_path = dir.join(format!("{}.state.json", rec_checked.seq));
            if state_path.exists() {
                let text = std::fs::read_to_string(&state_path)
                    .map_err(|e| Fail(2, format!("cannot read {}: {e}", state_path.display())))?;
                let state_val: Value = serde_json::from_str(&text)
                    .map_err(|e| Fail(2, format!("{} is not valid JSON: {e}", state_path.display())))?;
                let computed = gv::canonicalize(&state_val)
                    .map(|c| gv::sha256_hex(c.as_bytes()))
                    .map_err(|e| Fail(1, format!("FAIL  record {}: state file cannot be canonicalized: {e}", rec_checked.seq)))?;
                let want = rec_val
                    .get("after")
                    .and_then(|af| af.get("state_sha256"))
                    .and_then(Value::as_str);
                if want != Some(computed.as_str()) {
                    let err_msg = format!(
                        "record {}: companion state file {} does not match after.state_sha256",
                        rec_checked.seq,
                        state_path.display()
                    );
                    if json_out {
                        let out = serde_json::json!({
                            "ok": false,
                            "chain_valid": false,
                            "error": err_msg,
                            "errors": [err_msg],
                            "verified_count": checked.record_count,
                        });
                        println!("{out}");
                        return Err(Fail(1, String::new()));
                    }
                    return Err(Fail(1, format!("FAIL  {err_msg}")));
                }
                state_files_checked += 1;
            }
        }
    }

    if json_out {
        let mut out = gv::wasm::checked_change_chain_to_json(&checked);
        if state_files_checked > 0 {
            out["state_files_checked"] = serde_json::json!(state_files_checked);
        }
        println!("{out}");
        return Ok(());
    }

    ok(format!(
        "change chain intact ({} record{}, head #{}, sha256 {})",
        checked.record_count,
        if checked.record_count == 1 { "" } else { "s" },
        checked.head_seq,
        checked.head_sha256
    ));
    if let Some(p) = &checked.signature_profile {
        println!("      {}", profile_line(p));
    }
    let vc = &checked.verdict_counts;
    println!(
        "      verdicts: baseline={} inside={} review={} blocked={} confirmed={} rejected={} (latest: {})",
        vc.baseline, vc.inside, vc.review, vc.blocked, vc.confirmed, vc.rejected, checked.latest_verdict
    );
    println!(
        "      open reviews: {}{}",
        checked.open_reviews_count,
        if checked.open_review_seqs.is_empty() {
            String::new()
        } else {
            let list = checked
                .open_review_seqs
                .iter()
                .map(|s| format!("#{s}"))
                .collect::<Vec<_>>()
                .join(", ");
            format!(" ({list})")
        }
    );
    if let Some(fsha) = &checked.declared_foreseen_sha256 {
        let by = checked.declared_foreseen_by.as_deref().unwrap_or("unspecified");
        let on = checked.declared_foreseen_on.as_deref().unwrap_or("unspecified");
        let ra = checked.declared_risk_assessment_ref.as_deref().unwrap_or("unspecified");
        println!("      declared foreseen hash: {fsha} (declared_on: {on}, declared_by: {by}, ref: {ra})");
    } else {
        println!("      declared foreseen hash: none");
    }
    if checked.foreseen_binding_checked {
        ok(format!(
            "foreseen_changes.yaml hash matches chain{}",
            match checked.foreseen_file_signature_valid {
                Some(true) => " (FORESEEN-SIG verified)",
                Some(false) => " (unsigned)",
                None => "",
            }
        ));
    }
    for dec in &checked.approver_decisions {
        let sig_note = match (dec.approver_signature_present, dec.approver_signature_verified) {
            (true, Some(true)) => "approver signature verified",
            (true, None) => "approver signature present (pass --approver-pubkey to verify)",
            (true, Some(false)) => "approver signature failed",
            (false, _) => "cell key only",
        };
        println!(
            "      decision #{}: {} #{} by {} ({sig_note})",
            dec.seq, dec.verdict, dec.decides_seq, dec.by
        );
    }
    if state_files_checked > 0 {
        ok(format!("verified {state_files_checked} companion state file(s)"));
    }
    Ok(())
}

fn walk_dir_files(
    root: &Path,
    cur: &Path,
    out: &mut std::collections::BTreeMap<String, Vec<u8>>,
) -> Result<(), Fail> {
    let entries = std::fs::read_dir(cur)
        .map_err(|e| Fail(2, format!("cannot read directory {}: {e}", cur.display())))?;
    for entry in entries {
        let entry = entry.map_err(|e| Fail(2, format!("cannot read entry in {}: {e}", cur.display())))?;
        let p = entry.path();
        if p.is_dir() {
            walk_dir_files(root, &p, out)?;
        } else if p.is_file() {
            let rel = p
                .strip_prefix(root)
                .map_err(|e| Fail(2, format!("cannot relativize {}: {e}", p.display())))?;
            let rel_posix = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            let bytes = std::fs::read(&p)
                .map_err(|e| Fail(2, format!("cannot read {}: {e}", p.display())))?;
            out.insert(rel_posix, bytes);
        }
    }
    Ok(())
}

fn is_sbom_json_path(rel: &str) -> bool {
    let low = rel.to_ascii_lowercase();
    if !low.ends_with(".json") {
        return false;
    }
    let name = low.rsplit('/').next().unwrap_or(&low);
    name.contains("sbom")
        || name.contains("cyclonedx")
        || name.contains("spdx")
        || name.ends_with(".cdx.json")
        || name == "bom.json"
}

fn cmd_compliance_pack(raw: &[String]) -> Result<(), Fail> {
    let a = parse_args_with_flags(
        raw,
        &["pubkey", "key", "approver-pubkey", "foreseen-pubkey"],
        &["require-approver-keys", "require-pq", "json"],
    )?;
    let [path_str] = a.pos.as_slice() else { return Err(Fail(2, USAGE.into())) };
    let json_out = a.has_flag("json");
    let root = Path::new(path_str);
    if !root.is_dir() {
        return Err(Fail(
            2,
            format!("{path_str} is not a directory (extract the compliance pack ZIP first)"),
        ));
    }

    let mut raw_files = std::collections::BTreeMap::new();
    walk_dir_files(root, root, &mut raw_files)?;

    let Some(manifest_bytes) = raw_files.get("compliance_manifest.json") else {
        let msg = "compliance_manifest.json missing from compliance pack";
        if json_out {
            println!("{}", serde_json::json!({"ok": false, "pack_valid": false, "error": msg, "errors": [msg]}));
            return Err(Fail(1, String::new()));
        }
        return Err(Fail(1, format!("FAIL  {msg}")));
    };
    let manifest: Value = serde_json::from_slice(manifest_bytes)
        .map_err(|e| Fail(2, format!("compliance_manifest.json is not valid JSON: {e}")))?;

    let mut input = gv::CompliancePackInput {
        manifest,
        check_unexpected_files: true,
        ..Default::default()
    };

    for (rel, bytes) in &raw_files {
        input.files.insert(
            rel.clone(),
            gv::CompliancePackFileInfo {
                sha256: gv::sha256_hex(bytes),
                size_bytes: Some(bytes.len() as u64),
                contains_private_key: gv::compliance_pack::contains_private_key_bytes(bytes),
            },
        );
    }

    if let Some(p_bytes) = raw_files.get("GRAFT_CELL_PASSPORT.json") {
        let p_doc: Value = serde_json::from_slice(p_bytes)
            .map_err(|e| Fail(1, format!("FAIL  GRAFT_CELL_PASSPORT.json is not valid JSON: {e}")))?;
        input.passport = Some(p_doc);
    }

    // Collect bundled Change Check records from either evidence/.robot-gate/changes/ or changes/
    let mut change_recs: Vec<(u64, String, Value)> = Vec::new();
    for (rel, bytes) in &raw_files {
        let is_change_dir =
            rel.starts_with("evidence/.robot-gate/changes/") || rel.starts_with("changes/");
        if !is_change_dir || !rel.ends_with(".json") {
            continue;
        }
        let fname = rel.rsplit('/').next().unwrap_or("");
        if let Some(stem) = fname.strip_suffix(".state.json") {
            if let Ok(seq) = stem.parse::<u64>() {
                let st: Value = serde_json::from_slice(bytes)
                    .map_err(|e| Fail(1, format!("FAIL  {rel} is not valid JSON: {e}")))?;
                input.change_states.insert(seq, st);
            }
            continue;
        }
        let rec: Value = serde_json::from_slice(bytes)
            .map_err(|e| Fail(1, format!("FAIL  {rel} is not valid JSON: {e}")))?;
        let seq = rec
            .get("seq")
            .and_then(|v| v.as_u64().or_else(|| v.as_f64().map(|f| f as u64)))
            .unwrap_or(u64::MAX);
        change_recs.push((seq, rel.clone(), rec));
    }
    change_recs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    input.change_records = change_recs.into_iter().map(|(_, _, v)| v).collect();

    if let Some(fb) = raw_files
        .get("evidence/foreseen_changes.yaml")
        .or_else(|| raw_files.get("foreseen_changes.yaml"))
    {
        input.foreseen_bytes = Some(fb.clone());
    }

    for hsb_rel in [
        "hardware_safety_boundary.json",
        "evidence/hardware_safety_boundary.json",
        "eu/hardware_safety_boundary.json",
    ] {
        if let Some(hb) = raw_files.get(hsb_rel) {
            let hsb: Value = serde_json::from_slice(hb)
                .map_err(|e| Fail(1, format!("FAIL  {hsb_rel} is not valid JSON: {e}")))?;
            input.hardware_safety_boundary = Some(hsb);
            break;
        }
    }

    for (rel, bytes) in &raw_files {
        if is_sbom_json_path(rel) {
            let doc: Value = serde_json::from_slice(bytes)
                .map_err(|e| Fail(1, format!("FAIL  {rel} is not valid JSON: {e}")))?;
            input.sbom = Some((Some(rel.clone()), Some(gv::sha256_hex(bytes)), doc));
            break;
        }
    }

    let mut opts = gv::CompliancePackOptions {
        require_approver_keys: a.has_flag("require-approver-keys"),
        require_pq: a.has_flag("require-pq"),
        ..Default::default()
    };
    for kpath in a.get_all("pubkey").into_iter().chain(a.get_all("key")) {
        opts.cell_pubkeys.extend(read_pubkeys_file(kpath)?);
    }
    for fkpath in a.get_all("foreseen-pubkey") {
        opts.foreseen_pubkeys.extend(read_pubkeys_file(fkpath)?);
    }
    for apspec in a.get_all("approver-pubkey") {
        if !Path::new(apspec).exists() {
            if let Some((id, fpath)) = apspec.split_once('=') {
                for x in read_pubkeys_file(fpath)? {
                    opts.approver_pubkeys.push((Some(id.to_string()), x));
                }
                continue;
            }
        }
        for x in read_pubkeys_file(apspec)? {
            opts.approver_pubkeys.push((None, x));
        }
    }

    let checked = match gv::verify_compliance_pack(&input, &opts) {
        Ok(c) => c,
        Err(errs) => {
            if json_out {
                let first = errs.first().cloned().unwrap_or_else(|| "compliance pack verification failed".into());
                println!("{}", serde_json::json!({"ok": false, "pack_valid": false, "error": first, "errors": errs}));
                return Err(Fail(1, String::new()));
            }
            let msg = errs
                .iter()
                .map(|m| format!("FAIL  {m}"))
                .collect::<Vec<_>>()
                .join("\n");
            return Err(Fail(1, msg));
        }
    };

    if json_out {
        println!("{}", gv::wasm::checked_compliance_pack_to_json(&checked));
        return Ok(());
    }

    ok(format!(
        "compliance pack intact ({} file(s) hashed, manifest {})",
        checked.files_verified, checked.manifest_sha256
    ));
    ok("private-key scan clean");
    if let Some(true) = checked.passport_verified {
        ok(format!(
            "cell passport verified ({}{})",
            checked.passport_sha256.as_deref().unwrap_or("?"),
            match (checked.passport_signed, checked.passport_profile.as_deref()) {
                (Some(true), Some(gv::PROFILE_HYBRID)) => ", signed pqc-hybrid-v1 (ML-DSA-65 + Ed25519)",
                (Some(true), _) => ", Ed25519 signed, classical signature only",
                _ => ", unsigned",
            }
        ));
    }
    if let Some(ch) = &checked.change_chain {
        ok(format!(
            "change chain intact ({} record(s), latest: {}, open reviews: {})",
            ch.record_count, ch.latest_verdict, ch.open_reviews_count
        ));
    }
    if let Some(hsb) = &checked.hardware_safety_boundary {
        if hsb.is_draft_template {
            println!(
                "WARN  hardware safety boundary is an unfilled draft_template (0 PL/SIL credit; replace REPLACE: fields before commissioning, style {})",
                hsb.schema_style
            );
        } else {
            ok(format!(
                "hardware safety boundary valid (0 PL/SIL credit, E-stop {}, style {})",
                hsb.estop_circuit_id.as_deref().unwrap_or("declared"),
                hsb.schema_style
            ));
        }
    }
    if let Some(sbom) = &checked.sbom {
        ok(format!(
            "SBOM valid ({} {}, {} component(s))",
            sbom.format, sbom.spec_version, sbom.component_count
        ));
    }
    for w in &checked.warnings {
        println!("      warning: {w}");
    }
    Ok(())
}

fn load_pld_bundle_input(path_str: &str) -> Result<(Value, Vec<gv::WitnessHead>), Fail> {
    let p = Path::new(path_str);
    if !p.is_dir() {
        return Ok((read_json(path_str)?, Vec::new()));
    }

    let mut auto_witnesses = Vec::new();
    for wf in ["heads.jsonl", "witness.jsonl"] {
        let wp = p.join(wf);
        if wp.is_file() {
            let text = std::fs::read_to_string(&wp)
                .map_err(|e| Fail(2, format!("cannot read {}: {e}", wp.display())))?;
            auto_witnesses.extend(
                gv::pld_bundle::parse_witness_jsonl(&text)
                    .map_err(|e| Fail(2, format!("{}: {e}", wp.display())))?,
            );
        }
    }

    for cand in ["pld_bundle.json", "bundle.json", "evidence_bundle.json"] {
        let cp = p.join(cand);
        if cp.is_file() {
            return Ok((read_json(cp.to_str().unwrap_or(cand))?, auto_witnesses));
        }
    }

    let mut entries: Vec<(u64, String, Value)> = Vec::new();
    let rd = std::fs::read_dir(p)
        .map_err(|e| Fail(2, format!("cannot read directory {path_str}: {e}")))?;
    for entry in rd {
        let entry = entry.map_err(|e| Fail(2, format!("cannot read entry in {path_str}: {e}")))?;
        let ep = entry.path();
        let Some(name) = ep.file_name().and_then(|n| n.to_str()) else { continue };
        if !name.ends_with(".json") || name.starts_with("witness") {
            continue;
        }
        let val = read_json(ep.to_str().unwrap_or(name))?;
        let seq = val
            .get("seq")
            .and_then(|v| v.as_u64().or_else(|| v.as_f64().map(|f| f as u64)))
            .unwrap_or(u64::MAX);
        entries.push((seq, name.to_string(), val));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let arr = Value::Array(entries.into_iter().map(|(_, _, v)| v).collect());
    Ok((arr, auto_witnesses))
}

fn cmd_pld_bundle(raw: &[String]) -> Result<(), Fail> {
    let a = parse_args_with_flags(
        raw,
        &["pubkey", "key", "witness", "disclose"],
        &["require-witness-match", "require-pq", "json"],
    )?;
    let [path_str] = a.pos.as_slice() else { return Err(Fail(2, USAGE.into())) };
    let json_out = a.has_flag("json");

    let (doc, auto_witnesses) = load_pld_bundle_input(path_str)?;
    let mut opts = gv::PldBundleOptions {
        witness_heads: auto_witnesses,
        require_witness_match: a.has_flag("require-witness-match"),
        require_pq: a.has_flag("require-pq"),
        ..Default::default()
    };

    for kpath in a.get_all("pubkey").into_iter().chain(a.get_all("key")) {
        opts.pubkeys.extend(read_pubkeys_file(kpath)?);
    }
    for wpath in a.get_all("witness") {
        let text = std::fs::read_to_string(wpath)
            .map_err(|e| Fail(2, format!("cannot read {wpath}: {e}")))?;
        opts.witness_heads.extend(
            gv::pld_bundle::parse_witness_jsonl(&text)
                .map_err(|e| Fail(2, format!("{wpath}: {e}")))?,
        );
    }
    for spec in a.get_all("disclose") {
        let Some((k, v)) = spec.split_once('=') else {
            return Err(Fail(2, "--disclose expects <pointer>=<value>".into()));
        };
        let parsed = serde_json::from_str::<Value>(v).unwrap_or_else(|_| Value::String(v.to_string()));
        opts.disclosed_values.insert(k.to_string(), parsed);
    }

    let checked = match gv::verify_pld_bundle(&doc, &opts) {
        Ok(c) => c,
        Err(errs) => {
            if json_out {
                let first = errs.first().cloned().unwrap_or_else(|| "PLD bundle verification failed".into());
                println!("{}", serde_json::json!({"ok": false, "bundle_valid": false, "error": first, "errors": errs}));
                return Err(Fail(1, String::new()));
            }
            let msg = errs
                .iter()
                .map(|m| format!("FAIL  {m}"))
                .collect::<Vec<_>>()
                .join("\n");
            return Err(Fail(1, msg));
        }
    };

    if json_out {
        println!("{}", gv::wasm::checked_pld_bundle_to_json(&checked));
        return Ok(());
    }

    ok(format!(
        "PLD evidence bundle intact ({} entr{}, seq {}..{}, head {})",
        checked.entry_count,
        if checked.entry_count == 1 { "y" } else { "ies" },
        checked.start_seq,
        checked.head_seq,
        checked.head_content_sha256
    ));
    println!(
        "      redacted fields: {} (all committed with SHA-256 and Art. 9(4) reason)",
        checked.redacted_field_count
    );
    if checked.entry_signatures_verified > 0 {
        ok(format!(
            "verified {} entry signature(s)",
            checked.entry_signatures_verified
        ));
    }
    if checked.bundle_signature_verified == Some(true) {
        ok("bundle-level signature verified");
    }
    if checked.witness_checked {
        ok(format!(
            "matches {} witnessed head(s)",
            checked.witness_matched_count
        ));
    }
    Ok(())
}

fn cmd_memory(raw: &[String]) -> Result<(), Fail> {
    let a = parse_args_with_flags(
        raw,
        &["pubkey", "key", "adapters-dir"],
        &["require-adapter-files", "require-pq", "json"],
    )?;
    let [path_str] = a.pos.as_slice() else { return Err(Fail(2, USAGE.into())) };
    let json_out = a.has_flag("json");
    let doc = read_json(path_str)?;

    let mut opts = gv::CellMemoryOptions {
        require_adapter_files: a.has_flag("require-adapter-files"),
        require_pq: a.has_flag("require-pq"),
        ..Default::default()
    };

    for kpath in a.get_all("pubkey").into_iter().chain(a.get_all("key")) {
        opts.pubkeys.extend(read_pubkeys_file(kpath)?);
    }

    for adir in a.get_all("adapters-dir") {
        opts.adapters_search_dirs.push(std::path::PathBuf::from(adir));
    }
    // Also search the pack's own directory, its adapters/ sibling, and workspace ancestors.
    let pack_path = Path::new(path_str);
    if let Some(parent) = pack_path.parent() {
        let p_buf = if parent.as_os_str().is_empty() {
            std::path::PathBuf::from(".")
        } else {
            parent.to_path_buf()
        };
        opts.adapters_search_dirs.push(p_buf.join("adapters"));
        opts.adapters_search_dirs.push(p_buf.clone());
        if let Some(gp) = p_buf.parent() {
            opts.adapters_search_dirs.push(gp.join("adapters"));
            opts.adapters_search_dirs.push(gp.to_path_buf());
            if let Some(ggp) = gp.parent() {
                opts.adapters_search_dirs.push(ggp.to_path_buf());
                if let Some(gggp) = ggp.parent() {
                    opts.adapters_search_dirs.push(gggp.to_path_buf());
                }
            }
        }
    }

    let checked = match gv::verify_cell_memory(&doc, &opts) {
        Ok(c) => c,
        Err(errs) => {
            if json_out {
                let first = errs
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "cell memory verification failed".into());
                println!(
                    "{}",
                    serde_json::json!({"ok": false, "pack_valid": false, "error": first, "errors": errs})
                );
                return Err(Fail(1, String::new()));
            }
            let msg = errs
                .iter()
                .map(|m| format!("FAIL  {m}"))
                .collect::<Vec<_>>()
                .join("\n");
            return Err(Fail(1, msg));
        }
    };

    if json_out {
        println!("{}", gv::wasm::checked_cell_memory_to_json(&checked));
        return Ok(());
    }

    ok(format!(
        "cell memory pack {:?} intact (pack_sha256 {}, {} entr{}, {} adapter{})",
        checked.pack_id,
        checked.pack_sha256,
        checked.entry_count,
        if checked.entry_count == 1 { "y" } else { "ies" },
        checked.adapter_count,
        if checked.adapter_count == 1 { "" } else { "s" }
    ));
    ok(format!(
        "signed by key {}",
        checked.kid.as_deref().unwrap_or("verified")
    ));
    println!("      {}", profile_line(&checked.profile));
    if let Some(pqk) = &checked.pq_kid {
        println!("      pq_kid {pqk}");
    }
    let files_checked = checked.adapters.iter().filter(|a| a.file_checked).count();
    if files_checked > 0 {
        ok(format!("verified {files_checked} adapter file SHA-256 digest(s) on disk"));
    }
    for w in &checked.warnings {
        println!("      warning: {w}");
    }
    Ok(())
}

fn cmd_canon(raw: &[String]) -> Result<(), Fail> {
    let [path] = raw else { return Err(Fail(2, USAGE.into())) };
    let c = gv::canonicalize(&read_json(path)?).map_err(|e| Fail(1, e))?;
    println!("{c}");
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.first().map(String::as_str) {
        Some("passport") => cmd_passport(&args[1..]),
        Some("log") => cmd_log(&args[1..]),
        Some("change-chain") => cmd_change_chain(&args[1..]),
        Some("compliance-pack") => cmd_compliance_pack(&args[1..]),
        Some("pld-bundle") => cmd_pld_bundle(&args[1..]),
        Some("memory") => cmd_memory(&args[1..]),
        Some("signer") => cmd_signer(&args[1..]),
        Some("canon") => cmd_canon(&args[1..]),
        Some("--version" | "-V") => {
            println!("graft-verify {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some("--help" | "-h" | "help") => {
            println!("{USAGE}");
            Ok(())
        }
        _ => Err(Fail(2, USAGE.into())),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(Fail(code, msg)) => {
            if !msg.is_empty() {
                eprintln!("{msg}");
            }
            ExitCode::from(code)
        }
    }
}
