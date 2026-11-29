//! graft-verify: check Graft Robotics records offline, with no Python and no network.
//!
//!   graft-verify passport <passport.json> --key <key file>
//!                [--signer <domain> --keys <rcan-keys.json>] [--log <entries.json>]
//!                [--previous <earlier passport.json>]
//!   graft-verify log <entries.json> [--witness <heads.jsonl>]
//!   graft-verify signer <domain> <rcan-keys.json>
//!   graft-verify canon <file.json>
//!
//! Exit status: 0 every check passed, 1 a check failed, 2 the command or a file could not be read.

use graft_verify as gv;
use serde_json::Value;
use std::process::ExitCode;

const USAGE: &str = "graft-verify: check Graft Robotics records offline.

  graft-verify passport <passport.json> --key <key file>
               [--signer <domain> --keys <rcan-keys.json>]
               [--log <entries.json>] [--previous <earlier passport.json>]
      Checks the passport's hash and signature. --key takes a public JWK, a JWK set
      or a key-0.1 file. --signer/--keys also check that the key was published by
      that website, with a valid domain proof, and was valid when the passport was
      signed (--key can then be left out). --log checks the passport is in a
      downloaded copy of the public log (https://graftrobotics.ai/api/log/entries).
      --previous checks this passport is the next revision of an earlier one.

  graft-verify log <entries.json> [--witness <heads.jsonl>]
      Recomputes every entry hash and the whole chain. --witness also checks the
      log against heads recorded by the public witness repository.

  graft-verify signer <domain> <rcan-keys.json>
      Checks a website's RCAN key file (RCAN §8.6): each key's domain proof and dates.

  graft-verify canon <file.json>
      Prints the RFC 8785 canonical form, for comparing implementations.

Exit status: 0 all checks passed, 1 a check failed, 2 bad command or unreadable file.
A passing check means the record is intact and was signed by the key. It says
nothing about whether a robot cell is safe.";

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
}

fn parse_args(raw: &[String], allowed: &[&str]) -> Result<Args, Fail> {
    let mut a = Args { pos: vec![], opts: vec![] };
    let mut i = 0;
    while i < raw.len() {
        let s = &raw[i];
        if let Some(name) = s.strip_prefix("--") {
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

impl Args {
    fn get(&self, k: &str) -> Option<&str> {
        self.opts.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str())
    }
}

fn ok(msg: impl AsRef<str>) {
    println!("PASS  {}", msg.as_ref());
}

fn cmd_passport(raw: &[String]) -> Result<(), Fail> {
    let a = parse_args(raw, &["key", "signer", "keys", "log", "previous"])?;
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
        candidates.extend(keys.iter().map(|k| serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": k.x})));
    }
    if candidates.is_empty() {
        return Err(Fail(2, "give the signer's public key with --key, or its website with --signer and --keys".into()));
    }
    // Use the key that signed it: the first candidate whose thumbprint appears in the signature list.
    let sig_kids: Vec<&str> = passport.get("signature").and_then(Value::as_array).map(|s| s.iter().filter_map(|e| e.get("kid").and_then(Value::as_str)).collect()).unwrap_or_default();
    let jwk = candidates.iter().find(|j| sig_kids.contains(&gv::thumbprint(j["x"].as_str().unwrap_or("")).as_str())).unwrap_or(&candidates[0]);

    let checked = gv::check_passport(&passport, jwk).map_err(|errs| Fail(1, errs.iter().map(|e| format!("FAIL  {e}")).collect::<Vec<_>>().join("\n")))?;
    ok(format!("hash matches: {}", checked.passport_sha256));
    ok(format!("signed by key {}", checked.kid));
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
        let prev = gv::check_passport(&prev_doc, jwk)
            .or_else(|_| {
                // The earlier passport may be signed by an older key; try every candidate.
                candidates.iter().find_map(|j| gv::check_passport(&prev_doc, j).ok()).ok_or(())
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
            eprintln!("{msg}");
            ExitCode::from(code)
        }
    }
}
