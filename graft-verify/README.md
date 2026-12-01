# graft-verify

Check Graft Robotics records offline with one small program: no Python, no network, no
account. It is meant for the people who receive a robot cell's records (buyers, insurers,
auditors) and for keeping them checkable for the 10-year EU 2023/1230 technical-file period.

It checks:

- **a cell passport**: its hash, and its Ed25519 signature over RFC 8785 canonical JSON;
- **change-record chains**: every change record's RFC 8785 digest, Ed25519 signatures (cell key and optional per-approver key), unbroken `prev_record_sha256` linkage from genesis, open reviews, and `foreseen_changes.yaml` hash/signature binding;
- **compliance packs**: `compliance_manifest.json` RFC 8785 digest, every bundled file SHA-256, private-key exclusion, cell passport, bundled change chain, `hardware_safety_boundary.json` (0 PL/SIL demarcation), and CycloneDX/SPDX SBOM structure;
- **PLD redacted evidence bundles** (Directive (EU) 2024/2853 Art. 9(4)): RFC 8785 content hashes, unbroken `prev_sha256` chain linkage, structured trade-secret redaction tombstones, optional Ed25519 signatures, and witness head checks;
- **who published the key**: the supplier's RCAN §5.8 `/.well-known/rcan-keys.json`, the
  key's `domain_proof`, and that the key was valid when the passport was signed;
- **revisions**: that a passport is the next revision of an earlier one;
- **the public log**: every entry hash and the whole chain, and that it matches the heads
  recorded by the [witness repository](https://github.com/craigm26/graftrobotics-log-heads).

A passing check means the record is intact and was signed by that key. It does not decide
whether a change is a substantial modification or whether a robot cell is safe.

## Use

```sh
cargo install --path graft-verify          # or: cargo build --release

# Download what you need once, then everything is offline.
curl -sO https://example-integrator.com/.well-known/rcan-keys.json
curl -s https://graftrobotics.ai/api/log/entries > entries.json

graft-verify passport cell_passport.json --signer example-integrator.com --keys rcan-keys.json --log entries.json
graft-verify passport cell_passport.json --key cell_passport_key.json --previous earlier_passport.json
graft-verify change-chain .robot-gate/changes --pubkey .robot-gate/cell.pub --foreseen foreseen_changes.yaml
graft-verify change-chain change_chain.json --pubkey cell.pub --approver-pubkey role:cell_tech_shift_a=approver.pub --json
graft-verify compliance-pack ./extracted-pack --pubkey cell.pub --approver-pubkey role:cell_tech_shift_a=approver.pub
graft-verify pld-bundle ./pld_bundle.json --pubkey cell.pub --witness heads.jsonl
graft-verify log entries.json --witness heads.jsonl
graft-verify signer example-integrator.com rcan-keys.json
graft-verify canon anything.json           # RFC 8785 form, for comparing implementations
```

Exit status: 0 all checks passed, 1 a check failed, 2 bad command or unreadable file.

## On the website

The same code, compiled to WebAssembly (`make wasm`), runs on graftrobotics.ai:

- **the record checker** at /compliance/ uses it for the passport hash and the Ed25519 signature,
  in the visitor's browser, falling back to the page's JavaScript only if WebAssembly is unavailable;
- **the server** uses it for every passport check (logging, publishing, the /p/ pages) and for
  log-entry hashes.

The interface is JSON text in, JSON out (`src/wasm.rs`), with no JavaScript glue library.
`site/tests/graft-verify.test.mjs` shows it gives the same results and words as the earlier
TypeScript on every fixture and on tampered copies.

## One verifier, three implementations kept in step

The website (TypeScript) and robot-gate (Python) make the same checks. `tests/cross_impl.rs`
runs this crate against the website's own test fixtures (signed by robot-gate), the live
sample passport and log, and RFC 8785 vectors produced by the website's canonicalizer.
Error messages match the website word for word.

One known difference: an integer above 2^53 written without a decimal point. robot-gate
refuses to sign it and graft-verify refuses to read it; a JavaScript reader rounds it.
