# graft-verify

Check Graft Robotics records offline with one small program: no Python, no network, no
account. It is meant for the people who receive a robot cell's records (buyers, insurers,
auditors) and for keeping them checkable for the 10-year EU 2023/1230 technical-file period.

It checks:

- **a cell passport**: its hash, and its signature over RFC 8785 canonical JSON;
- **change-record chains**: every change record's RFC 8785 digest, signatures (cell key and optional per-approver key), unbroken `prev_record_sha256` linkage from genesis, open reviews, and `foreseen_changes.yaml` hash/signature binding;
- **compliance packs**: `compliance_manifest.json` RFC 8785 digest, every bundled file SHA-256, private-key exclusion, cell passport, bundled change chain, `hardware_safety_boundary.json` (0 PL/SIL demarcation), and CycloneDX/SPDX SBOM structure;
- **PLD redacted evidence bundles** (Directive (EU) 2024/2853 Art. 9(4)): RFC 8785 content hashes, unbroken `prev_sha256` chain linkage, structured trade-secret redaction tombstones, optional signatures, and witness head checks;
- **signed cell swap memory packs** (`graft.cell_memory/0.1`): RFC 8785 `pack_sha256`, `pqc-hybrid-v1` (ML-DSA-65 + Ed25519) signature verification (no downgrade), private-key exclusion, `0 PL/SIL` + ISO 13850 boundary notices, and pinned adapter SHA-256 digests;
- **who published the key**: the supplier's RCAN §5.8 `/.well-known/rcan-keys.json`, the
  key's `domain_proof`, and that the key was valid when the passport was signed;
- **revisions**: that a passport is the next revision of an earlier one;
- **the public log**: every entry hash and the whole chain, and that it matches the heads
  recorded by the [witness repository](https://github.com/craigm26/graftrobotics-log-heads).

## Signatures: pqc-hybrid-v1

New records are signed with the RCAN profile `pqc-hybrid-v1`: signed with ML-DSA-65
(FIPS 204) and Ed25519; both must verify. The signature value is
`pqc-hybrid-v1.<Ed25519 base64url>.<ML-DSA-65 base64url>`, in the same slot and over the
same bytes as before; signature entries carry `pq_kid` (first 8 hex characters of SHA-256
over the ML-DSA-65 public key). Public keys add the ML-DSA-65 half: a JWK carries
`pq_kid` and `pqc_public_key` (base64url), a robot-gate key file carries `ml_dsa.pub`.
ML-DSA-65 is checked with the RustCrypto `ml-dsa` crate (pure mode, empty context).

- Hybrid signature: both halves must verify, or the check fails.
- Ed25519-only signature (older records): still verifies, reported as profile `ed25519`,
  "classical signature only".
- `--require-pq` (on `passport`, `change-chain`, `compliance-pack`, `pld-bundle` and `memory`, and
  `require_pq` in the WebAssembly requests) rejects Ed25519-only records.
- If the signer's key has an ML-DSA-65 half, an Ed25519-only signature from that key is
  rejected, so removing the ML-DSA-65 half never turns a hybrid record into a valid older one.

Hashes stay SHA-256. `tests/pq_hybrid.rs` checks vectors signed by robot-gate (Python) and
by the Workbench (JavaScript).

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
graft-verify passport cell_passport.json --key robot_gate.pub.json --require-pq
graft-verify change-chain .robot-gate/changes --pubkey .robot-gate/cell.pub --foreseen foreseen_changes.yaml
graft-verify change-chain change_chain.json --pubkey cell.pub --approver-pubkey role:cell_tech_shift_a=approver.pub --json
graft-verify compliance-pack ./extracted-pack --pubkey cell.pub --approver-pubkey role:cell_tech_shift_a=approver.pub
graft-verify pld-bundle ./pld_bundle.json --pubkey cell.pub --witness heads.jsonl
graft-verify memory .robot-gate/memory/cell_memory.graftmem.json --pubkey .robot-gate/keys/robot_gate.pub.json --require-pq
graft-verify log entries.json --witness heads.jsonl
graft-verify signer example-integrator.com rcan-keys.json
graft-verify canon anything.json           # RFC 8785 form, for comparing implementations
```

Exit status: 0 all checks passed, 1 a check failed, 2 bad command or unreadable file.

## On the website

The same code, compiled to WebAssembly (`make wasm`), runs on graftrobotics.ai:

- **the record checker** at /compliance/ uses it for the passport hash and signature,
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
