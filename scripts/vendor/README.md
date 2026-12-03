# Vendored JavaScript

The plugin's scripts run with plain `node` and no `npm install`, so the one
third-party dependency is vendored here as a single pinned file.

| File | Source | Version | sha256 |
|------|--------|---------|--------|
| `noble-ml-dsa65.mjs` | `@noble/post-quantum` `ml_dsa65` (with the parts of `@noble/hashes` and `@noble/curves` it imports) | post-quantum 0.7.1, hashes 2.4.0, curves 2.4.0 | `49b2ad3b55e79d7d07784a608e644ff8f9409d1546bcecf6d69db9cfdad87dea` |

Licenses: MIT, Paul Miller; full text in `LICENSE-noble.txt`.

Rebuild (from an empty scratch directory):

```sh
npm init -y
npm install @noble/post-quantum@0.7.1 esbuild
echo "export { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';" > entry.mjs
npx esbuild entry.mjs --bundle --format=esm --platform=neutral --target=es2022 \
  --legal-comments=inline --outfile=noble-ml-dsa65.mjs
sha256sum noble-ml-dsa65.mjs
```

API used: `ml_dsa65.keygen(seed32)`, `ml_dsa65.sign(msg, secretKey)`,
`ml_dsa65.verify(sig, msg, publicKey)` (pure ML-DSA-65, FIPS 204, empty context).
`scripts/pqsig.mjs` is the only importer.
