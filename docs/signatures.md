# Signatures and key formats

**Status:** implemented (PG-106, PG-109) · **Updated:** 2026-12-16

Signing is optional. A sealed bundle is valid without a signature, but a
`bundle_id` is only a content identifier: anyone can edit an unsigned bundle
and recompute it. Authenticity requires a signature verified with a trusted
public key. This document describes the two supported signature schemes, the
key files produced by `proofgate keygen`, and the limits of the guarantees.

## Supported schemes

| Scheme | Signature bytes (decoded) | Signed message | Verification |
|---|---|---:|---|
| `ed25519` | 64-byte Ed25519 signature | Canonical bundle JSON with only the top-level `signature` member omitted | Ed25519 only |
| `ed25519+ml-dsa-65` (hybrid) | 3373 bytes: 64-byte Ed25519 signature followed by 3309-byte ML-DSA-65 signature | `proofgate:signature:ed25519+ml-dsa-65:v1:` followed by the canonical bundle JSON with only `signature` omitted | **Both** signatures must verify (AND composition) |

Details:

- **Canonical payload.** The payload is the same canonical JSON used by
  `Sign`/`VerifySignature` since PG-106 (sorted keys, no insignificant
  whitespace, integer tokens preserved, HTML escaping disabled). It covers
  `bundle_id`, timestamps, durations, verdict, runs, artifacts and
  limitations. Any change to a covered field invalidates the signature.
- **Hybrid construction.** Both components sign the domain-separated message
  above. The prefix binds the scheme into the signed bytes, so a signature
  produced for one scheme cannot be replayed as another. ML-DSA-65 is FIPS 204
  via `github.com/cloudflare/circl/sign/mldsa/mldsa65` with an empty context
  string and hedged (randomized) signing, so hybrid signatures are not expected
  to be byte-for-byte deterministic. ProofGate does not implement ML-DSA
  itself.
- **No fallback.** Hybrid verification requires the exact 3373-byte decoded
  signature and checks both components. A valid Ed25519 half with an invalid
  ML-DSA-65 half (or vice versa) is rejected. A supplied key whose scheme does
  not match the bundle's signature scheme is rejected; candidate keys are never
  tried speculatively.
- **Reserved values.** The evidence-bundle schema still accepts `cosign` and
  `sigstore-bundle` as scheme names for future backends, but this binary does
  not implement or verify them. They fail closed when a key is supplied.

## Key IDs

`signature.key_id` is optional in the schema but always set by ProofGate's
signing functions, and checked against the supplied verification key whenever
it is present.

- `ed25519`: lowercase hex SHA-256 of the raw 32-byte Ed25519 public key
  (`PublicKeyID`, unchanged from PG-106).
- `ed25519+ml-dsa-65`: lowercase hex SHA-256 of
  `proofgate:key-id:ed25519+ml-dsa-65:v1:` followed by the raw 32-byte Ed25519
  public key and the raw 1952-byte packed ML-DSA-65 public key. The domain
  prefix keeps hybrid key IDs distinct from Ed25519 key IDs.

`key_id` and `signed_at` live inside the `signature` block and are therefore
not covered by the signature itself. `key_id` is verified against the supplied
key and `scheme` is checked against the key's scheme; `signed_at` remains
unauthenticated signer metadata.

## Key generation and file formats

`proofgate keygen` defaults to Ed25519 and keeps the original file names:

```text
proofgate keygen                      # scheme ed25519 (default)
  .proofgate/keys/ed25519-private.pem  PKCS#8 "PRIVATE KEY", mode 0600
  .proofgate/keys/ed25519-public.pem   PKIX "PUBLIC KEY", mode 0644

proofgate keygen --scheme hybrid      # scheme ed25519+ml-dsa-65
  .proofgate/keys/hybrid-private.pem
  .proofgate/keys/hybrid-public.pem
```

`--scheme ed25519+ml-dsa-65` is accepted as an alias for `hybrid`. `keygen`
refuses to overwrite existing key files, creates the directory with mode
`0700`, and removes partial files on write failure.

A hybrid key file contains exactly two PEM blocks in a fixed order:

- **Private:** a PKCS#8 `PRIVATE KEY` block for Ed25519, then an
  `ML-DSA-65 PRIVATE KEY` block holding the raw packed ML-DSA-65 private key
  (4032 bytes).
- **Public:** a PKIX `PUBLIC KEY` block for Ed25519, then an
  `ML-DSA-65 PUBLIC KEY` block holding the raw packed ML-DSA-65 public key
  (1952 bytes).

The ML-DSA-65 blocks are ProofGate-specific raw-key containers, not standard
PKCS#8/PKIX structures. Parsers require the exact block count, types and order;
they reject reordered, duplicated or extra blocks, truncated keys, wrong
directions (public key where a private key is expected) and data before,
between or after blocks. The Ed25519-only parsers reject hybrid files, and the
hybrid parsers reject single-scheme files with an unknown extra block. Treat
the key files as opaque and generate them with `keygen`; never commit private
keys.

## Usage

Sign a verification with either key type:

```sh
proofgate verify --report report.json --repo . \
  --sign-key .proofgate/keys/hybrid-private.pem
```

Verify with the matching public key:

```sh
proofgate bundle verify --bundle out/bundle.json \
  --public-key .proofgate/keys/hybrid-public.pem
# Signature: VERIFIED (hybrid Ed25519 + ML-DSA-65, key id ...)
```

Without `--public-key`, `bundle verify` checks schema and `bundle_id` only and
reports any signature as **NOT verified**. The GitHub Action's `sign-key` input
accepts either private-key file; its built-in consistency step calls
`bundle verify` without a public key, so authenticity still requires running
`bundle verify --public-key` with a trusted key.

## Post-quantum rationale and scope

The hybrid scheme exists so ProofGate bundles can remain verifiable if
Ed25519 is weakened by a future quantum computer or classical
cryptanalysis: the AND composition is secure as long as **either** component
is unbroken, while classical verifiers can still rely on Ed25519. ML-DSA-65
also protects signatures issued today from future forgery ("store now, forge
later"). Evidence bundles contain no secrets that would create a
harvest-now-decrypt-later exposure.

Scope and limits:

- This is algorithm-agile signing, not a "quantum-safe" certification.
  `circl` is a pinned third-party dependency (see `go.mod`/`go.sum`), not a
  FIPS-validated module; review and update it like any other dependency.
- Schemes are not silently interchangeable: an Ed25519 key cannot verify a
  hybrid bundle, and a hybrid key cannot verify an Ed25519 bundle. Existing
  Ed25519 bundles stay valid and verifiable with Ed25519 keys. Re-signing an
  old bundle with a hybrid key requires the original bundle content and a
  hybrid private key.
- Adding `ed25519+ml-dsa-65` to the schema's `scheme` enum is additive within
  schema 0.1.0; no bundle field or bundle-ID projection changed. Older
  ProofGate binaries built before PG-109 reject the new scheme value (fail
  closed). Upgrade verifiers before issuing hybrid-signed bundles.
- The third-party `circl` module is a new dependency for the ML-DSA-65
  primitive. It is pinned in `go.mod`/`go.sum`; review and update it like any
  other dependency. The core verification path still uses no network, no LLM
  and no host execution.
- Out of scope: cosign/Sigstore backends, key rotation/revocation, HSM
  storage, timestamping/transparency logs and automatic re-signing.
- A valid signature proves integrity of the signed bundle content and
  possession of the private key. It does not by itself prove the claim or that
  the signer is trustworthy; see [threat-model.md](threat-model.md).
