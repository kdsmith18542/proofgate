# Signatures and keys

Signing is optional. An unsigned bundle is valid, but anyone can edit it and recompute its bundle ID. To establish who produced a bundle, sign it and verify the signature with a public key obtained through a trusted channel.

## Schemes

| Scheme | Signature | Verification |
|---|---|---|
| `ed25519` (default) | 64 bytes | Ed25519 must verify |
| `ed25519+ml-dsa-65` (hybrid) | 3373 bytes: Ed25519 (64), then ML-DSA-65 (3309) | Both signatures must verify |

The hybrid scheme remains secure as long as either algorithm is unbroken. It protects signatures from future forgery, including by a quantum computer.

- The signed content is the canonical bundle JSON without its `signature` field. It covers the bundle ID, timestamps, verdict, runs and artifact hashes.
- Hybrid signatures cover the prefix `proofgate:signature:ed25519+ml-dsa-65:v1:` followed by that content, so they cannot be reused under another scheme.
- ML-DSA-65 (FIPS 204) comes from [`cloudflare/circl`](https://github.com/cloudflare/circl), with an empty context string and randomized signing. ProofGate is not a FIPS-validated module.
- The key's scheme must match the bundle's scheme. An Ed25519 key cannot verify a hybrid bundle, or the reverse.
- The schema reserves `cosign` and `sigstore-bundle`, but they are not implemented and are rejected when a key is supplied.

## Generating keys

```sh
proofgate keygen                   # ed25519-private.pem, ed25519-public.pem
proofgate keygen --scheme hybrid   # hybrid-private.pem, hybrid-public.pem
```

Keys are written to `.proofgate/keys/` unless you pass `--out`. Private keys have mode `0600`, and existing files are never overwritten.

## Signing and verifying

```sh
proofgate verify --report report.json --repo . --image "$IMAGE" --out out \
  --sign-key .proofgate/keys/hybrid-private.pem

proofgate bundle verify --bundle out/bundle.json \
  --public-key .proofgate/keys/hybrid-public.pem
```

`bundle verify` also compares every log file beside `bundle.json` with the SHA-256 and size recorded in the bundle. A changed or missing file fails. Pass `--allow-missing-artifacts` when only `bundle.json` was shared; missing files are then reported as not checked. Paths cannot leave the bundle directory, including through symbolic links.

Without `--public-key`, a signature is reported as not verified. With one, an unsigned bundle is rejected.

## Rotating keys

1. Generate the new key in a new directory.
2. Sign new bundles with it.
3. During the transition, pass both public keys by repeating `--public-key`.
4. Remove the old public key once its bundles no longer need checking.

If any supplied key file is malformed, verification fails. When the signature has a `key_id`, only the key with that ID is tried. Otherwise, only keys with the same scheme are tried.

## Revoking keys

```sh
proofgate bundle verify --bundle out/bundle.json \
  --public-key keys/new/ed25519-public.pem \
  --revoked-keys-file revoked-keys.txt
```

The file lists one key ID per line, as 64 lowercase hex characters. Blank lines and lines starting with `#` are ignored. For a single key, use `--revoked-key-id`, which can be repeated. Both options require `--public-key`.

A bundle is rejected if its `key_id` is revoked or if the key that verifies it is revoked. Revocation lists are not stored in bundles or distributed automatically. A verifier without the current list still accepts signatures from a revoked key.

## Key format

**Key IDs** are lowercase hex SHA-256 values:

- Ed25519: the raw 32-byte public key
- Hybrid: `proofgate:key-id:ed25519+ml-dsa-65:v1:`, then the raw Ed25519 public key, then the 1952-byte ML-DSA-65 public key

**Ed25519 files** are standard PKCS#8 and PKIX PEM.

**Hybrid files** contain exactly two PEM blocks, in this order:

| File | First block | Second block |
|---|---|---|
| Private | PKCS#8 `PRIVATE KEY` (Ed25519) | `ML-DSA-65 PRIVATE KEY`, 4032 raw bytes |
| Public | PKIX `PUBLIC KEY` (Ed25519) | `ML-DSA-65 PUBLIC KEY`, 1952 raw bytes |

The ML-DSA-65 blocks are specific to ProofGate and are not PKCS#8 or PKIX. Reordered, extra or truncated blocks are rejected.

## Limits

- A valid signature shows that the key holder signed this content. It does not prove the claim or that the signer is trustworthy.
- `signed_at` is not covered by the signature.
- Existing bundles are not re-signed when keys change.
- HSM storage, timestamping, transparency logs and Sigstore are not supported.
