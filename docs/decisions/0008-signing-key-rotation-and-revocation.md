# ADR 0008 — Local signing key rotation and revocation (PG-111)

- **Status:** Accepted
- **Date:** 2026-12-16
- **Decision owner:** Project owner (delegated implementation)

## Context

Bundles are signed with Ed25519 or hybrid Ed25519 + ML-DSA-65 keys and verified
with one supplied public key. Operators need to rotate to a new signing key
without invalidating old bundles, and need a fail-closed way to stop honoring a
compromised key. Key rotation/revocation was listed as not implemented; HSM
storage, timestamping and transparency logs remain separate infrastructure
concerns. The evidence-bundle schema 0.1.0 already records scheme/key_id in
the signature block and must not change for local trust-list management.

## Decision

1. **Multiple trusted public keys for rotation.** `proofgate bundle verify`
   accepts repeatable `--public-key FILE` flags. Every supplied key is parsed
   and validated first, so a malformed key fails closed even when another key
   would verify. The single-key, no-revocation path keeps existing behavior and
   errors. With multiple keys, a signature key_id selects matching supplied
   keys; when key_id is absent, only supplied keys with the same signature
   scheme are tried. Keys are never tried across schemes, and the output
   reports the key ID of the key that actually verified.
2. **Fail-closed revocation list.** Add repeatable `--revoked-key-id HEX` and
   `--revoked-keys-file FILE` (plain text: one 64-lowercase-hex key ID per line,
   blank lines and `#` comments ignored, bounded regular file). Revocation flags
   require at least one `--public-key`; malformed entries fail closed. A bundle
   is rejected if its signature key_id is revoked, or if the supplied key that
   verifies the signature has a computed key ID that is revoked (covering
   key_id-less signatures). A revoked key is never honored or reported as
   verified.
3. **Trust metadata stays operator-supplied.** Revocation lists and trusted
   public keys are inputs to verification, not embedded in bundles or evidence
   schema 0.1.0; operators must distribute updates. Bundles are not modified
   or automatically re-signed. No network, transparency-log or HSM integration
   is added.
4. **Evidence API.** Add `evidence.VerifyBundleJSONWithKeys` returning the
   bundle and the verification key that succeeded (or nil for keyless
   consistency-only checks). Existing `VerifyBundleJSON`/`VerifyBundleJSONWithKey`
   behavior is preserved.

## Consequences

- Rotation workflow: generate a new key in a new directory (`keygen` still
  refuses overwrites), start signing new bundles with it, verify with both old
  and new `--public-key` flags during transition, then drop the old key.
- Revoking a key immediately rejects bundles signed by it when the revocation
  list is supplied; old bundles are not rewritten, and verification without the
  revocation list cannot know a key was revoked. Protect and distribute trust
  lists as carefully as public keys.
- HSM storage, timestamping/transparency logs, automatic re-signing and
  cosign/Sigstore remain out of scope. All new paths are local and tested with
  generated Ed25519/hybrid keys; no schema change occurs. Validated locally
  with `go test -race ./...`, `go vet ./...`, `gofmt -l .` and CI run
  `49941137688` (both jobs passed on `main`).
