// Package evidence builds, seals, signs, verifies and renders ProofGate
// evidence bundles.
//
// The package is the trust-critical core of ProofGate: it turns observed run
// results into a bundle that conforms to schemas/evidence-bundle.schema.json
// (0.1.0), binds that bundle to a deterministic identifier, optionally signs
// it with Ed25519 or a hybrid Ed25519 + ML-DSA-65 scheme, and verifies bundles
// whose bytes may have been tampered with or produced by another party.
//
// # Lifecycle
//
// A caller normally does:
//
//	built, err := evidence.Build(in)       // bundle + log files, no bundle_id yet
//	err = evidence.Seal(built.Bundle)      // deterministic bundle_id, schema checked
//	err = evidence.Sign(built.Bundle, key)            // optional Ed25519 signature
//	// or err = evidence.SignBundle(built.Bundle, sk) // Ed25519 or hybrid key
//	err = built.Write(dir)                            // logs + bundle.json + bundle.md
//
// Verification of bytes received from elsewhere uses [VerifyBundleJSON] with
// a nil public key for "schema + bundle id" verification, or a non-nil public
// key to additionally require and verify an Ed25519 signature. The
// scheme-generic entry points are [SignBundle], [VerifyBundleSignature] and
// [VerifyBundleJSONWithKey].
//
// # Canonicalization and the bundle id
//
// Canonical JSON here is RFC 8785-style: object keys are sorted
// lexicographically (UTF-8 byte order; every bundle key is ASCII), there is no
// insignificant whitespace, strings are encoded without HTML escaping, and
// numbers are emitted from their original JSON tokens ([json.Number]) with no
// float reformatting. The bundle schema contains only integers, so no
// floating-point canonicalization is attempted. One deliberate difference
// from a strict ES6 JSON.stringify implementation: Go's JSON encoder always
// escapes U+2028 and U+2029 in strings. That is stable across sign/verify and
// does not change the decoded string.
//
// [ComputeBundleID] is the lowercase hex SHA-256 of the canonical identity
// projection of the bundle. The projection is the full bundle JSON with
// exactly these members removed:
//
//   - top-level "bundle_id", "signature" and "created_at";
//   - each run's "duration_ms" and "started_at".
//
// Everything else is covered, including outcomes, exit codes, log SHA-256
// values and excerpts, artifacts (including redaction flags and descriptions),
// limitations, environment, recipe and patch_check. The id is therefore
// stable across reruns that observe the same results at different wall-clock
// times or with different durations, while any change to a recorded
// observation changes it.
//
// [Seal] clears any stale signature, computes the id, sets BundleID and then
// validates the schema. If validation fails the bundle is left unsigned and
// unsealed (BundleID is cleared).
//
// # Signing
//
// Both supported signatures are over the canonical full bundle with only the
// top-level "signature" member omitted. They cover bundle_id, created_at,
// durations, start times and every other bundle field.
//
//   - "ed25519": the signature block records standard base64 of the 64-byte
//     Ed25519 signature, the signer's key id and a UTC RFC 3339 signed_at
//     timestamp.
//   - "ed25519+ml-dsa-65": a hybrid AND composition. Both the Ed25519 key and
//     the ML-DSA-65 key sign the hybridSignatureDomain prefix followed by the
//     canonical payload. signature_b64 decodes to the 64-byte Ed25519
//     signature followed by the 3309-byte ML-DSA-65 signature (3373 bytes
//     total). Verification succeeds only when both signatures verify; there
//     is no fallback to a single component.
//
// [PublicKeyID] is the lowercase hex SHA-256 digest of the raw 32-byte Ed25519
// public key. [VerificationKey.KeyID] additionally defines the hybrid key id as
// SHA-256 of a domain prefix concatenated with the raw Ed25519 public key and
// the raw packed ML-DSA-65 public key. Verification requires bundle_id to
// match [ComputeBundleID], requires key_id to equal the supplied key's key id
// when key_id is present, requires the signature scheme to equal the key
// scheme, and requires canonical standard base64 holding exactly the scheme's
// signature length that verifies over the current bundle.
//
// The signature block's key_id and signed_at are metadata: they are not
// themselves covered by the signature (key_id is checked against the supplied
// key, and scheme must match the key's scheme). A valid signature proves
// integrity of the signed bundle content and possession of the private key;
// it does not by itself prove the claim or that the signer is trustworthy.
//
// [VerifyBundleJSON] is deliberately strict. It rejects malformed JSON,
// duplicate object keys, trailing data and excessive nesting, decodes with
// unknown fields disallowed, validates the raw bytes against the embedded
// schemas.EvidenceBundleV010 schema with format assertions enabled
// (date-time and uri checks, additionalProperties=false), requires
// bundle_id to equal the recomputed value, and, when a public key is
// supplied, requires and verifies the signature. [VerifyBundleJSONWithKey]
// accepts a scheme-tagged [VerificationKey] for Ed25519 or hybrid keys.
// Validating the raw bytes
// (rather than a re-encoding of the decoded struct) means non-schema spellings
// such as "Verdict" are rejected instead of being silently accepted by Go's
// case-insensitive field matching. [Validate] is schema validation only: it
// does not check bundle_id against the content.
//
// # Secret redaction is best-effort
//
// [Build] applies a best-effort redactor to log bytes before storing,
// hashing and excerpting them. It replaces recognised GitHub tokens, AWS
// access key ids, Authorization/Bearer credentials, generic
// password/passwd/secret/token/api_key/authorization assignments, PEM private
// key blocks and URL userinfo with [RedactedPlaceholder], and marks the
// corresponding artifact Redacted. Logs are hostile data: the redactor cannot
// recognise every secret format, obfuscated or split values, multi-word
// unquoted assignments, or secrets outside logs. It is not a substitute for
// not giving secrets to untrusted code in the first place. See redact.go for
// the exact patterns and their limits.
//
// # Files
//
// [Built.Write] validates the schema and bundle id, validates every relative
// path (no absolute paths, traversal, backslashes, Windows-reserved names or
// collisions), and writes log files atomically with mode 0644, then bundle.md
// and bundle.json (2-space indented JSON with a trailing newline). bundle.json
// is written last and acts as the commit point. Validation happens before any
// filesystem change; if an I/O error interrupts the write, the returned error
// says how many files were written and that the output directory may be
// partial. Pre-existing unrelated files are never deleted, and a symlinked
// directory below the output directory is refused so writes cannot escape it
// through a planted link.
//
// The package performs no network access and makes no external calls.
package evidence
