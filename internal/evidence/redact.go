package evidence

import (
	"bytes"
	"regexp"
)

// Secret redaction is best-effort.
//
// The redactor works on raw log bytes and is intentionally conservative:
// over-redacting a little diagnostic text is preferable to leaking a
// credential. Recognised forms are replaced with [RedactedPlaceholder]:
//
//   - Complete PEM private key blocks of any "-----BEGIN ... PRIVATE KEY-----"
//     (or "... PRIVATE KEY BLOCK-----") kind, and, so a truncated log cannot
//     leak a partial key, any unclosed private key block from its BEGIN line
//     to the end of the log.
//   - URL userinfo: "scheme://user:password@host" becomes
//     "scheme://[REDACTED]@host". Userinfo ends at the first '/', '?', '#'
//     or whitespace and cannot contain quotes, commas or semicolons.
//   - HTTP Authorization / Proxy-Authorization header values, to end of line.
//   - Bearer tokens anywhere (Bearer followed by whitespace and a non-blank
//     token).
//   - GitHub tokens with the ghp_/gho_/ghu_/ghs_/ghr_ or github_pat_ prefix
//     (at least eight following token characters).
//   - AWS access key ids: AKIA or ASIA followed by 16 uppercase alphanumerics.
//   - Generic assignments whose key ends in password, passwd, passphrase,
//     secret, token, api_key (or apikey/api-key/api.key), authorization,
//     credential(s), private_key, access_key, secret_key, signing_key,
//     encryption_key, session_id or cookie. The separator may be ':' or '='.
//     Keys may be prefixed or quoted ("db_password", "X-API-Key",
//     `"client_secret": ...`). A quoted value (single or double quotes) is
//     replaced in full; an unterminated quoted value is redacted to end of
//     line. An unquoted value is redacted up to whitespace or one of
//     , ; & ' ".
//
// The redactor does not catch everything. In particular it does not know
// arbitrary secret formats, secrets split or encoded across fields, secrets
// with spaces in an unquoted assignment (only the first token is replaced),
// userinfo containing an unencoded quote/comma/semicolon, or secrets present
// in fields other than RunInput.Log. Do not give secrets to untrusted code,
// and do not treat redaction as a guarantee. This is documented in the package
// documentation and in the bundle limitation text where relevant.
//
// Rules are applied in a fixed order and the result is idempotent: running the
// redactor over already-redacted output leaves it byte-for-byte unchanged.

var (
	// pemBlockRE matches a complete private key block, including PGP-style
	// "PRIVATE KEY BLOCK" armour. (?s) lets . span newlines; .*? is non-greedy.
	pemBlockRE = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`)
	// pemOpenRE matches an unterminated private key block (for example a log
	// cut off mid-key) and removes everything from BEGIN to the end of input.
	pemOpenRE = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*`)

	// urlUserinfoRE keeps the scheme and replaces the userinfo before '@'.
	// The userinfo cannot contain '/', '?', '#', '@', whitespace, quotes,
	// angle brackets, backticks, commas or semicolons, which keeps the match
	// from swallowing surrounding JSON or prose.
	urlUserinfoRE = regexp.MustCompile("([A-Za-z][A-Za-z0-9+.-]*://)([^\\s/?#@\"'<>`,;]+)@")

	// authHeaderRE replaces the value of an Authorization or
	// Proxy-Authorization header (or "authorization=...") to end of line.
	authHeaderRE = regexp.MustCompile(`(?i)\b((?:proxy-)?authorization)[ \t]*[:=][ \t]*[^\r\n]*`)

	// bearerRE replaces a bearer credential anywhere. It cannot re-match its
	// own output because "[REDACTED]" is left intact only when it follows
	// "Bearer ".
	bearerRE = regexp.MustCompile(`(?i)\bBearer[ \t]+[^\s,;]+`)

	// githubTokenRE covers classic and fine-grained GitHub tokens. The
	// minimum length is lower than real tokens so fictional canaries and
	// shortened tokens are still caught.
	githubTokenRE = regexp.MustCompile(`\b(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{8,}\b`)

	// awsAccessKeyRE covers long-lived and STS AWS access key ids.
	awsAccessKeyRE = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)

	// assignmentRE matches "key = value" / "key: value" for sensitive key
	// names. Group 1 is everything up to and including the separator; the
	// value is replaced so the key name and spacing stay readable in logs.
	assignmentRE = regexp.MustCompile(`(?i)(\b[A-Za-z0-9_.-]*(?:password|passwd|passphrase|secret[_-]?key|secret|token|api[._-]?key|apikey|authorization|credentials?|private[_-]?key|access[_-]?key|signing[_-]?key|encryption[_-]?key|session[_-]?id|cookie)["']?[ \t]*[:=][ \t]*)("(?:[^"\\\r\n]|\\.)*"|'(?:[^'\\\r\n]|\\.)*'|"(?:[^"\\\r\n]|\\.)*|'(?:[^'\\\r\n]|\\.)*|[^\s,;&'"]+)`)
)

// redactionRule is one ordered rewrite applied to log bytes.
type redactionRule struct {
	re   *regexp.Regexp
	repl []byte
}

// redactionRules is the complete, ordered redaction pipeline.
var redactionRules = []redactionRule{
	{pemBlockRE, []byte(RedactedPlaceholder)},
	{pemOpenRE, []byte(RedactedPlaceholder)},
	{urlUserinfoRE, []byte("${1}" + RedactedPlaceholder + "@")},
	{authHeaderRE, []byte("${1}: " + RedactedPlaceholder)},
	{bearerRE, []byte("Bearer " + RedactedPlaceholder)},
	{githubTokenRE, []byte(RedactedPlaceholder)},
	{awsAccessKeyRE, []byte(RedactedPlaceholder)},
	{assignmentRE, []byte("${1}" + RedactedPlaceholder)},
}

// redactLog returns a copy of in with recognised secrets replaced and reports
// whether any bytes changed. in is never modified or retained.
func redactLog(in []byte) (out []byte, changed bool) {
	out = append([]byte(nil), in...)
	for _, rule := range redactionRules {
		out = rule.re.ReplaceAll(out, rule.repl)
	}
	if bytes.Equal(out, in) {
		return out, false
	}
	return out, true
}

// RedactLog returns a redacted copy of in using the same best-effort rules
// applied to stored logs, and reports whether any bytes changed. It is used
// for standalone logs (such as the optional assistant action log) and for
// text returned to an explicitly enabled model assistant. in is never modified
// or retained. Redaction is best effort, not a guarantee.
func RedactLog(in []byte) (out []byte, changed bool) {
	return redactLog(in)
}
