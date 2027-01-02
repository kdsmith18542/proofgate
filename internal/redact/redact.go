// Package redact implements ProofGate's best-effort log and error-message
// secret redaction.
//
// The redactor works on raw bytes and is intentionally conservative:
// over-redacting a little diagnostic text is preferable to leaking a
// credential. Recognised forms are replaced with [Placeholder]:
//
//   - Complete PEM private key blocks of any "-----BEGIN ... PRIVATE KEY-----"
//     (or "... PRIVATE KEY BLOCK-----") kind, and, so a truncated log cannot
//     leak a partial key, any unclosed private key block from its BEGIN line
//     to the end of the input.
//   - URL userinfo: "scheme://user:password@host" becomes
//     "scheme://[REDACTED]@host". Userinfo ends at the first '/', '?', '#'
//     or whitespace and cannot contain quotes, commas or semicolons.
//   - Slack and Discord incoming webhook URLs, whose path/query carries the
//     credential.
//   - HTTP Authorization / Proxy-Authorization header values, to end of line.
//   - Bearer tokens anywhere (Bearer followed by whitespace and a non-blank
//     token).
//   - GitHub tokens (ghp_/gho_/ghu_/ghs_/ghr_/github_pat_), GitLab tokens
//     (glpat-/glptt-/glrt-/gldt-/gltr-), Slack API tokens (xox[baprs]-),
//     Stripe secret/restricted keys ((sk|rk)_(live|test)_), Google API keys
//     (AIza), npm tokens (npm_), PyPI tokens (pypi-), SendGrid keys (SG.…),
//     JSON Web Tokens (three base64url segments starting with eyJ) and AWS
//     access key ids (AKIA/ASIA followed by 16 uppercase alphanumerics).
//   - Generic assignments whose key ends in password, passwd, passphrase,
//     secret, token, api_key (or apikey/api-key/api.key), authorization,
//     credential(s), private_key, access_key, secret_key, signing_key,
//     encryption_key, account_key, auth_key, shared_key, master_key,
//     connection_string, dsn, jwt, session_id, cookie or signature. The
//     separator may be ':' or '='. Keys may be prefixed or quoted
//     ("db_password", "X-API-Key", `"client_secret": ...`). A quoted value
//     (single or double quotes) is replaced in full; an unterminated quoted
//     value is redacted to end of line. An unquoted value is redacted up to
//     whitespace or one of , ; & ' ".
//
// The redactor does not catch everything. In particular it does not know
// arbitrary secret formats, secrets split or encoded across fields, secrets
// with spaces in an unquoted assignment (only the first token is replaced),
// userinfo containing an unencoded quote/comma/semicolon, or secrets present
// in fields other than logs/error text. Do not give secrets to untrusted code,
// and do not treat redaction as a guarantee.
//
// Rules are applied in a fixed order and the result is idempotent: running the
// redactor over already-redacted output leaves it byte-for-byte unchanged.
package redact

import (
	"bytes"
	"regexp"
)

// Placeholder replaces recognised secrets in stored logs and sanitized error
// messages.
const Placeholder = "[REDACTED]"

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

	// slackWebhookRE replaces Slack incoming webhook URLs, whose path contains
	// the credential. The anchored lazy prefix keeps the match whole-line-safe
	// for static analysis and preserves surrounding text in group 1.
	slackWebhookRE = regexp.MustCompile(`(?s)(^|.*?)https://hooks\.slack\.com/services/[A-Za-z0-9/_-]+`)

	// discordWebhookRE replaces Discord webhook URLs (numeric id + token path).
	// The preceding text is captured so it is preserved in the replacement.
	discordWebhookRE = regexp.MustCompile(`(?s)(^|.*?)https://(?:discord|discordapp)\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+`)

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

	// gitlabTokenRE covers common GitLab personal/project/runner/deploy/trigger
	// token prefixes.
	gitlabTokenRE = regexp.MustCompile(`\bgl(?:pat|ptt|rt|dt|tr)-[A-Za-z0-9_-]{8,}\b`)

	// slackTokenRE covers Slack API tokens with the common bot/user/app/refresh
	// token prefixes.
	slackTokenRE = regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)

	// stripeKeyRE covers Stripe live/test secret and restricted keys.
	stripeKeyRE = regexp.MustCompile(`\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9_]{8,}\b`)

	// googleAPIKeyRE covers Google API keys.
	googleAPIKeyRE = regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{20,}\b`)

	// npmTokenRE covers npm access tokens.
	npmTokenRE = regexp.MustCompile(`\bnpm_[A-Za-z0-9]{16,}\b`)

	// pypiTokenRE covers PyPI API tokens.
	pypiTokenRE = regexp.MustCompile(`\bpypi-[A-Za-z0-9_-]{16,}\b`)

	// sendgridTokenRE covers SendGrid API keys.
	sendgridTokenRE = regexp.MustCompile(`\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b`)

	// jwtRE covers compact JWTs (header.payload.signature, header starts eyJ).
	jwtRE = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)

	// awsAccessKeyRE covers long-lived and STS AWS access key ids.
	awsAccessKeyRE = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)

	// assignmentRE matches "key = value" / "key: value" for sensitive key
	// names. Group 1 is everything up to and including the separator; the
	// value is replaced so the key name and spacing stay readable in logs.
	assignmentRE = regexp.MustCompile(`(?i)(\b[A-Za-z0-9_.-]*(?:password|passwd|passphrase|secret[_-]?key|secret|token|api[._-]?key|apikey|authorization|credentials?|private[_-]?key|access[_-]?key|signing[_-]?key|encryption[_-]?key|account[_-]?key|auth[_-]?key|shared[_-]?key|master[_-]?key|connection[_-]?string|dsn|jwt|session[_-]?id|cookie|signature)["']?[ \t]*[:=][ \t]*)("(?:[^"\\\r\n]|\\.)*"|'(?:[^'\\\r\n]|\\.)*'|"(?:[^"\\\r\n]|\\.)*|'(?:[^'\\\r\n]|\\.)*|\[REDACTED\]|[^\s,;&'"\[\]{}()]+)`)
)

// redactionRule is one ordered rewrite applied to input bytes.
type redactionRule struct {
	re   *regexp.Regexp
	repl []byte
}

// redactionRules is the complete, ordered redaction pipeline.
var redactionRules = []redactionRule{
	{pemBlockRE, []byte(Placeholder)},
	{pemOpenRE, []byte(Placeholder)},
	{urlUserinfoRE, []byte("${1}" + Placeholder + "@")},
	{slackWebhookRE, []byte("${1}https://hooks.slack.com/services/" + Placeholder)},
	{discordWebhookRE, []byte("${1}https://discord.com/api/webhooks/" + Placeholder)},
	{authHeaderRE, []byte("${1}: " + Placeholder)},
	{bearerRE, []byte("Bearer " + Placeholder)},
	{githubTokenRE, []byte(Placeholder)},
	{gitlabTokenRE, []byte(Placeholder)},
	{slackTokenRE, []byte(Placeholder)},
	{stripeKeyRE, []byte(Placeholder)},
	{googleAPIKeyRE, []byte(Placeholder)},
	{npmTokenRE, []byte(Placeholder)},
	{pypiTokenRE, []byte(Placeholder)},
	{sendgridTokenRE, []byte(Placeholder)},
	{jwtRE, []byte(Placeholder)},
	{awsAccessKeyRE, []byte(Placeholder)},
	{assignmentRE, []byte("${1}" + Placeholder)},
}

// Log returns a copy of in with recognised secrets replaced and reports
// whether any bytes changed. in is never modified or retained.
func Log(in []byte) (out []byte, changed bool) {
	out = append([]byte(nil), in...)
	for _, rule := range redactionRules {
		out = rule.re.ReplaceAll(out, rule.repl)
	}
	if bytes.Equal(out, in) {
		return out, false
	}
	return out, true
}

// String returns a redacted copy of s and reports whether any bytes changed.
func String(s string) (string, bool) {
	out, changed := Log([]byte(s))
	return string(out), changed
}
