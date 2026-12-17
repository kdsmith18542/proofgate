package evidence

import "proofgate/internal/redact"

// redactLog returns a copy of in with recognised secrets replaced and reports
// whether any bytes changed. in is never modified or retained. The rules live
// in internal/redact so the same best-effort redactor is shared by evidence,
// build/pull errors, sandbox errors and the optional assistant path.
func redactLog(in []byte) (out []byte, changed bool) {
	return redact.Log(in)
}

// RedactLog returns a redacted copy of in using the same best-effort rules
// applied to stored logs, and reports whether any bytes changed. It is used
// for standalone logs (such as the optional assistant action log) and for
// text returned to an explicitly enabled model assistant. in is never modified
// or retained. Redaction is best effort, not a guarantee.
func RedactLog(in []byte) (out []byte, changed bool) {
	return redactLog(in)
}
