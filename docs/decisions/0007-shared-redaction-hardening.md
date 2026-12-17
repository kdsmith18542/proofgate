# ADR 0007 — Shared redaction pipeline and expanded secret patterns (FR-08 continuation)

- **Status:** Accepted
- **Date:** 2026-12-16
- **Decision owner:** Project owner (delegated implementation)

## Context

Redaction was implemented inside `internal/evidence` for stored run/build/assist
logs. It covered common token/key/password patterns, but only stored artifacts
were redacted: Docker runner error tails, image build/pull error tails and
assistant HTTP error bodies could still print recognised secrets to stderr or
CI logs. The pattern set also missed several widely used token formats (GitLab,
Slack, Stripe, Google API keys, npm, PyPI, SendGrid, JWT, webhook URLs) and
some sensitive assignment keys (account/auth/shared/master key, connection
string, DSN, signature). The README listed broader redaction hardening as not
yet implemented.

## Decision

1. **Single shared package.** Move the redaction rules to
   `internal/redact` (`Log`, `String`, `Placeholder`). `internal/evidence`
   keeps its public `RedactedPlaceholder`/`RedactLog` surface as thin wrappers
   so existing behavior, artifact markers and tests stay stable.
2. **Expanded patterns.** In addition to the existing PEM, URL userinfo,
   Authorization, Bearer, GitHub, AWS and generic-assignment rules, redact:
   Slack/Discord webhook URLs; GitLab, Slack API, Stripe, Google API, npm,
   PyPI, SendGrid and JWT token formats; and assignments named with
   account/auth/shared/master key, connection string, DSN, jwt or signature.
   Rules remain ordered and idempotent, with unit tests for each format and
   non-secret control text.
3. **Apply to error paths.** Use the shared redactor for Docker sandbox/daemon
   error tails, image build/pull error tails and assistant HTTP error details,
   in addition to evidence/build/assistant log artifacts and standalone action
   logs. Error messages preserve context and key names while replacing
   recognised values with `[REDACTED]`.
4. **Honest limits.** Redaction remains best effort, not a guarantee. Unknown
   formats, encoded/split secrets, mid-pattern truncations and arbitrary
   private source content can still survive; do not place live secrets in
   untrusted repositories/build contexts and treat logs/bundles as sensitive.
   No new dependency is added.

## Consequences

- Recognised secrets no longer silently reach stderr/CI logs through runner,
  build/pull or assistant error messages, nor stored evidence/assistant log
  artifacts.
- Existing evidence/log artifacts remain schema- and marker-compatible; adding
  patterns is additive within bundle schema 0.1.0.
- The redactor is shared rather than duplicated, lowering drift risk; future
  secret formats can be added in one place with tests.
- Validated locally with `go test -race ./...`, `go vet ./...`, `gofmt -l .`
  and CI run `49941137688` (both jobs passed on `main`).
