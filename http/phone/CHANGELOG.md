# Changelog

## Unreleased

- The phone sign-up send guard also hooks `FlushError`, so a flush
  through `http.ResponseController` behind a writer with `FlushError` but
  no `http.Flusher` no longer commits a planted cookie.

- Phone signup verification never claims a session it did not deliver.
  A flush by operation middleware before any status no longer commits a
  200, so the fresh signup is delivered in full. After a real early
  write the status is already sent, so a later verified signup is
  demoted in the body to `unavailable`, with no `verified`, session ID,
  cookie or synchronizer, and `commitOutcome` kept. The owner has no
  revoke hook, so that issued session holds a token nobody received; it
  is unusable and expires on its own.

- **Client-visible contract change:** phone password-reset completion
  answers an outcome that is not known yet with 202 and `commitOutcome`
  and `error` `unknown`, instead of 503, and a command that is still
  running with 202 `in_progress` (with `Retry-After`), instead of 409.
  Both carry the original `commandID`; an unknown or running outcome wins
  over an accompanying outage error. 503 means an outage with no known
  outcome; it promises no recovery, even when its body still carries
  `commitOutcome` `unknown`. Definite refusals keep their typed 4xx.

- Add the optional `KeyedPasswordResetRequestReplayer` probe. When the
  `PasswordResetService` implements it, a phone reset request whose key
  already holds this exact request's committed original skips only the
  destination budget; IP is still charged first. A probe error, a different
  body under the same key or any other state is charged as before.

- Judge database-stamped values on this host's clock across clocks: the
  signup Verify source challenge and issued session, and phone password
  reset risk evidence, may lead the application clock by up to
  `identity.MaximumStampLead`; further ahead is still refused, and their
  expiries are decided no earlier than now. Requires the root module with
  `DeadlineInstant` and the session module with `Session.DeadlineInstant`.

- Add `PasswordResetConfig.ReportSendLimited`. With it, a phone password
  reset request that the number's send family refused answers `429`
  `rate_limited` with `Retry-After` and `commitOutcome` `not_committed`
  instead of the public `202`. Every other native result stays behind the
  `202`. Set it only with a native service that answers numbers with and
  without an eligible account alike, such as password/postgres with
  `Suppression`.

- Answer a phone signup verification send refused by the number's resend
  interval or hourly limit with 429 `rate_limited` and `Retry-After`,
  identically whether or not the number is taken, instead of 503. The
  refusal is final for its `Idempotency-Key`; send again with a new key.

- A keyed phone removal proof denial returns `403 denied` instead of
  `503 unavailable`; outages stay `503` and conflicts `409`.

- A keyed phone enrollment proof denial returns `403 denied` instead of
  `503 unavailable`; outages stay `503` and conflicts `409`.

- A keyed phone change or update proof denial returns `403 denied` instead of
  `503 unavailable`; outages stay `503` and conflicts `409`.

- Return credential-free phone signup history for an exact retained denial
  instead of treating its native forbidden marker as an unknown outcome.

- Let an explicitly selected phone signup client recover the original Verify
  outcome with its flow and device cookies, without submitting a code again
  or receiving session credentials. Keep enrollment recovery unchanged.

- Select public SMS signup on the canonical phone Send and Verify routes.
  Send is neutral and keyed; fresh Verify publishes the native session.
  Optional enrollment retains its stored synchronizer, recovery and no fallback.

- Opt in to phone-reset SMS template selection through `Accept-Language` on
  initiation. Preserve the existing acknowledgment and completion contract.

- Adopt authentication v3 proof and opaque code contracts while retaining v2
  bearer credentials. Selected routes, request/response formats, error mapping,
  original proof age, phone authorization and recovery policy remain unchanged.

- Add explicitly selected phone/password recovery request and completion
  transport with original recovery-browser/device custody, separate owned risk
  evaluation and staged shared rate admission. Request acknowledgments reveal
  neither recipient eligibility nor private commitment; completion delegates
  canonical capability, SMS, independent TOTP, password screening and atomic
  session effects to the native owner. Closed OpenAPI enables no fallback or
  implicit session, and original retry evidence is never renewed.

- Add opt-in cookie-only verified-phone replacement sending, keyed completion
  and code-free original recovery with exact predecessor/proof/CSRF binding,
  shared rate admission and closed JSON/OpenAPI. Historical responses never
  claim a fresh update or issue a session. Select replacement or enrollment
  sending explicitly; neither profile silently falls back to the other.

- Add independently selected cookie-only phone self-removal with a closed,
  versioned request, original signed proof/CSRF custody and shared keyed rate
  admission. Return only original command and pending cascade status; never
  issue credentials or claim that queued notification/cleanup is complete.

- Preserve counted wrong-code denials and original verification/recovery
  responses by explicitly projecting code-free attempt correlation to JSON.

- Add explicit cookie-only existing-account phone enrollment, SMS verification
  and code-free original recovery handlers with closed JSON/OpenAPI, original
  session/CSRF/device/proof custody and canonical shared rate admission. No
  route, session, public signup/signin, replacement or reset is implicit.
