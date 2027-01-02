# Changelog

## Unreleased

- The magic link request guard also hooks `FlushError`, so a flush
  through `http.ResponseController` behind a writer with `FlushError` but
  no `http.Flusher` no longer commits planted credential headers.

- Magic-link consumption never claims a sign-in it did not deliver. A
  flush by operation middleware before any status no longer commits a
  200, so the fresh sign-in is delivered in full. After a real early
  write the status is already sent, so a later sign-in or challenge is
  demoted in the body to `unavailable`, with no `signedIn`, session ID,
  cookie, synchronizer or challenge, and `commitOutcome` kept. The
  owner has no revoke hook, so that issued session holds a token nobody
  received; it is unusable and expires on its own.

- **Client-visible contract change:** magic-link request
  (`/v1/magic-link/request`) answers an outcome that is not known yet
  with 202 and `commitOutcome` and `error` `unknown`, instead of 503, and
  a command that is still running with 202 `in_progress` (with
  `Retry-After`), instead of 409, like consume. An unknown or running
  outcome wins over an accompanying outage error; a refused flow stays
  definite. Localized request catalogs must now also hold
  `identity.magic-link.request.unknown`.

- **Client-visible contract change:** magic-link consumption
  (`/v1/magic-link/consume`) answers an outcome that is not known yet with
  202 and `commitOutcome` and `error` `unknown`, instead of 503, and a
  command that is still running with 202 `in_progress` (with
  `Retry-After`), instead of 409. Both carry the original `commandID`; an
  unknown or running outcome wins over an accompanying outage error. 503
  means an outage with no known outcome; it promises no recovery, even
  when its body still carries `commitOutcome` `unknown`. The consume
  wire now also declares the 410 `expired` and 403 `risk_denied` and
  `signup_disabled` answers it already sent. Localized consume
  catalogs must now also hold `identity.magic-link.consume.unknown`.

- A TOTP continuation challenge may expire up to five minutes plus
  `identity.MaximumStampLead` after the host clock, so a database clock
  slightly ahead of the host no longer answers 503 for a five-minute
  challenge. Its deadline is still judged on the host clock.
- A consumed link's fresh session is judged across clocks with
  `identity.DeadlineInstant`, so a database clock up to
  `identity.MaximumStampLead` ahead of the host no longer answers 503
  unavailable instead of signing in.
- A request the native owner refuses with `magiclink.FlowRefusedError`
  (origin, callback or browser flow, before any command exists) answers 403
  `denied` with commitOutcome `none` instead of 503 `unavailable`, because a
  retry can never succeed. A plain `identity.ForbiddenError` still answers
  503 with an unknown outcome, since it may follow a reserved request key.
- Add `RequestRiskRefuser`. When the request Service implements it, a
  journaled risk refusal is 403 `denied` or, for a throttle, 429
  `rate_limited` with `Retry-After`, both `not_committed` and final for the
  Idempotency-Key.

- A localized CAPTCHA request renders `captcha_rejected` with the configured
  `denied` text, so selecting CAPTCHA needs no catalog change.

- `NewFeatureWithRequestCaptcha` requires the owner to implement
  `RequestCaptchaRejecter`, and reports a provider rejection as 403
  `captcha_rejected` with `not_committed`, so clients retry the same key with
  a new token.

- Return credential-free HTTP 403 `signup_disabled` and `risk_denied` for typed
  authenticated native callback refusals. Contradictory committed results stay
  unavailable; existing localized catalogs reuse their generic denial message.

- Classify native deployment-wide signup request refusal as HTTP 403
  `signup_disabled` with `commitOutcome: none`. Existing localized catalogs
  reuse their generic denial message; known commitment and unavailable work
  retain their previous classifications. No account state is disclosed.

- Return credential-free HTTP 410 `expired` for the native authenticated original
  expiry classification. Foreign, invalid and binding/supersession denials stay
  HTTP 403; cancellation and unavailable work stay HTTP 503.

- Return credential-free HTTP 403 `denied` for typed native callback denials
  during original-source admission or consumption. Preserve the original
  commit outcome; unavailable and cancelled work remains unavailable.

- Opt into parameter-free public Request and Consume error messages separately
  through their `Localization` configurations. Supported `Accept-Language`
  selection adds only an optional message and language headers; machine codes,
  statuses, original outcomes, admission and credential custody remain unchanged.
  Defaults and successful responses remain unlocalized. Late consuming-response
  reclassification remains machine-only and does not rerun localization.

- Select CAPTCHA-protected magic-link delivery explicitly. The selected request
  requires a bounded write-only token and preserves the neutral acknowledgement;
  ordinary request and consume behavior are unchanged.

- Add opt-in request-language selection for magic-link email templates, with
  unchanged neutral request acknowledgements and bounded fallback.

- Adopt authentication v3 signin-state values without changing selected routes,
  wire responses, original proof age, one-use policy or credential delivery.

- Compose current session custody backed by supported envelope v2. Existing
  workflow/HTTP contracts and original credential lifetimes are unchanged.

- Bind magic-link transport to public workflow/HTTP/session owners and current
  primitive majors without changing original-link custody or admission.

- Adopt capability v2 public proof/grant types and explicit trusted issuer
  policy. Update capability imports and issuer-owned keys/configuration; token
  framing and native transaction/recovery ownership remain unchanged.

- Preserve explicitly selected native proof-parsing limits for signup links;
  default and narrower profiles still reject oversized caveat sets before
  original-source lookup. Native signature/scope checks remain authoritative.

- Opt into native MFA continuation delivery in `X-MFA-Token` with challenge-only
  metadata. Never accompany it with session cookies or CSRF custody; withhold
  expired, replayed, ambiguous, failed and mixed-session results. Protect the
  original credential header at response commitment and middleware unwind.

- Return HTTP 409 with `superseded` for authenticated obsolete links without
  issuing cookies or synchronizer credentials; document the closed wire result.

- Add opt-in enumeration-safe magic-link request transport with original browser
  custody, exact tenant/origin/callback binding, shared IP/destination admission,
  secret-safe acknowledgements and preserved unknown/committed outcomes.
- Add explicit opt-in consuming transport with original-source challenge admission
  and fresh-commit-only secure cookie/synchronizer delivery. Replay, ambiguity,
  errors and cancellation retain outcome without delivering credentials.
  Recheck original expiry at response commitment and withhold credentials from
  informational responses, including when middleware delays final delivery.
- Require the existing session-owned signed browser-device cookie and preserve
  its authenticated correlation in native request/consuming risk admission.
  Missing, duplicated, malformed, expired or foreign-scope cookies deny; no
  client-claimed device identifier or manufactured fallback is accepted.
- Document exactly the selected request/consume routes through OpenAPI; complete
  native/reference workflow qualification remains in development.
