# Changelog

## Unreleased

- The OTP check route documents why it keeps 503 `unknown` and 409
  `in_progress` instead of the consuming routes' 202-with-commandID
  contract: a check has no command of its own and no recovery, so the
  client checks again. Behaviour is unchanged.

- Breaking: `CheckResponse` drops `CommandID`, and no OTP check response
  carries `commandID` any more. The check request carries no command of its
  own and the route has no recovery, so the field only echoed an
  owner-reported value the route never validated.
- OTP check answers a possibly committed outcome with `commitOutcome`
  `unknown` instead of `none`: a committed result that came back with an
  error or was not a valid check, and an unknown outcome. A not-committed
  result counts as a definite denial (403) only when the owner reports a
  well-formed command.

- OTP sign-in and its recovery never claim a sign-in they did not
  deliver. A flush by operation middleware before any status no longer
  commits a 200, so the fresh sign-in is delivered in full. After a real
  early write the status is already sent, so a later sign-in or armed
  challenge is demoted in the body to `unavailable`, with no `signedIn`,
  session ID, cookie, synchronizer or challenge, and `commitOutcome`
  kept. The owner has no revoke hook, so that issued session holds a
  token nobody received; it is unusable and expires on its own.

- **Client-visible contract change:** OTP sign-in (`/v1/otp/signin`, email
  and phone) and its recovery (`/v1/otp/signin/recover`) answer an
  outcome that is not known yet, or a command that is still running, with
  202 and `commitOutcome` and `error` `unknown` or `in_progress`, plus the
  `commandID` and recovery, instead of 503. An unknown or running outcome
  wins over an accompanying outage error. 503 means an outage with no
  known outcome; it promises no recovery, even when its body still
  carries `commitOutcome` `unknown`. The charged denial stays 403. Localized sign-in
  catalogs must now also hold `identity.otp.signin.unknown` and
  `identity.otp.signin.in_progress`.

- The email verification and email change OTP handlers answer
  `identity.ProofDeniedError` from a refused session send as `403 denied`.
- **Breaking:** a definite OTP signin denial (charged, not committed) now
  answers `403` with error `denied` instead of `503 unavailable`, and its
  recovery answers the same. Signin localization catalogs must add the
  `identity.otp.signin.denied` message, which phone signin shares.
- Deliver a phone sign-in TOTP challenge whose expiry the database stamped
  at the five-minute maximum while the database leads this host: the
  ceiling admits `identity.MaximumStampLead`, and the expiry is still judged
  on this host.

- Deliver an OTP sign-in session the database stamped ahead of this host:
  the session, its authentication deadline and the cookie's remaining
  lifetime are judged at `Session.DeadlineInstant(now)`, so a stamp up to
  `identity.MaximumStampLead` ahead is delivered and one further ahead is
  withheld.

- `NewPhoneSigninHandler` and the phone signin feature accept
  `SigninConfig.Captcha`, requiring `captchaToken`, when the CAPTCHA owner is
  the same phone owner as `Service`.

- Report a journaled risk denial of a send as 403 `denied` and a risk
  throttle as 429 `rate_limited` with `Retry-After`, both `not_committed` and
  final for their Idempotency-Key. Localized sends require
  `identity.otp.send.denied`.

- Localized email-signin Send requires `identity.otp.send.captcha_rejected` when
  `Captcha` is selected.

- Select token-required email-signin Send with `EmailSigninSendConfig.Captcha`
  (`SendCaptchaService`). The selected wire requires write-only `captchaToken`;
  a provider rejection is 403 `captcha_rejected` with `not_committed`, and no
  failure falls back to ordinary Send. `SendCaptchaService.CaptchaRejected`
  classifies it. The unselected wire is unchanged.

- Answer an OTP send refused by its resend interval or hourly limit with 429
  `rate_limited` and `Retry-After`, instead of 503. The refusal is final for
  its `Idempotency-Key`: a same-key retry returns it again, with
  `Retry-After: 1` once the wait has passed, so send again with a new key.

- OTP send maps an operation hook rejection (`identity.HookRejectedError`)
  to `403 {"error":"rejected"}` with `commit_outcome` `not_committed`; hook
  reasons are never sent to the client. A hook failure stays `503`.
  `rejected` joins the published error codes, so a selected localization
  catalog must now also provide `identity.otp.send.rejected`; one
  without it is refused at construction.

- Add `NewCheckFeature` and `NewCheckHandler` for `GET /v1/otp/check`: a
  non-consuming original-flow code check. The code travels only in the
  `X-Identity-OTP-Code` header; a code in the query is refused before any
  rate debit or native work. Each admitted call charges one counted attempt
  and one check. Responses are no-store and carry no session or recovery.

- Opt in to sessionless email-code password reset Send, completion and original
  code-free recovery through the native joint reset owner, with credential-free
  responses and exact browser, Origin and shared rate custody.

- Require a bounded write-only CAPTCHA token when the native OTP CAPTCHA
  consumer is explicitly selected. Preserve origin, rate and credential guards
  without fallback to ordinary signin, and describe the selected OpenAPI wire.

- Opt in to localized phone OTP sign-in completion errors with matching
  OpenAPI. Preserve machine outcomes, credential delivery, default handlers,
  Send, recovery and SMS delivery.

- Select localized public Send errors through the combined phone sign-in
  feature with matching OpenAPI. Default features, successful acceptance,
  consuming sign-in, recovery and SMS delivery remain unchanged.

- Opt in to localized public error text for phone OTP Send. Keep machine
  outcomes, successful responses, default handlers and SMS delivery unchanged.

- Opt in to selecting the delivery language for email OTP Send from configured
  request languages. Unsupported or absent language hints preserve native
  defaults, and retries keep their original delivery.

- Opt in to localized error display text for email OTP Send. Keep machine
  errors, authoritative outcomes, and default email and phone handlers intact.

- Opt in to localized display text for email OTP sign-in errors without
  changing machine codes, credential custody, Send, recovery or phone sign-in.

- Adopt authentication v3 opaque code values without changing selected routes,
  input/output formats, credential custody, policy or replay behavior.

- Add an explicitly selected phone SMS-code consuming handler over the existing
  guarded OTP pipeline. It uses the phone action and original SMS rate source,
  and rejects email authentication before credential delivery. Generic OTP
  routes and caller contracts are unchanged. Separately select original phone
  recovery with its historical action and no credential delivery; no route is
  enabled automatically.
- Add original target-bound SMS issuance and the combined opt-in phone
  send/signin/recovery feature with concrete OpenAPI contracts. Canonical phone
  policy, original flow/device custody and header-only idempotency remain
  mandatory; accepted issuance reveals neither account existence nor delivery.

- Document first-primary OTP establishment through an explicitly selected native
  profile and original sole-verified change policy. HTTP selection alone still
  grants no such authority and existing routes/responses remain unchanged.

- Add opt-in genuine-primary email-change OTP request, consuming confirmation
  and code-free recovery features/handlers. Require original committed change
  provenance, current cookie/CSRF/rate authority and independent code delivery;
  success returns `changed`, not authentication credentials or renewed authority.

- Add explicit cookie/Origin/synchronizer-protected pending-email OTP Send,
  completion and code-free recovery handlers with concrete OpenAPI schemas and
  original-source rate admission. This verification-only profile returns no
  credentials or replacement session and rejects alternate identity/custody.

- Compose current session custody backed by supported envelope v2. Existing
  workflow/HTTP contracts and original credential lifetimes are unchanged.

- Bind OTP transport to the public OTP/HTTP/session owners and current primitive
  majors; preserve selected admission, attempt and cookie policies.

- Adopt identifier v2 input and normalization types through public source
  dependencies. Callers sharing these typed values must use `go-identifier/v2`;
  stored profile/version bindings and selected workflow behavior are unchanged.

- Add explicitly selected email-signin Send transport and optional combined
  Send/signin/recovery feature. Original flow/device custody and header-only
  idempotency remain mandatory; safe acceptance never reveals recipient or
  delivery state. Other purpose/channel/MFA profiles remain in development.

- Add explicit recovery-only and combined signin/recovery feature selection
  with concrete original-correlation OpenAPI schemas and one shared flow scheme.
  Disabled recovery contributes no route or metadata; historical results never
  advertise live authentication or credential delivery.
- Add explicit original-flow signin recovery HTTP handling and typed middleware.
  Recovery is code-free historical observation, shares strict IP admission, and
  never repeats consumption or delivers session/CSRF credentials.
- Add explicit signin-only feature selection, real router middleware binding
  and concrete OpenAPI 3.1.1 request/result schemas. Disabled selection exposes
  no signin route or metadata; unknown outcomes remain credential-free.
- Add typed signin middleware and router rebinding with opaque request-local
  state, detached outcome observation, and retained session/CSRF response custody.
  Short circuits, cancellation and repeated continuation cannot bypass native
  admission or forge credentials.
- Reject middleware response trailers, including credential fields injected
  during unwind; fresh credentials remain confined to owned response headers.
- Add opt-in original-flow OTP signin HTTP handling with exact-origin/cookie
  possession, closed request grammar, source-bound shared rate admission, and
  reveal-once secure session/CSRF delivery only on fresh native commitment.
- Preserve code-free correlation and original commit outcomes on ambiguous
  results without retrying the consuming workflow. Complete feature/server
  composition and release qualification remain in development.
- Retain prepared recovery before issuance and meter trusted IP before native
  source lookup, then debit only the retained canonical identifier dimension.
