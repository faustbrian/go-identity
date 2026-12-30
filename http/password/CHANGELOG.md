# Changelog

## Unreleased

- Trusted-device password signin answers `commitOutcome` `"unknown"` with the
  minted device command once that command is minted, and upgrades only to an
  outcome the owner reports for that command. A cancelled, failed,
  mismatched or zero-outcome completion used to answer `"none"` although the
  owner may have committed.
- Password verify, change, first-password set and admin password set answer
  `commitOutcome` `"unknown"`, without a command or recovery, once the owner
  has run and its result fails projection. `CommitOutcomeInvalid` naming a
  command is now such a failure instead of `"none"` plus that command. Both
  used to answer `"none"` although the owner may have committed. An owner
  denial before journaling (`CommitOutcomeInvalid` without a command) still
  answers `"none"`.
- Username rename answers `commitOutcome` `"unknown"`, without a command or
  recovery, once the rename owner has run and its result fails projection
  (a foreign binding, `CommitOutcomeInvalid` with a command, or an
  out-of-range outcome). It used to answer `"none"` although the rename may
  have committed.
- Add `NewUsernameFeatureWithSigninCSRFCookie` and
  `NewPhoneSigninFeatureWithSigninCSRFCookie`: username and phone password
  signin can deliver the original session synchronizer in a readable cookie
  on a fresh committed signin, as `NewFeatureWithSigninCSRFCookie` does for
  email signin, so those browsers can confirm RP-initiated logout.

- Breaking: a breached password at signup answers 422 with error
  `password_breached` and commit outcome `not_committed`, instead of 503
  `unavailable`. Signup localization catalogs must add a fallback message
  for `identity.password.signup.password_breached`; the OpenAPI document
  lists the 422 response.

- Password sign-in never claims a sign-in, MFA challenge or required
  password change it did not deliver. A flush by operation middleware
  before any status no longer commits a 200, so the fresh result is
  delivered in full. After a real early write the status is already
  sent, so a later result is demoted in the body to `unavailable`, with
  no `signedIn`, session ID, cookies, synchronizer or tokens, and
  `commitOutcome` kept. The owner has no revoke hook, so an issued
  session holds a token nobody received; it is unusable and expires on
  its own. Other password operations deliver no credential and are
  unchanged.

- SigninConfig.LastLoginMethodID names the last-login hint method; the
  username and phone routes carry the hint under an explicit method their
  codec allows.

- The phone/password route accepts a remembered-device owner
  (WithTrustedDeviceSignin) with its MFA continuation, as the email route
  does, with or without CAPTCHA.

- CAPTCHA sign-in accepts SigninConfig.MFAContinuation for the email,
  username and phone profiles: an enrolled account receives the
  challenge-only result with X-MFA-Token.

- Phone/password sign-in accepts SigninConfig.MFAContinuation: an enrolled
  account receives a challenge-only result with X-MFA-Token. It stays
  refused together with CAPTCHA.

- Signup maps an operation hook rejection (`identity.HookRejectedError`)
  to `403 {"error":"rejected"}` with `commit_outcome` `not_committed`; hook
  reasons are never sent to the client. A hook failure stays `503`.
  `rejected` joins the published error codes, so a selected localization
  catalog must now also provide `identity.password.signup.rejected`; one
  without it is refused at construction.

- A session past its absolute or idle lifetime returns `401 denied` instead
  of `503 unavailable` on password change, verification, first-password set
  (OTP and OAuth source) and administrator set, and an owner denial that
  committed nothing for such a session returns `401` instead of `403`. A
  lapsed read window, a clock fault, device expiry and failures after a
  commit keep their previous status.

- A keyed username rename proof denial returns `403 denied` instead of
  `503 unavailable`; outages stay `503`.

- A keyed OAuth-source first-password proof denial returns `403 denied`
  instead of `503 unavailable`; outages stay `503`.

- A keyed first-password proof denial returns `403 denied` instead of
  `503 unavailable`; outages stay `503`.

- Map the native `identity.ProofDeniedError` to `403 denied` on password change.

- A successful change returns `sessionRevocation` with `status`
  (`completed`), `authorityVersion` and the applied `disposition`. A committed
  native result without that exact observation is reported as unavailable.
- A stale or consumed proof on a session that survived an earlier change
  returns `403 denied` instead of `503 unavailable`.

- Breaking: `POST /v1/password/change` requires `sessionDisposition`
  (`preserve`, `revoke-other` or `revoke-all`) and forwards it as the
  request-selected `RevokePolicy`. Missing or non-canonical values return 400
  before any session read, rate charge or native work.

- Add explicitly selected browser-bound required-password-change signin output
  and keyed completion at the existing password.change route. Preserve original
  proof custody, native generation/policy/counters and ordinary/MFA paths; issue
  no session or synchronizer before a later ordinary signin.

- Add opt-in keyed administrative password replacement with genuine native
  password/TOTP/CSRF authority, explicit non-forced revoke-all input and
  metadata-only original receipts. No forced-change support is implied.

- Select `NewFeatureWithSigninCaptchaAndLocalization` for native CAPTCHA-backed
  browser email signin and localized final public errors together. Preserve
  machine codes, status, original credentials and standalone profiles.

- Opt in to localized public password-reset request errors without changing
  status, machine codes, neutral acknowledgements or original command custody.

- Opt in to localized public bearer password-verification errors with frozen
  catalogs and bounded language negotiation. Preserve status, machine codes,
  original command observations, successful proof delivery and cookie profiles.

- Opt in to localized password-change errors without changing machine codes,
  status, command recovery, or session behavior.

- Let the OAuth first-password profile read its original proof through a
  tenant-, user- and session-scoped owner. The existing proof source remains
  separately selectable; the handler never falls back between sources.

- Select the original OAuth-cookie profile for keyed first-password
  creation. Require the exact stored synchronizer and original proof;
  leave the Email OTP bearer profile separately selectable.

- Select `SignupConfig.RequireCaptcha` for bounded write-only CAPTCHA input on
  the existing username signup route through the same native owner. Preserve
  original browser/action/key/rate binding and neutral verification metadata,
  without session issuance or changes to ordinary username and email signup.

- Select `NewUsernameFeatureWithSigninCaptcha` for bounded write-only CAPTCHA
  admission on the existing username signin route through the same native
  owner. Preserve original browser/rate admission and fresh-only cookie
  delivery, without continuation or ordinary signin fallback. Other username
  selections and default email/phone/username signin remain unchanged.

- Select `NewPhoneSigninFeatureWithCaptcha` for bounded write-only CAPTCHA
  admission on the existing phone/password signin route through the same
  native owner. Preserve original browser admission, rate order and fresh-only
  session delivery; ordinary phone signin remains unchanged without fallback.

- Opt in to remembered-device completion through browser password signin.
  Deliver only the original session and any due successor, preserving
  password-only assurance and the original device expiry.

- Opt email/password browser signin into a bounded write-only CAPTCHA input
  using the same configured native signin owner. The default route is unchanged.

- Opt into a separate browser-readable `__Host-` synchronizer cookie through
  `NewFeatureWithSigninCSRFCookie`. Fresh committed email/password signin
  delivers exactly the original `X-CSRF-Token` value with its existing Remember
  lifetime; legacy constructors, session bearers and non-successes are unchanged.

- Select CAPTCHA-protected reset initiation with
  `NewFeatureWithResetRequestCaptcha` and the same configured native reset
  service's typed CAPTCHA port. Require a bounded write-only `captchaToken`,
  preserve its exact bytes during the native call and clear local custody on
  return. Existing browser admission, neutral receipts and ordinary reset wire
  contracts stay unchanged; no provider verification or reset fallback runs in
  transport.

- Opt into localized public password-reset completion errors with frozen
  catalogs and bounded language negotiation. Preserve status, machine code,
  original command/recovery metadata and successful response bytes.

- Opt in to a host-only last-login method cookie on fresh committed direct
  email/password signin. Session and synchronizer delivery are unchanged.

- Adopt authentication v3 proof, verification and signin-state contracts while
  retaining v2 bearer credentials. Routes, opt-in composition, wire responses,
  error mapping, original proof age and policy remain unchanged.

- Opt into bounded `Accept-Language` selection for email password reset.
  This does not change the public enumeration-safe acknowledgement.

- Opt into a required write-only `captchaToken` for email/password signup.
  The handler borrows the exact bounded value for the selected native owner;
  it performs no provider verification. Unselected and username routes stay
  closed to this field.

- Opt into bounded request language selection for password signup email,
  independently of public error localization.

- Opt into localized public email password-signup errors without changing
  status, machine codes, retries, recovery, or neutral acknowledgements.

- Opt into localized public email password-signin errors with explicitly
  supplied catalogs and bounded `Accept-Language` negotiation. Preserve machine
  codes, statuses, retries, recovery and successful credential delivery.

- Explicitly select verified-phone/password signin with closed `phoneNumber`
  input and its original target-bound browser flow. Reuse native verification,
  rate, session and recovery owners; no enrollment, OTP or MFA fallback route is
  enabled. Email and username transport contracts remain unchanged.

- Explicitly select native username/password MFA challenges with
  `SigninConfig.MFAContinuation`. Fresh committed challenges disclose only the
  original proof header and metadata, never session or CSRF credentials; the
  unselected known-empty-factor profile remains unchanged.

- Add explicitly selected username signup, signin, advisory availability and
  protected cookie rename transport through the existing native owners.
  Username routes have distinct actions and wire schemas; email routes remain
  unchanged. Preserve original retry/proof/CSRF custody and disclose no fresh
  credentials on errors, ambiguity or historical replay. Enrolled-MFA username
  signin remains unselected rather than silently downgraded.

- Compose current session custody backed by supported envelope v2. Existing
  workflow/HTTP contracts and original credential lifetimes are unchanged.

- Bind password transport to current public owners and primitive major versions;
  callers must pass matching authentication, proof and password values.

- Adopt identifier v2 input and normalization types through public source
  dependencies. Callers sharing these typed values must use `go-identifier/v2`;
  stored profile/version bindings and selected workflow behavior are unchanged.

- Adopt capability v2 public proof/grant types and explicit trusted issuer
  policy. Update capability imports and issuer-owned keys/configuration; token
  framing and native transaction/recovery ownership remain unchanged.

- Add opt-in POST /v1/password/reset/inspect with bounded body-only proof input,
  exact Origin, no-store advisory state and shared secret quotas on every read.
  No subject, redirect, session, reservation or completion is returned.
  Preserve native reset-completion denials before a receipt exists without
  inventing rollback or erasing original recovery ambiguity.

- Add opt-in password-first MFA challenge responses. Deliver the native proof
  once through `X-MFA-Token`, never JSON or a session cookie; error, ambiguity,
  replay, expiry and failed final response commitment withhold credentials.

- Add separately selected reset-completion transport with original issued-proof
  and shared challenge admission. Preserve password/proof-free recovery metadata
  on ambiguity, destroy local credential custody on every exit, and return
  replacement/session effects only after known error-free commitment.

- Add opt-in enumeration-safe password-reset request transport with exact
  callback/origin policy, signed browser-device correlation and shared delivery
  budgets. Preserve original attempt metadata for native recovery; return no
  address, reset token or session. Completion remains separately selected work.

- Preserve `rate_limiter_unavailable` on shared signin/signup admission outages
  and advertise that stable classification in both selected wire contracts.

- Add opt-in keyed browser signup for the required-email-verification profile.
  Preserve original flow/device, byte-exact header key, schema-owned fields and
  remember choice, split shared IP/identifier admission, neutral acknowledgement
  and original recovery metadata. Never issue a session or disclose account
  identity; ambiguity and replay do not retry passwords or renew custody.
  Select `FeatureConfig.Signup` alongside existing password operations.

- Add opt-in original-flow browser password signin through the native workflow
  and normalization owner. Preserve split IP/identifier rate admission, original
  remember/callback/device custody, non-keyed attempts and safe recovery metadata.
  Deliver the original secure session cookie and synchronizer only on fresh
  error-free commitment; errors, ambiguity and replay never deliver credentials.
  Select `FeatureConfig.Signin` alongside existing password operations.

- Add explicit protected cookie password-verification handlers and opt-in
  features through the distinct native cookie service. Require the original
  secure session cookie, exact trusted Origin, sole synchronizer header and
  original signed browser correlation; no bearer fallback, issuance or renewal.
  Preserve non-keyed atomic admission and original proof/error observations.
  Selected OpenAPI requires all three custody inputs together. Existing bearer
  and change-only APIs remain unchanged.

- Add explicit device-bound bearer verification composition using the existing
  signed browser correlation cookie, scoped to its original tenant/origin and
  expiry. Authorization remains the sole session credential; verification never
  issues or renews device custody. Generic bearer APIs still ignore cookies.
  Selected wire requires both inputs without advertising an authentication
  fallback. The native Authentication risk profile requires this provenance.

- Add opt-in bearer-verification features with actual closed OpenAPI 3.1.1
  requests and success/error projections. Combined password feature selection
  supports verification alongside bearer or cookie change without owner-ID
  collisions or consumer glue. Existing change-only APIs remain change-only;
  invalid selected owners return no partial feature. Cookie verification and
  native verification SQL-over-router qualification remain in development.

- Add strict bearer password-verification handlers with closed non-keyed JSON,
  atomic IP/subject rate admission and one native verification invocation.
  Deliver only the original proof locator and target/timing metadata after
  fresh known commit; retain command observations without proof on failures.
  Ambient cookies cannot substitute for bearer custody. Cookie verification,
  selected verification routing/OpenAPI and native SQL composition remain
  in development. Password-change response protections remain shared.

- Add opt-in password-change Feature contributions and explicit OpenAPI 3.1.1
  request/response contracts for the selected cookie or bearer profile. Omitted
  features expose no route or metadata; missing dependencies fail construction.
  Project recovery metadata with lower-camel-case JSON names without changing
  its Go lookup type or advertising anonymous/account-link fields.

- Add opt-in cookie/bearer keyed password-change HTTP handlers using the
  existing native workflow ports, exact original retry-key bytes and original
  completed proof lookup. Session owner discovery supplies the rate subject;
  atomic shared rate admission and original validity precede mutation. Cookie
  requests retain exact origin and primary transaction-bound CSRF custody.
  Errors retain command observations without credential delivery or retries.
  Complete password feature, OpenAPI, native SQL-over-HTTP and browser/release
  qualification remain in development.
