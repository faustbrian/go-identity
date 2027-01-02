# Changelog

## Unreleased

- The MFA enable guard also hooks `FlushError`, so a flush through
  `http.ResponseController` behind a writer with `FlushError` but no
  `http.Flusher` no longer commits planted credential headers.

- The oauth completion arms (`X-MFA-Variant: oauth` on totp-verify,
  otp-verify and recovery-use) take the continuation bearer from the
  `__Secure-identity_mfa_handoff` cookie when the body omits `token`, as a
  redirect or form-post OAuth signin hands it over, and clear that cookie
  on every answer, refusals included. Such a request passes every check
  the body path does. A body token beside the cookie is refused, and other
  arms neither read nor clear it.

- The security-key step-up arms accept `identity.mfa.disable`, which names
  in `factorID`, like `identity.mfa.factor-update`, the one confirmed key
  the proof may disable. `Purposes` may now select up to six purposes, and
  the schema lists the selected factor purposes in one factor object.

- The disable route can disable MFA over a security key:
  `DisableConfig.SecurityKeys` and `SecurityKeyProofs` select the key
  owner as a pair. A proof unknown to the TOTP source but found in the
  security-key source reaches only that owner, a TOTP proof only the TOTP
  owner, and each response may name only pending factors of its own
  proof's method. Without `Service` and `Proofs` the route serves security
  keys alone, and the published schema names the selected methods.

- The OTP send and verify routes and the recovery-use route with
  `OAuthRecoveryUse` accept router-level `identity/mfa` operation
  middleware again: the variant dispatch binds it to every selected arm,
  as a single completion handler does, where `NewRouter` refused it.

- The factor-update route can be security-key only: with
  `FactorUpdateConfig.SecurityKeys` selected, `Service` and `Proofs` may
  both be nil, and `Actions` must then be empty. Every proof is read from
  the security-key source, and the published schema names only the
  security-key method.
- `Actions` are now the TOTP owner's alone. Security-key removal is
  advertised by `SecurityKeys` itself, so the route accepts remove for a
  security-key proof without listing TOTP Remove, and refuses remove for a
  TOTP proof unless `Actions` has it. The godoc states that `MaximumAge`
  bounds both kinds of proof.

- `FeatureConfig.OAuthRecoveryUse` selects the recovery-code completion of
  an OAuth signin that required MFA on POST /v1/mfa/recovery-use, under
  singleton `X-MFA-Variant: oauth` beside any `RecoveryUse` arm, which
  keeps the absent header. The arm delivers only an OAuth-primary
  recovery-code session, and the route documents the variant.

- `FeatureConfig.OAuthOTPSend` and `OAuthOTPVerify` select the
  secondary-OTP completion of an OAuth signin that required MFA on
  POST /v1/mfa/otp-send and /v1/mfa/otp-verify, under singleton
  `X-MFA-Variant: oauth` beside any password-origin login or step-up arm.
  The variant never falls back to another arm, and the routes document
  it, required when no login arm answers an absent header.

- The security-key step-up arms accept purpose identity.mfa.factor-update
  when `SecurityKeyStepUpConfig.Purposes` selects it. Its body names the
  one factor its proof may change in `factorID` instead of
  `organizationID`; each body carries exactly its own record field, and
  the documented request schema is a oneOf when both kinds are selected.

- `FactorUpdateConfig.SecurityKeys` with `SecurityKeyProofs` selects the
  account holder's own security-key removal on the factor-update route.
  A proof found only in the security-key source dispatches to that owner
  and supports Remove alone; any other action with it is denied, and an
  unknown proof reaches no owner. Both fields and the Remove action are
  required together.

- The OTP and security-key routes that carry a step-up arm now dispatch
  by the `X-MFA-Variant` value: no header reaches the login arm, a
  singleton `step-up` reaches the step-up arm, and any other value, a
  repeated header or a variant whose arm is not configured is refused
  `400 invalid_request` before either arm runs. Each such route's
  published 400 schema admits that bare refusal beside its own failure.

- Add the security-key step-up arms (`FeatureConfig.SecurityKeyStepUp`,
  `NewSecurityKeyStepUpOptionsHandler`, `NewSecurityKeyStepUpVerifyHandler`):
  the singleton `X-MFA-Variant: step-up` arms of
  `POST /v1/mfa/security-key-assert-options` and `-assert-verify`, alone or
  beside the login arms. They take the original cookie, exact Origin and
  X-CSRF-Token, a selected organization owner action and the organization.
  Options are delivered only to the invocation that committed them; verify
  reveals the action- and organization-bound proofID only on a fresh known
  commit, and a replay never redelivers it.

- Add FeatureConfig.OAuthTOTPVerify and TOTPVerifyConfig.OAuthPrimary: TOTP
  completion of an OAuth signin that required MFA, selected only by
  singleton X-MFA-Variant: oauth. The delivered session must carry the
  OAuth MFA primary provenance. It is never a default or a fallback, and
  it refuses trusted devices, recovery codes, OTP and security keys.

- MFA sign-in completion (TOTP, OTP, recovery code and security key)
  never claims a sign-in it did not deliver. A flush by operation
  middleware before any status no longer commits a 200, so the fresh
  sign-in is delivered in full. After a real early write the status is
  already sent, so a later sign-in is demoted in the body to
  `unavailable`, with no `signedIn`, session ID, cookies or
  synchronizer, and `commitOutcome` kept. The owner has no revoke hook,
  so that issued session holds a token nobody received; it is unusable
  and expires on its own.

- The OTP step-up arms accept `identity.organization.delete` where it is
  selected, so an OTP-enrolled owner can step up for organization deletion
  over HTTP.

- `FeatureConfig.OTPActiveStepUp` selects the authenticated
  `X-MFA-Variant: step-up` arms of `POST /v1/mfa/otp-send` and
  `POST /v1/mfa/otp-verify` (`NewOTPActiveStepUpSendHandler`,
  `NewOTPActiveStepUpVerifyHandler`), alone or beside the login arms. Send
  queues one purpose-bound challenge per Idempotency-Key; verify returns
  the action proof only on a fresh known commit. Unknown and running
  outcomes answer 202 with the command, definite refusals 403 and send
  limits 429 with Retry-After.

- Add `LogoutCSRFCookie` to `TOTPVerifyConfig`, `OTPVerifyConfig` and
  `SecurityKeyAssertVerifyConfig`. When set, a fresh committed completion also
  delivers the new session's CSRF synchronizer in that readable cookie, as
  password sign-in does when the OIDC issuer's RP-initiated logout is selected,
  so an MFA-signed-in browser can confirm logout. Retries, ambiguity, failures
  and cancellation deliver neither cookie, and a name shared with another
  completion cookie is refused. The username/password and phone/password TOTP
  routes take it through their `TOTPVerifyConfig` too.

- **Client-visible contract change:** the password-MFA login completions
  (`/v1/mfa/totp-verify` login variant, `/v1/mfa/otp-verify`,
  `/v1/mfa/recovery-use`, `/v1/mfa/security-key-assert-verify`) answer an
  unknown or still-running completion with 202 and `commitOutcome`
  `unknown` or `in_progress` plus the `commandID`, instead of 503 (unknown)
  or 409 (in progress), including when the owner reports that outcome
  beside a non-definite error. Repeat the same command; for these routes
  503 now means only an outage before an outcome. No credential is
  delivered on 202. The enrollment-confirmation variant of
  `/v1/mfa/totp-verify` (`X-MFA-Variant: enrollment`) is unchanged and
  still answers unknown with 503 and in-progress with 409.

- **Client-visible contract change:** the password-MFA completions
  (`/v1/mfa/totp-verify`, both its login and its enrollment-confirmation
  variant, `/v1/mfa/otp-verify`, `/v1/mfa/recovery-use` and
  `/v1/mfa/security-key-assert-verify`) answer an unknown or still-running
  completion with 202 and `commitOutcome` `unknown` or `in_progress` plus
  the `commandID`, instead of 503 (unknown) or 409 (in progress). An
  unknown or running outcome wins over an accompanying outage error.
  Repeat the same command; on these routes 503 now means only an outage
  with no known outcome. No credential is delivered on 202.

- Add FeatureConfig.PhonePasswordTOTPVerify: verified-phone/password plus
  TOTP completion on POST /v1/mfa/totp-verify, selected only by singleton
  X-MFA-Variant: phone-password. It is never a default or a fallback.

- Add NewSecurityKeyAssertVerifyHandler and
  FeatureConfig.SecurityKeyAssertVerify: POST
  /v1/mfa/security-key-assert-verify completes a password-origin MFA
  continuation with a WebAuthn assertion under rate.verify and delivers the
  session cookie and CSRF token only for a fresh commit.

- Judge MFA delivery checks across clocks with identity.DeadlineInstant.

- Add POST /v1/mfa/security-key-assert-options through
  FeatureConfig.SecurityKeyAssertOptions: the original MFA continuation
  token, flow and device cookies, exact Origin and Idempotency-Key. Options
  go only to the fresh commit, bound to its command, actor and origin; a
  retry returns metadata and an undeliverable commit answers 409
  options_unavailable. The flow and device schemes are now defined once.

- Security-key register-verify answers an inconsistent committed result with
  202 unknown and the client's commandID instead of 503, and documents the
  409 for a retry after the confirmed key was removed.

- Security-key register-options answers a committed command whose options
  cannot be delivered with one terminal 409 options_unavailable, carrying
  commitOutcome committed, commandID, factorID and expiresAt: start again
  with a new Idempotency-Key and a new password verification. It was 503.
  The ceremony check also requires the actor to be the session's user.

- Add POST /v1/mfa/security-key-register-verify through
  FeatureConfig.SecurityKeyVerify: closed JSON commandID, ceremonyID and
  response, the session cookie, stored CSRF synchronizer and exact Origin; no
  Idempotency-Key. Repeating the same commandID and request recovers the
  outcome; a changed request is 409. It confirms the factor and issues no
  session.

- Add POST /v1/mfa/security-key-register-options through
  FeatureConfig.SecurityKeyOptions: cookie, stored CSRF synchronizer,
  exact Origin, Idempotency-Key and a committed password verification.
  Registration options are delivered only by the invocation that freshly
  committed them; a retry returns metadata. 202 means repeat the same key
  and 503 not_committed means start again. Enable and security-key options
  share one MFAEnrollmentSession scheme.

- `ActiveStepUpConfig.Purposes` may select the organization owner actions
  (archive, restore, delete, owner-transfer), at most nine purposes in all.

- Administrative recovery issuance answers like the reset route once the
  native issuer was called: an unknown or in-progress outcome is 202 (it was
  503 or 409; repeat the same commandID), a proven non-commit without a
  refusal class is 503 (it was 409; send a fresh commandID), a conflict
  reports commitOutcome `conflict`, and a `ProofDeniedError` is 403.

- Administrative recovery issuance answers a valid committed receipt with
  200 even when the request context or the administrator's session ends
  after the native call; it answered 503 for an issuance that committed.

- Add `POST /v1/admin/mfa-reset` through `FeatureConfig.AdminMFAReset` and
  `NewAdminMFAResetFeature`. It takes exactly one `Idempotency-Key`, the
  administrator's session cookie, Origin and `X-CSRF-Token`, and a closed
  body naming the target, factor scope, expected factor authority, reason,
  independently captured approval and verified recovery channel. The native
  `AdminMFAResetService` stays the authority; approval capture has no route.
  A committed reset is 200; an unknown or in-progress outcome is 202 (repeat
  the same key); a proven non-commit without a refusal class is 503 (send
  again with a new key).

- Answer an MFA OTP send refused by the factor's resend interval or hourly
  limit with 429 `rate_limited` and `Retry-After`, instead of 503. The
  refusal is final for its `Idempotency-Key`; send again with a new key.

- Enable maps the keyed owner's `identity.ProofDeniedError` to 403 `denied`,
  like `identity.ForbiddenError`.

- Factor update and disable map the keyed owner's identity.ProofDeniedError
  to 403 `denied`, like identity.ForbiddenError.

- Opt in to administrative MFA recovery issuance after a committed reset and
  independently captured approval. Preserve retry correlation and native command
  receipts; return queued-delivery metadata without capabilities or credentials.

- Allow explicitly selected trusted-device revocation to use the existing
  authenticated TOTP step-up route. The default remains recovery regeneration.

- Opt in to cookie-only trusted-device self-revocation. Use the original
  command and fresh signed proof, withhold counts on uncertain outcomes,
  and preserve the original count and propagation on valid exact retries.

- Deliver a distinct host-only trusted-device cookie only for the explicitly
  selected password/TOTP transport and a first known committed result. Replay,
  uncertainty and delivery failure expose no credentials.

- Adopt authentication v3 proof, assurance, purpose and opaque code contracts
  while retaining v2 bearer credentials. Selected routes, wire responses,
  proof age, factor policy, replay and error mapping remain unchanged.

- Select original passkey/TOTP completion with the explicit `passkey` variant.
  Deliver only the native UV-passkey plus independently completed TOTP session;
  password/email primaries and absent or ambiguous variants never substitute.

- Independently select username-origin TOTP completion with
  `UsernameTOTPVerify` and singleton `X-MFA-Variant: username`, even when alone.
  It never becomes the default or another primary's fallback; selected wire
  metadata retains the exact origins, callbacks and credential-withholding rules.

- Select verification-origin TOTP completion with the explicit singleton
  X-MFA-Variant: verification. It never becomes a default or fallback owner.

- Compose selected TOTP, recovery and secondary-OTP login routes with one
  shared browser-cookie declaration. Standalone selections remain complete;
  conflicting definitions and global duplicate components still fail closed.

- Allow explicit selection of `identity.email.change-request` on active-TOTP
  step-up. Default purpose selection remains MFA recovery regeneration, and
  email mutations require the independently selected email owner and transport.

- Compose current session custody backed by supported envelope v2. Existing
  workflow/HTTP contracts and original credential lifetimes are unchanged.

- Bind MFA transport to public MFA/HTTP/session owners and current primitive
  majors; composed callers must use matching opaque proof and password types.

- Adopt capability v2 public proof/grant types and explicit trusted issuer
  policy. Update capability imports and issuer-owned keys/configuration; token
  framing and native transaction/recovery ownership remain unchanged.

- Cover the selected email secondary-OTP workflow through actual enrollment,
  delivered-code confirmation, HTTP send/verify, session/CSRF, public session
  read, credential-free replay and factor-authority invalidation. Full MFA
  transport qualification remains separate.

- Independently select keyed secondary-OTP sending with original child/browser,
  confirmed-factor/channel and read-only canonical-recipient quota custody.
  Queue acceptance returns HTTP 202 metadata only; no code, recipient, proof or
  session is disclosed, and unselected verification remains unavailable.

- Add independently selected password-origin secondary OTP login verification
  with closed original-child/browser input and no factor or recipient override.
  Native original-source quotas precede atomic verification; replay, ambiguity,
  cancellation and expired final response withhold session/CSRF credentials.
  OTP never falls back to TOTP, recovery, enrollment or active step-up.

- Select replacement independently alongside rename/removal with a frozen
  native recovery-code count. Closed replacement requests forbid labels; fresh
  known commits deliver bounded unique canonical codes and pending metadata
  once, without session issuance. Invalid, replayed, uncertain or expired output
  withholds material while retaining the known command/outcome. Selected OpenAPI
  advertises only configured actions and their matching result variants.

- One-target disable returns bounded, closed pending-factor display metadata;
  invalid remaining projections are withheld without hiding a known commit.

- Add independently selected POST /v1/mfa/disable with closed one/all target,
  original proof-ID lookup, cookie/Origin/CSRF and one keyed quota identity.
  Optimistic generation comes from native proof custody, not private caller
  queries. No factor secret, command override or successor session is exposed.
  Existing factor-update decoding and purpose remain unchanged.

- Allow explicitly selected factor removal alone or alongside rename, with
  copied closed action policy and matching selected OpenAPI. Removal forbids
  labels, preserves original cookie/CSRF/proof custody and returns safe revoked
  metadata only from a fresh known commit. Empty action selection stays rename-only.

- Add opt-in factor rename with closed JSON, one original Idempotency-Key,
  cookie/Origin/synchronizer and original factor-proof lookup. Safe metadata
  is returned only from fresh known commit; errors, replay, uncertainty and
  expired final delivery never expose factor metadata or issue credentials.

- Allow authenticated TOTP step-up to select an explicit closed purpose set
  for factor-update/disable as well as regeneration. Empty configuration keeps
  the regeneration default; other-only sets require a purpose. Null, arbitrary
  and unselected purposes deny without falling back to regeneration.

- Add independently selected cookie-only MFA listing with closed safe metadata
  output, shared safe-route admission and unchanged original session validity.
  Reads reject body/query/target/Authorization/idempotency overrides, send no
  credentials and remain no-store through middleware and final delivery. HTTP
  reference composition remains in development.

- Connect that listing profile through explicit reference selection and real
  HTTP enrollment/recovery-count journeys. This supersedes the reference-
  composition caveat above; full MFA transport qualification remains pending.

- Add independent recovery-regeneration HTTP with original signed factor-proof
  lookup, cookie/Origin/CSRF, stable original-command quotas and reveal-once
  modern-code delivery. Native replacement owns atomic proof/set/session effects;
  replay, uncertainty and failed/expired delivery expose no codes.

- Add opt-in authenticated TOTP step-up on the explicit `X-MFA-Variant: step-up`
  arm. Require current cookie/Origin/CSRF and native original quota/deadline
  custody. Only a fresh known commit reveals a regeneration proof ID; no session,
  enrollment, replay, uncertain or expired proof output is delivered.

- Connect recovery-code transport to the explicitly selected native reference
  password-primary profile. This supersedes the earlier transport-only
  orchestration caveat below; standalone handlers still require a native service.

- Return a redacted HTTP 409 for classified completion conflicts instead of
  reporting them as provider unavailability, without delivering credentials.

- Add opt-in recovery-code completion transport with closed original-continuation
  input and no TOTP fallback. Retain shared browser/rate admission and deliver
  credentials only for fresh, matching recovery-session provenance. Native
  recovery orchestration and reference-server selection are not yet connected.

- Withhold provisioning URI and recovery codes when final-response middleware
  delays, cancels or fails delivery. Preserve committed command metadata without
  extending the original session or disclosure deadline.

- Add explicitly selected password-primary TOTP completion alongside magic-link
  completion. Deliver only credentials with matching original password/factor
  provenance and unexpired authority; reject cross-profile results without
  credential delivery. Password-only selection does not require magic-link login.

- Add a cookie-only enrollment confirmation handler using native original
  custody/deadline reads, verification quotas and atomic activation. Require
  the explicit enrollment discriminator and closed factor/code input; return
  activation metadata without session issuance. Select confirmation alone or
  alongside login behind one route with disjoint wire contracts. Reference
  selection and the live HTTP activation journey remain unfinished.

- Reserve an explicit singleton enrollment discriminator on the shared TOTP
  verification route. Absent-header login stays unchanged; invalid, duplicate
  or unselected variants fail before authentication without fallback. Preserve
  real pipeline hook binding; enrollment confirmation HTTP remains unfinished.

- Add explicit cookie-only provisioning URI transport, native original-custody
  quota/deadline reads and shared one-time-command admission. Reveal only after
  a fresh known commit; replay and expired delivery return no URI or successor.

- Add an explicitly configured cookie-only TOTP enrollment handler. Retain the
  original session and action-specific verification proof, enforce Origin and
  CSRF, and deliver recovery codes only on a fresh known commit. Enrollment
  remains pending until separate code confirmation; it creates no session.

- Add opt-in native magic-link/TOTP completion transport and closed OpenAPI
  contract. Bind original browser/device and authenticated subject/challenge
  quotas; deliver session/CSRF credentials only on fresh matching commitment.
  Replay, error, expiry and changed final status withhold credentials.
  Reference HTTP integration and full MFA transport remain in development.
