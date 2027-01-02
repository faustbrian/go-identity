# Changelog

## Unreleased

- Every time range check bounds the year in UTC. A time inside year 9999
  only in its own zone, which is year 10000 in UTC, is now refused like its
  UTC instant. Behaviour is unchanged for UTC inputs.

- `SecurityKeyContinuationLane` gains `LastLoginMethod`. When set on a
  `SecurityKeyPasswordEffect` lane, each completed email/password
  security-key session records an advisory `security-key` last-login
  observation in its completion transaction; other effects refuse it.

- `FactorRemovalRecoverySource` admits security-key disable (disable schema
  `mfa-security-key-disable`) with the same one/all target rule as TOTP and
  OTP disable.

- `FactorRemovalRecoverySource` admits the self-service security-key
  removal (factor-update schema `mfa-security-key-remove`) as a
  last-factor removal that keeps the email recovery path.

- An organization action primary built on a security-key factor source
  (`mfapostgres.NewOrganizationActionSecurityKeyFactorSource`) retains and
  authorizes its security-key step-up proof like a TOTP or OTP profile;
  `FactorMethod` and `ActionPrimaryCommandProofMethod` report
  "security-key".

- A breached password at signup is a definite refusal: generation seals a
  refusal instead of a signup, the kernel journals it as
  `FeatureFailurePasswordBreached`, and `Signup` returns an error matching
  `password.ErrPasswordBreached` on the call and every same-key replay,
  with nothing committed. It previously ended as an unknown outcome.

- Breaking: keyed current-address stages (`CurrentAddressRequest`,
  `CurrentAddressConfirm`) now run a matching retry whose original call
  never reached the command journal, such as a lost acknowledgement. Such a
  retry used to stay denied. A replay reads command absence through the
  kernel's `ObserveCommandAdmission`. Only an actually absent command is
  prepared again from the retry, at the retained command and candidate, and
  executed once. Re-prepared input that differs is refused, and a
  journaled original, whether committed, denied or pending, keeps its own
  recovery. `NewKeyedEmailManagementService` with a current-address native
  now requires the proof source's `Coordinator.AdmissionPolicy` at the
  request-key policy version. Migration: set `AdmissionPolicy.PolicyVersion`
  equal to `RequestKeys.Policy.PolicyVersion`.

- Add `SecurityKeyCompletionService` (`NewSecurityKeyCompletionService`,
  `SecurityKeyCompletionConfig`), the native owner of
  `identity.mfa.security-key-assert-verify`: it completes a password-MFA
  continuation with a verified security-key assertion and issues the
  session in one transaction. Add `SecurityKeyContinuations`
  (`NewSecurityKeyContinuations`, `SecurityKeyContinuationsConfig`,
  `SecurityKeyContinuationLane`), the per-lane continuation source the
  assertion options owner authenticates against. Both moved from the
  Reference composition. The completion takes its envelope keys as a
  constructor argument and its bearer or cookie issuance from
  `Signin.Transport`; each lane names its session effect with
  `SecurityKeyLaneEffect`. Both constructors refuse a lane or completion
  that does not share one flow custody (flow keys, session storage,
  identifier profile and admission policy).

- Action primaries accept an OTP-backed organization profile:
  `NewActionTOTPPrimarySource` takes a factor source from
  `mfapostgres.NewOrganizationActionOTPFactorSource` as well, and authorizes
  and retains its "otp" proof. `ActionPrimarySource.FactorMethod` names a
  profile's proof kind and `ActionPrimaryCommandProofMethod` reads the kind
  retained by an original command, so the native owner restores it through
  the profile of exactly that kind.

- Add `KeyedAdminPasswordSetService.ExpireAbandonedAdminPasswordSetKeys`:
  a trusted worker resolves one page of keyed administrative password set
  requests whose command never started; a key past its sealed deadline gets
  the kernel's permanent expiry fence. New keyed inputs (schema 2) seal the
  administrator's validity ceiling (its primary proof's 15-minute
  freshness, narrowed by its session and factor bounds where present) as
  that deadline. Limitation:
  inputs sealed before this release (schema 1) carry no deadline and are
  counted Unexpirable. A key before its deadline counts Live; a lost fence
  acknowledgement counts Unknown and is re-read on a later pass.
- Add the CAPTCHA variants of the username and verified-phone last-login
  constructors, single and multi-factor.

- Add username and verified-phone last-login sign-in constructors, single
  and multi-factor: NewUsernameSigninServiceWithLastLoginMethod,
  NewPhoneSigninServiceWithLastLoginMethod and their MFA variants.

- Add NewSigninServiceWithCaptchaAndLastLoginMethod and
  NewMFASigninServiceWithCaptchaAndLastLoginMethod: email/password CAPTCHA
  sign-in that also records the advisory last-login method.

- Add NewMFASigninServiceWithCaptcha, NewUsernameMFASigninServiceWithCaptcha
  and NewPhoneMFASigninServiceWithCaptcha. CAPTCHA is verified before the
  password comparison; an enrolled account's challenge consumes the CAPTCHA
  use with its continuation, and completion asks for no CAPTCHA.

- With kernel `CoordinatorConfig.RetainResetCompletionDeclarations` on
  their coordinator, reset, phone reset and email-OTP reset completions
  retain their declaration, so the abandoned completion reconcilers can
  roll back one lost before its final plan attached. Limitation: a
  completion prepared without that opt-in, including every one prepared
  before it, keeps no declaration and cannot be reconciled once abandoned
  before plan attachment.
- Add `AdminPasswordSetService.ReconcileAbandonedAdminPasswordSets` and the
  keyed service's forwarder: a trusted worker settles one bounded page of
  administrative password sets whose lease expired with no retry, rolling
  each back to an aborted terminal. One coordinator serves native and keyed
  commands, since recovery reads only the replacement and the session
  revocation.
- `PhoneChangeService` is an OTP anonymization consumer recoverer for
  pending phone change updates, through a recovery-only coordinator.
- `PhoneVerificationService` is an OTP anonymization consumer recoverer for
  pending phone enrollment confirmations, through a recovery-only
  coordinator.
- NewUsernameMFASigninService and NewPhoneMFASigninService accept
  AllowedMethods holding "totp", "security-key" or both. Security-key is
  offered only to an account holding a confirmed key, and a failure after
  a matching password still answers like a wrong password.

- A stored session row that fails to decode during reauthentication lookup
  is reported as unavailable (an integrity fault), not as `ForbiddenError`,
  so a keyed email request answers 503 for it instead of a definite 403.
- Add `EmailOTPResetService.ReconcileAbandonedEmailOTPResetCompletions`: a
  trusted worker rolls back email OTP password reset completions abandoned
  with an expired lease; it never commits a new effect. The service is also
  an OTP anonymization consumer recoverer for its completions.
- Keyed (definite) email-primary preparation answers a revoked, expired or
  absent session with `identity.ProofDeniedError`, a typed 403, instead of a
  `ForbiddenError` its request-key preparation redacted to 503. Non-definite
  callers keep the `ForbiddenError`.
- Add `PhonePasswordResetService.ReconcileAbandonedPhoneResetCompletions`:
  a trusted worker rolls back phone password reset completions abandoned
  with an expired lease, through a coordinator rebuilt from each retained
  binding; it never commits a new effect. The service is also an OTP
  anonymization consumer recoverer for its completions.
- Password operations report `context.DeadlineExceeded` when the caller's
  deadline has passed even if the context has not yet reported it, instead of
  `identity.UnavailableError` with an unknown outcome; a failure with time
  left stays unavailable. A committed result is final: a deadline or
  cancellation that arrives after the commit no longer clears it or replaces
  its result with the context error.

- Add `ResetService.ReconcileAbandonedResetCompletions` for a trusted
  worker: one bounded page per call of email-link reset completions whose
  lease expired with no retry, each rolled back to an aborted terminal
  through the kernel's abandoned-command recovery (with
  `EraseAbortedPasswordPreparations`, its preparation is erased in the same
  write). It returns the cursor for the next call.

- `ReadUserAnonymizePasswordCompletion` wraps
  `ErrUserAnonymizeCompletionPending` while no acknowledgement is recorded,
  keeping `ErrPasswordAnonymizationCheckpointAbsent` in the chain, and refuses
  a typed nil transaction as invalid input.

- Checks follow the clock policy of package identity. Database-time checks
  judge application stamps (reauthentication proofs, browser sessions and
  pre-auth flows, risk admissions and their signals, verification sign-in
  and MFA steps) at `identity.DeadlineInstant`, and application-clock checks
  judge database stamps (password reset, phone reset and registration
  verification grants, identifier `VerifiedAt`, a TOTP factor's
  `VerifiedAt`, sessions issued on database time) the same way. A stamp up
  to `identity.MaximumStampLead` ahead of the reading clock is now admitted,
  where the same sign-in, reauthentication, email, phone, username,
  password change, reset, signup and first-password flows used to fail
  closed under ordinary skew; one further ahead is still refused, and every
  deadline is still judged on the reading clock, never before now.
  Capability verification of a database-stamped grant on the application
  clock passes `identity.MaximumStampLead` as payload skew only, and the
  grant's own authorization then judges its expiry exactly.
  The password MFA challenge (browser flow and signed primary proof at
  delivery and commit, the continuation and primary when it persists them)
  and the trusted-device completion's primary recheck follow the same rule.

- Add `AnonymizedPasswordCompletion`, the `identity/password` anonymization
  consumer checkpoint, and `UserAnonymizeCompletionMigrationSource`, which
  adds its immutable acknowledgement table. `Complete` seals one Applied
  acknowledgement for the admitted generation only when no native Password
  material and no kernel-owned Password input or output for the user
  remains, rechecked in the checkpoint transaction; a hold or remaining data
  leaves the generation pending, and a retry returns the first checkpoint.
  Phone reset inputs sealed before recipient provenance need
  `HistoricalPhoneResetInputs`; without it any such input in the tenant
  keeps completion Remaining, and more than one page of 64 also stays
  Remaining. Retained preparation of a reset, phone reset, email-OTP reset
  completion or admin password set that did not commit keeps every
  completion in the tenant Remaining until terminal erasure lands. Each
  Remaining that no eraser for the user can clear carries a Reason.
  `ReadUserAnonymizePasswordCompletion` is the trusted same-primary
  completion source. No application wiring yet.

- Add `PhonePasswordResetRequestService.KeyedPasswordResetRequestReplay`,
  a read-only probe reporting whether a key already holds this exact phone
  reset request's committed original, eligible or suppressed, so a transport
  can skip its destination budget for a replay. It reads only the request-key
  mapping and does the same reads for every number; a different body, an
  unused key or a refused original is not a replay. The request intent is
  now `identity-phone-password-reset-request-v2`, which leaves out the risk
  evidence reference (the issuance command ID already fixes it). Deploy
  transition: a same-key retry of a request sent before the deploy no longer
  matches its original and is refused as a conflict instead of replayed,
  and loses the disposed-input replay by key; the HTTP request route
  answers both with its usual 202. Enable http/phone `ReportSendLimited`
  only at least 5 minutes (the pre-auth flow TTL) after both the
  request-suppression and this deploy, so no pre-deploy key answers
  differently.

- Signin stamps its proof and session times at microseconds. On Linux the
  system clock reads nanoseconds, which PostgreSQL cannot store, so a
  consumer comparing the stored proof refused it as unavailable.
  `NewSigninService` now refuses a `ProofTTL` with sub-microsecond digits.

- Password sign-in MFA AllowedMethods may include "security-key", alone or
  with TOTP, OTP and recovery-code (at most four). It requires security-key
  storage; username and phone sign-in stay TOTP-only.
- A password sign-in offers security-key only to an account holding a
  confirmed key at the read factor generation; other accounts get the
  remaining methods, and with none left the sign-in is refused. A failed
  read fails the sign-in instead of dropping the method.
- Selecting "security-key" requires MaxAttempts of at least two. Compose
  security-key assertion options and completion with it.

- Add `ConsumptionPurposeMigrationSource`, which adds one stacked consumption
  purpose (user anonymization, deletion request, organization deletion or
  security-key enrollment) to the live `reauthentication_consumption_complete`
  guard when it runs. Its SQL depends only on the purpose, so purposes can be
  enabled in any order or later, after a purpose-baked history, without
  changing installed checksums. It checks the guard keeps the native tuple
  shape and does nothing when the purpose is already admitted.

- Add `PhonePasswordResetRequestConfig.Suppression` and
  `PhonePasswordResetRequestService.CheckSuppressionStorage`. With it, a
  phone password reset request for a number without an eligible account
  (absent or unverified number, disabled, expired or absent password,
  missing authorization authority, no confirmed TOTP) is answered exactly
  as an eligible one: it seals a number-free input under the request key,
  consumes its own subjectless initiation evidence and charges the number's
  send family in a record-free suppressed command, and sends, grants and
  stores nothing. Both requests journal a send-limited refusal alike and
  report the number's current wait as `otp.SendLimitedError` with
  `RetryAfter`, on the call and on every same-key replay. Suppression
  requires `RequestKeys.PhonePasswordResetRequestSuppression` and
  `Risk.Store.SuppressedInitiation` (the constructor refuses a mismatch),
  the kernel and risk suppression migrations, and `CheckSuppressionStorage`
  at startup. Timing is equal by class, not latency: the suppressed request
  skips the two encrypted SMS delivery intents.

- `NewMFASigninService` accepts BearerSignin under the single-factor bearer
  restrictions: no username or phone, CSRF key or cookie policy. Bearer
  completion has no HTTP form.

- An email-code password reset for a disabled (compromised) password is
  suppressed: it sends no code, leaves nothing pending and answers exactly
  like an absent address, with the same result, charged send limit and
  refusal. The canonical link reset remains the journey that re-enables the
  password.

- Add `PasswordCompromiseService` (`MarkCompromised`, `Recover`), the
  native operator owner of `identity.password.mark-compromised`. It
  disables the user's password and advances its version, the user version
  and the user's credential authority in one Work, with the
  `password.compromised.v1` event and the protected
  `identity.password.mark_compromised` audit record. Password sign-in is then
  refused, and the canonical link reset re-enables the password. A changed,
  absent or already compromised password and a non-active user are refused
  without effects; a resubmitted command conflicts. It has no HTTP route.
  Install the kernel `CredentialCompromiseMigrationSource` before use.

- With `Risk.Store.SuppressedInitiation`, phone password reset initiation
  risk no longer refuses an absent or unverified number, a disabled, expired
  or absent password, or an account without a confirmed TOTP.
  `EvaluatePasswordResetRequestRisk` runs the same carrier, status and
  velocity evaluation for it through the subjectless suppressed executor,
  scoped to the authenticated pre-auth flow, and returns evidence of the same
  shape. A tenant-wide disabled directory still refuses every number. Enable
  it only together with `Suppression`, which the constructor requires. Install `riskpg.IssuedEvidenceSuppressionMigrationSource` first and
  check it at startup with `riskpg.CheckIssuedEvidenceSuppressionStorage`.
  `Risk.Coordinator`'s admission and query policies must grant
  `identity.risk.evaluate` on `identity.anonymous-flow` as well as
  `identity.user`; otherwise a suppressed initiation is denied while an
  eligible one commits. A deployment's status source must report the same
  state for a subjectless initiation as for an eligible account.

- Add `NewActionTOTPPrimarySource`: the organization archive, restore,
  delete and owner-transfer action primary for a TOTP-enrolled owner, which
  admits a completed password/TOTP session with an action-bound TOTP step-up
  proof and never falls back to a password proof.

- SecurityKeyEnrollmentPrimarySource implements the native security-key
  enrollment owner's primary port (PrepareSecurityKeyEnrollment,
  RestoreSecurityKeyEnrollment, RestoreSecurityKeyActivation and
  AuthenticateSecurityKeySession). Retries require the original session to
  still be current in the session store. Verify checks the bearer session,
  its CSRF synchronizer and the caller before any proof is read; a revoked
  family, an expired session, a rotated version or a foreign caller is
  refused with no metadata.

- The MFA password, trusted-device and verification sign-in primaries
  answer a current identifier authority behind the primary's snapshot with
  `identity.UnavailableError` (an inconsistent or restored read) instead of
  `identity.ForbiddenError`. An authority that moved past the snapshot is
  still a definite `ForbiddenError`. Only the identifier authority is split;
  the user, credential and other version terms still deny on any mismatch.

- Refuse an action proof minted against an older identifier authority as
  `identity.ProofDeniedError` (403) instead of `identity.ForbiddenError`,
  which keyed preparation reported as unavailable (503). A proof ahead of
  the current authority (an inconsistent or restored read) is unavailable.
  Applies to phone enrollment, phone change, email management, email
  removal, phone removal and username rename.

- An email OTP password reset sent again inside the resend interval or over
  the hourly limit is refused as `otp.SendLimitedError` (HTTP 429 with
  Retry-After) for a registered and an absent address alike. It used to be
  a 503 for a registered address and accepted for an absent one, which told
  a caller whether the account existed.

- `DeletionConsumptionMigrationSource` now stacks on an installed
  `UserAnonymizeConsumptionMigrationSource` suffix, and the anonymization
  source on a deletion suffix: the other profile's three steps are
  authenticated by regenerating them from their own prefix, and the new
  purpose is added beside the existing one. Histories without the other
  suffix are byte-identical to before. The other profile's suffix must be
  the last step that changes consumption.

- `RestoreEnrollmentForOTPSend` returns `ProofDeniedError` for a synchronizer
  that fails the original enrollment session's CSRF check, so keyed OTP
  enrollment send refuses it definitely at both the preparation stage and a
  same-key retry's restore stage. URI, confirmation and security-key restores
  keep `ForbiddenError`.

- Keyed MFA enrollment preparation (`MFAEnablePrimarySource.PrepareEnrollment`)
  returns `ProofDeniedError` for a wrong original CSRF synchronizer, a rejected,
  absent or mismatched signed reauthentication proof or an explicit policy Deny.
  Authorization and proof-store outages are unavailable; an absent proof the
  validator reports as unavailable is told apart by one record read. `Prepare`
  and restoration keep `ForbiddenError` for every denial.

- Add `EmailOTPResetConfig.FactorProfiles`. With security keys selected, a
  pending security key denies email-OTP password reset at request and at
  completion, like any other unconfirmed factor. Pass the same profiles as
  every other MFA owner.

- Keyed administrative password set now returns `ForbiddenError` (403)
  instead of a redacted 503 when the target has no password credential, or
  the credential or account is disabled, expired or blocked: these cannot
  succeed on retry. Preparation records the refusal and Set restores it when
  the kernel reports unavailable. Store failures stay unavailable. This tells
  an administrator already authorized for that user whether the user has a
  usable password, the same trade-off accepted for email removal.

- Export `ActionPrimarySource.PrepareKeyed` so another owner's keyed
  request-key preparation can return the definite `ProofDeniedError` for a
  genuine proof, CSRF or actor mismatch or an explicit policy Deny.

- Keyed username rename preparation returns `ProofDeniedError` for a genuine
  proof, CSRF, actor or subject mismatch, a password-only proof on an account
  with an enrolled factor, or an explicit policy Deny. Stale directory and
  factor authority stays retryable.

- Add keyed current-address stages, `CurrentAddressRequest` and
  `CurrentAddressConfirm`, on `KeyedEmailManagementService`. The winning
  request mapping prepares and executes the existing native stage once and
  returns a server-generated `CandidateID`; a matching retry observes the
  original command and never prepares, consumes or delivers again.

- Keyed OAuth-source first-password preparation returns `ProofDeniedError` for
  a genuine origin, caller, session, CSRF or proof mismatch, an absent proof or
  an explicit policy Deny. Authorization outages and helper errors stay
  unavailable; the unkeyed OAuth first-password path keeps `ForbiddenError`.

- The keyed rate-source stages keep invalid input as invalid input (400):
  a bare `InvalidInputError`, `phone.ErrInvalidChange`,
  `phone.ErrInvalidVerification` or `phone.ErrNumberInvalid` from fresh
  preparation is no longer reported as unavailable, and a bare
  `ConflictError` stays 409; a wrapped or joined one stays unavailable. Note: a composition fault that surfaces as a bare
  `InvalidInputError`, such as a recipient reader without a pool or duration,
  now reaches the client as 400 at the rate stage instead of 503.

- Keyed phone removal preparation returns `ProofDeniedError` for a genuine
  proof, CSRF, actor or subject mismatch or an explicit policy Deny. Stale
  directory state and outages stay unavailable.

- Keyed phone enrollment preparation returns `ProofDeniedError` for a genuine
  proof, CSRF or actor mismatch or an explicit policy Deny. Stale directory
  state stays retryable. The enrollment rate-source stage now classifies only
  fresh preparation the same way, so an outage there is unavailable instead of
  403; read, restore, conflict and admission errors keep their classes.

- Keyed phone-change send and update preparation return `ProofDeniedError` for
  a genuine proof, CSRF, actor or original-session mismatch or an explicit
  policy Deny. Stale recipient state stays retryable. The phone-change send
  rate-source stage now classifies only fresh preparation the same way, so an
  authorization or proof-store outage there is unavailable instead of 403;
  read, restore, conflict and admission errors keep their classes.

- Fix the keyed email rate-source stage so only fresh preparation uses the
  definite classification. Reading or restoring an existing request key keeps
  its own classes again: a reused key with a changed body is a conflict (409)
  and an admission denial or retired claim is a denial (403), not 503.

- Add `SigninConfig.ConcealedFailure`, an optional redacted hook called with
  the failure class and command ID before a post-credential sign-in failure
  is returned as the wrong-password result. Document the remaining
  `RecoverSignin` and timing residuals.

- After a correct password, every sign-in denial or failure that commits
  nothing (selected-user Deny or authorization outage, factor or policy
  authority read failure, risk admission check, MFA requirement, rehash or
  effect failure, panic) returns the exact wrong-password result with no
  error on the email, username and phone profiles. Ambiguous or committed
  outcomes and cancellation keep their error. The selected-user authorization
  outage is now `UnavailableError` internally like every other outage.

- Keyed email address removal returns `ProofDeniedError` for a genuine
  proof, CSRF or actor mismatch, a password-only proof on an enrolled actor or
  target, or an explicit policy Deny. Stale directory and credential state and
  authorization outages stay retryable. Note: an authorized administrator's
  keyed removal now reveals a target's factor enrollment as `403` instead of
  `503`; under tenant-wide authorization that covers every user ID in the
  tenant.

- The keyed email request rate-source stage now uses the same definite
  classification: a genuine denial is `ProofDeniedError` and a proof-store or
  validator outage or a stale factor version is `UnavailableError`, instead of
  `ForbiddenError` (403) for all of them. Keyed email preparation reads the
  signed proof record before validating it, so an absent proof is a definite
  denial.

- Keyed email add, change-request and resend preparation returns
  `ProofDeniedError` for a genuine proof, CSRF or actor mismatch, a
  password-only proof for an account with an enrolled factor, or an explicit
  policy Deny. Stale directory and factor versions and authorization outages
  stay retryable; unkeyed email-primary callers keep `ForbiddenError`.

- Keyed first-password preparation returns `ProofDeniedError` only for a
  foreign caller or an explicit policy Deny. Authorization outages, stale
  policy revisions and every confirmation-helper failure stay unavailable.

- Add SecurityKeyEnrollmentPrimarySource.RestoreForActivation, the production
  original-session primary for confirming a pending security key: it restores
  the enrollment's retained session and synchronizer custody for the
  registration verify command, frames a session-bound command, and in Admit
  fences current directory, credential, authorization, session, CSRF and the
  consumed security-key enrollment proof. Nothing is consumed again.

- Report a sign-in request-admission authorization outage (Decide error,
  policy panic or stale revision) and a verification-signin outage as
  retryable `UnavailableError`. The password sign-in selected-user decision
  runs only after a matching password, so an outage there stays the neutral
  denial and does not add an outage signal beyond the existing denial.

- Report an authorization outage as retryable `UnavailableError` instead of
  `ForbiddenError` for every caller of the shared proof authorization (change,
  deletion, verification and the other proof-bound owners) and for first
  password and administrative password set. A Decide error or a decision
  from another policy revision is an outage; only an explicit Deny or a
  foreign actor is forbidden.

- Keyed password-change preparation returns `identity.ProofDeniedError` only
  for genuine mismatches (CSRF, actor, session, absent or stale proof, stable
  proof rejection, explicit policy Deny). Authorization outages, stale policy
  revisions and proof-store failures stay unavailable.

- Deny a reauthentication proof issued for an earlier credential version
  explicitly during keyed preparation, before any input is sealed, as the
  unkeyed service already does.
- Report the committed successor authority version and applied session
  disposition on change, keyed replay and recovery; the portable workflows
  project them as `SessionRevocation` and `SessionDisposition`.

- Breaking: password change takes the request-selected session disposition
  (`PasswordChangeRequest.SessionDisposition`, mapped from the portable
  `RevokePolicy`). Startup `SessionDisposition` is now a minimum; weaker
  selections deny. Keyed intent binds the selection, so a changed selection
  under the same key conflicts and retries restore the original.

- Add opt-in current-address confirmation before pending email attachment,
  using original encrypted candidate intent, existing one-use consumption and
  child issuance in the same Work. Keep default managed-email framing unchanged.

- Add cookie-only security-key enrollment-options primary admission using the
  exact signed action and existing password/session/CSRF owners. Preserve
  ordinary enable proofs and append an opt-in three-phase consumption guard;
  factor, protocol and MFA-session completion remain separately owned.

- Add exact self-only organization deletion-action proof custody with a distinct
  schema and forward-only expansion of the existing consumption marker.
  Preserve installed proof purposes and guards; organization deletion and its
  durable cascade plan remain separate owners.

- Select existing durable password observations on successful no-challenge
  fallback through the original MFA-aware signin owner. Partial-auth challenges
  remain non-final and never record success; final factors are selected separately.

- Discover explicitly selected email-code reset output origins through separate
  bounded native indexes and the existing admitted Password consumer contract.
  Ordinary discovery and reset execution gates remain unchanged.

- Compose selected sessionless email-code password recovery through the existing
  native request/completion owners, with original hidden capability custody,
  canonical replacement/session effects and receipt-only recovery. Kernel
  activation and real PostgreSQL acceptance remain required before selection.

- Add original-key administrative password replacement with frozen target
  predecessors, immutable audit reason and receipt-only retries. Required
  forced-change enforcement remains a separate unselected profile.

- Add native explicit-command administrative replacement for active existing
  password targets using recent genuine password/TOTP/CSRF administrator custody,
  HIBP, exact predecessor checks and atomic complete session revocation. Forced
  change remains rejected; no keyed or HTTP endpoint is enabled.

- Bridge native password-cookie proof and session authority into the selected
  deletion request and confirmation profile, with opt-in consumption migrations.

- Use explicit configured username enrollment bounds for signup, availability
  and rename. Retain the exact selected comparison profile during signin and
  bind the configured enrollment policy to the original command.

- Opt in to the admitted subject's saved language for the managed email
  change confirmation link to the new address. Freeze the rendered locale
  in the original delivery and leave the old-address notice unchanged.

- Opt in to the admitted subject's saved language for managed-email verification
  links. Freeze the rendered locale in existing encrypted delivery custody;
  retries and recovery do not reread preferences. Keep address-change notices
  and the unselected fallback chain unchanged.

- Implement the public adapter-neutral OAuth first-password port with the native
  keyed service. Retain the native request and result names as aliases, without
  changing original proof, password, retry or recovery ownership.

- Select native first-password creation using the original signed OAuth
  reauthentication proof and browser session. Keep initial material,
  proof consumption, protected counter, audit and lifecycle effects atomic.
  Leave the source and sibling sessions unchanged. Keyed retries recover
  original metadata rather than repeating admission or issuing a session.

- Add keyed first-password creation using original native Email OTP authority.
  Exact retries recover the original metadata-only receipt without repeating
  admitted password or OTP work; changed input conflicts before providers.
  Keep the original explicit-command Set and OTP-aware Recover profiles intact.

- Opt in to native CAPTCHA for username/password signup. Bind it to the
  original attempt, keep HIBP before hashing, and consume the evidence with
  verification-required registration. Do not issue a session at signup.

- Opt in to native CAPTCHA for username/password cookie signin. Use the existing
  username and verified-mailbox authority, and consume CAPTCHA with the original
  flow and committed session. Recovery does not compare the password or repeat
  the provider call.

- Opt in to native CAPTCHA for verified phone/password cookie signin. Enforce
  the original phone pre-auth binding and consume CAPTCHA with the committed
  session; recovery returns history without another provider call.

- Freeze the new-number verification SMS locale after phone-change admission
  and risk checks. Retained requests restore the original SMS without a new
  preference read; the old-number notice is unchanged.

- Let an existing passwordless user set an initial password with the original
  verified Email OTP session and a separately issued step-up. Commit the
  credential and OTP consumption together and preserve existing sessions.

- Fence creation of the initial verifier in the same Work as the user's
  first password reference. Retain the original authority and reject any
  prior material. This is native material custody, not an enabled workflow.

- Keep the normal anonymous reset acknowledgement if the selected account is
  suspended before output retention. Do not retain recipient-specific output,
  issue a reset grant, stage delivery, or repeat CAPTCHA verification.

- Use the native retention guard for subject-bound reset output. A late
  suspension of the target prevents newly retained output.

- Discover bounded pages of retained audited password-change noncommits through
  the original bearer/browser input owner. Preserve kernel admission and current
  holds; exact erasure requires a separate transaction and no output is opened.

- Authenticate and stage paired input/output erasure for one exact keyed
  password change whose unattached profile-4 preparation settled as an audited
  dependency-failure noncommit. Reuse the original bearer/browser input owner
  and validated optional kernel migration history; preserve current holds,
  original receipts and identical uncertain-commit retries. The caller owns
  commit, and this neither opens generated output nor acknowledges cleanup.

- Recover the original audited noncommit for a keyed password change whose
  prepared execution plan never attached. No password input is needed for
  recovery, and existing retained output is not erased by this operation.

- Authenticate bounded discovery of retained bearer and browser password
  changes that never acquired an execution claim.

- Authenticate and stage exact retirement of an unclaimed, sealed password
  change through the original native owner for bearer or browser input. The
  caller still owns commit.

- Discover pages of prepared legacy phone reset requests through the actual
  Password owner, without returning sealed input or acknowledging cleanup.

- Observe bounded modern phone reset-request input candidates and retire one
  exact original through the selected native Password owner. Preserve holds,
  authenticated recipient binding and no-opener retries without family acknowledgement.

- Stage one authenticated historical phone reset-input retirement through the
  native Password owner and kernel claim arbiter. Preserve holds, other
  recipients and unrelated effects; exact committed retries need no opener.

- Expose read-only historical phone reset-input attribution for an admitted
  anonymization through the native Password owner. Preserve encrypted
  original custody and return no other recipient, input or cleanup authority.

- Supply the authenticated recipient from the same sealed phone reset-request
  input when the native request-key owner explicitly selects provenance.
  The existing unselected preparation path and exact retry stay unchanged.

- Dispose selected generated phone reset-request output and advance its
  durable progress together. Preserve original requests, delivery custody
  and the pending account lifecycle.

- Advance the admitted email reset-request output cursor in the same transaction
  as the bounded erasure page, without changing queued delivery or original
  keyed acknowledgement and proof-free recovery.

- Fence remembered-device completion against the exact currently valid
  password and its signed historical issuing credential version.

- Commit generated phone reset-completion output erasure and its separate
  progress cursor together. Preserve exact original receipts, retained
  inputs, other workflow families, and the pending account lifecycle.

- Page email password-reset completion output and advance the exact durable
  cursor in one admitted transaction. Preserve original inputs and receipts.

- Stage each native password-change output erasure page and its durable
  predecessor advancement in one admitted transaction. Reject stale steps
  without altering original inputs, receipts, or account state.

- Opt in to one request-selected effective locale chain for both native phone
  password-reset SMS artifacts. Retain the original locale, code, link and safe
  receipt on exact retries; reject changed language without new effects.

- Page original phone-reset request candidates for input erasure even if
  their encrypted input or generated output has already been erased. The
  exact kernel writer still owns each disposition.

- Preserve the original committed receipt for an exact keyed phone-reset
  retry after input erasure. Changed intent cannot recover it or start again.

- Page bounded candidate origins for retained phone-reset request output.
  Cursor progress counts inspected originals even when their output has already
  been erased. The exact kernel eraser still owns every disposition decision.

- Discover retained native password reauthentication originals in bounded
  pages for an admitted, unheld proof subject. No proof bytes are returned.

- Add explicit native CAPTCHA admission for verified-email browser password
  signin. Bind original flow and consume with session issuance; recovery does
  not call the provider or disclose credentials again.

- Erase the signed payload of one exact committed password reauthentication
  under admitted anonymization. Preserve every consumption tuple and
  historical committed recovery without delivering a new proof.

- Prepare only historical browser proof for admitted signup-input erasure.
  The original browser can recover or retry the same committed signup even
  after its flow row is gone, without a new grant, message or session.

- Page retained non-final password-MFA primary command IDs for an admitted
  account using a separately installed concurrent index. A live hold returns
  no page, and the result carries no proof or cleanup acknowledgement.

- Dispose an exact committed non-final password-MFA primary under the
  admitted retention generation and live hold. The original browser can
  recover its challenge metadata without reissuing a proof or a session.

- Let the admitted password retention worker page retained sign-in commands
  and erase an exact committed signed payload when not held. Keep the original
  command and session history recoverable without returning a disposed proof.

- Page retained native email reset-request origins for one admitted account
  under its current hold. Discover candidates without reading preparation
  output, changing grants or acknowledging lifecycle completion.

- Consume the kernel's email-reset request preparation disposition. Verify
  that ordinary and CAPTCHA reset callers can recover the same original
  receipt after cleanup without requesting another grant or delivery.

- Use the phone-aware transactional outbox contributor for native password
  reset completion. Verify that retiring the generated phone output preserves
  proof-free original recovery and cannot regenerate the output on retry.

- Page original phone password-reset completions for one admitted account
  using a separate concurrent index. A current hold returns no page, and the
  result neither inspects output nor acknowledges cleanup.

- Verify original proof-free email-reset receipt recovery after native output
  disposal. Initiating retries cannot recreate the erased output or repeat
  credential and session effects.

- Page original email password-reset completions for one admitted account
  using a separate concurrent index. A current hold returns no page;
  discovery does not inspect generated output or acknowledge cleanup.

- Page original password-change replacement commands for one admitted
  account using a concurrent, purpose-filtered index. Holds return no page;
  discovered command IDs do not assert that erasable output still exists.

- Verify native signup retry and recovery after erasure of its original
  verification message using the published delivery cleanup adapter.

- Stage erasure of the admitted target's current verifier in the owner's
  transaction. Keep the structural credential and original command history;
  a current legal hold retains material. Install the selected forward
  migration first. This does not acknowledge the whole password consumer.

- Keep the original confirmed TOTP actor authority when issuing and consuming
  a password proof for administrative anonymization. A removed factor or an
  expired authentication window cannot authorize the target mutation.
- Stage use of the original committed anonymization password proof in its
  owning transaction after rechecking current custody and expiry.
- Expose a stable correlation digest of the original committed anonymization
  proof for native command custody, without renewing or exporting the proof.
- Prepare opaque original password-proof custody for the exact administrative
  anonymization command without consuming it or extending its freshness.
- Add a forward-only migration that admits only the new anonymization purpose
  to the existing one-use password proof tuple after staged validation.
- Add selected cookie password verification for one exact administrative
  anonymization intent. The original signed proof binds the distinct target
  and current authority versions. Generic verification cannot issue it, and
  this does not start the anonymization or mount a route.

- Add opt-in native CAPTCHA-protected email password reset initiation through
  `NewResetServiceWithRequestCaptcha` and `ResetRequestWithCaptcha`. The same
  public action uses a distinct native schema; accepted eligible and suppressed
  requests finalize one-use evidence together with their selected effects.
  Original keyed retries and proof-free recovery never verify or deliver again.
  Install existing counter-preparation and selected risk CAPTCHA histories first;
  default request/completion APIs and configuration shapes remain unchanged.

- Add opt-in native fresh-password issuance of a one-use proof for one exact
  privacy export request. The original password transaction commits custody;
  recovery reports its outcome without redelivering proof. No route is enabled.

- Select durable advisory last-login recording for ordinary email/password
  cookie sign-in only when explicitly configured. Existing sign-in variants
  and default storage requirements are unchanged.

- Adopt authentication v3 proof, signed authority, signin-state, recovery-path
  and opaque code contracts while retaining v2 bearer credentials. Password
  verification, original proof age, CAS, reset/recovery, session invalidation
  and stored formats remain unchanged.

- Opt into request-selected email reset templates. The original keyed request
  binds its effective locale order; exact replay preserves the prepared
  delivery without rendering or sending again. SMS and default behavior stay unchanged.

- Select native CAPTCHA for email/password signup. Verify through the configured
  provider only in the original started generation; bind consumption to the
  same transaction as signup and never verify again on original replay. Install
  the Identity counter-preparation and selected risk PostgreSQL migration
  histories first. This does not select an HTTP route or a default provider.

- Opt into trusted effective signup email locales, retaining the selection in
  existing original request and generation custody.

- Add optional `SigninConfig.SigninPolicy` admission before native password
  effects and after audit/outbox persistence at final commit. The trusted,
  synchronous adapter receives only borrowed primary SELECT/time operations
  and the actual selected tenant/user. Its detached intent distinguishes SFA,
  challenge, bound TOTP and other MFA without treating a candidate as proof.
  `SigninService.RequireSigninPolicy`
  reuses that same selection for exact password-primary MFA completion;
  foreign scopes and supplied typed-nil policies deny. Omission preserves
  existing email, username, phone and bearer behavior. No policy storage or
  enforcement implementation is selected implicitly.

- Authenticate the original password and session for typed account unlink
  without admitting it as an email or generic feature operation. Install the
  optional forward unlink proof history before enabling protected consumption.
  The same proof row has a mutually exclusive unlink marker; the existing
  password-action allowlist, proof bytes and historical migrations do not change.

- Select explicit email/password bearer-only signin with `SigninConfig.Transport`.
  It uses the same real comparison, pre-auth consumption, signed authentication,
  atomic session/audit/outbox and recovery, but stores no CSRF and emits no
  cookie metadata. Supply no cookie policy or CSRF key and install known-empty
  native MFA authority. Cookie defaults stay unchanged; bearer username, phone
  and MFA continuation combinations fail closed.

- Admit genuine self-deletion passkey action proofs through the existing
  signed-primary owner. Append `PasskeyDeletionReauthenticationMigrationSource`
  after every installed selected proof suffix; consumption remains atomic with
  the protected native mutation, not proof verification.

- Select concrete reset-backed passkey-removal recovery with same-primary,
  session-realm and policy matching. Protected checks require verified email,
  real matching password material and current expiry; no reset is issued.

- Admit exact self-only `identity.passkey.update` action-primary custody for
  credential-label changes. Append
  `PasskeyManagementReauthenticationMigrationSource` after the complete installed
  passkey enrollment proof history before consumption. Original signed rows,
  consumed markers and migration checksums remain unchanged; deletion/signin
  actions are not selected and no management workflow is enabled implicitly.

- Accept the password core's adapter-neutral action request through the
  compatible `ActionPrimaryRequest` alias. Existing native source calls,
  fields, proof custody, diagnostic marker and serialization errors remain
  unchanged; consumers may now declare ports without a storage dependency.
  Reflected type ownership now points to `identity/password`.

- Admit exact self-only passkey registration-options and registration-verify
  action-primary custody. Their signed actions, native schemas and owners stay
  distinct; signin and credential management are not selected. Install the
  forward `PasskeyReauthenticationMigrationSource` after all selected password
  proof histories before atomic consumption. Existing signed proof bytes and
  one-use transaction ownership remain unchanged; no passkey workflow is enabled
  by this prerequisite alone.

- Add the closed anonymous-upgrade action to the existing permanent-account
  password-proof source and its forward-only consumption migration. Guest
  possession remains separate; this alone does not implement native upgrade.

- Compose explicit native phone-password recovery with original browser,
  distinct initiation/completion risk, delivered SMS and canonical reset link,
  independently confirmed TOTP, HIBP-screened replacement and atomic all-session
  revocation. Original retries/recovery retain their original plans and expiry.
  Install the selected kernel/password/session phone-reset histories and use
  the outbox adapter's phone-reset profile before enabling it; no HTTP route or
  weaker fallback is enabled by construction.

- Admit exact self-only organization archive/restore action-primary custody
  under the lifecycle schema. Apply the forward
  `OrganizationLifecycleReauthenticationMigrationSource` after every selected
  password suffix before consumption; existing proof bytes, purposes and
  one-use transaction ownership remain unchanged. Organization policy and
  effects still belong to its separately selected native workflow.

- Select verified-phone/password plus confirmed TOTP through
  `NewPhoneMFASigninService`, retaining distinct signed non-final phone evidence
  and exact original target/browser. Apply the forward phone-MFA primary suffix;
  existing email/username signatures stay unchanged and no session precedes TOTP.

- Map sealed joint phone-reset material through the canonical password writer
  without dropping its original proof, SMS, independent TOTP or native scope.
  Install `PhonePasswordResetMigrationSource` after existing password history
  before selecting this material profile. Emailed reset and password change
  remain separate. Native recovery admission, session effects and complete
  workflow acceptance are still required.

- Expose authenticated original replacement session, keyed destination and
  immutable challenge-lifetime metadata for transport admission. Reads create
  no challenge, proof use, debit, delivery or mutation and grant no current
  executable or historical-disclosure authority.

- Fence every phone-replacement keyed-history return with current account,
  credential and query authority, including concurrent completion after an
  initial absence observation. Historical receipts never imply fresh execution.

- Preserve one replacement command/OTP attempt per retry key, including
  wrong-code and lost-response recovery. New replacement send/completion
  schemas use canonical standard-retention identifier audit events; retained
  enrollment/removal history is unchanged.

- Compose verified-phone replacement through `NewPhoneChangeService`: send
  encrypted new-number SMS without changing the old phone, then consume a
  distinct fresh update proof and the original OTP atomically with replacement,
  retirement, required old-number notice and pending cascade. Retain actual
  independent email/password signin/reset owners and exact current factor,
  session/CSRF and protected-risk admission. Original code-free recovery neither
  repeats mutation nor renews authentication. Install the forward phone-change
  directory and proof-consumption histories before selecting this workflow.

- Admit exact self-only `identity.phone.update` action-primary proof custody
  independently of the SMS-request action. Reuse original proof/session binding
  and one-use admission. Install `PhoneChangeReauthenticationMigrationSource`
  after the selected phone proof history before consuming update proofs;
  installed migration bytes remain unchanged. These prerequisites alone enable
  no phone-change workflow.

- Compose fresh password-authenticated phone self-removal with exact current
  phone/factor authority, real retained email/password signin/reset owners and
  one encrypted old-number notice. Proof use, protected admission, removal and
  pending lifecycle effects are atomic; retained request custody supports
  original code-free outcome recovery. Install the forward proof-consumption
  and kernel phone-removal histories before selection.

- Require email/password signin, not a phone- or username-only owner, when
  retaining the recovery path for email or phone removal. Phone removal emits
  the canonical identifier-removal security action without a synonymous event.

- Adopt the public native phone SMS-code signin adapter and its matching phone,
  coordinator, factor and session owners. Existing password signin is unchanged;
  the public adapter can now be composed with genuine verified-phone enrollment
  without local module replacements.

- Select phone/password signin independently of email/username, retaining the
  canonical-number commitment in original pre-auth before discovery or password
  work. Resolve only the exact verified phone recipient and require known-empty
  native factor authority; phone-origin MFA continuation is not selected yet.
  Install the forward completed-record and session-purpose suffixes against
  exact predecessor histories. Preserve remember, atomic rehash, original
  metadata-only recovery and ordinary session read/logout through existing owners.

- Authenticate original phone enrollment destination and issued challenge
  lifetime for shared transport admission without creating a command mapping,
  consuming proof/code, charging an attempt or renewing retained validity.

- Add selected existing-account phone enrollment and consuming SMS verification
  through the existing native action-proof, session, MFA, authentication-risk,
  OTP, coordinator and identifier owners. Preserve original keyed issuance,
  cookie/bearer binding and code-free outcome recovery without renewing session
  authority. Adoption requires explicit phone policy, independent retained keys,
  actual counted/audited authentication risk and the native owners' migrations;
  append `PhoneReauthenticationMigrationSource` after the installed action-proof
  history before enabling enrollment. Retained proofs and historical migration
  bytes remain unchanged; other phone workflows remain unsupported.

- Extend explicitly selected action-bound password admission to self-only phone
  verification enrollment. Preserve original signed proof/session custody,
  freshness, one-use consumption and stored framing; other phone actions remain
  unsupported.

- Add explicit `NewUsernameMFASigninService` for username/password followed by
  confirmed TOTP. Preserve original username/browser/remember custody and
  current name, credential and factor epochs, with no session before completion.
  Install the forward `UsernameMFAMigrationSource` after password history and
  the matching MFA continuation suffix. Existing factories keep their behavior.

- Add explicit coexisting email/username registration confirmation routing from
  authenticated persisted issuance origin. The shared route selects only its
  original native owner; missing or ambiguous origins deny without fallback.

- Adopt the public opt-in username HTTP integration in the native consumer
  graph, preserving original cookie/proof/key recovery after identifier-session
  invalidation. Native workflow APIs and stored command formats are unchanged.

- Add explicit keyed self-service username rename using existing action-bound
  password proof, current MFA authority, protected risk/counters and the sole
  coordinator. Display-only edits preserve verification; canonical changes
  retire the previous name for thirty days. Both invalidate identifier-bound
  sessions. Original retries/recovery are metadata-only; cookie selection
  additionally binds its issued CSRF synchronizer.

- Add explicit native advisory username availability with actual durable
  PostgreSQL quotas, canonical fail-closed risk audit and primary reservation/
  cooldown reads. Server-generated attempts prevent caller replay from evading
  quota. Unknown risk, unavailable counters/audit/storage and cancellation deny;
  this selection creates no reservation, user or authentication session.

- Add explicitly selected, action-bound password reauthentication admission for
  username update and organization ownership transfer. Preserve the verified
  actor independently of the target, exact signed provenance and original
  freshness across restart; consume the existing one-use proof atomically with
  protected effects. Append `ActionReauthenticationMigrationSource` after the
  installed password history before selecting either operation. Existing email
  admission and installed migration bytes remain unchanged.

- Add explicit username-password signin through the existing native password,
  risk, factor and session owners. Require a separately verified email and
  known-empty MFA; preserve original action/flow, remember choice, current name
  authority and atomic hash upgrade. Append forward password/session purposes;
  restart recovery returns metadata without reissuing credentials. Nil keeps
  email signin unchanged. The MFA constructor rejects unsupported username
  selection at startup; username HTTP, availability and rename remain unselected.

- Snapshot selected username policy values at signup/signin construction so
  later replacement of caller-owned policy storage cannot change frozen rules.

- Add explicit `SignupConfig.Username` for required-email username registration
  using the existing password engine and one transaction. Preserve raw retry
  intent, exact operation/flow and comparison profile through verification,
  neutral collisions and recovery. Nil keeps legacy password signup unchanged;
  username signin, availability, rename and HTTP composition are not supplied by
  this registration selection.

- Adopt comparison-bound identifier and original username password custody
  contracts while preserving authenticated historical signup-input decoding.
  Native username authentication remains in development; existing password
  signup and recovery retain their original stored scope and canonical bytes.

- Add independently selected new-address link confirmation hooks, including
  configured TOTP changes. Rejection precedes reservation; observer failure
  preserves committed primary/session/notification effects and recovery while
  withholding the address. Existing verification-only hook selection is unchanged.

- Add optional ordered before/after callbacks to original-signup and managed
  pending-address link verification. Run outside protected SQL, preserve known
  commit/recovery on observer failure and withhold confidential projections.
  Defaults, scanner validation, replay and recovery remain callback-free.

- Explicitly continue registration verification into pending TOTP using the
  original signup browser, remember choice, consumed parent and deadline.
  Only actual factor completion can issue a session; defaults remain unchanged.

- Independently select original-browser registration verification followed by
  a separately committed email-possession signin. Recover original remember
  policy from encrypted signup custody; require current counted risk, explicit
  authorization and known-empty MFA. Preserve known verification success when
  login fails, and never mint or redeliver credentials on replay/recovery.

- Add explicitly selected TOTP-protected primary-email change through
  `NewEmailTOTPPrimarySource`. Original signed factor proof, session family,
  enrollment/generation and earliest deadline remain binding through delivery
  and confirmation. Request effects consume the proof atomically; retries and
  recovery return original metadata without renewing authority. Existing
  password/known-empty-MFA profiles still reject enrolled accounts.

- Prepare the original old-mailbox notice for explicitly selected first-primary
  OTP establishment. Authenticate the committed sole-verified change policy;
  existing replacement-only preparation remains unchanged.

- Expose the original native change-notice participant and bounded preparation
  for OTP composition. Current exact confirmation authority authenticates the
  committed old-address policy before rendering; no caller mailbox, SQL staging
  or notification send occurs at this preparation boundary.

- Read authenticated original email-change custody independently of a delivered
  link through `ReadChangeOrigin`. Preserve original intent, session, versions
  and validity under current disclosure policy without issuing or consuming.

- Explicitly compose administrative email removal using the actor's original
  fresh password proof and target-specific permission. Preserve target signin/
  reset eligibility and atomic revocation/cascade while leaving actor authority
  unchanged; retain original keyed replay and uncertain-commit recovery.
  Recheck exact target permission for unfinished retained preparation without
  invoking application policy under database locks or altering terminal replay.

- Bind an explicit versioned replacement primary to original safe-removal
  custody, replay and the same protected mutation; stale or substituted
  replacement intent cannot reuse an outcome or renew verification freshness.

- Compose safe password-authenticated email removal with actual selected signin
  and reset owners, compatible authority/hash policies and known-empty MFA.
  Preserve original keyed proof/session custody, conserve a usable verified email,
  retire only unused target grants and atomically invalidate old identifier
  authority. Exact retries/recovery retain original pending cascade correlation.

- Compose supported envelope v2 custody and matching public native participants.
  Callers supplying envelope/keyring services must use `/v2` types; stored
  ciphertext, original authority lifetimes and transaction ownership stay intact.

- Use current public workflow, HTTP and native participants with matching
  primitive-major values; retain original credential, proof and journal custody.

- Adopt identifier v2 input and normalization types through public source
  dependencies. Callers sharing these typed values must use `go-identifier/v2`;
  stored profile/version bindings and selected workflow behavior are unchanged.

- Adopt capability v2 public proof/grant types and explicit trusted issuer
  policy. Update capability imports and issuer-owned keys/configuration; token
  framing and native transaction/recovery ownership remain unchanged.

- Add opt-in durable keyed email add/resend/change requests. Matching retries
  restore original encrypted command/address, proof/session and counter intent
  before live reads, returning the original result without signing or delivering
  again. Changed submitted intent conflicts. New addresses are server-selected;
  native unkeyed APIs, one-use consumption and transactional ownership stay intact.

- Add a shared email-confirmation router over the actual signup and managed-add
  owners. Authenticate signed profile and persisted issuance before choosing
  exactly one source; preserve exact replay without failed-source fallback,
  proof consumption during classification, new signing authority or auto-login.

- Supply change-confirm transport rate metadata from the exact original native
  change request. Verification-only service/caller selection cannot borrow it;
  the read preserves original grant lifetime and does not consume or authorize.

- Complete native new-address confirmation with atomic primary selection,
  identifier-session invalidation and old-address notification. Require explicit
  `ChangeProfile` and notification configuration for change-request. Preserve
  original proof/callback/policy, exact metadata replay and proof-free request/
  confirmation recovery; rollback cannot expose successful effects or revive an
  aborted grant. This selected profile issues no replacement session.

- Replace pending email links through explicit fresh-password resend with a
  durable mailbox-family cooldown, atomic successor delivery and predecessor
  invalidation. Scanner reads remain non-consuming; confirmation retains the
  acknowledged successor versions. Proof-free request recovery discloses only
  original scoped metadata. Zero ResendInterval leaves replacement disabled.

- Supply authenticated management grant identity/lifetime for native HTTP rate
  selection without charging counters or granting use. Confirmation retries keep
  original audit correlation despite fresh transport attempts, while changed
  protected intent remains fenced by the complete command fingerprint.

- Confirm original managed-email links through the native coordinator with
  atomic address verification, one-use consumption and audit/lifecycle effects.
  Preserve exact-command metadata replay and proof-free scoped recovery; source
  credential/authorization invalidation denies inspection and execution. This
  verification-only profile does not change the primary address or issue sessions.

- Authenticate original encrypted managed-email intent for current confirmation
  authority and expose non-consuming boolean link inspection. Check current
  issued state, account, address versions, original factor generation, callback
  and mandatory providers without refreshing the original credential lifetime.
  Inspection neither consumes a proof nor authorizes the pending confirmation.

- Add native password-origin managed-email request composition. Use original
  fresh proof, known-empty MFA and protected risk/counters to attach a pending
  address with original one-use issuance and encrypted delivery in the existing
  journal/coordinator. Retained generation is restored, never replaced on retry.
  No session, automatic signin, resend or confirmation endpoint is implied.

- Add native original-password reauthentication admission for selected email
  add/change/removal actions. Bind exact actor/session/action and command intent,
  enforce explicit bearer or cookie/CSRF policy, and consume the existing proof
  record atomically through the email owner's coordinator Work. Opt-in
  `EmailReauthenticationMigrationSource` extends consumption with version 9
  without rewriting the eight existing migrations or enabling an HTTP feature.
  This primary port does not implement email domain, factor/risk or recovery
  policy; those remain required in the owning email workflow.

- Optionally attribute password-change screening to the original native
  command and signed verification proof, with a trusted configured policy ID.
  Existing collectors and the default keyed profile retain their original
  behavior and fingerprint. Native replay/recovery does not repeat screening.

- Inspect original unused emailed-reset issuance against current recipient,
  credential, account, authorization and MFA generation without mutation or
  password work. Used, expired, unissued and ineligible proofs expose no
  positive state; unavailable owners deny. Expose distinct trusted inspection
  quota metadata without treating historical provenance as current permission.

- Keep cross-owner workflow acceptance in the downstream reference module so
  testing the password adapter no longer requires a cyclic reference dependency.

- Allow explicit password-first OTP method selection while preserving the
  TOTP-only default. Native challenge creation fences a confirmed selected
  factor; OTP requires its exact verified identifier/channel versions. Missing
  OTP storage, unrelated TOTP and changed recipients cannot issue an OTP child
  or consume the browser. OTP verification/session composition remains pending.

- Restore original enable/session/synchronizer custody only under the distinct
  native OTP enrollment-confirmation schema. Keep exact consumed-parent proof
  attribution and primary freshness without another proof consumption or login
  grant; borrowed OTP/CSRF never enters scalar command or recovery output.

- Restore original consumed enable/session/CSRF custody through the selected
  native pending-OTP send port. Sending cannot consume primary proof again or
  renew its original freshness; the distinct MFA send schema remains required.

- Admit exact one/all-factor disable in the selected native email-reset recovery
  fence. It checks current viable recovery in the MFA owner's protected Work,
  never translates disable to update authority or issues a reset itself.

- Provide a narrow native email-reset recovery source for protected TOTP
  removal. Require actual configured request/completion dependencies, current
  verified email and unambiguous usable password authority in existing Work;
  a second password reference denies even when disabled. The source neither
  issues a reset nor opens another transaction.

- Allow explicit TOTP/recovery-code password-MFA continuation selection while
  preserving TOTP-only defaults. Methods are frozen into the signed original
  continuation and share its attempt budget; selection does not verify a factor.

- Bind the original signin identifier and verification versions into non-final
  password-MFA evidence. The native completion reader returns only its current
  exact verified recipient, denying identifier replacement or epoch changes.

- Recover password-first MFA attempts through the original password-free
  correlation and browser possession. Preserve committed challenge ID/expiry
  without proof redelivery, reconcile ambiguous outcomes using existing owners,
  and retain pending and failed history without rerunning credential work.

- Add opt-in native password-first TOTP challenge creation. Successful password
  comparison commits a non-final signed primary, original browser consumption,
  continuation and child issuance atomically with audit/lifecycle effects and
  any required hash upgrade. No session is issued before factor completion;
  challenge recovery, final password-origin completion and HTTP wiring remain
  in development.

- Keep required-MFA password comparison evidence separate from completed signin
  proofs. Use domain-separated non-final signing and closed original framing;
  reject signature retagging, changed credential versions, foreign scope and
  retired keys. Persistence and final factor admission remain native workflow
  responsibilities; comparison evidence never grants a session by itself.

- Fence cookie MFA enable's original synchronizer under the same primary-session
  locks as proof consumption and enrollment. Original snapshots and commands
  distinguish cookie from bearer custody; restoration cannot drop CSRF or use
  an unconfigured/retired key. Existing bearer enrollment remains supported.

- Restore original enable session and synchronizer for the distinct TOTP
  enrollment-confirmation schema. Reject use as URI disclosure or a second
  verification-proof consumption. This admission port does not verify the code,
  activate a factor or implement the required session effects.

- Restore original MFA enrollment custody for a distinct URI command with exact
  source-session possession and retained synchronizer-key matching. Protected
  admission additionally fences the committed parent enrollment's immutable
  proof-use record. URI custody cannot consume verification again; original
  freshness is retained. Factor reveal consumption and transport remain pending.

- Select a frozen retained session-CSRF key profile for pending MFA management
  without mutating the original primary source. Invalid or duplicate key
  versions deny setup. Native URI management admission remains unfinished;
  selecting keys alone grants no secret-disclosure authority.

- Fence original primary authority during MFA enrollment preparation without
  consuming it, then repeat admission during protected proof use. Expose the
  earliest original freshness deadline and native proof-marker reconciliation
  for coupled, secret-free MFA recovery.

- Expose the native MFA enrollment primary port with explicit original-session
  matching and bounded provenance snapshots for authenticated keyed preparation.
  Restore checks original bearer possession without renewing proof or session
  times; protected SQL still owns current authority and atomic proof use.

- Provide a password-owned MFA enrollment primary-admission source with opaque
  original custody, exact signed reauthentication, current primary/session
  fences and the shared atomic one-use consumer. Original primary freshness
  cannot be renewed by activity or lookup. This adapter is not an enrollment
  endpoint; native factor effects, browser CSRF and workflow policy remain
  independently required in the registered MFA participant.

- Append migration 7 to permit atomic one-use password reauthentication
  consumption by `identity.mfa.enable`, retaining original password-change
  receipts, command foreign keys and consumption uniqueness. Other consumer
  purposes and partial markers still fail closed. This storage extension alone
  does not authorize or provide an MFA enrollment workflow.

- Defer command-owned velocity during native password-change screening and
  hashing while retaining mandatory atomic counter reservation. Keyed retries
  and primary-time checks reuse original provider evidence without renewing
  freshness. Existing policies without a velocity signal retain their behavior.

- Select `SignupConfig.AuthorizationNamespace` to initialize the new user's
  authorization epoch atomically with registration, password, factor authority,
  verification grant and delivery. Use the namespace consumed by session
  admission. Neutral collisions and recovery never initialize or reset epochs.
  Empty retains legacy registration-only preparation identity; selected profiles
  have distinct custody and require the authorization owner's installed history.

- Add explicit reset screening attribution using the immutable original command
  and authenticated issuer challenge. Select `ResetConfig.CollectReset` instead
  of `Screening.Collect` for observed provider/audit composition. Foreign proof
  or scope never reaches the collector; recovery restores original output
  without recollecting. Legacy collector profiles retain their original digest;
  switching collection modes changes custody identity and cannot reuse retained
  preparations under the other mode.

- Authenticate original issued reset subject, credential and challenge lifetime
  for transport admission through the configured current query policy. Foreign
  tenant/target/action or stale policy denies without returning source metadata.
  This read grants no use; completion repeats primary authority and atomic use.

- Expose the frozen reset-request destination parser for shared HTTP rate
  admission without account, factor, issuer or delivery lookup. Invalid or
  canceled input returns no destination; native reset retains all authority.

- Compose public reset request and proof-free request recovery with keyed
  original-intent correlation, primary credential/factor admission and encrypted
  issuer/delivery checkpoints. Matching retries do not issue/send again;
  missing or factor-ineligible recipients receive the same acknowledgement
  without issuance. Select `ResetConfig.Request` and install its owner histories;
  nil preserves completion-only composition. Reset HTTP remains in development.

- Prepare reset grants into original encrypted email delivery and issuance
  custody without exposing a bearer or sending before commitment. Preserve
  recipient, callback, factor, authority and expiry bindings across restoration.
  Public request initiation/recovery and reset HTTP remain in development.

- Add native public reset completion and proof-free command recovery using
  issuer-owned provenance and current credential/factor authority. Replacement,
  session revocation, one-time use and required audit/lifecycle effects share
  the protected transaction. Original retries retain their generated verifier;
  proven rollback retains its dependency failure and terminally releases the
  original proof. Public reset request, delivery and HTTP remain unfinished.

- Retain code-free original reset predecessors inside encrypted preparation
  output so retries need not select a new aggregate version after commitment.
  Bind output to the immutable command, configuration and original generation;
  reconstruction still requires original password/proof fingerprint matching.

- Compose native reset completion with real credential replacement, required
  session revocation and atomic one-use/audit/lifecycle owners. Preserve encrypted
  preparation and original replay without hashing again. Public request,
  delivery and reset HTTP/service orchestration remain in development.

- Bind native reset verifier generation to original proof custody and signed
  credential/factor scope. Reuse counted Authentication admission and shared
  HIBP-before-hash screening without renewing original evidence. Restore the
  original verifier and signed admission from encrypted preparation output
  without regeneration or resurrection of terminal proof custody. Public reset
  orchestration and HTTP exposure remain in development.

- Extend the existing original-command material CAS and hash-free effect history
  to the distinct native reset-complete operation. Preserve password-change
  behavior and installed migration bytes; forward migration 6 admits reset
  receipts without adding another intent journal. No hash-only reset endpoint is
  registered. Full native/public reset composition remains in development.

- Initialize authoritative known-empty MFA state atomically with genuine new
  password accounts. Neutral signup and rollback do not create factor state;
  existing accounts remain unknown. Install the MFA authority migration before
  native signup. Password-reset orchestration remains in development.

- Adopt opt-in keyed browser signup HTTP composition with native required-email
  verification and strict PostgreSQL admission. Preserve original retry-key,
  flow/device and schema-field custody; do not manufacture sessions or disclose
  existing accounts. Immediate-session/MFA signup remains unsupported.

- Expose native signup address normalization for split rate admission without
  account lookup, password work or live-flow requirements. Original keyed
  retries remain usable after flow consumption or deletion.

- Adopt opt-in browser password signin HTTP composition with the native service
  and strict PostgreSQL admission. Preserve original remember/callback custody,
  fresh-only cookie/CSRF delivery and credential-free restart recovery.

- Expose original-flow-authenticated signin identifier normalization for split
  IP/identifier rate admission without account lookup, password comparison,
  risk charging, pre-auth consumption or session issuance.

- Adopt selected original-signup email confirmation HTTP composition with the
  native service and strict PostgreSQL rate owner. Preserve fresh address
  disclosure, metadata-only replay and proof-free original-command recovery.

- Expose authenticated original signup-link subject, signed grant ID and
  immutable lifetime for verification-rate composition. Preserve current query
  policy and callback binding, returning no mailbox or partial metadata on
  failure. Historical consumed provenance grants no permission to reuse a proof;
  confirmation remains the owner of current checks and atomic effects.

- Bind typed email confirmation/recovery to the existing native coordinator.
  Fresh successful confirmation returns an exact-version verified address after
  current disclosure policy and a primary read. Replay/recovery stay metadata-
  only; later disclosure failure preserves known commitment without payload.
  Existing receipt APIs remain compatible and this profile issues no session.

- Confirm original signup email links explicitly through native proof-bound
  counters and atomic capability, address, audit and lifecycle participants.
  Scanner validation remains read-only; same-command replay preserves the
  original receipt, and proof-free recovery uses current disclosure policy.
  Select `SignupVerificationConfig.Counters` and install the forward kernel
  email-verification and risk verification-counter migrations. This initial
  require-verified profile creates no session or additional delivery.

- Inspect delivered signup verification links through scanner-safe public
  validation. Require an issued unused proof, original callback and current
  active account/pending identifier without consuming, renewing, mutating or
  issuing a session. Return only boolean eligibility; later confirmation must
  repeat admission and commit atomically. Historical origin reads stay separate.

- Authenticate original registration email-verification intent through the
  native signup owner under current confirmation caller policy. Preserve signed
  issuance, encrypted input, original expiry and retained replay-key provenance
  without requiring the original cookie/password or a live pre-auth flow. Reads
  neither mutate nor consume; the complete confirmation workflow remains pending.

- Fix interrupted-signup password reconciliation through the bounded kernel
  row API. Preserve nullable credential evidence and deny contradictory
  material; missing issuance evidence still leaves the whole command pending.

- Add native public required-verification signup and password-free original
  recovery. Keep account, password material, flow consumption, verification
  issuance and encrypted delivery atomic; matching retries do not regenerate.
  Suppress occupied identifiers without exposing accounts or issuing grants.
  Recovery authenticates retained input and original cookie after flow deletion
  and never redelivers credentials. Immediate-session/MFA signup remains pending.

- Keep original signup password and cookie custody distinct from the generated
  verifier. Native preparation uses the kernel's existing journal before hash
  generation and restores the original encrypted risk, verification issuance
  and delivery for atomic account/material/flow effects. Complete public signup
  orchestration and password-free recovery remain in development.

- Recheck original signin risk admission at the same authoritative observation
  as the session and credential bounds, without invoking configured risk clocks
  under SQL locks. A frozen evaluator clock cannot admit expired original facts
  after audit/outbox waits; stale admission rolls back issuance.

- Add original-command password material persistence for native registration.
  Require the exact active transaction and newly created account, identifier
  and password reference; preserve the prepared verifier unchanged and roll
  back material with the account on failure. Public signup orchestration and
  password-free signup recovery remain in development.

- Upgrade successfully compared obsolete password hashes inside the original
  backend signin transaction. Bind salted replacement material to the keyed
  command, atomically advance credential material/reference and independent
  authority versions, and issue only a successor-bound session. Preserve original
  remember/risk/policy/expiry and password-free historical recovery; failures
  roll back hash and session effects together. MFA continuation remains pending.

- Add native backend password-signin orchestration through exported Go APIs,
  including canonical email discovery, enumeration-neutral verification,
  original cookie/intent admission and atomic proof/session/audit effects.
  Preserve browser or persistent cookie policy and deliver bearer/CSRF once
  after commit. Password-free restart recovery discloses only authorized
  original history, including after session payload cleanup. This development
  profile requires verified email and current-policy single-factor material;
  atomic rehash, MFA continuation and remaining lifecycle profiles are pending.

- Add immutable native password-signin signing-key custody without exposing a
  public signing operation or private material. Keys copy consistent Ed25519
  input and reject unsupported authentication profiles. Native transaction
  execution now persists original authentication, pre-auth consumption, session
  and synchronizer with required audit/outbox, and gates reveal-once delivery
  on a new successful commit. Expired delivery preserves committed history
  without revealing credentials. This does not yet
  supply a complete login service or atomic hash-upgrade workflow.

- Add bounded primary reading of immutable committed original password-signin
  records through Authentication's existing SignInSource contract. The additive
  migration preserves existing password material and reauthentication history;
  closed decoding retains original signatures, versions and times. This source
  does not sign, authenticate, issue sessions or supply a public record setter.

- Qualify protected cookie verification through selected HTTP and real primary,
  password, rate and proof owners. Return the stored signed original without
  renewing session or synchronizer state; reject invalid custody/password
  without success effects. Cookie password change consumes the signed proof
  located by the verification response. Browser and full release remain pending.

- Add explicit native cookie password verification with frozen dedicated
  synchronizer keys and exact primary session/family admission in the existing
  atomic proof/audit/outbox transaction. Rotation after lookup denies, including
  unchanged session versions; concurrent proofs preserve the synchronizer.
  Bearer APIs remain unchanged, and recovery remains proof-free. HTTP pending.

- Qualify selected bearer password verification with original signed browser
  correlation through real PostgreSQL primary, atomic rate and proof owners.
  Missing device custody denies before rate admission; committed HTTP results
  preserve the original signed proof while session and atomic effects retain
  native lifecycle behavior. Cookie verification and full release remain pending.

- Bind existing native password reauthentication to the portable verification
  port without changing direct service signatures. Forward original bearer,
  password and target once; reject incomplete or foreign recovery scope instead
  of discarding it. Original outcomes and proof-free recovery are preserved.
  Cookie-protected verification and optional verification HTTP remain pending.

- Qualify cookie password change through the optional Feature and selected
  router with native PostgreSQL owners. Validate original committed/replayed
  outcomes, pre-command conflict and missing-CSRF denial against the selected
  OpenAPI responses without introducing consumer transaction or handler glue.

- Document optional cookie password-change HTTP composition using native
  primary session/proof and atomic rate owners. Preserve the same protected
  journal, original retry key, replay and pre-command conflict semantics;
  HTTP feature selection and full lifecycle/release remain in development.

- Bind the strict native cookie password-change profile to the portable cookie
  Change/Recover port. Forward the original nested retry key and opaque CSRF
  token without selecting bearer fallback or transferring secret custody.
  Existing direct signatures remain supported; optional HTTP remains pending.

- Clarify native cookie-change restart and recovery: retain original eligible
  CSRF keys for receipt replay, while retired keys deny replay and changed
  token intent conflicts under the original retry key. Session continuation
  preserves historical authentication, lifetime and synchronizer state;
  disclosure of a committed receipt after source revocation renews no authority.

- Add an explicit keyed cookie password-change profile with required opaque
  session CSRF custody. Validate exact synchronizer state under the existing
  primary fences before preparation admission and mutation; rotation between
  observation and execution denies without consuming the proof. Cookie and
  bearer request intents are separated, and CSRF bytes are never persisted.
  Existing bearer/unkeyed APIs remain unchanged. Portable cookie/HTTP wiring
  and full lifecycle/release qualification remain in development.

- Bind the native keyed password-change workflow to the portable password
  Change/Recover port without changing existing direct service signatures.
  The request's required retry key reaches the original journal unchanged;
  keyless input cannot select an unkeyed fallback. Original unknown, committed
  and recovered outcomes retain their native meanings. Optional HTTP can now
  consume the core contract without importing this adapter.

- Add opt-in keyed authenticated password change on the existing kernel journal.
  Matching retries retain the original encrypted preparation and credential
  outcome; changed password, proof or network intent conflicts without repeating
  screening or charging counters. Original risk/proof expiry bounds blocked
  work, and ambiguous commits use code-free recovery. Retain namespace/HMAC
  configuration and decrypting local keyring keys; install kernel request-key,
  preparation, admission-preparation and counter-preparation histories. The
  existing unkeyed service remains supported; HTTP and full password lifecycle
  and release qualification remain in development.

- Compose native password-change session preservation, revoke-other and
  revoke-all in the original protected transaction. Freeze trusted choice and
  whole-set cap in each command; zero configuration retains strict revoke-all.
  Continued bearers use current credential versions for fresh reauthentication
  without rewriting historical login, freshness, lifetime or CSRF custody.
  Reconcile retained session effects alongside password/proof recovery. Install
  the session CSRF/OTP/credential-continuation/password-change histories before
  enabling this service. Other-factor preservation and full lifecycle/release
  qualification remain in development.

- Add native authenticated password change with original signed-proof validation,
  HIBP screening, current-password reuse denial and protected counter admission.
  Consume the proof with password material, credential authority, audit and
  lifecycle effects in one transaction; rollback preserves proof availability.
  The initial strict profile invalidates all prior credential authority, including
  the source session. Code-free original-outcome recovery does not repeat
  provider work or password submission. Install additive password migration 4
  and the selected native risk counter histories. Selective session preservation,
  reset/administrative flows and full lifecycle/release qualification remain
  in development.

- Add native single-factor password reauthentication using the original bearer,
  counted/audited abuse admission and current locked primary owners. Commit the
  original signed proof, required audit and lifecycle event together without
  creating or extending sessions. Exact configured targets and capped original
  lifetime deny scope expansion. Code-free outcome recovery never redelivers a
  proof; unknown outcomes must not be automatically retried. Install password
  migration 3 and the selected kernel/session/authorization/audit/outbox histories.
  Protected atomic consumption, other factor profiles and complete password
  lifecycle/release qualification remain in development.

- Add bounded primary retrieval of original signed password reauthentication
  records through authentication's public source contract. Pending, aborted,
  absent, foreign and malformed records expose no partial proof or renewed
  freshness. Install additive password migration 3; native issuance, current
  authority checks, atomic consumption and retention remain in development.

- Add native existing-password material replacement through the original
  coordinator transaction. Require exact current issuance parameters, lock and
  CAS the owned predecessor, and retain hash-free original-command evidence.
  Legacy material remains readable and may be replaced without changing its
  encoding first. Install additive password migration 2 and kernel replacement
  history. Reauthentication/HIBP/session and complete lifecycle workflows remain
  under development; no independent setter or authenticated endpoint is added.

- Add forward-only password material storage and bounded canonical-account
  primary reads that preserve exact hash encoding and full credential versions.
  Consistent kernel eligibility and material/version checks prevent partial
  positive results; the public core can compare real stored credentials.
  Coordinated mutations, complete lifecycle and release qualification remain
  in development. No independent setter or consumer workflow is provided.
