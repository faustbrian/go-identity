# Changelog

## Unreleased

- Every time range check bounds the year in UTC. A time inside year 9999
  only in its own zone, which is year 10000 in UTC, is now refused like its
  UTC instant. Behaviour is unchanged for UTC inputs.

- Session issuance refuses a trusted clock whose UTC year falls outside 1
  through 9999, the time authorization receives. A clock such as
  9999-12-31T23:00-05:00 previously reached authorization as year 10000.

- `OriginalMFADeviceGrantAdmission` and `OriginalMFADeviceIssuanceAdmission`
  derive the device poll's and device issuance's owner expectations from a
  source session that completed password/MFA with TOTP, OTP or a security
  key, keeping the client's command and adding the factor generation. A
  single-factor, recovery-code, organization or passkey source is refused;
  the single-factor derivations still refuse every MFA source.

- The password MFA action session guard and the disable session effect
  admit security-key disable (disable schema `mfa-security-key-disable`),
  the effect only under factor.removed.v1. Add
  `PasswordActiveTOTPPrimarySource.PrepareSecurityKeyDisable`, the
  current-session custody for that disable.

- Add `NewMFAPasswordOTPCompletionEffectWithLastLoginMethod` and
  `NewMFAPasswordSecurityKeyCompletionEffectWithLastLoginMethod`. They record
  advisory `otp` or `security-key` last-login observations for the completed
  email/password session in the original completion transaction, as the TOTP
  completion records `totp`. The policy must allow that method; the ordinary
  constructors still record nothing.

- An OAuth signin's MFA challenge browser may enter the recovery-code
  completion profile beside TOTP, never the remembered-device profile.
  RequireMFAOAuthConsumedPreAuthRecoveryAttempt applies its fence in the
  counted recovery-code callback, before any shared-budget charge.

- The password MFA action session guard and the factor-update session
  effect admit the self-service security-key removal (factor-update
  schema `mfa-security-key-remove`); the effect admits it only as a
  removal. Add `PasswordActiveTOTPPrimarySource.PrepareSecurityKeyFactorUpdate`,
  the current-session custody for that removal.

- Add OAuthMFAIssuanceV2MigrationSource: the OAuth MFA issuance purposes
  under `session_issuances_purpose_oauth_mfa_v2`. Its expansion records the
  predecessor it extended, and cutover drops only that predecessor, refusing
  unchanged when another expansion replaced it in between.
- Add ParseCheckValueSet: the fail-closed reader of a text CHECK's admitted
  values behind RequireOAuthMFAIssuanceSchema, exported for readiness checks
  on other columns. Only equality and `= ANY (ARRAY[...])` disjunctions
  parse; any other shape refuses.
- Deprecate OAuthMFAIssuanceMigrationSource in favour of
  OAuthMFAIssuanceV2MigrationSource: its cutover drops whichever single
  other purpose constraint exists. Its steps are unchanged.
- Add OAuthMFAIssuanceMigrationSource: extends the sole session_issuances
  purpose constraint, which must already admit `identity.oauth.callback`,
  with the four MFA completion purposes under
  `session_issuances_purpose_oauth_mfa_v1` (expand NOT VALID, validate,
  cutover), so OAuth MFA completions can issue sessions in graphs without
  the native MFA issuance history. RequireOAuthMFAIssuanceSchema refuses
  startup (ForbiddenError) until the sole validated purpose constraint
  admits the OAuth signin and all four MFA completion purposes.
- `PasswordActiveTOTPPrimarySource` implements
  `mfapostgres.SecurityKeyStepUpPrimarySource`: step-up options and verify
  authenticate the caller's current cookie and synchronizer (options as a
  definite proof denial), and the action session guard admits the exact
  `mfa-security-key-step-up-options` and `-verify` schemas. The options
  command is record-free.
- Add RequireMFAOAuthConsumedPreAuth and
  RequireMFAOAuthConsumedPreAuthAttempt: TOTP completion of an OAuth signin
  that required MFA fences the original signin browser, which the signin's
  committed MFA challenge consumed, as password completion fences the
  browser its signin consumed.

- Add NewMFAOAuthSecurityKeyCompletionEffect: an identity/oauth signin that
  required MFA can complete with a verified security-key assertion, beside
  TOTP, OTP and recovery codes, under the same OAuth provider credential
  fences.

- Enterprise-signed-in callers (SAML, OAuth2, OIDC) can revoke their other
  sessions and all their sessions. `RevokeSetExecutorConfig.SSOOIDC` selects
  OIDC callers, and `NewCookieRevokeSetExecutorWithSSOSAML` and
  `NewCookieRevokeSetExecutorWithSSOOAuth2` build the cookie set executor
  for SAML and OAuth2 callers, as the revoke-one constructors do. An MFA or
  enterprise caller's set is admitted through its recorded original
  authority, as revoke-one fences that record, and an organization-bound
  caller's selected organization is fenced in the set's Work as revoke-one
  fences it: the family lock before the session locks, then the
  organization's current session authority.
  `RevokeSetExecutorConfig.OrganizationPassword` and
  `OrganizationMFAPassword` select organization-bound password/MFA callers,
  as they do for revoke-one. The module pins postgres and mfa/postgres
  e1c9fb177.

- RetireAssertionOneTapPreAuth also retires a Google redirect-mode One Tap
  original, beside a direct-assertion one, so a redirect start that selects a
  provider epoch can be retired after a provider disable.
- Add OrganizationMFAPasswordFactorRecordMigrationSource: storage admits
  password/OTP (schema 19) and password/security-key (schema 23) bearer
  session records that carry a selected organization. Install it right
  after OrganizationMFAPasswordRecordMigrationSource; it extends exactly
  the organization MFA password constraint pair in three zero-downtime
  stages (expand NOT VALID, validate, cutover) at Version..Version+2 and
  refuses to expand unless that pair is installed and validated. Selected
  recovery-code, cookie and trusted-device records stay refused.

- Add NewTrustedDeviceCompletionEffectWithLastLoginMethod and its phone
  variant: a remembered-device sign-in records its primary method
  ("password", "username" or "phone-password"), never a factor. The
  password/TOTP last-login preference owner also admits remembered-device
  password sessions, fencing their original TOTP factor.

- Add NewIdentifierPasswordSigninEffectWithLastLoginMethod for username and
  verified-phone password sign-in, and
  NewMFAPhonePasswordTOTPCompletionEffectWithLastLoginMethod, so those
  sessions and the phone TOTP completion record the last-login method.

- The password/MFA last-login preference executor, organization selection
  and `NewOIDCEndSessionEffect` admit sessions completed with OTP or a
  security key as well as TOTP, fencing the recorded factor through that
  factor's own fence. Recovery-code and other completions stay refused.
  With OrganizationMFAPasswordFactorRecordMigrationSource installed, OTP and
  security-key sessions can also select an organization, not only clear one.

- Add NewMFAPhonePasswordSecurityKeyCompletionEffect: verified-phone
  password sign-in completed with a security key persists the
  password-primary security-key session (schemas 23/24) for the original
  phone flow and verified phone recipient only.

- Add RotationExecutorConfig.PasswordSecurityKey: password/security-key
  sessions rotate like other password MFA sessions, with the confirmed
  security-key factor and account factor generation fenced in the rotation
  Work. Rotation never renews authentication.

- Revoke-one carries a different password MFA caller as a compact
  reference (session ID, version and canonical record digest) when both
  records exceed the command's field bound. Work re-reads the caller,
  requires its exact version and digest, and repeats the caller checks;
  the final commit check resolves it again.
- RevokeSetExecutorConfig.MFAPassword admits password MFA callers to
  revoke-other and revoke-all. The caller's directory, credential, policy
  and recorded factor are fenced in Work, and the successor keeps its MFA
  authentication.

- A failure at the caller's deadline is reported as a deadline even when the
  driver cancels before the context's timer fires, through
  `identity.CallerCause`; it was reported as unavailable.

- Add `OrganizationDeletionSessionConsumer`, the session consumer of an
  organization deletion. Inside the caller's transaction it revokes, in
  bounded passes, the active sessions whose active organization is the
  deleted one, and once none remain seals an applied acknowledgement whose
  checkpoint is the organization's credential epoch, which already denies
  every session bound to that organization. The caller records it with the
  organization owner in the same transaction. `RevokedSessions` pages the
  revoked sessions for cache invalidation. The consumer reads the
  organization's credential epoch under a share lock from the organization
  owner's table in the same database, and
  `OrganizationDeletionSessionIndexMigrationSource` adds the concurrent
  partial index both reads use.

- Add `Repository.RequireSessionRevoked`, a proof inside the caller's Work
  that one exact session of a user is durably revoked, whatever revoked it,
  holding the row FOR SHARE; a missing or active session is refused. Add
  `SessionRevocationFinalMigrationSource`, a trigger that refuses moving a
  session from revoked back to active, so the proof cannot be undone.

- The session and session-cache anonymization completion sources wrap
  `ErrUserAnonymizeCompletionPending` while no acknowledgement is recorded,
  keeping `ErrRecordAbsent` in the chain.

- Session anonymization completion now returns a recorded acknowledgement
  even when a hold was placed after it; a hold blocks only a first erasure.

- `RequireMFAClockLeadSessionSchema` checks only the clock-lead check names
  and their validation, no longer the marker's predicate digest, so a
  PostgreSQL major upgrade that deparses the predicate differently stays
  ready. The migration stages still check the digest.

- Add `ErrMFAClockLeadIncomplete`: `RequireOAuthMFASessionSchema` and
  `RequireMFAClockLeadSessionSchema` report a clock lead stopped before its
  cutover (the clock-lead record check and the predecessor continuation named
  in its marker are both installed) as a ForbiddenError joined with it,
  instead of `ErrMFAClockLeadReplaced`. Rerun the migration to finish it.

- `MFAClockLeadMigrationSource` may also follow record binding v9,
  `passkey_mfa_v1` or `trusted_device_v1` as the last record source when
  OAuth MFA is not installed, and still requires v9; any other predecessor
  refuses with SQLSTATE 55000. It now also installs the guard
  `session_record_binding_clock_lead_guard_v1` (`CHECK (true)`), so an
  `OAuthMFAMigrationSource` installed after the clock lead fails closed with
  its existing "missing, ambiguous or already expanded" error.
- Add `RequireMFAClockLeadSessionSchema`, the startup readiness check for a
  schema that installs the clock lead, with or without OAuth MFA.
  `RequireOAuthMFASessionSchema` ignores the guard when it counts the pair.

- Add `MFAClockLeadMigrationSource`: a three-stage, rerunnable migration
  installed after `OAuthMFAMigrationSource` (and record binding v9). It
  replaces the OAuth MFA record CHECK with
  `session_record_binding_clock_lead_v1`, the same predicate with
  `identity.MaximumStampLead` added to the MFA proof order and the factor
  deadline ceiling, and renames the continuation CHECK to
  `session_credential_continuation_clock_lead_v1`. It refuses a history
  without OAuth MFA as the last record source or without v9. No existing
  record source can be installed after it.
- `RequireOAuthMFASessionSchema` accepts the clock-lead record and
  continuation pair, and refuses with a ForbiddenError joined with the new
  `ErrMFAClockLeadReplaced` when the clock-lead clauses are installed under
  another name (as after OAuth MFA ran again) or the clock-lead pair is
  incomplete.
- Existing record sources fail closed after the clock lead with their
  existing errors (55000, P0002 or 42704); their SQL is unchanged because
  applied migrations are bound to their checksums.
- Fix: stored-record expiry derivation, stored reads, revoke-set, revoke,
  update, replay evidence and end-session mappings judge a record at
  `Session.LifetimeAcross(LastActivityAt)`, so an MFA record whose
  application-stamped primary proof leads its database-stamped activity is
  accepted within the lead.

- Fix: bearer alias reads judge the database-stamped alias on the
  application clock, and MFA-consumed pre-auth checks and trusted-device
  completion judge the application-stamped flow, session and proof on
  database time, at `identity.DeadlineInstant` with
  `identity.MaximumStampLead`.

- Security-key password MFA sessions read through the security-key factor
  reader and revoke-one fences the security-key factor. MFA management
  actions and session rotation refuse security-key sessions explicitly.

- Add MFASecurityKeyCompletionEffect and
  NewMFAPasswordSecurityKeyCompletionEffect: an original-password session is
  persisted only after the recorded security-key completion in the same
  Work. Password MFA session admission accepts the "security-key" method.

- Fix: rotation, update, revocation, revoke-set, last-login-method,
  MFA action, OIDC end-session and anonymous disposal apply paths judge an
  observation deadline stamped on the application clock against database
  time with `identity.MaximumStampLead`, so an application clock leading
  PostgreSQL no longer refuses a live observation. Bearer authorization
  and issuance and privacy download generation judge a stamp written on the
  other clock within the same lead.

- Add RequireMFASecurityKeyConsumedPreAuth, the read-only original-browser
  fence for security-key assertion options and verify under a password-MFA
  continuation.

- Add `NewOAuthLogoutEffectWithMFA`, which also logs out completed OAuth
  MFA sessions under the linked provider credential and their recorded factor
  (TOTP or OTP) instead of known-empty factors. `NewOAuthLogoutEffect` keeps
  refusing them.

- Add `SingleFactorSessionAdmissionConfig.OAuthMFA`, which requires `OAuth`.
  It reads completed OAuth MFA sessions (still-linked provider credential,
  directory, policy, the recorded factor enrollment and generation instead of
  known-empty factors) and admits their revocation under the same fences.
  Without it, OAuth MFA sessions stay unauthenticated and unrevocable by the
  single-factor OAuth profile. Rotation keeps refusing them, and the OAuth
  logout effect still admits only single-factor OAuth sessions.

- Add `NewMFAOAuthTOTPCompletionEffect`, `NewMFAOAuthOTPCompletionEffect`
  and `NewMFAOAuthRecoveryCompletionEffect`. They complete only OAuth-origin
  continuations, and only they do: the factor must be bound to the original
  signin, the session must carry `OAuthMFAPrimaryPurpose`, and the original
  provider credential (enabled, current epochs, still linked) is fenced
  through `RequireMFAOAuthCredential` before and after the writes.

- Store and read OAuth-primary MFA sessions (`OAuthMFAPrimaryPurpose` with a
  totp, recovery-code, otp or security-key factor): the record reader, the
  CSRF and MFA completion projections, and `OAuthMFAMigrationSource`, which
  extends the sole installed session record and credential-continuation
  constraints under new names. Install it after every other session record
  expansion; the older expansions then fail instead of dropping the branch,
  and `RequireOAuthMFASessionSchema` refuses startup without it.

- Add selection of an organization for password/TOTP bearer sessions:
  `OrganizationMFAPasswordRecordMigrationSource` (install last in the record
  chain), `OriginalOrganizationMFAPasswordSessionAdmission`,
  `RequireOrganizationMFAPasswordSessionFactor` and
  `NewOrganizationMFASelectionEffect`. `SelectedSessionAdmissionConfig` and
  `RevokeOneExecutorConfig` gain `OrganizationMFAPassword`, which needs both
  `OrganizationPassword` and `MFAPassword`. Observation and revocation then
  fence the original factor generation and the organization together; a
  factor-only reader never drops a selected organization, and rotation still
  refuses selected sessions. OTP and recovery-code completions, cookie,
  passkey, OAuth and trusted-device sessions still refuse an organization.

- Add `ReserveOAuthMFAChallengePreAuth` and
  `FinalizeOAuthMFAChallengePreAuth`. The identity.oauth.mfa-challenge
  command consumes the original OAuth signin browser (action
  identity.oauth.callback) under its own command and policy; generic
  consumption is unchanged.

- `SSOProviderDeletionSessionRevocationMigrationSource` accepts an empty
  `PreviousConstraint`: it then selects the sole installed purpose guard
  when it runs, so its SQL and checksums stay the same whether enterprise
  OIDC or SAML logout is installed before or after it. Named predecessors
  keep their existing behaviour.

- Add `WithLastLoginMethods` to `OAuthSigninEffect` (per admitted provider)
  and `WithLastLoginMethod` to `OneTapCallbackEffect` and the SSO OIDC,
  OAuth 2.0, SAML and SAML IdP confirmation signin effects. Each recording
  copy writes the durable last-login observation inside the signin's own
  commit, with no second debit; users without consent get no write.

- Add `NewMagicLinkSigninEffectWithLastLoginMethod`: magic-link signins
  record the configured method as the durable last-login observation inside
  their own commit, with no second debit; users without consent get no write.

- Add `NewPasskeySigninEffectWithLastLoginMethod`: passkey signins record the
  configured method as the durable last-login observation inside their own
  commit, with no second debit; users without consent get no write.

- Add `NewOTPSigninEffectWithLastLoginMethod`: email and phone OTP signins
  record the configured method as the durable last-login observation inside
  their own commit, with no second debit; users without consent get no
  write, and phone signup never records.

- Issue-time, stored-session and revocation checks that read database time
  now judge the session at its `Session.DeadlineInstant`. `NewSession` keeps an
  MFA `VerifiedAt` at or before `IssuedAt`, so that instant also bounds the
  database-stamped factor confirmation. Sessions stamped on the application clock, such
  as password, email-verification, One Tap, enterprise SSO and MFA primaries,
  are no longer refused while database time trails their stamps. The
  magic-link issue check and the OTP branch of the MFA issue check also judge
  at that instant, because email-verification and MFA records reach them with
  application-clock stamps. Only the OTP sign-in issue check, the anonymous
  issue check and anonymous disposal, which see sessions stamped on database
  time in the same Work, keep their exact comparison.

- The administrator MFA-reset and privacy archive-hold actor checks judge the
  TOTP confirmation age at `Session.DeadlineInstant` instead of database
  time, so a confirmation stamped up to `identity.MaximumStampLead` ahead of
  database time is no longer refused.

- The audit-export session check, the administrator MFA-reset actor check and
  the privacy download, export and archive-hold session checks validate the
  admitted result with `GetResult.Validate`, on the clock that accepted it,
  and judge the session against database time with `Session.LifetimeAcross`.
  Database time trailing the application clock no longer refuses them.
  The same holds for every other check that rechecks an admission on
  database time: bearer authorize and session transfer generation (their
  prepared sources validate with `Validate`, while the capsule and transfer
  expiry stay on database time), profile update, the MFA action-session
  guard, and the account-set and OAuth account-selection preparations.

- `RequireSession` no longer refuses a session whose sign-in stamped it on
  the application clock ahead of database time. It judges the session at
  `identity.DeadlineInstant` over its issue, last-activity and
  authentication times, so a stamp up to `identity.MaximumStampLead` ahead is
  admitted and expiry is still judged no earlier than database time.

- Pre-auth issuance no longer fails with "not committed" when the database
  clock trails the issuer's application clock. Locked pre-auth admission
  judges the flow at `identity.DeadlineInstant`, so an `IssuedAt` up to
  `identity.MaximumStampLead` ahead of database time is admitted and
  `ExpiresAt` stays on database time; issuance itself refuses a flow stamped
  after its own clock.

- Add `OAuthLogoutEffect` and `OAuthLogoutFields`: the identity/oauth
  logout-start single-session revocation, admitted only for an oauth
  session-issue session with its CSRF, fencing the linked provider credential
  and original factor generation. `OAuthLogoutMigrationSource` adds the
  `identity.oauth.logout-start` revocation purpose, retaining the predecessor
  constraint's name so it composes with the administrative and SSO
  expansions in any order. Only single-factor oauth sessions are admitted,
  which is every session OAuth sign-in issues today.

- `RetireAssertionOneTapPreAuth` also retires a signed-in One Tap link flow
  when the retirement scope names its user: the original must be that user's
  own link start and the flow committed to that user.

- The active TOTP primary's keyed MFA entry points (`PrepareFactorUpdate`,
  `PrepareDisable` and `PrepareOTPSend`) return `identity.ProofDeniedError` for
  a synchronizer that fails the original session's CSRF check. Other custody
  failures and every unkeyed and restore path keep `identity.ForbiddenError`.

- Add the signed-in One Tap link pre-auth: `StageOneTapLinkStartPreAuth`,
  `OneTapLinkStartPreAuthField`, `ReserveOneTapLinkPreAuth` and
  `FinalizeOneTapLinkPreAuth`. A link flow stores its initiating-subject
  commitment, is staged only under the kernel link start for the binding's own
  user, and is reserved and consumed only by that user's link callback. The
  anonymous One Tap paths now refuse a flow that carries a subject.
- Add `RecoverOneTapLinkStartPreAuth`, the link start's recovery reader. It
  admits only the binding's own signed-in link start scope.

- Return a confirmed canonical family cache checkpoint as history even after
  the cache projection changed, instead of failing every duplicate Apply.
  Pending events still refuse a changed stored or live projection.

- Add `SelectedSessionAdmissionConfig.MFAPhoneOTP` so one selected reader
  admits both single-factor phone OTP and SMS-code plus TOTP sessions. All
  selected owners must share deployment, namespace and audience, and the
  selection gets its own cache identity; neither profile falls back to the other.

- Persist and complete phone SMS-code primary plus TOTP sessions. Records use
  schemas 33/34, installed by the three-stage
  `PhoneOTPMFARecordMigrationSource` (expand NOT VALID, validate, cutover).
  `NewMFAPhoneOTPTOTPCompletionEffect` requires the original
  `identity.phone.signin` browser intent and verified phone recipient, and
  MFA pre-auth admission accepts that first step. Other effects deny it.

- Add `NewMFAPhoneOTPSessionService` with `MFAPhoneOTPSessionServiceConfig` to
  read completed phone SMS-code plus TOTP sessions against the original
  verified phone and current confirmed TOTP, and
  `RevokeOneExecutorConfig.MFAPhoneOTP` to revoke them with their factor.
  Single-factor OTP readers never admit them; rotation stays unsupported.

- Add NewAdminMFAResetExecutorWithSecurityKeys. A deployment that selected
  security-key factors passes its FactorProfiles and native WebAuthn store; the
  administrative reset then erases confirmed security-key factors and revokes
  their credentials in the reset's own Work and checks the revocation again in
  its final precommit, so a security-key account can be recovered.

- Add `OneTapOriginPreAuthSettled`, which reports inside the registered
  native retirement Work whether the exact original One Tap flow is already
  consumed or released under a different command, as a plain read that keeps
  the callback lock order. It grants no retirement authority.

- `PasswordMFAMigrationSource` accepts `PreviousConstraint`. Naming
  `session_record_binding_passkey_mfa_v1` or
  `session_record_binding_trusted_device_v1` turns password MFA on after
  passkey MFA or trusted-device records replaced the v6 checks. That path
  takes three versions: it adds the password checks NOT VALID beside the kept
  predecessor predicates, validates them without blocking reads or writes, then
  briefly locks to drop the predecessors. Trusted-device records, security-key
  MFA, passkey MFA, recovery codes and OTP cannot yet follow the resulting
  `password_mfa_v1` checks, so install trusted-device records first.
  Security-key MFA cannot be combined with this path in either order; a history
  that needs both installs password MFA through the single-step v6 path, then
  security-key MFA. An empty value or `session_record_binding_v6` keeps the unchanged
  single-step v7 history.

- Add `RetireAssertionOneTapPreAuth`, the native One Tap original-flow
  retirement step. Inside the registered Kernel retirement Work it consumes the
  exact issued or reserved original pre-auth with one point compare-and-swap
  bound to the retained Start issuance commitment. Concurrent or replayed
  retirements observe the terminal row and are denied; no session is issued.

- Explicitly compose keyed password/TOTP last-method preferences with the
  original selected executor and durable command custody, retaining current
  cookie/CSRF, ordinary defaults and exact retry/rollback behavior.

- Add explicit password/security-key session mapping and separate canonical
  schemas 23/24. Unknown factor methods no longer fall through to a TOTP schema.
  The optional staged `SecurityKeyMFARecordMigrationSource` preserves installed
  predecessor predicates and legacy records while expanding, validating and
  cutting over the closed storage checks. Session service and real same-Work
  factor/child/protocol completion remain separately selected native owners.

- Explicitly admit current password/TOTP browser sessions to the original
  durable last-method preference transaction, fencing current password and
  confirmed factor authority before the unchanged session/CSRF/write/lifecycle.
  Ordinary preference construction and unselected MFA methods stay closed.

- Select durable advisory `totp` observation at the original verified completion
  time in the password/TOTP session Work, using the existing consent UPDATE.
  Retain ordinary defaults, rollback, replay and receipt-only recovery behavior.

- Add opt-in canonical family revocation to the original retired-bearer replay
  guard. Preserve configured service-actor policy, original lineage/expiry and
  the existing family CAS/journal. Optionally retain its actual same-Work event
  for bounded positive-cache family invalidation and durable confirmation; apply
  the additive family checkpoint expansion and later validation before enabling
  capture. Legacy and single-session profiles remain unchanged.

- Observe explicitly selected OAuth authorization flows only while the original
  primary state is issued and within its unchanged database-time expiry. This
  read-only display observation grants no reservation or consumption authority.

- Reserve and finalize the explicitly selected OAuth authorization pre-auth
  scope within the original authorize command and existing transaction owner.
  Ordinary pre-auth selectors remain closed to this scope.

- Capture opt-in canonical session revocations at the original native
  journal boundary and expose bounded, source-bound confirmation. The
  cache consumer remains responsible for confirming its actual application.

- Persist explicitly selected OAuth authorization pre-auth scope using the
  original session command and primary read. Keep other pre-auth profiles
  unchanged; the OAuth owner remains responsible for signing and admission.

- Add selected email OTP recovery pre-auth storage/mapping and existing-work
  password-reset session-effect selection, with separate forward purpose
  expansion and validation migrations. Kernel runtime admission remains
  closed until the remaining native owners are composed.

- Execute explicitly selected canonical revoke-one requests through the existing
  source-bound native owner, journal, audit and same-Work outbox. Preserve the
  original event, caller/CSRF/deadline and legacy scalar profile; unsupported
  canonical writers fail before reservation.

- Map the separately selected canonical revoke-one command into the existing
  immutable native intent with its original event identity and strict decoding.
  Legacy framing is unchanged; selected execution/publication remains closed.

- Let an existing-linked enterprise OAuth2 callback apply its selected
  organization update in the original session transaction before organization
  admission, preserving the original session authority and atomic rollback.

- Hand off actual committed browser selection to its original OAuth flow using
  opaque native custody and current two-member/container fences, retaining the
  existing same-human reauthentication handoff unchanged.

- Supply exact native administrative-password actor custody and bounded complete
  target-session revocation in the original password transaction. The new effect
  history is opt-in; unrelated administrator sessions remain unchanged.

- Compose explicitly selected generic direct-assertion One Tap browser staging
  and existing-account sessions through the original transaction and exact
  provider/issuer/account/factor fences. No new session or replay owner is added.

- Select completed password/recovery-code rotation through the existing native
  owner, preserving consumed recovery provenance, current enrolled-factor
  authority, original lifetime and same-Work commit/recovery effects.

- Compose password/TOTP and verified-email OTP rotation in one explicitly
  selected native owner, retaining each method's existing authority fences,
  digest retirement and commit-gated credential delivery.

- Add the native keyed self-profile update owner for the selected ordinary
  password cookie, rechecking original authority and CSRF on the same Work.

- Add opt-in independently approved recovery-capability issuance after a
  committed administrative MFA reset. Preserve keyed replay, rotate the
  predecessor and queue encrypted verified-channel delivery atomically.
  Return no credential and enable no HTTP route.

- Support opt-in native administrative MFA reset with separate approval
  capture. In one transaction invalidate the selected factors and affected
  sessions; leave independent sessions intact and preserve keyed retry.
  Reset does not issue replacement recovery material or enable HTTP.

- Read bounded original command candidates from committed MFA OTP sign-in
  issuance history. The caller retains its transaction and independently
  verifies authorization, original custody and disposition.

- Offer paired ordinary and anonymous session privacy projections from
  the same tracked subject cut. Keep the aggregate projection unchanged.

- Issue a target-bound bearer from the original authorized browser
  continuation. Retain recovery without releasing a second credential,
  and dispose of expired or anonymized lookup payloads in bounded batches.

- Authorize a privacy export request from its original password session.
  Keep the original command and recover its outcome without disclosing
  job details when current proof or policy refuses the retry.

- Opt into refresh and rotation for completed password plus OTP sessions.
  Recheck the original factor in the existing protected transaction.

- Authorize one bearer continuation from the original password-browser
  session, its stored synchronizer, and the scoped bearer permission.
  Release the continuation only after commit; do not issue a bearer here.

- Derive the original directory, verified email and policy admission for a
  selected single-factor magic-link session without granting or renewing
  authority. Protected consumers still own live authentication and checks.

- Observe the exact current session's active-team preference and revision.
  Keep former-generation selections hidden without resetting the CAS.

- Persist the exact active-team preference inside protected organization
  Work without rotating, renewing or updating the original session.

- Add forward-only active-team preference storage and the original session
  command mapping without changing or issuing session credentials.

- Issue the original phone signup's browser or persistent session in the
  protected account-creation transaction. Recover its committed identity
  from the retained issuance record without disclosing credentials.

- Map the original password session to its existing credential, directory
  and authorization owners for device issuance. Polling still requires the
  separate device-token operation and cannot reuse the issuance mapping.

- Expose the original single-factor OAuth session's provider credential and
  directory/policy scope for native workflows. Reuse existing read and revoke
  validation without granting possession, link authority or fresh proof.

- Stage bounded OTP completion input erasure through retained native session
  issuance receipts. Reuse the full subject-order index, honor the current
  legal hold, and refuse a selected receipt without an exact native original.

- Add strict native cookie revoke-other and revoke-all with stored CSRF
  checked in the original bounded revocation Work. Preserve the surviving
  session's original synchronizer through its required version advance.

- Expose explicit original single-factor OTP session admission expectations for
  protected native operations, retaining the exact verified email/phone
  identifier and security epochs without inventing a password credential or
  fresh action proof. Ordinary credential admission remains unchanged.

- Add opt-in native rotation for completed password/TOTP sessions, preserving
  original password authentication, factor enrollment/authority, remember policy,
  absolute lifetime and browser CSRF binding. Existing rotation constructors and
  exported configuration shapes remain unchanged; alternate MFA profiles remain
  unselected.

- Add explicit single-factor verified-phone OTP rotation, independently or
  alongside selected email OTP, magic-link and passkey profiles. Preserve the
  original verified-phone authority, authentication, lifetime and remember choice;
  existing email-only constructors and selected-profile struct remain unchanged.

- Add selected native remembered-device session completion, ordinary read
  and cookie sign-out. Exact self-revoke can request fresh TOTP; historical
  device provenance never supplies fresh-factor assurance.

- Expand, validate, and cut over the optional trusted-device record
  constraints without rewriting legacy session rows.

- Prepare and restore the active-cookie session for the exact trusted-device
  revocation action without renewing its original authorization deadline.

- Preserve the distinct historical trusted-device session projection in
  PostgreSQL without treating it as fresh MFA or enabling sign-in.

- Compose explicitly selected passkey, magic-link and verified-email OTP
  profiles on one native rotation executor without cross-method fallback.

- Add opt-in rotation for identified single-factor passkey sessions.
  Fence the original verified credential, RP mapping and known-empty
  factor generation in the original Work and final commit check.

- Compose native single-factor magic-link and verified-email OTP rotation
  together in one repository, without method fallback or default changes.

- Add explicit native rotation for selected, verified-email single-factor OTP
  sessions. Preserve OTP authority, remember choice and original lifetime; the
  credential and CSRF successor are revealed only once.

- Add explicit native rotation for selected, verified-email single-factor
  magic-link sessions. Keep the original authority, authentication, lifetime
  and remember policy; replace credential and CSRF custody only once.

- Verify the original exhausted Valkey acknowledgement inside the trusted
  identity owner's transaction. The read neither changes the checkpoint nor
  takes ownership of the transaction.

- Record one signed Valkey consumer acknowledgement for the exact exhausted
  invalidation checkpoint and configured projection. Apply the forward
  acknowledgement migration and retain original evidence keys for exact read
  and retry. This does not apply the receipt or finalize the account.

- Invalidate bounded pages of original session IDs in the selected Valkey
  projection. Persist only the confirmed prefix after rechecking the admitted
  generation and original cursor; retries resume the first unconfirmed target.
  Install the forward progress migration. This does not acknowledge the cache
  consumer or finalize anonymization.

- Allow the trusted identity owner to verify the retained native session
  acknowledgement inside its existing admitted transaction. The read does not
  mutate the session checkpoint or consume the caller's transaction.

- Page the original native session IDs for the separate Valkey anonymization
  consumer, even after PostgreSQL payload cleanup. Install the concurrent
  issuance subject index first. This operation does not mutate Valkey, advance
  a durable cursor, or acknowledge the cache consumer.

- Record one sealed session-cleanup acknowledgement for an admitted
  anonymization generation, after the selected PostgreSQL histories are
  drained and no legal hold is active. Install the acknowledgement migration
  before running completion, and retain the original evidence keys for exact
  recovery. This neither acknowledges Valkey nor completes account anonymization.

- Remove eligible SSO recovery browser data in bounded anonymization batches,
  including unredeemed flows. Apply the validated disposition, recipient
  projection and concurrent index first. Preserve current holds, unresolved
  issues, original issue and redemption outcomes, and one-use history. This
  does not acknowledge the session consumer or enable any routes.

- Require a current active recipient before storing an SSO recovery browser
  flow. Ordinary browser flows and historical receipt recovery are unchanged.

- Remove eligible committed SSO recovery-only payloads and browser origins in
  bounded batches. Preserve original receipts, unique claims and use markers;
  held or unresolved history remains intact. Install the selected disposition
  and concurrent recipient index first. This does not erase browser pre-auth
  or acknowledge the session consumer.

- Remove retained organization-selection snapshots in bounded batches for an
  admitted, unheld subject. Preserve the committed outcome and original
  digests; pending and held history remain intact. Install the validated
  disposition and concurrent subject index before enabling the worker.
  The worker does not change memberships or acknowledge the session consumer.

- Remove retained session-rotation snapshot pairs for an admitted, unheld
  subject in bounded batches. Preserve exact historical outcomes and the
  original retired-predecessor family protection. Upgrade readers and install
  the validated disposition plus both concurrent indexes before enabling
  cleanup. Pending commands and held data stay intact; no terminal user or
  consumer status is set by this worker.

- Remove retained session-update snapshot pairs in bounded batches for an
  admitted, unheld subject. Original committed updates remain recoverable as
  outcomes only; pending commands keep their snapshots. Deploy readers that
  support the disposition before opting in to the worker, and install its
  forward subject-index and validated disposition migrations. Rotation
  evidence, session acknowledgement, and terminal status are unchanged.

- Sweep bounded last-login consent and observations before terminal
  anonymization. Preserve held preferences and other subjects; do not
  acknowledge the session consumer or change the account status.

- Check the installed physical account-set subject index before starting a
  selected anonymization worker; use the same check before each sweep.

- Sweep bounded account-set memberships for the exact unheld anonymization
  cascade. Keep surviving sets and their custody intact, advance their CAS
  version, and retain command evidence. Install the subject index before use.

- Sweep prunable session payloads only under an exact unheld anonymization
  cascade and its configured retention revision. Retire original token
  digests and leave retained command evidence; this is not a full session
  consumer acknowledgement.

- Allow trusted archive-hold transports to admit the authenticated administrator
  before keyed command preparation without extending the original session window.

- Reuse configured original-cookie custody to check the stored synchronizer
  and hold current native session authority through the protected Audit Export
  commit. No session is revoked or renewed by the check.

- Allow the selected Audit policy operator to admit the original verified
  actor before any request-key write, without extending session freshness.

- Accept a timed Audit retention policy revision through a fresh original
  password/TOTP administrator session with CSRF and exact keyed recovery.
  The native Audit guard rechecks current authority through commit.

- Bind native privacy archive holds to the authorized administrator's
  original password/TOTP cookie, CSRF, and required protected effects.
  Order the storage fence without holding a primary transaction across I/O.

- Stage retained primary sessions at their original tracked privacy cut.
  Export only the opaque ID and issued, expiry and last-activity times; deny
  invalid or oversized partitions instead of returning partial data.

- Attribute tracked session issuance to the selected user in the original
  terminal checkpoint transaction. Preserve anonymous sign-in command,
  audit and event scope.

- Cancel supported exports using the original fresh password cookie and stored
  CSRF. Keyless retries recover existing cleanup without granting deletion.

- Read scoped privacy-export status using the original fresh password cookie
  and current policy. Report the retained job version and public metadata
  without altering the export or renewing session evidence.

- Let trusted transports admit a verified original export subject and grant
  before rotation, opening storage or spending the capability. The original
  native methods and transaction authority are unchanged.

- Stage a trusted portable privacy-download body before spending its grant.
  Failed staging leaves the grant unused; failed or uncertain spending
  closes the prepared body without returning it or its metadata.

- Accept a job-only native download request against the current primary
  generation. Return trusted decryption metadata only after the same one-use
  capability and protected audit commit; no HTTP route is enabled.

- Spend one privacy download grant in the primary transaction and return the
  exact verified ciphertext only after acknowledgement. Replays, stale
  publications and unknown outcomes never return a stream.

- Issue short-lived privacy download grants from a fresh password session
  with its original cookie and CSRF proof. A successful issuance rotates
  unused grants for the same ready export; only the acknowledged caller can
  receive the new proof. This does not open a download route.

- Let keyed last-login preferences charge the authenticated cookie user's
  quota before resolving request history, after current CSRF and policy checks.

- Correlate durable browser preference retries through the existing request-key
  owner. Matching original cookies and intents recover only the command outcome.

- Add primary last-login reads and original-cookie preference commands for
  explicit consent, clear and withdrawal. Bound delayed signin writers by a
  clear cutoff and erase every tracking namespace on terminal user updates.

- Correlate browser label commands with the existing durable request key.
  A retry using current stored proof recovers only the original outcome.

- Run protected cookie label updates through the existing primary CAS,
  audit and recovery transaction. Persist only the version-bound replacement
  proof digest; neither the original nor replacement raw proof enters storage.

- Preserve the original primary admission deadline in the account slot
  custody read, so later transport work cannot renew that authority window.

- Find an enrolled browser's original immutable slot through fresh primary
  container, ordinary-session and stored synchronizer custody. A historical
  enrollment receipt cannot stand in for those credentials.

- Bind a transport's named joining and current originals before processing
  browser enrollment or returning its historical receipt.

- Let an explicitly named original account select its own retained slot
  after another account signs out, without authenticating that account.

- Bind a transport's named original caller to the authenticated session
  before keyed account selection or historical receipt disclosure.

- Read the current browser account set through its container credential.
  The routing projection retains the original expiry and never authenticates
  a member.

- Enroll and switch independently authenticated browser accounts through the
  native journal. Preserve original sessions and return metadata only on retry.

- Add optional PostgreSQL history for browser account sets. Original session
  records are unchanged, and the active locator must refer to an exact member.

- Redeem an exact target-bound transfer proof for one response-only child in
  the original session family. Commit capability, target flow, child and link
  together; retries and uncertain acknowledgements never disclose a bearer.

- Add opt-in transfer redemption issuance history. Widen only the named
  validated purpose constraint and validate retained rows in a separate step.

- Generate one-use proofs from a fresh native password session for an exact
  pre-opened transfer target. Persist issuance with audit and outbox, and
  return only the original command outcome on retry.

- Initiate explicitly selected HTTPS transfer-target pre-auth flows through
  the existing command journal. Preserve exact target, purpose and policy
  without a new Remember choice; restart recovery never replays the cookie.

- Select primary-only, origin-bound reads of a transfer child after installing
  its optional source-link migration. Existing session admission is unchanged.

- Use Authentication v3 proof and assurance types for native issuance and
  admission. Keep v2 bearer handling, stored proof fields and freshness
  decisions unchanged.

- Permit the exact provider-bound SSO settlement command to verify its
  retained session acknowledgement inside the original transaction.

- Read exact retained provider-deletion revocation targets by tenant and
  command, without loading expired or revoked session payloads.

- Read and verify the exact durable session acknowledgement inside a protected
  SSO command's existing transaction, without changing the session checkpoint.

- Persist and recover a signed provider-deletion session acknowledgement with
  its final, generation-bound checkpoint in the original command transaction.

- Read a bounded batch of positive enterprise issuance receipts by exact tenant
  and command IDs. Preserve request order and expose no session credentials or
  inference about missing receipts.

- Let the native SSO provider-deletion consumer revoke one session using its
  original issuance. Reuse the single-session journal, retain the original
  session and family records, and add an opt-in forward-only purpose migration.

- Add opt-in `SSORecoverySessionUseMigrationSource` and borrowed-Work helpers
  for the exact original recovery-only session's one-use emergency disable.
  Preserve its immutable evidence and historical reader; retain the actual
  coordinator command and primary use time separately, without expiry renewal.
  Rollback leaves the original usable; concurrent or repeated use is denied.

- Consume an exact scoped SSO recovery browser through the existing borrowed
  transaction's pre-auth reserve/finalize transitions. Require its actual cookie,
  original origin and service-command binding without renewing expiry or
  admitting ordinary sign-in; every failure must abort the owning transaction.

- Add opt-in recovery-only session storage with caller-allocated
  `SSORecoverySessionMigrationSource`. Install it before selecting the borrowed
  transaction insert/read helpers. Preserve original scope, digest-only
  credentials and all four times; duplicate custody cannot replace or renew a
  record. Ordinary sessions, authentication and protected execution are unchanged.

- Persist explicitly selected SSO recovery pre-auth flows through the same
  coordinator. Preserve their original capability and organization binding,
  keep legacy login access separate, and never replay the cookie.

- Revoke an authorized user's sessions across all audiences in one transaction.
  Retain the exact original count and session-only subject version for recovery,
  including a committed zero-count result.

- Execute exact single-session administrator revocation with the original
  password/TOTP actor and synchronizer fenced on the native transaction.
  Reuse the session mutation, durable audit/outbox and command recovery.

- Add uncached primary liveness checks for exact ordinary password-plus-TOTP
  parent references. Derived-session owners can check current authority and
  effective expiry without retaining, accepting or returning a parent bearer.

- Retain an explicitly selected One Tap redirect's exact endpoint and mode in
  canonical browser storage, keyed start commitments and same-transaction
  consumption. Keep the original five-minute lifetime and ordinary/popup cuts,
  with no new schema or state authority.

- Stage a new existing-account One Tap session in the original browser and
  capability consumption transaction. Fence current linked account, authority
  and factor generations. Retain only historical issuance evidence on replay.

- Stage the exact prepared Google One Tap browser flow and historical receipt
  evidence in the OAuth coordinator's Work. Two forward schema steps preserve
  legacy evidence and validate the widened purpose constraint separately.

- Admit, reserve and consume the exact Google One Tap browser flow in its
  owning callback transaction. Legacy pre-auth flows retain their existing
  restrictions; the One Tap capability and OAuth session remain separate
  owners in the coordinated callback.

- Persist explicitly selected One Tap callback initiation with its original
  provider, client and mode and the existing atomic command/audit/outbox
  custody. Keep legacy record bytes unchanged and use an explicit read path.

- Let a native SP SAML callback apply a selected organization update in its
  original session transaction before the first organization authority fence.
  Failure rolls back the update, browser consumption and session together.

- Atomically revoke only the sessions selected by a verified IdP-initiated
  SAML logout request. Match each original issuance and current session
  version, leave unrelated sessions and families unchanged, and retain a
  receipt for recovery without replaying revocation. Install
  `SSOSAMLIDPLogoutMigrationSource` before enabling the effect.

- Revoke the original authenticated SAML session inside native logout-start
  Work without waiting for a provider response. Require the session's CSRF and
  original authority and leave its family active. Apply the opt-in revocation
  journal expansion before enabling this writer.

- Stage the linked user's normal SAML session, family and issuance history in
  the exact unsolicited confirmation transaction after provisional one-use
  consumption. No SP pre-auth flow is needed. Install both
  `SSOSAMLIDPSigninMigrationSource` steps after SP issuance history; this does
  not expose a route or disclose credentials.

- Add opt-in primary reads and strict local cookie logout for linked-member
  SAML sessions. Reuse the original credential, organization, policy and
  factor epochs. OIDC, OAuth2 and IdP Single Logout remain separate selections.

- Add opt-in PostgreSQL issuance for the exact native SAML callback. The
  original browser flow, session, family and issuance record share one Work
  with the caller's replay reservation. Install both
  `SSOSAMLSigninMigrationSource` steps before enabling the writer. This
  effect alone does not enable a callback route or session read/logout.

- Add the local session effect for explicitly selected enterprise OIDC
  logout. Require the original session's CSRF, live membership and linked
  credential, and retain the revocation in the existing coordinator journal.
  Install both `SSOOIDCLogoutMigrationSource` steps before enabling a writer.

- Add opt-in reads and strict local cookie logout for enterprise OAuth2
  sessions. Retain original linked-account, member, factor and policy
  authority and deny protocol or transport fallback.

- Stage the selected enterprise OAuth2 session, initial family, original
  browser and retained issuance in the exact callback transaction. Preserve
  the current linked member and factor/policy fences, existing OIDC writes,
  and old history through a two-step purpose migration. This writer does not
  itself enable a callback route or session read/logout.

- Optionally apply provider-owned organization updates in the original OIDC
  signin Work after native session/browser writes and before organization
  admission locks. Update failures roll back with session issuance; the default
  Apply path, original authority and final admission remain unchanged.

- Opt in to enterprise OIDC session reads and native strict cookie logout.
  Require the original linked credential, known-empty factor generation,
  current user policy and selected organization membership without falling
  back to password or social OAuth.

- Stage native enterprise OIDC session, family, original browser consumption
  and retained issuance together with the original callback Work. Current
  linked-account, factor, policy and organization membership checks must pass
  at Apply and final admission. Install the dedicated forward expansion and
  validation before enabling this profile; existing session history survives.

- Independently select OAuth and password profiles in one native session reader
  and revoker. Dispatch from original stored provenance without fallback, retain
  linked-provider and factor checks, and bind both selections into cache custody.
  Existing configurations without the additional OAuth selection are unchanged.

- Stage provider-session, family, original-browser and retained issuance effects
  in the native OAuth callback's existing transaction after real callback-state
  consumption. Current provider-account, policy and known-empty MFA remain fenced.
  Extend the selected issuance purpose with separate forward expansion and
  validation migrations before enabling native signin; preserve populated rows.

- Add exact prospective OAuth-signin session mapping, retaining the original
  provider credential, known-empty factor epoch, anonymous browser scope,
  Remember policy and CSRF commitment. Other authentication/custody profiles
  remain disjoint. Mapping alone does not supply native provider validation,
  atomic callback/session execution or a usable social-login backend.

- Add explicit single-factor password organization authority for selected native
  session reads and bearer revocation. Preserve every original primary owner
  and the earliest non-renewable evidence deadline; legacy readers still deny
  selected records. Supply the owned organization's current membership fence.
- Enlist exact-session organization selection/clear CAS inside the organization
  participant's existing transaction, preserving authentication, family, token
  and lifetime. Install `OrganizationSelectionMigrationSource` before opting
  in. Required audit/outbox, target permission, original bearer authentication
  and public workflow composition remain the organization's responsibility;
  cookies, MFA and passkey selection are not enabled by this profile.

- Expose original completed-passkey/TOTP session authority for protected native
  credential management without adopting a new factor generation or weakening
  the ordinary known-empty profile. Native callers retain live factor, mapping,
  session and fresh action-bound assertion obligations.

- Consume an original pending passkey browser in its protected TOTP/session
  completion transaction. Preserve distinct original/MFA actions and policies,
  exact command custody and the existing pre-auth reservation state machine.

- Acquire confirmed factor authority before RP mapping locks during completed
  passkey/TOTP revocation, matching native passkey signin and enrollment.

- Explicitly compose original passkey plus confirmed TOTP session persistence,
  primary reading and revocation without password or known-empty-factor fallback.
  Require same-Work recorded factor completion and exact current credential,
  RP mapping and enrollment authority; preserve original primary and evidence
  deadlines. Install the selected forward `PasskeyMFAMigrationSource` and upgrade
  readers before enabling this profile. Assertion/browser authentication and
  complete public login orchestration remain the native consumer's obligations.

- Expose original passkey-session authority derivation for native protected
  actions without losing the credential, RP/passkey or known-empty MFA
  dimensions. This grants no fresh authentication; action owners still require
  a genuine bound assertion and same-transaction current-owner fences.

- Enlist the exact newly persisted passkey-signup session lifecycle in its
  original transaction. Successful signup requires a three-event-capable
  outbox adapter; an old account-only adapter fails closed. Account, credential,
  session and required lifecycle effects roll back together on late failure.

- Stage an initial passkey-only signup session only for the account actually
  created by the original anonymous native Work. Preserve known-empty MFA/RP
  generations, current authorization and original proof expiry through final
  checks, and retain issuance identity without reconstructing a pruned bearer.
  Install the selected additive `PasskeySignupMigrationSource` before use;
  native WebAuthn/pre-auth/risk and required lifecycle composition remain
  mandatory. Existing-account passkey signin remains a distinct profile.

- Explicitly select passkey authority alongside existing single-factor and MFA
  profiles in `SelectedSessionAdmissionConfig`. One primary lookup dispatches
  from stored provenance, without method fallback or renewed freshness. Bind
  the complete selected set and RP namespace into cache custody; unselected
  deployments retain their original cache profile.

- Add explicit identified passkey session staging, current-authority reads and
  cookie logout composition. Preserve original RP/passkey and known-empty MFA
  epochs through the owned passkey authority port; do not fall back to password
  admission. Bearer/CSRF delivery still requires the native owner's atomic
  WebAuthn verification and final session commit.

- Derive authenticated OTP send/verify custody through the current password
  session owner. Preserve completed OTP factor provenance, CSRF and original
  validity, and fence actual OTP enrollment/recipient rather than TOTP storage
  for selected native MFA actions. Existing enrollment/TOTP inputs stay separate.

- Derive the original password-session authority for the exact native device
  poll while retaining its client actor and anonymous flow. Credential
  continuation and original authentication times are preserved; the mapping
  grants no authentication, consent, permission or refreshed validity.

- Revoke password/OTP sessions using their actual confirmed OTP factor and
  verified recipient, rather than the TOTP factor table. Existing TOTP and
  recovery-code revocation remains unchanged; use the matching MFA adapter.

- Add source-free expired-guest session/family disposal after actual same-Work
  kernel disposal, including already-pruned or fully revoked sets. Append
  `AnonymousExpiryMigrationSource` after the selected anonymous history;
  browser delete/upgrade still require their original source custody.
- Add exact-source OIDC logout as an effect in the existing OAuth transaction,
  reusing single-session revocation and retained original-record evidence.
  Append `OIDCEndSessionMigrationSource` after single-session history. The
  separate RP-logout disposition survives payload pruning without changing
  ordinary browser-signout grant policy; protocol/hint/transport composition
  remains required and unsupported authentication profiles deny.

- Add the closed anonymous-upgrade session effect: revoke the complete guest
  session/family set and issue exactly one new permanent-target session in the
  same protected Work. Preserve target authentication age, original authority,
  guest remember policy and earliest deadline; reject family collisions. Append
  `AnonymousUpgradeMigrationSource` after selected anonymous histories. Actual
  guest/target authentication, target reauthentication and one-use consumption
  remain mandatory native workflow responsibilities, not authority from fields.

- Add explicit anonymous-source mapping and same-Work disposal of the complete
  anonymous session/family set after actual kernel disposal. Retained effect
  evidence supports metadata-only recovery without restoring revoked access.
  Install `AnonymousDisposalMigrationSource` before selecting the native workflow;
  verified-user source admission and unrelated session methods stay unchanged.

- Add explicit anonymous-only session mapping and same-Work persistence/final
  checks against actual kernel creation, directory and guest policy authority.
  No credential reference or verified proof is fabricated. Append the forward
  anonymous issuance-purpose suffix after the explicitly selected installed
  history; base issuance needs no unrelated login method. Anonymous lifecycle,
  risk, public workflow and current-session reader remain separately required.

- Explicitly select session issuance after verified-phone/password and confirmed
  TOTP in one protected transaction. Require the original phone browser purpose
  and current verified-phone recipient; existing email completion stays separate.

- Select the existing all-session revocation and retained-effect owner for the
  exact joint phone-password-reset command. No session can be preserved and
  recovery retains the original operation. Install the forward session-owned
  `PhonePasswordResetMigrationSource` after password-reset effect history;
  existing email-reset rows and installed migration bytes remain unchanged.
  The complete workflow must still establish every factor and atomic effect.

- Bind sessionless phone-recovery pre-auth use to its exact native completion
  while preserving the original request action, identifier commitment, policy,
  cookie and expiry. Request issuance and other profiles cannot consume it;
  no installed storage or migration bytes change.

- Preserve explicit no-session phone-recovery pre-auth purpose in durable
  records, native issuance and original recovery without a remember choice.
  Existing login payloads and installed migration bytes remain unchanged.

- Decode the closed phone OTP signin session projection without accepting
  email authentication metadata. Add the forward `PhoneOTPSigninMigrationSource`
  after the explicitly selected password/signup/magic-link/MFA/verification
  purpose history and any selected username or phone/password suffixes. Existing
  rows and selected methods remain unchanged; no HTTP route is enabled.

- Restore the original session projection from closed phone/password signin
  commands and retain its password-specific issuance commitment for recovery.
  Install the forward phone/password purpose suffix against the exact selected
  predecessor history; username signin is optional and old rows stay unchanged.

- Preserve optional original identifier commitments in pre-auth record storage
  and command custody, including restart/retry conflict checks. Legacy unbound
  bytes remain unchanged; old binaries fail closed on bound records rather than
  discarding the commitment. No new table, journal or renewal path is introduced.

- Retain the exact consumed username-signin browser origin during MFA
  completion and denial accounting. Match its original committed command,
  fingerprint, generation, cookie and exclusive expiry without consuming or
  renewing the primary again. Existing password and email origins are unchanged.

- Restore the existing session projection from exact username-signin paired
  password commands without rewriting their original scope. Native workflow
  admission and forward issuance-purpose storage remain separately required.

- Add a forward MFA issuance-purpose extension for populated verification-first
  history without replaying or changing older purpose migrations.

- Fence already-consumed signup browser custody during selected verification-
  origin TOTP completion without reactivating or consuming signup again.

- Persist selected post-verification email-possession sessions with immutable
  confirmation-parent lineage and at most one child per tenant/confirmation.
  Install the forward `EmailVerificationSigninMigrationSource` after the
  selected email-grant/MFA issuance history before enabling the new effect;
  legacy rows, SQL paths and applied migration checksums are unchanged.

- Add explicit original password/MFA admission expectations without weakening
  the single-factor profile. Native consumers must retain and fence the source
  session's original factor enrollment and authority, separately from any fresh
  action proof, and preserve the original session/family and validity.

- Compose supported envelope v2 custody and matching public native participants.
  Callers supplying envelope/keyring services must use `/v2` types; stored
  ciphertext, original authority lifetimes and transaction ownership stay intact.

- Compose current public kernel, risk and MFA participants with matching
  authentication v2 and authorization v3 values; session authority remains native.

- Align owned capability dependencies with the v2 issuer-scoped contracts.

- Add closed password/secondary-OTP session mapping and a same-Work completion
  effect requiring actual checked OTP/child custody and recorded shared MFA
  transition. Original credential, remember and optional synchronizer remain
  bound; recovery uses a distinct OTP issuance digest. Full public completion,
  selected storage migration and live OTP session validation remain in development.

- Extend native consumed-primary reading to explicitly selected secondary-OTP
  sending as well as completion. Keep the original browser read-only and
  require the exact anonymous MFA operation and factor target.

- Add read-only original consumed-primary fencing for native secondary OTP.
  Require exact MFA operation/browser lineage and unchanged absolute expiry;
  never reactivate, reserve, release or finalize the primary again. This guard
  grants no successful factor authentication or session by itself.

- Add native original-session/CSRF custody for pending TOTP replacement URI and
  confirmation. Continuations obtain real current authority without extending
  original proof/ceremony limits or copying expired evidence. Confirmation
  revokes all bounded subject sessions in the protected MFA transaction, with
  retained outcome evidence and optional forward-only disposition v4.

- Add exact native disable session custody and all-subject disposition ownership,
  retaining original cookie/CSRF/deadlines and primary authority. Append optional
  disposition v3 after v2; older regeneration/update purposes and receipts remain
  unchanged. Deliberate source revocation never renews or replaces a session.

- Admit native factor removal in the existing protected whole-subject session
  disposition. Revocation and retained outcome evidence commit with MFA's
  proof/factor/recovery effects; no source session is refreshed or revived.

- Extend the existing native MFA primary/disposition owner to exact
  factor-update Work, retaining original cookie/CSRF/session custody and
  atomic whole-subject revocation. Install the optional forward-only
  factor-update disposition v2 suffix after v1; regeneration-only selection
  stays unchanged. Successful rename deliberately revokes its source session.

- Add session-owned atomic whole-subject revocation for native recovery-set
  replacement, including command-bound retained disposition evidence and the
  original source's intentional revocation. The bounded 1024-session profile
  fails closed on excess; it never preserves or silently upgrades the source.
  Apply `MFARecoverySessionMigrationSource` for selected regeneration graphs.

- Provide native password/password-MFA primary custody for authenticated TOTP
  step-up, with actual session-cookie reads and unchanged synchronizer checking.
  Retain original scalar session/deadline snapshots inside MFA-owned encrypted
  preparation and repeat current owner checks in preparation and final commit.
  No caller-written session reader or authentication fallback is accepted.

- Add exact native authenticated MFA-action session admission for password,
  password/TOTP and password/recovery sessions. Retain credential, factor,
  session and family fences, command-frozen observation expiry, submitted bearer
  possession and unchanged CSRF custody. This does not yet expose a usable
  step-up or recovery-code regeneration workflow.

- Admit complete recovery-code provenance through selected MFA session readers
  and revocation mapping, retaining original credential/factor authority and
  single-factor isolation. New cache profiles reject prior profile custody
  rather than promoting or renewing evidence. Extend original consumed-browser
  fencing to exact native recovery completion and its distinct denial callback.

- Add forward recovery-code record profiles for password and magic-link MFA,
  preserving populated historical records and rejecting malformed set epochs.
  Add native recovery completion effects requiring the same Work's recorded
  code burn, original primary/remember/factor/set custody and current authority;
  retained recovery issuance evidence stays distinct from TOTP evidence.

- Map and restore complete recovery-code session provenance, including original
  primary, factor enrollment and recovery set epoch. Recovery-use and TOTP
  completion mappings remain disjoint; partial or cross-method records deny.
  Durable recovery-session constraint installation and issuance remain separate.

- Extend explicit selected session reads and revocation admission to genuine
  password/TOTP records, retaining both credential and factor fences without
  single-factor fallback. MFA-only and combined readers have separate cache
  custody; current read deadlines are not renewed by profile dispatch.

- Add explicit password-primary TOTP session persistence with original credential,
  primary time and current authority fences. The consumed-browser guard admits
  only committed password or magic-link signin origins; it never consumes or
  renews the original flow. Public password-to-TOTP orchestration remains unfinished.

- Fence explicitly selected known-empty password factor intent before browser
  consumption, retaining the native factor-before-browser lock order shared by
  MFA challenge creation. Unselected legacy password commands remain unchanged.

- Add explicit native password/TOTP session reads with current credential and
  confirmed-factor admission and separate cache custody. Install the additive
  `PasswordMFAMigrationSource` after the existing MFA history for schemas11/12;
  historical records and single-factor readers retain their existing behavior.
  This reader does not enable the unfinished password-MFA login workflow.

- Preserve password-primary TOTP provenance in complete native command mappings
  and durable session records. Keep historical schemas unchanged, distinguish
  the new profile explicitly, and reject missing or mixed factor metadata rather
  than restore a weaker session. Mapping does not authenticate the password or
  factor; native protected completion still owns those checks.

- Add opt-in MFA-aware self-revocation with the same current factor fence for
  caller and target. Retain an oversized self-target record once with an explicit
  source reference instead of weakening the 128-field command input bound;
  legacy source/target encodings remain unchanged.

- Add an opt-in combined primary session reader for selected single-factor and
  magic-link/TOTP profiles. Dispatch MFA provenance before single-factor methods,
  keep exact common owner profiles and distinct cache custody, and preserve
  legacy single-factor selection. Combined logout/reference wiring is pending.

- Exercise native MFA denial with real protected risk counters, proving atomic
  wrong-attempt charging and rollback for correct-code probing, invalid browser
  admission and failed denial audit. Public MFA composition remains unfinished.

- Fence TOTP completion and counted denial against the original already-consumed
  browser flow and exact committed primary command custody. Invalid browser
  possession cannot charge the factor budget; retrying a recorded wrong code
  cannot charge twice. Completion never consumes or renews that browser flow.

- Add an explicitly selected native magic-link/TOTP session reader. Require
  the exact confirmed enrollment and current MFA-owned factor generation along
  with every existing authority dimension; single-factor factories stay
  disjoint. Preserve the original at-most-20-second evidence deadline through
  cache reuse and deny expired evidence when bounded refresh is unavailable.

- Adopt the native outbox's paired magic-link signup lifecycle contract so
  account creation and authentication events can share the protected transaction.
  Install the complete selected capability adapter history, including original
  issuance and supersession extensions, before selecting native MFA composition.

- Add the native original-primary TOTP completion session effect and retained
  recovery domain. Require the recorded factor/continuation handle, original
  scope, exact MFA-owned factor authority and current verified recipient/policy
  before session writes. No primary/browser credential is consumed again.
  Public MFA completion and positive protected-path integration remain pending.

- Bind complete prospective TOTP-completed magic-link sessions into the native
  completion command. Preserve distinct primary and completion identities,
  factor/child provenance, remember policy, authority and synchronizer state;
  incomplete or foreign mappings deny rather than enter primary-only issuance.

- Add forward-only complete MFA record and retained issuance-purpose constraint
  extensions. Preserve populated legacy records and recovery bytes, reject
  missing/substituted factor state and remember-policy changes, and retain only
  closed factor-completion purposes. Upgrade readers before selecting the new
  record schemas; native MFA issuance and reference composition remain pending.

- Retain explicit magic-link/TOTP completion provenance in record schemas9/10
  and closed original-session command fields. Reject lossy factor metadata,
  malformed scope digests and mismatched primary/factor policy during decoding.
  Database schema admission and the native MFA session effect remain pending;
  these codecs alone do not enable durable MFA issuance.

- Extend explicitly selected transactional self-signout to OTP and magic-link
  sessions. Preserve their original possession provenance and identifier/security
  versions through command mapping; revoke, audit and lifecycle effects remain
  atomic. Cookie signout retains exact synchronizer validation. Nil selection
  remains verified-only; reference composition is still being connected.

- Add an explicitly selected single-factor primary reader that performs one
  digest lookup and dispatches on the stored password, OTP or magic-link kind.
  All selected deployment, policy and audience profiles must agree; unselected
  methods deny without fallback. Cache custody binds the method set and complete
  native profiles. Method-aware transactional self-signout remains in development.

- Add native magic-link session mapping and same-transaction issuance after
  capability consumption. Preserve the original email grant, anonymous command,
  remember policy and CSRF; consume pre-auth with the session/family and retain
  method-specific recovery evidence after payload cleanup. Current account and
  address authority and original exclusive expiry remain required. Install
  MagicLinkSigninMigrationSource after password-signup issuance history.
  Proof, cookie, callback and factor/risk validation remain magic-link-owned;
  this native adapter does not expose a public passwordless login endpoint.

- Bind native session cache admission to the selected method, schema and
  authority configuration. Shared wrapping keys cannot transfer warm positives
  across profiles. Earlier unbound entries refresh from primary; persisted
  session records and their lifetimes are unchanged.

- Preserve magic-link grant provenance in new session record schemas 7/8 and
  add an explicit primary reader that checks the original verified address and
  current account authority. Install MagicLinkMigrationSource after credential
  continuation history and upgrade readers before selecting these records.
  Existing storage bytes/checksums remain unchanged; atomic magic-link login
  and reference composition remain workflow-owned and in development.

- Add reset-specific transactional all-session revocation with no source-session
  preservation. Bound the complete active-state set, retain original effect
  evidence including empty sets, and roll back with credential/audit/lifecycle
  failure. Install the forward reset-effect migration after kernel reset history.
  Public password-reset orchestration remains in development.

- Add signup-specific session mapping and same-transaction issuance effects.
  Correlate the newly staged account, pending identifier and password reference
  with the original registration command; preserve anonymous scope, complete
  session/remember/CSRF and consume original pre-auth atomically. Keep signin's
  verified-identifier admission unchanged. Install the additive signup issuance
  migration after password-signin history. Historical signup identity remains
  inspectable after payload cleanup without credential recovery or access.
  Native password policy, material, HIBP and possession remain owner obligations.

- Add original-signin hash-upgrade session admission: lock directory authority
  before the kernel's exclusive predecessor reservation, then issue only from
  that Work's exact applied successor. Preserve independent security epochs,
  original observation/proof/lifetime, remember/CSRF and anonymous scope.
  Native password comparison, replacement material CAS and signed proof remain
  the password owner's responsibility. Both upgrade and direct Apply reject
  substituted command custody and poison prior provisional writes. Existing
  original-command behavior and Recover are unchanged. Requires the additive
  kernel hash-upgrade and exact-command contracts.

- Add bounded primary inspection of retained password-signin user/session/family
  identity. Validate the original command and password-specific commitment even
  after live session deletion, without reconstructing credentials or granting
  disclosure permission. Existing OTP identity inspection remains unchanged.

- Add native password-signin session effects that consume original pre-auth
  state atomically with session, family and retained issuance evidence. Preserve
  anonymous command scope while fencing the selected credential and authority.
  Install the forward password-signin migration after OTP issuance history;
  existing issuance records remain unchanged. Password verification, cookie
  possession and proof/risk orchestration remain the native password owner's
  responsibility; this storage seam is not a complete login service.

- Add closed password-signin session mapping for original paired custody.
  Preserve the selected user separately from anonymous command scope, complete
  authentication/authority/remember/CSRF state and exact times. Unsupported or
  malformed records deny without creating authority. Atomic signin issuance and
  its consuming password service remain under development.

- Add native bounded password-change session effects in the original consuming
  transaction, with exact current-owner admission, selected continuation or
  revocation and retained command-linked recovery after payload cleanup. Install
  the additive password-session migration after continuation and kernel
  replacement histories. Mixed unsupported preservation profiles deny rather
  than drop authority checks. Public password-service integration remains pending.

- Add explicit bounded password-change session-disposition mapping. Freeze the
  complete original session and preserve/revoke-other/revoke-all choice into
  the original command without renewing authentication or unrelated authority.
  Mapping is structural only; same-transaction execution remains in development.

- Preserve password credential continuation through durable reconstruction,
  native command mappings, rotation and revoking other sessions. Current
  admission uses the effective credential version without rewriting original
  authentication or advancing unrelated authority. Install the additive
  credential-continuation migration after OTP history and upgrade relevant
  readers/writers before selecting the new stored profile.
  Fresh credential-proof issuance rejects continuation rather than allowing
  historical proof linkage to substitute for the current credential version.

- Add closed original-session admission mapping for native cross-module
  workflows. Preserve credential or OTP authentication, complete authority,
  remember and CSRF state without copying the session codec into other owners.
  Malformed or incomplete fields deny; mapping grants no authentication.

- Add bounded primary inspection of the retained OTP sign-in user/session/family
  identity, including after live session payload deletion. Validate the original
  command and record commitment without reconstructing a session or credential;
  historical inspection remains separate from disclosure authorization.

- Add the native consuming OTP session effect within the original coordinator
  transaction, preserving verified recipient, authority, remember and CSRF state
  and denying stale owners or expired authentication. Retained recovery binds
  actual user/session/family and record identity after live-payload cleanup.
  Install `OTPIssueMigrationSource` after existing issuance/OTP record history;
  old proof-based evidence remains unchanged. Public OTP sign-in and recovery
  composition remain under development.

- Add closed scalar OTP sign-in session mapping, preserving anonymous command
  scope separately from the selected user and retaining exact authentication,
  remember policy, authority and optional CSRF state before reservation.
  Existing proof-based mappings remain unchanged. Mapping is structural only;
  consuming session effects and public sign-in remain under development.

- Add an explicit owned OTP session reader using the exact verified identifier
  and current primary authority without requiring a persistent credential.
  Preserve original authentication and bounded evidence deadlines; historical
  OTP expiry does not expire an issued live session. Existing proof-only
  composition stays unchanged. Apply the OTP record migration before selecting
  this profile; native consuming signin and restart recovery remain pending.

- Preserve original OTP authentication provenance in durable session schemas
  3/4, including optional synchronizer state, without changing historical
  schemas 1/2 or renewing authentication time. Apply `OTPMigrationSource` after
  the CSRF migration and upgrade readers/writers before OTP writes. Native OTP
  authentication and atomic sign-in composition remain under development.

- Add an explicit owned cookie-logout executor with named-key selection and
  CSRF checks inside the original primary mutation transaction. Keep raw tokens
  ephemeral, retain a strict-profile command discriminator, and reject legacy
  dispatch rather than downgrade protection. Existing direct execution remains
  compatible for requests without CSRF custody. Apply the existing CSRF migration
  before selecting this profile; HTTP/browser enforcement remains pending.

- Add borrowed-transaction synchronizer-token admission against the exact
  primary session and active family, retaining invalidation fences through
  protected work. Callers must abort on denial and preserve other authority
  and terminal-time checks. Native workflow and HTTP wiring remain pending.

- Preserve session synchronizer CSRF state in stored records, native command
  projections and rotation recovery. Keep tokenless historical bytes unchanged.
  Add a forward-only CSRF record migration; apply it and upgrade relevant
  readers/writers before enabling the new profile. Old binaries fail closed on
  CSRF-bearing records. HTTP token/origin enforcement remains in development.

- Add identifier-admission profile validation and original-session authority
  derivation for native participants. Preserve exact owner expectations without
  IO, refreshing epochs, authenticating a bearer or granting permission.

- Compose the public owned pre-auth issuer with native atomic initiation and
  restart-safe outcome recovery. Persist the unchanged server-generated cookie
  commitment and remember choice; only fresh commitment permits core delivery.
  Use the core canonical operation descriptor without changing stored command
  shapes or migration history. Native OTP continuation remains under development.

- Add pre-auth issuance results distinguishing sole-reservation execution from
  replay, pending observation and conflict. Concurrent identical commands grant
  fresh-execution eligibility to only the committing owner; historical receipts
  never permit cookie delivery. Existing receipt-only calls remain compatible.

- Add owned pre-auth initiation execution and restart-safe receipt recovery
  with exact service policy, original flow, audit and lifecycle in the sole
  kernel transaction. Preserve original metadata on replay and deny retired
  flow-ID resurrection under new commands. Install forward
  `PreAuthIssueMigrationSource` after the kernel/pre-auth histories; retained
  issuance evidence survives live-payload retirement. Flow generation, cookie
  delivery and OTP continuation composition remain under development.

- Freeze complete original pre-auth initiation state in a closed native command
  vocabulary, with separate anonymous-flow target and service actor. Reject
  substituted scope, incomplete fields, narrowed versions and noncanonical
  timelines without changing remember policy or cookie commitment. Public
  issuance and command-recovery composition remain under development.

- Add terminal pre-auth release through the exact owner's sealed coordinator
  noncommit callback, including expired reservations. Preserve original flow
  intent and cookie while fencing rollback/recovery generations and terminal
  replay. Install forward `PreAuthReleaseMigrationSource` after the initial
  pre-auth migration during a bounded constraint-update window; existing rows
  and applied migration checksums are unchanged.

- Add structural primary pre-auth loading, exact reserved-owner admission and
  predecessor-only generation transfer. Preserve the original cookie, intent,
  remember policy and expiry across takeover; stale owners and terminal flows
  cannot transfer or finalize. Transfer requires live coordinator authority,
  not elapsed time or a caller-supplied generation.

- Add canonical pre-auth primary storage and exact locked admission, one-winner
  reservation and same-transaction consumption. Preserve original intent,
  remember policy, nanosecond expiry and named cookie digest; fence exact
  command/fingerprint/generation and deny terminal replay without renewing or
  automatically releasing state. Install additive `PreAuthMigrationSource`
  after the base session schema. Public initiation/recovery and native workflow
  registration remain under development.

- Add native self-session device-label CAS with unchanged bearer, activity,
  authentication, remember choice and unrelated authority. Commit metadata,
  version, audit/lifecycle and receipt atomically; retain exact replay and
  bounded outcome-only restart recovery. Install `UpdateMigrationSource` for
  both update and list paths. The additive tables preserve older session row
  writes/codec; current labels cascade with payload deletion and historical
  evidence stores label digests rather than duplicating plaintext. Browser
  transport and complete privacy/release verification remain pending.

- Add bounded, owner-scoped database-time expiry cleanup with current service
  authorization, locked refresh-safe selection, terminal digest retirement and
  same-commit audit/lifecycle effects. Preserve natural-expiry authority versions
  and retained command/rotation/revocation evidence. Exact retries and restart
  recovery return historical deletion count/lag rather than selecting another
  batch. Install `CleanupMigrationSource` after the base/rotation history; its
  transactional owner/expiry index installation requires a bounded write window.
  Scheduling and general privacy erasure remain separate platform work.

- Add explicit protective retired-token replay checking with current trusted
  service policy and primary lineage-derived ownership. Commit one exact family
  revocation with protected audit/lifecycle effects, preserve exact retry
  receipts, and recover historical outcomes after restart without a bearer.
  Active, absent, foreign and expired tokens reserve no command. Ordinary
  session reads remain read-only; transports must explicitly enable the guard
  and enforce origin/CSRF policy. Reuse the existing rotation/family migrations.

- Add restart-safe rotation receipt recovery using the original safe command
  scope and current access policy. Preserve historical version/audit metadata
  without original authentication admission or live session payloads; never
  return a session or credential, renew live leases or reserve missing commands.

- Add owned source-bound session rotation with atomic digest retirement,
  successor persistence and audit/lifecycle effects. Preserve absolute lifetime,
  original authentication and every non-session authority. Reveal credentials
  only through the core rotator after a new successful commit; replay/recovery
  never redeliver them. Install `RotationMigrationSource` after existing history;
  its populated-row backfill and digest guards cover old/direct session writers.
  Retained exact-intent evidence supports historical recovery without live
  session payloads. Retired-token family-replay revocation and other remaining
  session profiles still require implementation before full lifecycle completion.

- Compose public credential-based bulk session revocation through the owned
  primary reader, native command executor and core service. Original admission
  bounds final commit; retained counts/disposition replay without new mutations.
  Restart recovery uses current result-access policy, survives payload pruning
  and rejects corrupt native metadata without erasing a known command outcome.
  Install the bulk migration before use; no application domain stores or final
  signin-proof issuer are required. Full session lifecycle remains unfinished.

- Add bounded transactional revoke-other/revoke-all effects to the configured
  native contributor. Select the complete tenant/user set across audiences,
  reject over-limit sets without partial changes, and retain counts and source
  disposition with command recovery evidence. Preserve surviving source bearer,
  lifetime and authentication while advancing its session version; never bump
  user-wide authority. Install `RevokeSetMigrationSource` after the base history.
  Owned bulk execution/public factory composition remains under development.

- Add owned authenticated session listing with an indexed, bounded primary
  tenant/user/audience keyset query and safe active/inactive device projections.
  Apply `ListMigrationSource` after the base session install at a permanent
  history slot; it adds an index without rewriting session records or earlier
  migrations. Construction needs no application store or command journal.
  Device labels, remaining session profiles and complete lifecycle remain pending.

- Compose public idempotent self-logout through `NewSignOutService` with the
  owned primary reader and native transactional executor. One execution profile
  selects schema, authority, clock and policy; no application stores or fresh
  login are required. Clear only the selected transport after committed or
  already-inactive success; operational failure never becomes cookie deletion.
  Historical recovery remains on the native executor. Full session lifecycle
  and release verification remain unfinished.

- Add owned single-session execution using original opaque caller admission,
  current policy and same-transaction source/target owner checks. Freeze both
  records and original validity in command intent, order session locks to avoid
  cross-revocation deadlocks, and bound commit by primary-observed remaining
  admission time even with application-clock skew or slow audit/outbox work.
  Replays and scoped restart recovery retain historical outcomes without a new
  transition. Revocation does not require final-signin proof composition;
  public idempotent signout and absent/expired target handling remain pending.

- Add exact single-session revocation through the existing coordinator with
  complete original-record mapping, locked directory/credential/policy/session
  admission, target-only CAS and retained terminal successor evidence. Sibling
  records, family authority and original snapshots remain unchanged. Install
  `RevokeOneMigrationSource` alongside the selected issuance history before
  using this configured native operation. Caller authentication and public
  idempotent logout orchestration remain unfinished.
- Permit later independently issued sessions in an existing active family
  while retaining its original creation timestamp. A session cannot predate
  its family; corrupt or future family timestamps still fail closed.

- Add owned single-factor stateful session validation using the committed core
  service and native primary directory, user, identifier, exact credential,
  authorization and session/family owners. Deny ambiguous retained-key lookup,
  revoked or stale authority and unsupported dimensions without cache fallback.
  Preserve original read-start freshness and exclusive credential/session
  expiry. Construction borrows the primary pool and requires existing migrations;
  remaining profiles, rotation and complete login remain under development.

- Add restart-safe issuance reconciliation from exact historical scope and
  trusted current caller, without retaining original authentication proof or
  bearer custody. Return only command metadata under current policy; preserve
  live leases and reconcile expired intent through the existing kernel owner.
  Missing or conflicting participant evidence cannot prove rollback or success.

- Add owned authenticated cookie-issuance execution and original-request
  recovery using the kernel command owner and production audit/outbox adapters.
  Bind current self-service access and atomically persist the original session,
  proof use and mandatory effects; core token custody reveals only after a new
  committed result. Historical replay/recovery never reveals a credential.
  Consume the committed core issuer and exact-input recovery contracts.
  Process-restart recovery, browser-container policy, rotation and complete
  login/session authentication remain unfinished.

- Add explicitly configured authenticated session issuance through the existing
  protected coordinator. Preserve the complete original record, remember policy,
  proof/credential linkage and authority vector; compare native current owners
  before effects and terminalization. Session, family, proof use and issuance
  evidence roll back together. New forward-only issuance migrations preserve
  installed history. Existing constructors remain opted out; complete bearer
  delivery, container policy, rotation and composed login remain pending.

- Add opt-in native privacy session eligibility on the original coordinator
  transaction. Checks retain original user/credential/identifier authority,
  exact owner keys, session/family locks and primary expiry without renewing
  proof metadata. Unsupported optional owners deny. Adopt the committed kernel
  invocation contract; complete privacy admission and export remain pending.

- Add explicit native identifier admission using the original coordinator
  transaction and existing kernel/authorization owners. Exact session scope,
  credential linkage and owner-derived keys are checked without rewriting
  metadata or renewing freshness; only the proven identifier successor changes
  the final comparison. Unsupported organization, factor and passkey profiles
  deny. Existing repository construction stays opted out; complete protected
  workflow activation remains pending.

- Publish framed session/family authority keys and consume the committed kernel
  admission contracts. Historical custom snapshot keys require an explicit
  migration or replacement session; they are not silently upgraded.

- Add bounded borrowed-primary `RequireSession` admission: exact immutable
  record, active session/family versions, share locks and database-time expiry.
  It supplies only session-owned checks, not full authority or authentication.

- Add native transactional family revocation through the sole identity
  coordinator, with exact owner/tenant/version checks, retained command evidence
  and mandatory audit/lifecycle declarations. Original session snapshots are
  never rewritten. Apply the additional permanently allocated
  RevocationMigrationSource migration before enabling this contributor; the
  original MigrationSource API and install remain unchanged. Issuance remains
  unsupported.

- Add forward-only complete session/family storage with digest-only unique
  lookup, tenant-bound relationships and retained revocation state. Bounded
  structural primary reads preserve all authority dimensions, original precise
  timestamps and resolved remember-policy limits. Reads do not authorize use;
  shared-coordinator issuance, rotation and recovery remain in development.
