# Changelog

## Unreleased

- The OTP, TOTP and security-key enrollment preparers and the trusted
  device issue check bound their lifetime years in UTC. A lifetime ending
  inside year 9999 only in its own zone was admitted and then held as year
  10000; it is now refused. Every other time range check also bounds the
  year in UTC, which is unchanged for UTC inputs.

- The MFA factors privacy export refuses a database holding security-key
  enrollments without the confirmed-factor table, or the reverse, instead
  of silently omitting pending keys.

- The MFA factors privacy export profiles read OTP and security-key
  factors only where their storage is installed. Before, a database
  without that storage (a TOTP-only graph, for one) refused every export
  request, because the fragment is captured in the admission Work. A
  reference to a method whose storage is absent still fails closed.

- `NewMFAFactorsPrivacyExportContributor` and
  `NewMFAFactorsDevicesPrivacyExportContributor` select an identity/mfa
  privacy export profile that exports every retained TOTP and OTP factor
  and every retained security-key enrollment with its ID, kind, creation
  time and label, and with the second, the trusted devices. The existing
  TOTP-only and TOTP-and-device profiles export no OTP factors, security
  keys or labels, and are unchanged. Recipients, secrets, credential IDs
  and public keys are never selected.

- `RequireOAuthDeviceSessionFactors` fences, in the issuer's device Work, the
  original TOTP, OTP or security-key factor of the password/MFA session
  behind a device grant: when it issues a device code, approves one, and when
  a poll issues the grant's tokens. Issuance and polling run as the client on
  the device's anonymous flow, so the human comes from the source session.
  Denial, cancellation, expiry, empty polls and recovery-code sessions are
  refused.

- `NewSecurityKeyListReader` and `NewOTPSecurityKeyListReader` add the
  account's security keys to the TOTP or TOTP/OTP factor list in the same
  statement: confirmed keys as active and unexpired unconfirmed ones as
  pending, the states the TOTP list shows, in factor-ID order with the same
  fields. A key's label is read once the label column exists, and its
  version advances with each rename the label version counts. Before this
  the list refused any account whose active factors included a key. No
  credential ID or public key is read.

- `SecurityKeyLabelMigrationSource` adds, after the security-key disable
  cutover, a label and a label version to confirmed security keys in two
  steps: columns with constant defaults ('' and 1) and their bounds (label
  at most 128 bytes without control characters, label version at least 1)
  as CHECKs NOT VALID, then a step that validates them. The row version
  that sessions fence stays 2. Code on the previous schema keeps working:
  its inserts get the defaults.

- OTP disable no longer refuses an account holding a pending TOTP
  enrollment whose window has passed. It counts a TOTP factor as live only
  when it is confirmed or pending inside its enrollment window on the
  Work's database clock, and all-target disable, OTP or TOTP, no longer
  counts the recovery set of an enrollment in either factor table whose
  window has passed. An abandoned enrollment no longer blocks the disable
  forever; a pending enrollment inside its window still refuses.

- `RequireOAuthIssuerSessionFactors` admits the issuer's delegated human-code
  exchange (`identity.oauth-server.token` recording
  `oauth_access.exchanged.v1`), so that exchange can fence the second factor
  of the password/MFA session behind its grant. A recovery-code session is
  still refused.

- Add RequireContinuationKernelSchema and ContinuationKernelSchemaError:
  the startup readiness check that identity.commands carries the kernel
  terminal and preparation columns (terminal_class,
  preparation_ciphertext, preparation_ciphertext_generation) that
  ContinuationReader and every continuation completion fence read. A
  composition without the kernel terminal schema or
  PreparationMigrationSource is refused at startup with the missing
  columns named, instead of every continuation read failing as
  unavailable at request time.

- `SecurityKeyDisableService` gains a `LogValue` that delegates to its
  redacted `Format`, as its `SecurityKeyDisableConfig` has.

- The TOTP, OTP and security-key session factor fences admit security-key
  disable (schema `mfa-security-key-disable`) as they admit the removal, so
  a session completed with any of those factors can run it.

- Add `SecurityKeyDisableService`: identity.mfa.disable over the account's
  confirmed security key, with a fresh disable step-up proof naming the key,
  consumed once. It requires the key to be the sole active factor and the
  email recovery path. A confirmed TOTP or OTP factor, or the recovery set of
  a live factor, refuses; an unexpired pending enrollment refuses OneFactor;
  expired abandoned enrollments never block it. OneFactor names the key;
  AllFactors resolves it, erases pending security-key enrollments and retires
  pending TOTP and OTP enrollments with their recovery sets. One Work erases the key with its credential
  (SecurityKeySelfDisable), advances the generation to no active factor,
  revokes sessions and records the effect with its disable target and
  audit. A fresh result lists the remaining pending enrollments.

- Security-key step-up can issue disable proofs:
  `SecurityKeyActiveStepUpConfig.Disable` selects purpose identity.mfa.disable,
  each proof bound to the one key it disables like a factor-management
  proof. Add `SecurityKeyDisableMigrationSource`, which replaces three CHECKs
  by expand, validate and cutover. The expand adds the wider used-purpose,
  target-use and effect-purpose CHECKs under new names NOT VALID, beside a
  nullable `disable_target` effect column and its CHECK. The validate step
  validates them. The cutover refuses to run unless all four are validated,
  then drops the old CHECKs, which until then keep refusing disable.

- Add ReadOAuthContinuationReplay: the continuation an OAuth signin's
  committed MFA challenge created, with the methods sealed into its scope,
  so a replayed challenge never advertises the service's current
  selection instead.

- ReadOAuthSigninCompletableMethods also accepts "recovery-code": an active
  recovery set of a confirmed TOTP factor with an unconsumed code makes it
  completable, but only beside another completable offered method, since
  the OAuth challenge never accepts a recovery code alone.

- ReadOAuthSigninCompletableMethods also accepts "otp": a confirmed OTP
  factor makes it completable. Each factor table is read only when its
  method is offered, so a graph without OTP storage never touches it.

- `SecurityKeyFactorUpdateService` documents its authorization rule: the
  removal proof may be asserted by any of the caller's own confirmed
  security keys, not only the one being removed, so a key the user still
  holds can remove a lost one. The asserting key must still be confirmed
  at the proof's factor generation when the removal commits.

- Add `SecurityKeyFactorUpdateService`, the account holder's own removal
  of a confirmed security key under identity.mfa.factor-update (Remove
  only). It needs a fresh factor-management step-up proof from the
  current session naming the removed key, and consumes it once. One Work
  erases the confirmed factor and its enrollment (the factor reference
  remains), revokes the key's WebAuthn credential, advances the factor
  generation, lowers the active-factor count, revokes the subject's
  sessions and records the effect and audit. Removing the last active
  factor needs the email recovery path; without it the removal is
  refused and nothing is written. Add
  `SecurityKeyFactorUpdateMigrationSource`, which creates the effect
  table after the validated step-up target storage.

- The TOTP, OTP and security-key session factor fences admit the
  self-service security-key removal, so a session completed with any of
  those factors can run it.

- Security-key step-up can issue factor-management proofs.
  SecurityKeyActiveStepUpConfig.FactorUpdate selects purpose
  identity.mfa.factor-update; each proof binds the one factor it may change
  (the request's FactorID) through the ceremony scope and its signed schema
  4 record, and OrganizationActions may then be empty. Add
  SecurityKeyStepUpTargetMigrationSource: an expand step (nullable
  organization_id, nullable target_factor_id, NOT VALID checks that a proof
  binds exactly one record and that only factor management uses a
  factor-bound proof) and a separate validation step. Owner action proofs
  keep the previous statements, so they work before and after the upgrade.

- Add ContinuationOriginPurposes: the origin purposes a selected
  continuation history declares, from one per-step list rather than the
  steps' SQL, so readiness covers format()-built origins such as the OAuth
  expansion. An undeclared step that touches the origin CHECK fails closed.

- Add `NewSecurityKeyStepUpProofEraser`, which erases retained
  security-key step-up proofs for user anonymization from the step-up's
  verification keys alone, without a composed
  `SecurityKeyActiveStepUpService`. A host that deselects the step-up but
  keeps its proof storage still erases every proof its users hold; a
  proof whose signing key is missing fails erasure closed.

- The security-key step-up now runs from any completed TOTP, OTP or
  security-key session. The session guard re-checks the session's own
  completion factor inside the step-up Work, and the TOTP, OTP and
  security-key session-factor fences each admit exactly the step-up's
  options (no record moved) and verify (credential version +1). Before,
  each fence refused the step-up and the options call failed.

- Add `NewSecurityKeyFactorVerificationSource`, the read-only source of
  committed security-key step-up proofs, for composing an organization
  action proof resolver beside the TOTP and OTP sources.
- PersistOAuthContinuation requires the continuation's OAuth credential
  binding, and every completion path (continuation read, TOTP attempt, OTP
  send fence, TOTP, OTP, recovery and security-key completion) refuses an
  OAuth continuation without it. Continuations stored before the binding
  still decode, so anonymization still erases them, but never complete.
  The module pins mfa with the binding.

- Add ReadOAuthSigninCompletableMethods: the offered methods (TOTP only, the
  one factor with an OAuth completion today) for which the user has a
  confirmed factor, so an OAuth signin never hands out a continuation that
  nothing can complete.

- User anonymization's continuation-scope erasure now admits an OAuth MFA
  continuation, whose origin is the identity.oauth.callback signin that ended
  through the refusal terminal. Before, the erasure page required a committed
  origin and answered Unavailable, so anonymizing a user with an OAuth MFA
  continuation stalled. It uses the completion fences' origin predicate.
- The TOTP, OTP, recovery-code and security-key completion fences and
  `ContinuationReader` now admit an identity.oauth.callback origin that ended
  through the refusal terminal (aborted, class denied) with its sealed
  preparation output retained at its generation, exactly the origin
  `PersistOAuthContinuation` records. Before, they required every origin to
  be committed, so no OAuth MFA continuation could be read or completed. A
  committed OAuth signin is now refused, since it already issued its
  session; every other origin must still have committed.
- Add `SecurityKeyActiveStepUpService`, the security-key step-up for
  organization owner actions (archive, restore, delete, owner transfer),
  with `SecurityKeyStepUpPrimarySource` for the caller's current session.
  Options issue an identified assertion ceremony bound to the session, its
  version, the action and the organization; verify verifies a
  user-verified assertion, advances the key's counter (`CounterRisk` and the
  clone refusal are identical to login), consumes the ceremony and stores
  one signed one-use proof in the same Work. A verify under another
  session, action or organization is refused before any reservation. The
  ceremony does not bind the factor generation: verify fences the current
  generation and the consumer re-checks it, so a removed or replaced key is
  refused, while a generation bump with the same key confirmed issues the
  proof under the new generation.
- Add `NewOrganizationActionSecurityKeyFactorSource`: it consumes a
  security-key step-up proof only in the action command on the proof's own
  organization record.
- Add `SecurityKeyStepUpMigrationSource` for the proof storage
  (`identity_mfa.security_key_factor_verifications`, schema 4 records bound
  to one organization). The table names its factor without a foreign key,
  so factor erasure is never blocked.
- Add `SecurityKeyActiveStepUpService.EraseUserAnonymizeSecurityKeyVerificationPage`,
  and include the new storage in the anonymization residual check: an
  erased proof keeps its row as immutable original history.
- TOTP, OTP and security-key proof sources share one proof-kind selection;
  existing TOTP and OTP behaviour is unchanged.

- OTP step-up accepts `identity.organization.delete`. Before, the service
  refused it and kept deletion TOTP-only.
  `OTPActiveStepUpConfig.OrganizationActions` may select it, its proof is
  retained as schema 2 OTP evidence, and
  `NewOrganizationActionOTPFactorSource` builds its delete proof source.

- `RequireSSOSAMLSessionFactors`, `RequireSSOOAuth2SessionFactors` and
  `RequireSSOOIDCSessionFactors` also admit the native revoke-other and
  revoke-all set revocations, by exact operation with their
  `session.set-revoked.v1` lifecycle, on the caller's own original session
  record and version only; no sibling session supplies that authority.

- The email-OTP password-reset fence counts only live pending enrollments
  at the database clock. An abandoned TOTP, OTP or security-key enrollment
  that expired, and so can never activate, no longer blocks the reset; a
  live pending enrollment still does.

- `RequireOAuthIssuerSessionFactors` also admits the issuer's managed-client
  registration, update, deletion and secret-rotation Work, so a password/MFA
  session can manage OIDC clients while its original factor holds.

- `OTPActiveStepUpService.OTPStepUpRateSource` authenticates an active OTP
  step-up verification's session, CSRF and confirmed factor without
  comparing a code or debiting an attempt, and returns the challenge
  lifetime and the earliest original deadline, so an HTTP owner can bound
  its per-challenge quota before `OtpVerify`.

- The TOTP privacy export no longer fails for a user with OTP or
  security-key factors: their factor references, which have no TOTP row,
  are skipped, and a user with only such factors exports no TOTP data. A
  non-TOTP reference joined to a TOTP row, or an unknown method, still
  fails closed.

- Add `RequireOAuthIssuerSessionFactors` and `ReadOAuthIssuerSessionFactors`
  for the OAuth issuer. In authorize, consent-continuation, code-exchange
  and refresh-rotation Work, and when introspecting a grant's tokens, they
  check that the TOTP, OTP or security key a password/MFA session completed
  with is still the same confirmed enrollment at the same factor generation.
  Recovery-code, passkey, organization and continued sessions deny, as do
  revocation and every other issuer operation.

- **Breaking:** `OTPActiveIssuanceOwner` requires `AdmitStepUpSend` and
  `StepUpPurposes`. The OTP active step-up service calls `AdmitStepUpSend`
  before the generation checkpoint, so an unselected action is a typed
  refusal instead of an unknown outcome. Construction now refuses an issuer
  whose `StepUpPurposes` errors or differs from the service's sorted allowed
  actions (`AllowedPurposes`, or factor-update alone, plus
  `OrganizationActions`). Upgrade `go-identity/otp/postgres` with this
  module: its `MFAActiveIssuer` gains `StepUpPurposes` in the same release.

- Keyed MFA preparations answer a proof denial (403) instead of a redacted
  503 for the caller's own definite refusals: TOTP enrollment while a
  factor is already active; an OTP enrollment selecting an identifier that
  is not the caller's, does not exist or is unverified (all three alike);
  and a factor update whose proof names its own command or whose original
  session is another user's or expired. Composition and stored-record
  defects stay redacted.

- OTP step-up can supply the fresh proof for organization owner actions.
  `OTPActiveStepUpConfig.OrganizationActions` selects archive, restore,
  delete or owner transfer; `NewOrganizationActionOTPFactorSource` consumes
  that OTP proof for its one action in the OTP proof storage, after
  `OTPOrganizationActionFactorMigrationSource` (expand, validate, cutover)
  widens its purposes. A TOTP source accepts no OTP proof and an OTP source
  no TOTP proof. Organization action sources now admit sessions completed by
  TOTP, OTP or a security key, whatever kind the proof is, and still refuse
  recovery-code sessions; `RequireActionPrimarySessionFactors` fences such a
  session factor. `RecoverOrganizationActionFactorUse` also reads OTP proof
  use where OTP is installed. Email change is unchanged.

- `OTPEnrollmentConfirmationService` and `OTPActiveStepUpService` are OTP
  anonymization consumer recoverers, through the request-free coordinators
  their existing recovery uses.
- Add `OTPConfirmationConsumerRecoverer`, the recoverer for the confirmation
  operation that enrollment and factor replacement share. It routes each
  pending confirmation by its factor's replacement binding and refuses a
  binding naming no factor with `OTPConfirmationDispatchError`.
- Add `OTPReplacementBindingGuardMigrationSource`: one trigger step after
  the OTP replacement expansion that makes an OTP factor's
  `replaces_factor_id` and `replaces_version` immutable. It rewrites no row.

- Add `RequireOrganizationActorSessionFactor`, which fences the acting
  user's TOTP, OTP or security-key session factor in go-organization's
  membership and invitation Work under the same scope as
  `RequireOrganizationActorTOTPSessionFactor`. Recovery-code sessions deny.

- `RequireOTPSessionFactor` and `RequireSecurityKeySessionFactor` admit the
  session-owned last-login preference, organization selection and (for
  security keys) OAuth logout start consumers that the TOTP fence already
  admits, so OTP and security-key sessions reach them. All three session
  fences also admit the native OIDC end-session. MFA management actions
  stay refused for security-key sessions.

- RequireSecurityKeySessionFactor also admits the session owner's own audit
  export, so a security-key session can export an audit investigation with
  its confirmed factor and factor generation fenced, like TOTP and OTP
  sessions.

- RequirePasswordSigninFactorMethods admits "security-key" for username
  and verified-phone password sign-in, alone or with "totp", under the
  same locked-generation fence. OTP and recovery codes stay refused there.

- RequireSecurityKeySessionFactor also admits native session rotation of
  the self-owned record, still fencing the confirmed factor row and the
  account factor generation.

- OTP step-up send preparation reports an expired original session as a
  proof denial (403) instead of an outage (503); a database clock
  inversion stays retryable. TOTP enrollment preparation reports a primary
  without a session as an explicit outage.

- Add EraseUserAnonymizeRequestInputPage and EraseUserAnonymizeOTPOutputPage:
  identity/mfa erases the subject's sealed keyed MFA request inputs and the
  generated output of its committed OTP send and verify commands, each
  through the owning kernel eraser.

- The MFA anonymization completion residual also covers OTP send and verify
  outputs, aborted and unattached TOTP enrollment outputs found on the
  subject's own keyed mappings, and the sealed inputs of terminal keyed MFA
  commands.

- Add UserAnonymizeMFACompletion, the native identity/mfa anonymization
  completion source: Complete locks the pending admission and hold, checks
  every installed MFA material kind for a remaining row in the same
  transaction, and only then records the sole signed acknowledgement.
  ReadUserAnonymizeMFACompletion implements
  postgres.UserAnonymizeMFACompletionSource; Status reads retained evidence.
  Install UserAnonymizeMFACompletionMigrationSource first.

- Add EraseUserAnonymizeSecurityKeyPage: under the exact anonymization
  admission it removes the subject's confirmed security-key mappings and
  pending enrollments, with exact factor authority accounting. WebAuthn
  credentials stay with identity/webauthn.

- Classify the caller's cause with identity.CallerCause: a store failure
  after the caller's deadline has passed reports the deadline even before
  the context's timer fires, never an outage. Post-commit service defers use
  identity.UncommittedCause: a deadline or cancellation after the commit
  no longer replaces the result or withholds its reveal-once delivery.

- The TOTP and OTP session factor fences also admit native session
  revoke-other and revoke-all, so a password MFA caller's recorded factor
  is fenced in the set's Work.

- Add SecurityKeySessionFactorReader and RequireSecurityKeySessionFactor:
  an issued security-key session is valid only while its confirmed factor
  keeps the recorded row version and the account factor generation is
  unchanged. The fence admits native session revoke-one, revoke-other and
  revoke-all.

- SecurityKeyCompletionFactor and SecurityKeyFactorMetadata carry the
  confirmed factor's EnrollmentVersion; SecurityKeyFactorMetadata also
  carries the protocol credential's current CredentialVersion.

- Add `RequireOrganizationActorPasskeySessionFactors`, fencing an
  organization actor's passkey session known-empty factor generation in
  native organization membership or invitation Work, and
  `OrganizationActorFactorScope`, the consumer scope both organization actor
  factor fences admit.

- Judge MFA continuation, attempt, OTP login send and trusted-device
  checks on database time only for their deadlines. A database clock
  trailing the application clock that stamped the continuation or session
  denied the MFA step of sign-in; stamps more than
  identity.MaximumStampLead ahead are refused. Step-up, OTP step-up,
  factor management and trusted-device revoke judge the primary session
  and proof the same way, and the trusted-device revoke admission judges
  its database-stamped preparation on the application clock within the
  same lead.

- RequirePasswordSigninFactorMethods admits "security-key": a password
  sign-in may offer it only when the account has a confirmed security key.
- A continuation offering security-key is refused unless the account holds
  a key confirmed at or before the locked factor generation, whatever else
  it offers. Add ReadPasswordSigninSecurityKey, the bounded pre-read a
  password sign-in uses to decide whether to offer security-key.

- Add SecurityKeyAssertionService: security-key assertion options for a
  password-MFA continuation. A consumer SecurityKeyAssertionContinuationSource
  authenticates the original continuation, flow, primary and authority; the
  service refuses partial custody, reads the account's one confirmed key,
  charges one continuation attempt and records the ceremony in one
  anonymous-flow command. A same-key retry returns metadata only.
- Add SecurityKeyFactorReader, which reads the continuation's confirmed key.

- The TOTP and OTP session factor fences admit the identity/oauth
  logout-start owner (its exact operation, registered contributor, session
  record and single revoked event), so an OAuth MFA session's logout is
  guarded by its recorded factor.

- `RequireTOTPSessionFactor` also admits a session's own active-organization
  selection Work: contributor organization/postgres (organization.membership),
  operation identity.organization.active-set (organization-active-selection
  v1), a user acting for itself on its session record, advancing it by one
  version. Every other organization operation still refuses.

- Add `RequireOwnerTransferFactors`: a single-factor owner's transfer
  requires the actor's known-empty factor generation and fences the
  target's exact generation whether or not the target is enrolled.

- Add `ReadOAuthSigninEnrolledFactors`, the enrolled counterpart of
  `ReadOAuthSigninFactors`, which answers only when the user has an active
  factor. The OAuth continuation's origin is now the identity.oauth.callback
  signin that ended through the refusal terminal (aborted, class denied) with
  its sealed output retained; a committed signin never qualifies.

- A committed verify retry whose retained digest cannot be read answers an
  unknown outcome with UnavailableError instead of a conflict, and a refused
  attempt prefers the replay of a concurrent same-command commit. The
  retained-digest step sets lock_timeout.

- Pending security-key fields refuse a non-positive enrollment span instead
  of wrapping it into the unsigned TTL field.

- SecurityKeyEnrollmentService.VerifyEnrollment runs under the client's
  CommandID, not a request key. A committed same-command retry with the same
  request returns metadata; a changed request is a ConflictError; one racing
  the original is refused by the command fence.
- Add SecurityKeyActivationRequestMigrationSource. It retains the verify
  request digest on the confirmed factor, which the activation write now
  requires. Install it after SecurityKeyFactorMigrationSource.

- SecurityKeyOptionsRequest, SecurityKeyVerifyRequest and their results
  are now aliases of the mfa domain types, and SecurityKeyEnrollmentService
  implements mfa.SecurityKeyEnrollmentService. Requests now redact their
  custody when formatted, logged or serialized.

- Add `PersistOAuthContinuation`, `RequireOAuthChallengeFactors` and
  `RecoverOAuthContinuation` for the identity.oauth.mfa-challenge owner. The
  continuation's origin is the identity.oauth.callback signin that ended
  through the refusal terminal (aborted, class denied) with its sealed output
  retained, it
  admits every supported factor (a recovery code alone is not enrollment) and
  it stores no provider token. Account erasure accepts it under its signin
  only; password, magic-link and trusted-device paths refuse it.
- Add `OAuthContinuationMigrationSource`, which extends the sole installed
  origin constraint in place under its existing name with
  identity.oauth.callback, after any combination of earlier origin
  expansions. Every older fixed-list origin expansion (password,
  verification, username, phone, passkey, phone-OTP) now refuses to follow
  it instead of dropping the purpose, and `RequireOAuthContinuationSchema`
  refuses startup when the installed constraint does not admit it.
- The OAuth continuation's origin must be the challenge's required record,
  the sealed signin command.

- Add `TOTPActiveStepUpConfig.OrganizationActions`,
  `NewOrganizationActionFactorSource`, `OrganizationActionFactorMigrationSource`,
  `RecoverOrganizationActionFactorUse` and `RequireActionPrimaryTOTPFactors`:
  a TOTP-enrolled organization owner's fresh credential-specific
  reauthentication is a one-use step-up proof bound to the exact action,
  session and actor, and an owner transfer may target an enrolled member.

- SecurityKeyEnrollmentPrimarySource gains AuthenticateSecurityKeySession.
  Verify authenticates the current session and CSRF synchronizer before
  admission, and discloses an outcome only to the original user's unrevoked
  session at the version the options command was admitted with. Refused
  options and verify retries return the command ID at most.

- Add `RequireOrganizationActorTOTPSessionFactor`, which fences the acting
  user's original TOTP enrollment and factor generation in native
  go-organization membership or invitation Work, so organization mutations
  can admit completed password/TOTP sessions.

- `OTPActiveIssuanceOwner` gains `StepUpSendRetryAfter`.
  `OTPActiveStepUpService.OtpSend` refuses a step-up send inside the
  factor's resend interval or over its hourly limit as
  `otp.SendLimitedError`, with the remaining wait, instead of an outage.
  The user's MFA send velocity budget (identity.mfa.otp-send, shared by
  enrollment, login and step-up sends) is checked first: once it is spent,
  a send is refused as a definite `identity.ForbiddenError` before the send
  family is read.

- `OTPEnrollmentIssuanceOwner` gains `EnrollmentSendRetryAfter`.
  `OTPEnrollmentSendService.OtpSend` refuses a send inside the factor's
  resend interval or over its hourly limit as `otp.SendLimitedError`, with
  the remaining wait, instead of an outage.

- Add `RequireOAuthLogoutStartFactors`, retaining an identity/oauth session's
  known-empty factor generation only for the kernel-admitted
  `identity.oauth.logout-start` self revocation.

- Add SecurityKeyEnrollmentService, the native security-key second-factor
  enrollment owner. BeginEnrollment admits the options request through a
  kernel request key, seals its original input (pending factor, creation
  time, WebAuthn user handle, primary snapshot) and creates the pending key
  with its registration ceremony; VerifyEnrollment confirms it as the
  account's first active factor. Matching retries return the original
  command's metadata only, and an interrupted attempt reconciles through
  recovery to its original outcome. Both commands are counted credential
  mutations with protected risk evaluation, like TOTP enrollment. An account
  holds one security key: any active factor refuses options. A genuine
  session of another user is a definite ProofDeniedError.

- Keyed TOTP enrollment preparation returns `identity.ProofDeniedError` when
  the primary session belongs to another tenant or user.

- Keyed factor update, disable and OTP step-up send now refuse a synchronizer
  that does not match the original session with `identity.ProofDeniedError`
  (403), reported by the session/postgres active primary, instead of a redacted
  503.

- Add ReadOneTapLinkFactors, RequireOneTapLinkStartFactors and
  RequireOneTapExplicitLinkFactors. The signed-in One Tap link start and
  callback admit only a user with known-empty MFA, as the RP and enterprise
  OIDC links do, so enrolled MFA cannot be bypassed by linking a provider.

- TOTP and OTP factor replacement count live pending factors with the shared
  `FactorProfiles`, so pending security keys (and OTP factors, when selected)
  fill the same limit of eight as enrollment.

- Add `OTPEnrollmentConfig.Profiles`, so OTP enrollment and its shared
  disable count the same `FactorProfiles` selection as every other MFA
  owner.

- Keyed factor update and disable preparation now returns
  identity.ProofDeniedError for a signed factor proof that is absent, invalid,
  expired, too old, bound to another session or, for replacement, to another
  factor, and when the primary authentication is older than
  `PrimaryMaximumAge`. A proof validator failure other than a proof rejection
  is identity.UnavailableError. An expired primary session and a clock
  inversion stay identity.ForbiddenError.

- An administrative reset that reaches more than one confirmed security key
  is refused with ErrAdminMFAResetSecurityKeyLimit (an identity.ForbiddenError)
  until multi-key enrollment exists. Any reset that erases a security key,
  one-factor included, also erases the account's unconfirmed pending keys.
- Security-key completion now requires a Challenged continuation, so an
  options round was charged, and a continuation that allows security keys
  must have MaxAttempts of at least 2.

- Add StageAdminMFAResetFactorWorkWithSecurityKeys and
  AdminMFAResetSecurityKeyRemovals. With FactorProfiles.SecurityKeys and the
  native WebAuthn store, an administrative reset erases confirmed security-key
  factors in scope with their pending rows, counts them out of the active
  factors and revokes their protocol credentials in the same Work; the reset
  owner checks the revocations again in its final precommit. Without the store
  a confirmed key denies the reset. The set-based pending erase skips pending
  rows that belong to a confirmed factor.

- Security-key sign-in charges continuation attempts when assertion options
  are issued, not again at completion: completion records the continuation as
  Completed without decrementing. Options never spend the last attempt; a
  round at one remaining attempt is refused, so MaxAttempts-1 option rounds
  can be issued and each can still complete.

- SecurityKeyFactorMigrationSource now takes IndexVersion: the pending table's
  subject unique index is built CONCURRENTLY in its own non-transactional step
  and then attached with ADD CONSTRAINT ... USING INDEX, so pending writers are
  never blocked; an interrupted build leaves an INVALID index to drop and rerun.
  Load also rejects a history whose first step is not the canonical MFA one.
  Upgrade order: apply both security-key factor steps before deploying code
  that selects FactorProfiles.SecurityKeys, because the selected budget, reset
  and disable statements read security_key_factors.

- Add native security-key second-factor completion:
  LockSecurityKeyCompletion, RecordSecurityKeyCompletion and
  RequireRecordedSecurityKeyCompletion fence the original continuation that
  allows "security-key" and the confirmed factor whose credential the WebAuthn
  assertion names, then complete the continuation in the same Work as the
  assertion participant and child. Security-key accounts have no self-service
  recovery codes yet and rely on administrative MFA reset.

- Add SecurityKeyFactorMigrationSource, a new step after the pending
  security-key history, and SecurityKeyActivationWrite: the genuine verified
  registration of the ceremony that created a pending enrollment confirms that
  factor (factor version 1 to 2) with a mandatory original session and CSRF
  primary in Apply and final Check, a factor-generation compare-and-set and the
  WebAuthn registration in one Work. Confirmed keys register their factor
  reference and leave the pending budget and reset fences, so
  FactorProfiles.SecurityKeys now requires both security-key migration steps.

- Add StageAdminMFAResetFactorWorkSelected. With FactorProfiles.SecurityKeys
  selected, the native-all admin reset scopes its unsupported-method guard to
  live security-key state: it locks and erases pending security-key enrollments
  and ignores the immutable reference a disabled enrollment leaves behind, so an
  abandoned key no longer blocks recovery. Unselected callers keep the
  fail-closed reference guard.

- With FactorProfiles.SecurityKeys selected on the shared enrollment config,
  all-target disable also removes unconfirmed security-key enrollments so their
  open ceremony cannot activate, and requires none to remain. Admin all-target
  MFA reset already fails closed on any security-key factor reference.

- Add FactorProfiles, the installed optional factor storage every MFA owner
  must share. TOTPEnrollmentConfig.Profiles, PersistSelected on TOTP and OTP
  enrollment, RequireEmailOTPReset(Request)PreparationSelected and
  NewSecurityKeyEnrollmentWrite take it: selected owners count pending TOTP,
  OTP and security-key enrollments against one live budget of eight, and a
  pending security key denies email-OTP reset. Unselected owners never read the
  optional storage, and existing functions keep their exact behavior. Pending
  security keys now register in identity_mfa.factor_references, so
  SecurityKeyEnrollmentMigrationSource requires FactorReferenceMigrationSource
  history. Consumers composing owners by hand must pass
  FactorProfiles{SecurityKeys: true} to all of them when they install
  SecurityKeyEnrollmentMigrationSource. Until the password/postgres reset path
  is wired, it does not see pending security keys; nothing can enroll a
  security key through the Reference yet.

- Add opt-in pending security-key enrollment storage and a native writer that
  composes the original password primary port, the WebAuthn security-key
  creation participant and a known-empty factor fence in one coordinator Work,
  with a live pending budget of eight. No factor is activated.

- Restore only original phone-OTP continuation metadata through the MFA owner
  for exact command recovery, without proof delivery or renewed validity.

- Persist the exact checked phone-OTP continuation through the existing MFA
  owner, with a separate origin expansion and validation preserving prior scopes.

- Add explicitly selected phone-OTP MFA factor observation and phase-local
  confirmed-TOTP generation fences, with an additive concurrent confirmed-factor
  index, without changing ordinary known-empty gates or installed migrations.

- Admit only the exact self-user current-address request and confirmation email
  schemas to the existing known-empty MFA fence, preserving retained generation,
  same-Work locks and all ordinary/TOTP owner boundaries.

- Fence the three exact self-owned native last-method preference operations
  against the existing current confirmed TOTP enrollment and factor generation.
  Retain ordinary session, MFA and audit-export allowlists and lifecycle bounds.

- Admit the exact original self-only organization deletion-action factor scope,
  with distinct deletion framing and unchanged archive/restore and passkey
  guards. This supplies no organization deletion or cascade authority.

- Add explicit SP-initiated SAML JIT initial-factor initialization from the
  original Kernel creation receipt, with a forward-only separate provenance
  expansion, validation and command index. Existing protocol purposes stay closed.

- Fence selected email OTP reset at request, preparation and final mutation using
  the existing known-empty authority lock plus actual pending TOTP/OTP owners.
  Missing authority or owner storage denies; no enrollment, initialization or
  ordinary email-link reset policy changes.

- Add a selected OAuth2 JIT initial-factor participant with forward-only
  provenance and exact original native creation receipt.

- Explicitly compose safe native trusted-device metadata into the selected
  OTP/TOTP inventory in the same bounded primary statement.

- Explicitly select confirmed email-OTP evidence for atomic whole-set recovery
  regeneration, preserving TOTP/default purpose profiles and reveal-once delivery.
  Install the additive OTP proof-use expansion and separate validation first.

- Fence the original completed administrator TOTP only for the exact registered
  administrative password-set operation; existing MFA-reset fences stay closed.

- Initialize known-empty factors only for an exact new One Tap identity in its
  original Work. Add a forward-only purpose expansion and separate validation;
  existing-account factor admission and installed history remain unchanged.

- Retain exact known-empty factor authority for generic direct-assertion One Tap
  accounts through their native Work. Missing, enrolled or stale authority denies;
  this does not initialize factors or bypass step-up requirements.

- Initialize the selected native MFA authority inside generic OIDC first-account
  creation on its original Work and migration owner.

- Supply the original authenticated session subject to the exact native
  active-TOTP preparation selector without reading ciphertext. This metadata
  grants no authority, replaces no native admission and attributes no historical
  preparation.

- Install TOTP factor label storage for administrative reset after the
  original email-change or device-proof history, without changing past
  migrations or replacing active proof-purpose restrictions.

- Add independently approved administrative recovery issuance with original
  approval recovery, current factor fences and native durable capability delivery.
  Keep reset and issuance approvals distinct without returning recovery material
  to the administrator.

- Retain exact independently captured MFA reset approval and stage native
  factor, recovery-code and trusted-device invalidation under the same Work.
  The operation does not issue recovery material.

- Refuse to use a disposed active OTP send as a source for new verification.
  Leave credential-free historical recovery intact.

- Offer an opt-in concurrent index for the original proof used by a trusted-device
  revoke. The index is nonunique and does not change proof or device authority.

- Fence the original OAuth factor generation during native locale writes.
  Keep the existing OAuth session-admission scope unchanged.

- Offer an opt-in MFA privacy fragment with retained TOTP factors and trusted
  devices, including revoked devices. Preserve the existing TOTP-only profile.

- Add an optional concurrent subject index for retained trusted devices,
  active and revoked. Preserve existing writers and indexes; no privacy
  reader or default migration selection is enabled.

- Fence the original completed password/OTP factor for exact native session
  refresh Work. Retain the current verified recipient, enrollment and factor
  generation without changing incumbent OTP and TOTP operations.

- Fence the original confirmed password/TOTP factor and generation for the
  exact native self-owned locale mutation. Do not extend the existing MFA
  authorization or renew the original session.

- Preserve the original known-empty passkey session factor generation for the
  exact native self-user locale preference mutation.

- Opt in to current trusted-device metadata in the native TOTP inventory.
  The same primary snapshot filters expired, revoked or superseded devices
  without reading credential material or changing the default reader.

- Bind the selected OAuth first-password write to the original session's
  unchanged known-empty factor generation during Apply and final commit.

- Require the original OAuth session's unchanged known-empty factor
  generation during the exact reauthentication start and callback. No new
  factor, proof or validity lease is created.

- Discover bounded native TOTP enrollment output retained before attachment
  under the exact pending MFA admission. Settle and erase each original in
  separate transactions; retry the current page while an original remains live.
  Discovery neither exposes generated material nor acknowledges MFA cleanup.

- Stage erasure of generated output for an exact, settled unattached TOTP
  enrollment through its registered native owner. Keep its failure receipt
  and sealed input, and leave held custody unchanged.

- Reconcile one positively attributed TOTP enrollment interrupted before
  final attachment. Keep original input and generated output sealed; settle only
  expired native work under the exact admitted MFA cascade.

- List bounded, positively attributed native TOTP enrollment denials for
  an exact pending MFA admission without collecting original command IDs
  or opening enrollment authority. Keep discovery separate from erasure.

- Stage disposal of one known, definitively denied native TOTP enrollment's
  generated output without collecting the original session bearer. Use
  the original sealed-input owner and retain terminal recovery.

- Discover committed TOTP step-up preparation output in bounded admitted
  proof pages. Dispatch exact originals without reading signed material or
  acknowledging the MFA consumer.

- Discover retained native TOTP provisioning output in bounded admitted
  factor pages without original command IDs. Dispatch only exact native
  URI reveals, preserve rollback and receipt recovery, and refuse legacy
  consumed rows whose original reveal cannot be attributed.

- Dispose retained native trusted-device credentials in bounded pages after
  admitted anonymization and hold release. Preserve original issuance and
  explicit revocation history. Install the optional irreversible schema under
  the retained issuance or revocation history before activating disposal.

- Discover retained native TOTP/OTP enrollment and recovery-regeneration output
  origins in bounded, admitted subject pages without caller-supplied original
  command IDs. Dispatch only through the exact kernel custody owner in the
  caller's transaction; preserve hold, rollback and original recovery. Enrollment
  discovery does not require optional replacement columns. Install the selected
  kernel disposal history and upgrade replay readers before activation; no MFA
  acknowledgement or account completion is granted.

- Discover retained native TOTP and OTP replacement output origins in bounded,
  admitted subject/factor pages and stage exact method-owned kernel disposal in
  the caller's transaction. Holds disclose no progress; counts and cursors do
  not acknowledge MFA cleanup. Install method-specific disposal migrations and
  upgrade original replay readers before activation.

- Let selected active OTP sends freeze code-free delivery preparation after
  native admission and before generation, without changing proof verification
  or retained checkpoint recovery.

- Let selected pending OTP enrollment freeze code-free delivery preparation
  after native admission and before generation, without changing original
  checkpoint recovery or ordinary enrollment.

- Dispose native TOTP and OTP factors with or without optional management
  history, clearing labels when present without changing existing migrations.

- Dispose native MFA continuation scope in bounded admitted anonymization
  pages. Preserve the committed original, attempts and completion history;
  retain a binding digest only for historical password association.

- Dispose native active-OTP signed verification material in bounded admitted
  anonymization pages, preserving original issuance/use/effect history and
  credential-free verify recovery. Install the optional irreversible schema
  before activating disposal. Historical factor-update and optional Disable
  compatibility are preserved.

- Dispose native TOTP signed-verification material in bounded admitted
  anonymization pages, preserving original issuance/use history and
  credential-free outcome recovery. Install the optional irreversible schema
  and upgrade all recovery readers before activating disposal.

- Fence the exact original administrator TOTP factor in API-key expiry Work.

- Erase native OTP-factor recipient references and labels in bounded pages
  for an admitted user anonymization command. Preserve original enrollment
  attribution and leave cascade acknowledgement to its owner.

- Fence the original known-empty factor version for the exact typed native
  first-password operation. Reject missing, changed, or nonempty authority
  without renewing custody or extending other OTP paths.

- Fence the original confirmed TOTP enrollment and account-wide factor
  generation during exact native self-session refresh. Reuse the existing
  authority locks without renewing the original authentication proof or
  enabling another session operation.

- Add the native trusted-device reuse contributor and staged history. The
  contributor binds a current device to the original password continuation,
  claims any due rotation in the protected transaction, retains original
  expiry, and never reconstructs raw device custody on replay.

- Opt in to native one/all trusted-device self-revocation with current session
  custody and a fresh purpose-bound TOTP proof. Recover the exact original count
  and revision without credentials; no device sign-in or rotation is enabled.

- Add staged trusted-device revocation storage. Preserve original issuance
  records and bind each new revocation to its exact command and a separate
  tenant/user revision. This does not enable device revocation.

- Select the exact native TOTP Work fence and forward use-marker history for
  trusted-device revocation. No OTP purpose or device mutation is enabled.

- Opt in to fresh TOTP proof issuance for trusted-device revocation.
  The new purpose is denied by default and cannot use OTP evidence.

- Stage one opted-in trusted device only after the actual password/TOTP
  session was written in the same Work. Retain the scoped digest and original
  expiry; ambiguous outcomes and historical replay cannot reveal a device.

- Retire admitted account recovery-code sets and erase their digests after
  hold release while preserving original creation and consumption history.

- Revoke and erase bounded native TOTP material for an admitted, unheld
  anonymization target, preserving retained factor history and other methods.

- Recheck the original known-empty factor generation for exact native
  single-factor passkey session rotation. This guard does not issue or
  rotate a session by itself.

- Verify the exact stored continuation for an original committed password MFA
  challenge in a caller-owned transaction. This historical check does not
  establish current factor authority or issue credentials.

- Fence the original administrator's confirmed TOTP enrollment and factor
  generation inside anonymization password-proof issuance and use. Neither
  step modifies MFA records or borrows the target's factor authority.

- Advance only the original anonymization target's existing factor authority;
  retain factor and recovery records for the later cleanup cascade.

- Recheck original native session factor authority inside the exact protected
  Audit Export Work. Existing factor, passkey and provider authority rules
  stay in force; selecting an export grants no new session authority.

- Fence the original human administrator's TOTP enrollment and authority
  for the exact Audit retention-policy update. The guard does not grant
  authorization or renew the original factor proof.

- Fence the original human administrator's TOTP enrollment and authority
  for the two exact archive hold commands. The factor belongs to the actor,
  not the target subject; this check does not grant authorization.

- Stage retained TOTP identifiers and creation times in the original
  privacy-export transaction for a fully tracked TOTP-only cohort. Reject
  unsupported factor references and incomplete inventories without staging
  credentials, names or usage counters.

- Adopt authentication v3 proof, code, recovery-path and signed authority
  contracts, including their validation errors, while retaining v2 bearer
  credentials. Original proof age, scope, replay, custody and stored formats
  remain unchanged.

- Fence the issuing human's original confirmed TOTP enrollment and factor
  generation during exact native SSO break-glass issue Apply and final Commit,
  independently of the named recipient. Preserve the published issue intent
  and lifecycle-free issuance profile without granting permission.

- Fence the original confirmed TOTP enrollment and authority generation for
  a named recovery administrator in exact SSO enforcement-update Work.

- Add a separate original-administrator TOTP fence for exact native
  administrator session-revoke-all Work, bound to the target user's session-set
  aggregate. Keep single-session, self-service and impersonation admission
  unchanged.

- Fence the original administrator's confirmed TOTP enrollment and factor
  generation for the exact native administrator session-revoke operation,
  including when the administrator owns the target session. Keep self-service
  and impersonation admission unchanged.

- Use the administrator's original TOTP fence for exact impersonation denial.
  Require a canonical grant identifier distinct from the deny command ID.

- Use the administrator's original TOTP fence for impersonation revocation.
  Require a canonical grant identifier distinct from the revoke command ID.

- Fence the original administrator's TOTP factor during the exact native
  impersonation activation command, without accepting target factors or
  changing request and approval admission.

- Add an actor-scoped TOTP session factor fence for the exact native
  impersonation request and approval operations. The target's factor never
  satisfies this check; existing self-service fences remain unchanged.

- Lock the selected Google One Tap callback's exact linked account and
  known-empty factor generation through its original transaction. Missing,
  enrolled or changed factor authority denies without creating a factor row.

- Fence the original known-empty factor generation during native SAML logout
  start. Another session or a newer generation does not authorize revocation.

- Require the original known-empty factor generation for the exact paired
  unsolicited SAML confirmation, without creating or renewing factor authority.

- Require the original enterprise SAML session's known-empty factor generation
  for primary session reads and exact same-user revoke-one Work. Missing,
  enrolled, stale or foreign authority denies without SLO or fallback admission.

- Fence the original known-empty MFA generation in the exact enterprise SAML
  callback transaction. Missing, enrolled or changed state denies without
  widening admission to the OIDC, OAuth2 or logout profiles.

- Require the original enterprise OAuth2 session's factor generation for
  the exact native grant refresh operation without changing other profiles.

- Fence the original known-empty MFA generation in the native enterprise
  OAuth2 grant-revocation transaction. Require the exact original OAuth2
  session identity and version without widening session logout admission.

- Fence the original known-empty MFA generation during exact native enterprise
  OIDC logout-start Apply and final checks. Require the original session ID and
  version under the canonical logout owner; missing, enrolled or changed factor
  authority denies without accepting revoke-one's sibling-session admission.

- Add separate enterprise OAuth 2.0 known-empty factor guards for the exact
  existing-account callback, session reads and same-user revocation. Preserve
  the original generation and coordinator locks; missing, enrolled or stale
  authority denies without accepting OIDC or social OAuth profiles.

- Fence the original known-empty MFA generation in the exact authenticated
  enterprise OIDC member-link start and callback. Missing, enrolled or stale
  state denies in preparation and final checks without initializing factors,
  renewing freshness or broadening anonymous or social OAuth admission.

- Add explicit `SSOOIDCJITFactorMigrationSource.LoadOffline` for transactional
  offline installations. It retains the default expansion and validation and
  builds the same partial unique index with a five-second lock-acquisition
  timeout. This choice blocks writes until the enclosing transaction commits;
  select it before applying history, never in place of an applied concurrent
  index step. Default `Load` history and checksums remain unchanged.

- Initialize known-empty factor authority for the exact enterprise OIDC JIT
  user and original callback command. The additive provenance migration keeps
  existing signup purposes, factor generations and enrollment state intact.

- Add a distinct enterprise OIDC known-empty factor profile for the exact
  existing-account callback, session read and same-user revocation. Missing,
  enrolled or stale factor authority denies; social OAuth remains unchanged.

- Require the original known-empty factor generation during fresh-password
  account unlink preparation and protected execution.

- Fence known-empty MFA for the exact native existing-account OAuth signin
  callback and its original provider-account selection, including final commit
  checks. Missing or enrolled state cannot become single-factor signin authority.
  Reads and same-user logout retain the issued session's original generation.

- Fence the original known-empty MFA generation during native explicit-self
  OAuth link initiation, callback preparation and protected account linking.
  Missing, enrolled, corrupt or changed authority denies without initializing
  factors, renewing authentication or widening password-session admission.

- Fence the original confirmed TOTP enrollment and factor generation in the
  exact native passkey removal-options and assertion transactions. Require
  original command/lifecycle custody without broadening known-empty admission
  or replacing native fresh UV, remaining-key and session-invalidation checks.

- Fence completed passkey/TOTP sessions during all three native additional-key
  enrollment phases. Require the original command record and exact lifecycle,
  confirmed enrollment and unchanged account-wide factor generation. Ordinary
  admission remains separate; no factor, freshness or execution proof is renewed.

- Fence the original confirmed TOTP enrollment and factor generation for exact
  native passkey-session label-update options and assertion transactions.
  Completed-MFA admission remains separate from known-empty profiles; missing,
  replaced, pending, blocked or foreign authority denies without consuming a
  code, adopting an epoch or substituting for genuine action-bound UV.

- Expose MFA-owned historical recovery for native passkey continuations.
  Retain original commitment across terminal challenge state and deny corrupt
  or conflicting lineage without fabricating noncommit or renewed credentials.

- Require the exact explicit passkey primary command in persisted TOTP
  continuation scope. Stored restoration retains its original signed child
  correlation; password/magic-link owners reject this distinct origin.

- Persist the original pending TOTP continuation for the explicit native
  passkey-primary challenge without resetting attempts, replacing its primary
  or granting a session. Append `PasskeyContinuationMigrationSource` with flags
  matching installed predecessor profiles before selecting this origin; prior
  continuation state and deadlines remain unchanged.

- Fence an original enrolled factor generation and confirmed independent TOTP
  for exact passkey-primary MFA challenge Work. Reject empty, pending, changed
  and foreign state without adopting a generation or issuing a session. Native
  assertion verification, continuation and final factor/session composition
  remain required; existing single-factor profiles are unchanged.

- Fence original known-empty MFA authority for exact current-session passkey
  removal options and genuine-assertion completion. Require the original
  options command and canonical removal lifecycle; foreign/aliased profiles,
  enrolled or changed factor state deny. No generation or recovery permission
  is created, and native last-path/session/protocol checks remain mandatory.

- Fence original known-empty MFA authority for current-session additional-passkey
  assertion options, atomic assertion-to-registration authorization and final
  credential creation. Only their exact native owner, schema and lifecycle
  profiles admit; changed/enrolled authority and password-profile aliases deny.
  No factor generation is initialized or advanced by these guards.

- Bind current-session passkey update options to the protected update action,
  not public signin. Both assertion phases retain the action's transactional
  credential-mutation policy without enabling a preauthentication profile.

- Fence original known-empty factor authority for explicit passkey-session
  label-update assertion options and atomic rename. Exact native schemas,
  owner and lifecycle are required; ordinary signin/password-proof profiles
  retain their prior admission and no factor generation is initialized.

- Initialize known-empty MFA authority only for an account actually created by
  the original native passkey signup Work. Exact original creation and factor
  provenance are required again before commit; missing or enrolled state never
  becomes an inferred empty generation. Append `PasskeySignupMigrationSource`
  after selected factor-initialization histories. No factors or recovery methods
  are enrolled, and no session is issued by this prerequisite.

- Fence original known-empty factor generations for the exact self-only native
  passkey deletion action without introducing a password-only MFA fallback.

- Fence original known-empty factor authority for exact self-only passkey
  credential-label updates. Keep enrollment scopes distinct; foreign owners/
  subjects, changed generations and deletion aliases remain denied.
  No factor is initialized and no password-only fallback is introduced.

- Fence original known-empty MFA authority for native passkey session signin,
  current reads and self-logout. Missing, enrolled or changed generations and
  foreign owners/scopes deny without adopting newer authority or weakening MFA.

- Fence the original known-empty factor generation for exact self-only native
  passkey enrollment commands. Changed authority, foreign subjects and aliased
  owners or schemas deny without initialization or password-only fallback.

- Explicitly select sole-active email-OTP disable with a real email-reset
  recovery owner and distinct disable-purpose proof. One-target preserves pending
  OTP siblings; all-target erases them. Factor/proof/recovery/session effects
  commit atomically and recovery returns metadata only. Install the forward
  `OTPDisableMigrationSource` and session disable history before use. Empty
  step-up purpose selection preserves the original factor-update-only profile.

- Explicitly select sole-active email-OTP removal with a real emailed-password-
  reset recovery owner. Erase recipient references, retire recovery sets, consume
  the original action proof and revoke sessions atomically. Install the additive
  `OTPFactorRemovalMigrationSource` after existing OTP management history; old
  rename effects retain their original meaning and recovery stays metadata-only.

- Independently select authenticated email-OTP action-proof issuance and factor
  rename. Consume original signed proof atomically with optimistic metadata,
  factor-authority advancement, required session revocation and audit/lifecycle
  effects; recovery is metadata-only. Append the selected OTP proof/management
  histories before use. Existing TOTP storage and framing remain unchanged;
  OTP removal, disable, replacement and HTTP are not enabled by this profile.

- Add an explicitly selected OTP/TOTP safe-inventory reader borrowing the
  actual OTP enrollment owner. It reports coherent pending/active/revoked
  metadata and unused recovery counts without reading secrets; corrupt,
  unsupported or oversized inventories fail without partial output. Existing
  TOTP-only readers and their schema requirements remain unchanged.

- Add `RequireOTPSessionFactor` for exact native self-logout Work. Fence the
  original confirmed enrollment, account factor generation and current verified
  recipient without a TOTP fallback, code comparison or renewed freshness.

- Fence one original known-empty permanent-target factor generation for the
  closed anonymous-upgrade preparation and consuming profiles. Guest identity,
  changed generations and schema aliases cannot bypass MFA; missing/enrolled
  state denies without initialization or weaker fallback.

- Fence one original known-empty actor factor generation for exact self-only
  organization archive/restore commands. Foreign subjects, unequal versions,
  unsupported lifecycle actions and mismatched owners/schemas remain denied.

- Select a resolved phone-recovery account's original confirmed TOTP through
  the native reader, without caller-selected factor IDs or domain SQL. Retain
  that exact selection in the reset grant; retries never select a replacement.

- Explicitly admit verified-phone/password primaries with independently confirmed
  TOTP. Append `PhoneContinuationMigrationSource` after the actual installed
  continuation history; retain original checksums and reject weaker factor or
  mismatched predecessor selections.

- Fence the actual phone-recovery TOTP replay successor during the same
  protected transaction's final OTP check. Exact kernel-origin correlation and
  current factor/deadline checks preserve Apply-only proof semantics without
  comparing again or accepting caller-written replay counters.

- Add bounded original-factor TOTP custody for the explicit phone-password-reset
  profile. Decrypt before coordinator locks, classify actual denied codes without
  advancing replay, and independently verify/atomically CAS replay with protected
  password effects through live owner-bound custody. Native phone composition
  remains required; no continuation, session, independent attempt budget, schema
  or weaker recovery fallback is introduced.

- Fence the original known-empty factor generation for exact verified-phone
  replacement and its non-attaching SMS request. Unknown aliases, changed
  generations and enrolled factors still deny without fallback or initialization.

- Fence current known-empty factor generation for the exact authenticated
  phone-removal owner. Missing, enrolled or changed authority denies removal;
  no OTP consumption or weaker factor fallback is selected.

- Enforce native known-empty factor authority for the closed phone SMS-code
  signin command, retaining its original generation through consuming phases.
  Phone OTP cannot select an email/password owner or bypass an enrolled factor.

- Fence known-empty native MFA authority for the exact phone/password signin
  owner and command. Phone challenge continuations remain unsupported and deny;
  no factor state is initialized or inferred from absence.

- Fence the original known-empty MFA generation for selected native self-user
  phone verification sending and completion. Bind `phone.factor-version` into
  original command intent and repeat the actual row fence through final commit;
  missing, enrolled or changed authority denies without initialization or fallback.

- Fence the original known-empty MFA generation in every native OTP-only
  signin attempt, reservation, protected admission and finalization phase.
  Missing, enrolled or changed authority denies without initialization or
  fallback; historical recovery and release remain unchanged.

- Fence and persist explicitly selected username/password TOTP challenges in
  the original factor authority and shared attempt store. Append
  `UsernameContinuationMigrationSource` after the selected password or
  verification predecessor; existing scopes, attempts and deadlines are retained.
  This does not enable secondary OTP, recovery or trusted-device fallback.

- Fence original actor/target known-empty MFA generations for selected native
  username rename and organization ownership transfer. The protected owner must
  bind both versions and repeat admission through final commit; missing, changed
  or enrolled state denies without inferring weaker policy from the session.

- Fence the exact native username-password signin profile against known-empty
  factor authority. Nonempty, missing or changed generations deny without
  creating factor state or selecting a weaker authentication method.

- Initialize known-empty factor authority for exact native username signup only
  after the real account's same-transaction registration binding exists. Append
  `UsernameSignupMigrationSource` after installed factor histories; preserve old
  purposes and rows without inferring empty state for existing accounts.

- Persist verification-origin TOTP continuations under the original factor
  authority and shared attempt budget; preserve existing origin interpretation.

- Fence original known-empty primary factor generations for the exact native
  post-registration-verification signin owner. Unknown, changed or nonempty
  state denies without initialization, inferred absence or weaker-factor fallback.

- Select email-action TOTP step-up with `TOTPActiveStepUpConfig.EmailChange`.
  Add opaque original-factor admission for the native email participant, with
  current enrollment/generation fences and atomic one-use consumption. Install
  the forward `EmailChangeFactorMigrationSource` after factor-proof history;
  existing evidence, use markers and MFA-only defaults are preserved.

- Fence the exact native primary-email OTP confirmation against its original
  known-empty factor generation before any comparison or debit. Other OTP
  operations cannot borrow this admission; no factor authority is initialized.

- Add native known-empty factor generation reads/fences for pending-email OTP
  issuance and completion. Missing, enrolled or changed authority denies;
  these ports never initialize account authority or grant verification proof.

- Fence independent actor and target known-empty MFA generations inside native
  administrative email removal. Missing, changed or enrolled authority denies;
  no factor initialization or password-only downgrade is introduced.

- Compose supported envelope v2 custody and matching public native participants.
  Callers supplying envelope/keyring services must use `/v2` types; stored
  ciphertext, original authority lifetimes and transaction ownership stay intact.

- Compose current public kernel, delivery, risk, audit and outbox owners with
  matching authentication v2, authorization v3 and capability v2 types.

- Adopt capability v2 public proof/grant types and explicit trusted issuer
  policy. Update capability imports and issuer-owned keys/configuration; token
  framing and native transaction/recovery ownership remain unchanged.

- Fence original known-empty factors for exact native managed change-confirm,
  without inferring absence, initializing factors or renewing their authority.

- Admit the distinct native email resend schema only for its original self-user
  actor and exact known-empty factor generation, without factor initialization.

- Admit the currently authorized caller for the closed managed-link confirmation
  profile while retaining the signed recipient's original known-empty factor
  generation. Request/change/removal remain self-user actions; confirmation does
  not impersonate the original session or renew factor authority.

- Fence known-empty factor authority for the exact registered self-user managed
  email owner during preparation and execution. Missing, enrolled or changed
  factor state denies; no absence is inferred or enrollment generation renewed.

- Append optional continuation-owned OTP-send attribution so verification can
  restore its exact committed source without a caller-selected factor or a
  replacement challenge. Existing scopes, versions, attempts and timestamps
  remain unchanged; unsent/legacy rows retain no inferred attribution. Install
  `OTPLoginSendMigrationSource` after selected OTP/password-continuation histories.

- Add native same-Work OTP completion custody requiring actual checked OTP and
  consumed child before one shared MFA transition. It cannot compare codes,
  transfer proof, renew a primary or issue a session; public completion wiring
  and real atomic-session acceptance remain unfinished.

- Fence original confirmed OTP factor/recipient and live child versions inside
  the registered login-send owner's protected transaction, without consuming
  the child, reusing the primary browser or issuing a session. Preserve original
  account, enrollment and identifier/verification authority across waits.

- Resolve confirmed OTP factor/recipient custody under an actual live child
  explicitly allowing OTP. Fence account, factor/continuation generation and
  exact identifier/verification versions; foreign or unavailable state denies.
  This reader creates no factor proof, attempt debit or session authority.

- Reuse original continuation locking and cross-method attempt CAS for native
  OTP completion denial. Opaque callback custody requires the coordinator's
  actual OTP denial before one shared debit. No separate budget/store, code
  comparison, child consumption or session issuance is introduced here.

- Add method-aware native password challenge admission for explicitly selected
  TOTP/OTP. Preserve the existing TOTP/SFA guard; OTP requires confirmed owned
  factor storage and exact current verified recipient versions/channel. This
  guard grants no successful factor authentication or session.

- Add selected native pending-OTP confirmation over the actual original send,
  session/CSRF, protected risk and consuming OTP owners. Retain one attempt
  through retry; atomically activate factor/recovery authority with OTP
  finalization. Denial, rollback and recovery issue no session or successor
  code. The new unpublished send-input profile retains its complete static
  root for confirmation without primary renewal; existing TOTP profiles stay
  unchanged. OTP login and HTTP/reference composition remain unfinished.

- Add explicitly selected native pending-OTP sending over existing keyed
  preparation, primary/CSRF, protected risk and transaction owners. OTP stores
  the challenge while encrypted delivery stages atomically with factor send
  attribution. Matching retry/recovery never regenerate or redeliver a code;
  wrong factor/channel/account/session/synchronizer deny before generation.
  Install forward-only OTP send attribution after OTP-factor storage. Native
  confirmation, OTP login/session completion and HTTP/reference remain pending.

- Add explicitly selected native pending OTP enrollment through the existing
  primary-proof, protected-risk, preparation and transaction owners. Fence the
  verified recipient's exact channel and versions, create inactive recovery
  codes atomically and reveal them once after a fresh commit. Bind retained
  requests to their original counter namespace; retry/recovery cannot change
  recipient, regenerate material or repeat a terminal mutation. Sending,
  confirmation, login completion and HTTP/reference composition remain pending.

- Add forward-only shared factor identity references and pending/confirmed OTP
  factor storage. Existing TOTP/recovery rows and original TOTP inserts remain
  supported; method-bound recovery references retain per-method deletion
  integrity. OTP revocation erases recipient references. Core preparation
  metadata is bounded and code-free. Native OTP enrollment/admission/completion
  and selected HTTP/reference journeys remain under development.

- Admit original password/TOTP and password/recovery sessions through exact
  native replacement URI/confirmation schemas while retaining current factor
  authority fences. Reject unfinishable near-exhausted initiation versions.

- Add explicitly selected same-profile TOTP replacement: keyed initiation
  preserves the active predecessor and source session while issuing a pending
  successor; URI reveal and confirmation retain authentic parent custody and
  absolute proof/ceremony limits. Successful new-secret confirmation atomically
  retires the predecessor and recovery set, advances factor authority and
  revokes subject sessions. Normal predecessor authentication can advance replay
  counters without cancelling the ceremony; management-authority changes still
  deny. Install the optional forward-only replacement v12 suffix before use.

- Fresh one-target disable reports safe remaining pending factors from its
  protected transaction without erasing untargeted enrollment or recovery
  custody; failed projection validation rolls back all effects.

- Add separately selected native disable with exact one/all target intent,
  disable-purpose proof consumption and viable email-recovery fencing. All-target
  also erases bounded older pending enrollments and retires their recovery sets.
  Append MFA v11 after removal v10; retained update/removal history stays valid.
  No new session or factor secret is issued; unknown outcomes retain original
  command identity. Additional unsupported active factor authority denies.

- Add explicitly selected sole-TOTP removal with an actual native email-reset
  recovery owner. Erase secret/replay material, retire dependent recovery sets,
  consume proof and revoke sessions in one protected transaction; missing or
  ambiguous recovery denies. Append optional forward-only removal v10 after v9.
  Default rename-only configuration and migration history remain unchanged.

- Add native optimistic TOTP label rename using existing keyed preparation,
  original signed proof validation and one protected mutation transaction.
  Proof use, factor epoch, whole-subject session revocation and retained
  outcome/audit/lifecycle effects commit or roll back together. Install the
  forward-only factor-management v9 suffix after verification v8; existing
  histories and encrypted factor material are unchanged. Selected management
  listing reads labels without forcing base listing onto the newer schema.

- Add bounded TOTP-only primary metadata listing and unused active recovery-set
  counts through the existing enrollment owner. Missing authority, unsupported
  active inventories and incomplete code sets fail without partial metadata;
  secrets, verifiers and replay counters are never selected. This profile does
  not claim security-key or trusted-device listing support.

- Expose read-only authenticated active-factor quota metadata for selected HTTP
  composition. Preserve fixed policy lifetime and original primary/session
  deadlines without decrypting factor secrets, comparing codes or issuing proof.

- Add native fresh-TOTP-proof recovery-set regeneration using authentication's
  original-proof validator and one protected proof-use/set/factor/session/event
  transaction. All predecessor codes are retired, replacement codes are retained
  encrypted and returned only from a fresh known commit, and replay/recovery never
  redeliver them. Current configured action policy now precedes new step-up and
  regeneration calls; epoch fencing alone does not grant action permission.

- Add explicit native authenticated TOTP step-up for recovery regeneration.
  Verify the real active factor in protected Work and persist the existing
  authentication signed-reauthentication frame atomically with replay, audit
  and lifecycle effects. Original encrypted preparation survives retries;
  terminal replay and unknown-commit recovery never redeliver factor proof.
  Selecting this service does not select HTTP or recovery-set replacement.

- Add committed-only original factor-verification storage and its bounded
  signature-preserving reader, plus a separate active-factor ciphertext read
  bound to an owned current session observation. Extend the current enrollment
  fence only to exact authenticated step-up and regeneration owner schemas.
  These boundaries do not yet issue fresh factor proofs or rotate recovery sets.

- Define bounded canonical storage for original signed TOTP factor verification,
  with an independent immutable factor-authority epoch and preserved original
  session/action/timestamps. The codec grants no signature, current-authority
  or one-use validation; native issuance and consumption remain in development.

- Expose non-secret matched-set preparation metadata only during the live native
  recovery comparison callback. Wrong, zero, spent or returned custody denies;
  the projection is not proof and protected completion must reverify the code
  and exact original set/factor versions before issuing a session.

- Add bounded digest-only recovery comparison with retained keys and unchanged
  enrollment bindings. Native counted-denial and protected-completion handles
  separate probing from actual single-use burn, shared continuation completion
  and recorded custody for session mapping. Missing keys or corrupt active sets
  fail closed; all durable effects remain in the coordinator's transaction.

- Share continuation locking and denial-budget transitions between TOTP and
  recovery-code methods without resetting original scope or remaining attempts.
  Method switching cannot bypass exhaustion; unselected methods remain denied.

- Add bounded password-signin factor selection and protected original-generation
  admission. Missing authority denies, known empty state alone permits SFA, and
  challenge creation requires an actual confirmed TOTP method in the same Work.

- Add password-owned continuation persistence and a forward migration allowing
  password-first MFA alongside unchanged magic-link histories. Persistence uses
  the existing protected Work and retains original factor, scope and expiry.
  Complete native password-MFA login composition remains in development.

- Supply read-only original enrollment/session quota custody for confirmation
  transport, preserving immutable enrollment lifetime and primary deadlines
  without factor-secret decryption, code comparison, attempt use or activation.

- Expose a bounded original-enrollment quota source for URI transport. Retain
  immutable lifetime and earliest primary/enrollment deadline without factor
  secret decryption, rate debit or reveal consumption; mutation still owns
  current-authority fences and atomic disclosure.

- Bind cookie versus bearer selection into the original MFA enable intent,
  preserving existing bearer intent bytes. Cookie execution requires the native
  primary source's transactional synchronizer admission; HTTP origin policy
  remains a separate mandatory transport check.

- Select the verified primary email as the TOTP URI account label, or the
  sole verified email when no primary is designated. Ambiguous/unverified
  candidates deny. Bind and fence its value, version and primary status;
  disclosure never promotes an address to primary or recovery authority.
  This permits enrollment after ordinary registration verification.

- Add explicit original-session TOTP enrollment confirmation. A valid code
  activates the pending factor and digest-only recovery set, records its used
  counter, and advances factor authority atomically with risk, audit and
  lifecycle effects. Existing single-factor sessions are not silently promoted
  or replaced. Retain the independent comparison key/version and install
  TOTPActivationMigrationSource after URI history. Recovery is secret-free;
  HTTP/reference enrollment exposure remains unfinished.

- Define the original-primary boundary for explicit enrollment confirmation,
  retaining enable provenance without reconsuming its proof. Confirmation
  custody must reject URI/login schemas; actual activation and session effects
  remain required native workflow work.

- Add native reveal-once TOTP URI disclosure with explicit original-session/
  synchronizer ownership and HTTPS-origin selection. Reuse authenticated enable
  input and encrypted command preparation; fence the verified directory label,
  pending factor, primary authority and protected risk. Attribute the marker to
  one command, return material only after first known commit, and reconcile
  unknown outcomes without redelivery. Install URIRevealMigrationSource after
  recovery history. Confirmation and HTTP exposure remain separate.

- Define a separate original-session primary port for pending TOTP URI
  disclosure. The native owner must authenticate retained enrollment input and
  fence current session, synchronizer and parent proof use; the port itself does
  not implement URI revelation or grant disclosure authority.

- Add native keyed TOTP enable with encrypted original preparation, protected
  primary/factor/risk admission, digest-only pending recovery sets and atomic
  audit/lifecycle effects. Matching retries preserve pending metadata without
  redelivering codes; recovery is secret-free. Install the recovery-set and
  selected kernel/counter histories first. URI revelation and confirmation
  remain separate, unfinished operations; enable does not activate MFA.

- Define the consumer-owned enrollment primary port for original admission,
  authenticated preparation restore and coupled transactional recovery without
  introducing a dependency on concrete password or session adapters.

- Prepare encrypted TOTP factor custody with an original bounded expiry and
  persist a pending factor atomically with native primary-proof use. Fence the
  exact known-empty factor generation, cap live pending enrollments at eight,
  advance the generation without activating a factor, and reconcile original
  creation without regenerating a secret. Public enable/reveal/confirmation
  orchestration is still required; this is not an enrollment endpoint.

- Adopt the reviewed capability owner with corrected prospective signup resend
  families while preserving existing-recipient and native MFA scope handling.

- Charge authenticated missing or ineligible TOTP selections against the
  original continuation's shared budget inside native denial transactions.
  Recheck current account/factor/continuation authority; eligible factors,
  stale epochs, corrupt confirmed records and outages cannot count as absence.

- Fence exact confirmed TOTP enrollment and factor generation within the native
  session owner's logout transaction; stale, foreign and unavailable authority
  cannot be discarded by a single-factor fallback.

- Fence enrolled TOTP authority for native magic-link challenge commitment and
  reconcile its original continuation under sealed coordinator recovery scope.
  Retain original continuation outcome evidence; current factor eligibility and
  historical challenge commitment remain distinct from session authentication.

- Select actual enrolled factor generation for explicitly MFA-enabled native
  magic-link requests without granting a session or second-factor proof. Missing
  or stale authority denies; existing single-factor/recovery checks stay closed.

- Add a bounded primary TOTP session-factor reader for the exact confirmed
  enrollment and current account-wide factor epoch. Missing, revoked,
  unconfirmed or blocked authority denies without reading secrets or treating
  an expired/completed child as current session authority.

- Define the version-one account-factor authority scope key from exact framed
  tenant/user IDs, without normalization or authority refresh. Native session
  composition must compare this MFA-owned dimension and current generation.

- Add a same-invocation check of recorded TOTP replay and terminal continuation
  before native session composition. Zero, unrecorded, foreign and returned
  transaction custody denies; original scope/provenance remains unchanged.
  This check does not verify a factor or issue a session itself.

- Add protected-owner TOTP completion locks and provisional replay/continuation
  persistence. A valid last-budget attempt completes rather than revokes; stale
  counters and versions deny. The native MFA owner verifies the original code
  under these locks and remains responsible for policy and session composition.
  All effects must use the sole coordinator's commit or rollback.

- Add native callback-scoped TOTP attempt locking and provisional shared-budget
  denial accounting. Fence the complete encrypted factor and original scope,
  revoke on exhaustion, and leave successful replay, child use and sessions
  untouched. The coordinator owns atomic audit/journal commit; the MFA owner
  still supplies current policy/primary authority and actual code verification.

- Add forward-only encrypted TOTP factor/enrollment storage with distinct
  pending, confirmed and revoked states, and a bounded primary reader gated by
  a verified live TOTP-enabled continuation. Encrypted custody binds the exact
  tenant, user, factor, enrollment generation and versioned profile. Reading
  does not verify or consume a factor, enroll one, or issue a session.

- Restore pending continuation scope through a bounded primary reader using a
  verified child grant. Reject foreign issuers, inactive accounts and changed
  factor generations without renewing expiry or consuming attempts. Returned
  scope is not factor proof or permission to issue a session.

- Persist original MFA continuations in the protected magic-link challenge
  transaction, with exact parent/scope custody and current enrolled generation.
  Install the additive continuation history; duplicates and substitutions deny
  instead of resetting attempts or expiry. Factor verification and completion
  remain separate, unfinished workflow operations.

- Initialize authoritative empty factor state for genuine magic-link account
  creation in its original consuming transaction. Install the additive factor
  provenance migration first; missing creation evidence and duplicate
  initialization deny rather than infer absence or erase enrollment.

- Select the current known-empty factor generation during native reset-request
  preparation and bind it into original issuance. Missing or enrolled authority
  denies email-only recovery without initializing or inferring factor state.

- Fence original reset-completion factor generations during preparation as well
  as final mutation. Unknown, enrolled and stale generations deny before
  password work; final execution independently reacquires the primary fence.

- Add durable factor generations initialized only by genuine native signup, and
  transaction-locked known-empty admission for email password recovery. Existing
  accounts remain unknown rather than being silently treated as factor-free.
