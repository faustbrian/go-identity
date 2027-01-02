# Changelog

## Unreleased

- Every time range check bounds the year in UTC. A time inside year 9999
  only in its own zone, which is year 10000 in UTC, is now refused like its
  UTC instant. Behaviour is unchanged for UTC inputs.

- The email history export selects OTP emails. Signed-in OTP sends
  (otp-mfa, otp-step-up, otp-email-verification, otp-email-change) are read
  by subject. Pre-auth OTP sends bind through the OTP store's
  `user_anonymize_delivery_origins`, the immutable record native Send writes
  from the resolved recipient, when the contributor is built with
  `WithOTPDeliveryOrigins(schema)` (a new variadic
  `EmailDeliveryHistoryOption`). The pre-auth MFA login OTP (otp-mfa under
  `identity.mfa.otp-send` without a user) binds the same way, so readiness
  requires that table with the OTP store's
  `UserAnonymizeDeliveryOriginsMFALoginMigrationSource` finished: its
  `otp_delivery_origin_purpose` check validated and the original check gone.
  Pre-auth OTP sends made before that history was installed, or without a
  resolved recipient, carry no origin and are not exported.

- The email history export also selects the current-address old-address
  challenge (`identity.email.current-address-confirmation`) and admin MFA
  recovery emails (`identity.admin.mfa-recovery-issue`), both addressed to
  the user as subject.

- Breaking: the email history export now requires delivery's
  `identity_delivery_export_subject` index (installed by
  `EmailExportSubjectIndexMigrationSource`) instead of the purpose-partial
  `identity_delivery_email_metadata_scope`. The export selects generic enqueue
  and other purposes outside that partial index, so its subject read could
  scan the tenant. Migration: install `EmailExportSubjectIndexMigrationSource`
  (a CONCURRENTLY step, outside a transaction) before upgrading.

- The email history export also selects password reset and magic-link
  emails requested pre-auth for the user: an intent belongs to the user only
  through the one-use capability its own command issued to them
  (`EmailDeliveryMetadataOriginCapability`, with `CapabilityPurpose` on its
  table entries). Origins are read in keyset pages FOR SHARE and counted in
  the snapshot check. While an export runs, the user's own consume,
  finalize or supersede of those reset and magic links waits for it, at most
  the export coordinator's MaximumDuration, or fails at its own shorter
  deadline. `EmailDeliveryMetadataIntentRead` gains
  `OriginCapabilityPurpose`.

- OAuth and One Tap first-account signup refuses an occupied or retired
  provider subject or mailbox with `identity.ForbiddenError`, a definite
  denial, instead of `identity.ConflictError`. The conflict answered 409 and
  told the caller an account existed, where the signup contract denies.
  A mailbox or subject a concurrent writer attaches first is refused the
  same way. A taken new-user ID stays a conflict: it discloses nothing about
  the mailbox.
  Callers that branched on `ConflictError` for these cases now receive
  `ForbiddenError`: the query, form_post and popup callbacks answer 403
  "denied" where they answered 409.

- The email history export also selects generic `identity.delivery.enqueue`
  intents for the user, whatever their caller-defined purpose
  (`EmailDeliveryMetadataGenericEnqueue`, an empty-purpose entry in
  `EmailDeliveryMetadataPurposes`). `EmailDeliveryIntentMetadata` gains
  `CommandPurpose`, which is checked against the table and never exported;
  empty keeps the two native email purposes only.

- The email history export now reads its delivery intents in keyset pages of
  128 inside the export transaction and stages its fragment in chunks. A
  single-statement count after the last page proves the paged set is one
  snapshot; a mismatch restarts the read once and then refuses it as a
  conflict. Add `EmailDeliveryMetadataReadWork.ReadAttemptsFor`, which reads
  the attempts of up to `MaximumEmailDeliveryMetadataAttemptBatch` (23)
  intents in one statement.
  `MaximumEmailDeliveryMetadataIntents` rises from 128 to 4096 and
  `MaximumEmailDeliveryMetadataAttempts` from 256 to 8192. Above either bound
  the export is still refused as unavailable with nothing staged, and an
  export within one chunk stages exactly the bytes it did before.

- Add `EmailDeliveryMetadataPurposes`, the closed table of email intent
  purposes the email history export selects, with the command purposes that
  may produce each and its user binding (`EmailDeliveryMetadataDirect`,
  `EmailDeliveryMetadataSignupBirth`). The selection SQL is unchanged; a test
  proves it matches the table.

- Breaking: `UserAnonymizeSignupInputMigrationSource` now installs
  `identity_signup_input_disposition_composing`. It keeps every original
  statement but appends the signup route exclusion to
  `request_key_mapping_preparation_guard` instead of replacing its whole
  predicate, so it composes with the MFA, request key expiry, first password
  set and phone reset request input dispositions in any order. It refuses to
  run over any existing signup input object. A database that applied the
  original step through this source now sees a name or checksum mismatch and
  is refused; adopt it through Reference, or treat the step from the new
  ledger-only `UserAnonymizeSignupInputLegacyStep` as applied history, which
  must never be planned or run.
  `UserAnonymizePhoneResetRequestHistoricalInputRetirementMigrationSource`
  accepts either signup input step in its base.

- Add `RequireRequestPreparationExclusions`, which requires the shared
  request preparation guard to exclude the routes of every installed
  dedicated input guard, and fails with `RequestPreparationExclusionError`
  naming any it lacks. A database that applied the original signup input
  step after another input disposition lost that disposition's exclusion;
  `RequestPreparationExclusionRepairSQL` returns the one self-contained script that
  appends exactly the named exclusions back, without touching any ledger.
- Add Work.RequireMFAOAuthPreparationCredential and RequireOAuthCredential
  on MFATOTPAttemptWork, MFAOTPAttemptWork and MFARecoveryAttemptWork: an
  OAuth-primary MFA completion fences the original provider credential,
  still linked and unexpired, during input admission and before a counted
  TOTP, OTP or recovery-code comparison, as RequireMFAOAuthCredential
  already does at apply and commit.

- Breaking: every host that composes kernel coordinators must now call
  `ResolveIssuancePrivacy(ctx, pool)` once per pool before serving; two
  pools to one primary need two calls. This includes test fixtures and
  services that build `NewCoordinator` (or a `NewCoordinatorWith*` variant)
  without Reference startup. An unregistered pool refuses every user-subject
  capability issuance as `identity.UnavailableError`; Reference startup
  makes the call itself. Each issuance is decided against the live schema: a
  pool registered before `identity.users` exists stays pending and resolves
  at its first issuance (refusing as `identity.UnavailableError` while that
  table is absent), a pool resolved without the privacy schema re-checks for
  it on every issuance and upgrades itself, one way, to the privacy check
  once a live migration installs it, and a strict pool never reverts (a
  dropped schema is refused as `identity.UnavailableError`).

- Breaking: capability issuance now refuses, with `identity.ForbiddenError`,
  any grant whose user subject is absent, not active, or has a privacy
  operation pending (anonymization or deletion), read under a share lock in
  the issuing Work. Subjects that are not users are exempt: anonymous OAuth,
  One Tap and OAuth proxy starts, a magic link's prospective recipient
  (gated by its own creation intent) and the SAML logout relay, which must
  still reach a departing user's sessions. Every other subject path counts
  as a user, so a new one fails closed. Call `ResolveIssuancePrivacy(ctx,
  pool)` (or `Coordinator.ResolveIssuancePrivacy`) once at startup for each
  pool: for every coordinator on that pool, it decides from the live schema
  whether the privacy disposition is also checked (when
  `identity.users.privacy_disposition` exists), and that decision only ever
  tightens. Until it is called, every user-subject issuance on that pool is
  refused, so a host must make this call in the same change that adopts this
  version.

- A registered preparation owner can end a started generation with a
  definite refusal through `FeatureGenerationRefusalContributor`. For an
  (operation, code) pair on the kernel's closed generation-refusal allowlist,
  the coordinator stages the denial audit, releases the original reserved
  capability generation and terminalizes the lease NotCommitted with the
  code; the call, every same-key replay and recovery return
  `TypedFeatureFailureError`. The first code is
  `FeatureFailurePasswordBreached`, allowed for password and username signup
  and the password, phone and email-OTP reset completions. Work can never
  stage it.

- Breaking: `UserAnonymizeSignupOutputMigrationSource`,
  `UserAnonymizePasswordChangeOutputMigrationSource`,
  `UserAnonymizePasswordResetCompletionOutputMigrationSource` and
  `UserAnonymizePhoneResetCompletionOutputMigrationSource` now install
  composing forms (`*_composing` steps). Each keeps every original statement
  but appends its exemption to the command preparation guard instead of
  replacing the whole predicate, so these dispositions can be enabled in any
  order relative to the dispositions that already append. A database that
  applied the original steps through these sources directly now sees a name
  or checksum mismatch and is refused; adopt it through Reference, which
  accepts that ledger as history, or treat the steps from the new
  `UserAnonymizePasswordOutputLegacyLedger` as already applied history. That
  accessor exists only for ledger recognition and must never be planned or
  run. The phone reset step widens the password reset guard only over one of
  its four known bodies and keeps a reset completion declaration widening it
  finds, so the two converge in either order.

- `Work.RequireLinkedSSOOIDCProviderCredential` also admits the native
  caller-owned session set revocations, `identity.session.revoke-other` and
  `identity.session.revoke-all`, by exact operation with their
  `session.set-revoked.v1` lifecycle, so an enterprise-signed-in caller's
  revoke-other and revoke-all recheck its original linked credential as
  revoke-one does. Every other operation is still refused.

- Add `PlatformCatalogService.CancelRoleDelete` and
  `CancelPermissionStatementDelete`, which abandon an unfinished platform
  catalog delete. The item stops retiring at a new version, the replacement
  the delete named is no longer pinned, and the abandoned delete can no
  longer continue; a new delete starts from the new version. Holders the
  drain already rewrote keep the replacement. A cancel is decided on the
  item's delete action and returns the new `PlatformDeletionCancelled`
  phase; repeating it returns the same result. Install the new
  `PlatformDeletionCancelMigrationSource`, a forward step that adds one
  append-only table, before cancels run; deletes do not need it.

- Add `SSODirectoryGenerationCloseOrganizationDeletionRegistration`, the SSO
  owner's service-actor contributor for identity's
  `SSODirectoryGenerationCloseOrganizationDeletionOperation`. It records
  `sso.directory_sync.generation_closed.v1` against the generation one
  version past its prior one, and its recovery and read-admission queries
  require a service actor with no user, authorized on the generation.

- Add `SSOSCIMDeletionOrganizationDeletionRegistration`, the SSO owner's
  service-actor contributor for identity's
  `SSOSCIMDeletionOrganizationDeletionOperation`. It records the
  administrator's `sso.directory_sync.scim_deletion_acknowledged.v1` event
  against the connection at its unchanged version, and its recovery and
  read-admission queries require a service actor with no user, authorized
  on the SCIM connection resource.

- The protected security audit admits `admin.reason` for the native password
  compromise (`identity.password.mark_compromised`), as it does for the
  administrator password set: the record carries only
  `AuditFreeTextReference`, and the operator reason, exactly one
  `admin.reason` text field of 1..1024 valid UTF-8 bytes on the original
  `identity.password.mark-compromised` command, is staged as erasable audit
  free text for the credential owner. The kernel adds the reference to the
  compromise success audit only when the composition registers a free-text
  audit contributor; without one the audit is unchanged and the reason is
  not recorded.

- Add `UserAnonymizeOTPApplication`, the kernel's application of the
  `identity/otp` anonymization acknowledgement, read through a trusted
  `UserAnonymizeOTPCompletionSource` such as otp/postgres
  `AnonymizedOTPCompletion`. It accepts only applied or not-applicable
  evidence at the native single checkpoint.

- Add `UserAnonymizeDeliveryApplication`, the kernel's application of the
  `identity/delivery` anonymization acknowledgement, read through a trusted
  `UserAnonymizeDeliveryCompletionSource` such as delivery/postgres
  `UserAnonymizeDeliveryCompletion`. It accepts only applied evidence at
  the native single checkpoint.

- Add `UserAnonymizeCapabilityApplication`, the kernel's application of the
  capability/postgres anonymization acknowledgement, read through a trusted
  `UserAnonymizeCapabilityCompletionSource` such as go-capability
  postgres/identity `UserAnonymizeContributor`. It accepts a counted
  checkpoint: applied only after at least one revoked grant, and
  not-applicable only at the first checkpoint. It needs
  `UserAnonymizeConsumerOwnerMigrationSource` and no migration of its own.

- `UserAnonymizeSettlementService` decides each settle, recover and
  admission observation for the scope's own tenant and `identity.user`: the
  configured `Caller` fixes only the service-account subject, the action and
  the policy revision, and construction refuses a caller with a tenant or
  resource ID set. A policy can deny one tenant while others settle.

- Add `UserAnonymizeOneTapApplication`: the kernel records the
  identity/oauth/onetap consumer's owner application from the acknowledgement
  oauth/postgres stored for the exact scope and frozen contract, without
  signing again or erasing anything. Only the first-checkpoint applied
  acknowledgement closes the consumer.
- Add `UserAnonymizeConsumerAbsenceMigrationSource` and
  `UserAnonymizeConsumerAbsence`. With `UserAnonymizeSettlementServiceConfig.Absence`
  set, settlement closes a frozen consumer the composition owner proves was
  never composed and holds no rows for the user, recording an application
  with `absence_reason = 'never-composed'` and no acknowledgement. That is
  evidence of absence, not erasure. Owner application reads and applies for such
  a row return `ErrUserAnonymizeConsumerNeverComposed`.

- Add `SelectPendingUserAnonymizeCascades` with `UserAnonymizePendingCursor`
  and `UserAnonymizePendingPage`: a trusted settlement worker reads up to 64
  pending anonymization cascades per call, in any tenant, keyset-paged in
  (tenant, cascade) order, without locks; settlement re-observes and locks
  each one. The caller's context must carry a deadline, and each call is
  capped at five seconds. Add `UserAnonymizePendingIndexMigrationSource`, a concurrent
  partial index on pending cascades; install it outside a transaction after
  `UserAnonymizeSettlementMigrationSource`.

- Add `ReadCommandFeatureOperation`, a trusted worker's read of the feature
  operation (schema included) a journaled command was claimed under. A
  missing, retired, undecodable or mismatched claim is refused with
  `identity.ForbiddenError`.
- Add `UserAnonymizeAuthorization`, the owner of the `authorization` and
  `authorization/valkey` anonymization consumers. `Erase` deletes, in one
  transaction under the admission locks, the user's role assignment, the
  role-set evidence whose subject is the user and the user's authority epoch
  in every policy namespace of the tenant (through go-authorization
  `EraseSubjectAuthorities`), and records `authorization` as Applied; a role-set
  replay whose evidence was erased no longer has a receipt. `CompleteCache`
  records `authorization/valkey` as cited NotApplicable. Role assignments
  are erased wherever their tables exist. Add
  `UserAnonymizeAuthorizationApplication` for both consumers,
  `UserAnonymizeAuthorizationMigrationSource` (acknowledgements),
  `UserAnonymizeAuthorizationRoleEvidenceIndexMigrationSource` (a concurrent
  role-set evidence index where role assignments are installed) and
  `RequireUserAnonymizeAuthorizationStorage`, which also requires the
  go-authorization authority subject index. A role-set replay whose evidence
  anonymization erased answers `AdminUserRoleSetForbidden`; evidence where
  the anonymized user was only the acting administrator stays.

- `UserAnonymizeService.Request` answers a same-key replay of a committed
  admission from its journal even when the target's identity-self authority
  is absent, as it is once the authorization consumer erases it. A new
  command against an absent authority is still refused with
  `ForbiddenError`, now recorded as a terminal denial with its protected
  audit, so its replay keeps that class. Such a denial permanently consumes
  its command ID: it is not retryable with the same key.

- Add `UserAnonymizeRiskApplication`, which settles the `identity/risk`
  anonymization consumer from the risk contributor's durable acknowledgement
  read through `UserAnonymizeRiskCompletionSource`. Applied is accepted at any
  checkpoint and not-applicable only at the first.

- The SCIM connection deletion Work guards admit the organization deletion
  service actor's steps beside the administrator's: the original-audit,
  unstarted and aborted bulk child, pending group recovery, standalone
  preparation and standalone PATCH legacy presence guards, the admission and settlement lifecycle bindings and
  the retained admission and settlement evidence each accept exactly the
  step's record operation under the SCIM service-actor contributor, run by
  a service actor with no user against the connection. Admission and
  settlement record the connection's deletion-requested and deleted
  events, like the administrator's; every other step records the
  connection at its unchanged version.

- Add `SCIMConnectionOrganizationDeletionRegistrations` and
  `SCIMConnectionOrganizationDeletionDescriptor`, the record-feature
  registrations of the SCIM organization deletion steps: contributor
  scim/postgres `scim.connection-deletion.organization-deletion`, one
  lifecycle event per step and the `scim_connection` audit subject.
  Their recovery queries accept only a service account, authorized on
  `SCIMConnectionResource` for the connection.

- Add `UserAnonymizePasswordApplication`: trusted dispatch records the
  Password consumer's original checkpoint (password/postgres
  `AnonymizedPasswordCompletion`, read through its
  `ReadUserAnonymizePasswordCompletion`) as the identity/password owner
  application, so settlement can close a cascade that froze it. It accepts
  only an applied version-1 checkpoint.
- The anonymize owner storage check now also requires each named trigger
  to fire in origin sessions (enabled or always, not replica-only) and to
  carry no column list or `WHEN` condition. Trigger function bodies are
  not compared.

- Add `Coordinator.SelectExpirableRequestKeys` and
  `Coordinator.ExpireAbandonedRequestKey`: a trusted worker pages, by
  command ID, the request-key mappings of one feature that hold a sealed
  input and never gained a command claim, and resolves each from its exact
  authenticated binding and sealed deadline. Before the deadline it answers
  Unknown and changes nothing; after it, it commits the same permanent fence
  as `ExpirePreparedFeatureCommand`. No caller or query policy is involved.
  Both now return a codec's typed `ForbiddenError` or `InvalidInputError`
  refusal of an input as is, rather than as `UnavailableError`.
- Add `CoordinatorConfig.EraseExpiredRequestInputs`,
  `RequestKeyExpiryInputMigrationSource`,
  `RequireRequestKeyExpiryInputErasure` and `RetireExpiredRequestInputs`.
  With the opt-in, an expiry fence on an admin password set mapping erases
  its sealed input in the same write, marked with the first 16 bytes of
  the fence's fingerprint; replaying a fence committed before erasure
  existed erases it too, and the bounded sweep erases the rest. The guard
  admits no other erasure of that route's input. After erasure the key
  stays permanently fenced: recovery answers NotCommitted, and a same-key
  retry conflicts because the input that would restore it is gone.
- Add `UserAnonymizeAuditApplication`, the owner application for the audit
  user anonymization consumer (go-audit postgres
  `UserAnonymizeAuditContributor`). It accepts only a first-checkpoint
  Applied or NotApplicable closure.
- Breaking: the admin password set success audit no longer carries the
  free-text reason in the record. `admin.reason` holds
  `AuditFreeTextReference`, and `StagedAudit.FreeText` carries the original
  reason and its subject user beside the record, so the audit store can keep
  it outside the digest-bound record and erase it on anonymization. Staging
  a reason requires a registered `AuditFreeTextContributor`; without one it
  fails closed.
- Add `RequireUserAnonymizeOwnerStorage`, `UserAnonymizeOwnerStorageShape`
  and the typed `UserAnonymizeOwnerStorageError` (unwraps to unavailable) to
  verify an anonymize consumer's operator-installed storage: exact column
  sets, enabled named triggers with their timing, events and functions,
  indexes and constraints. Add
  `UserAnonymizePhoneStorageShape` and `EmailAnonymizationRetirementConstraint`.
  `PhoneLifecycleContributor` now runs the check inside the transaction of
  `ContributeLifecycle`, `ReadUserAnonymizePhoneCompletion` and
  `PurgeExpiredPhoneVerificationHistory`, which now runs in its own
  transaction; missing or altered storage refuses with no writes.

- Add `Coordinator.QueryExecutedRequestPreparation`: reads a request-key
  mapping's original input when its command journaled under another
  registration of the same contributor and operation ID, such as a send
  executed in its record-free suppressed form. The journal claim must exist.
- Add `UserAnonymizeOAuthServerApplication`, which settles the
  `oauth-server` or `oauth-server/oidc` anonymization consumer from its
  go-oauth-server contributor's durable acknowledgement read through
  `UserAnonymizeOAuthServerCompletionSource`. Applied is accepted at any
  checkpoint and not-applicable only at the first.

- Password-first MFA challenge plans (email, username and phone) may carry
  the attempt's CAPTCHA use. It is consumed in the challenge Work with the
  continuation; no other risk effect is admitted there.

- Add `CoordinatorConfig.RetainResetCompletionDeclarations`,
  `UserAnonymizeResetCompletionDeclarationMigrationSource` and
  `RequireResetCompletionDeclarationRetention`. With the opt-in, a reset,
  phone reset or email-OTP reset completion retains its preparation
  declaration (profile 4), so `RecoverAbandonedFeatureCommand` can roll
  one back after it was lost before its final plan attached; recovery
  admits only the closed native reset declaration. The migration widens an
  installed reset output disposition guard and shape to profiles 2 and 4 so
  anonymization still erases such a completion's output; it is idempotent,
  so a copy ordered after a later selected reset output step widens again.
  The schema-tolerant declaration read decodes bytea as hex;
  `RequireResetCompletionDeclarationRetention` refuses another
  `bytea_output`. Limitation: completions prepared without the opt-in,
  including every one prepared before it, keep profile 2 and stay
  unrecoverable when abandoned before plan attachment.
  Recovery for a stopped plan: when a reset output history (Reference's
  phone reset output, versions 7 and 8) is selected after a profile-4 output
  was erased, its validation fails because its expansion reinstalled the
  profile-2 shape, and Reference readiness reports
  `reset_declaration_retention_lost`. Execute the expansion step of
  `UserAnonymizeResetCompletionDeclarationMigrationSource`
  (`Load(ctx)[0].UpSQL()`) once against the database in a single
  transaction (`BEGIN` ... `COMMIT`, or `psql --single-transaction`) so its
  lock timeout and table lock apply; it records no ledger row and is
  idempotent. Then retry the same selection: the validation passes
  and the phone copy runs as a no-op expansion and its validation.
- After settlement, an owner application's exact retry replays its
  recorded application instead of returning ConflictError. A different
  acknowledgement still conflicts.

- `Coordinator.RecoverAbandonedFeatureCommand` and
  `Coordinator.RecoverUserAnonymizeOTPConsumer` return
  `identity.ForbiddenError` instead of `identity.UnavailableError` when this
  coordinator's registration refuses recovery: the retained plan does not
  admit; the plan's OTP execution owner, CAPTCHA execution participant,
  recovery contributor, or capability or risk release owner is missing; or
  its account-link, unlink or identifier-attach owner is missing. The
  command stays retained and settles on a later pass once the owner is
  registered. Public recovery still reports these as unavailable.

- Add `UserAnonymizeSettlementMigrationSource`, the
  `UserAnonymizeSettlement` record contributor and
  `UserAnonymizeSettlementService`. Settlement terminalizes one pending
  generation once every frozen consumer has an owner application and no
  export object blocks it: the user becomes anonymized and the cascade
  anonymized, or anonymized-held under the live hold, with one protected
  audit and one `identity.anonymized.v1`. An incomplete closure is
  `ErrUserAnonymizeSettlementPending` and reserves nothing; a database
  without the whole owner-application chain is `ForbiddenError`.

- Replace `Work.StagePasswordCompromiseConsumerOutcome`, which nothing
  called, with kernel-invoked consumers. A registered
  `PasswordCompromiseConsumerContributor` (identity/session,
  capability/postgres or identity/mfa) is invoked by the coordinator after
  the compromise owner's successful ApplyFeature, scoped to itself through
  `Work.PasswordCompromiseConsumerScope`, and the outcome it returns is
  acknowledged with the cascade's admission; identity/password is
  acknowledged as applied once the owner succeeds. A compromise plan must
  select every registered consumer contributor. An error, a panic or an
  outcome other than applied or not_applicable aborts the compromise. The
  compromise now always writes acknowledgements, so a deployment must
  install `StatusConsumerAcknowledgementMigrationSource` first.
  `RecoveryWork.RecoverPasswordCompromiseConsumer` recovers a consumer from
  its acknowledgement.

- `ReadAbandonedFeatureBinding` answers `ErrAbandonedFeatureSettled` for a
  command of exactly the feature that already reached a terminal state, so
  a worker that raced its settlement can stop instead of seeing a refusal.
- Add `ReadAbandonedFeatureBinding`: a trusted worker reads an abandoned
  command's retained binding, only for a pending command of exactly the
  given feature whose lease has expired (a live lease is refused with
  `identity.InProgressError`), so its owner can rebuild a recovery-only
  coordinator. It reads only; recovery still never commits a new effect.
- Add `SelectAbandonedFeatureCommands`, `Coordinator.RecoverAbandonedFeatureCommand`
  and `AbandonedPasswordCompletionIndexMigrationSource`. A trusted worker
  pages through pending commands of one operation whose lease expired, by a
  cursor bounded per call, and recovers each in its own savepoint from its
  retained claim and plan, which rolls it back to an aborted terminal or
  replays a stored terminal receipt; it never commits a new effect.
  `RecoverUserAnonymizeOTPConsumer` now shares the same retained-recovery
  core, with unchanged order and checks.

- Add UserAnonymizeMFARetiredRequestInputMigrationSource: identity/mfa
  also erases the sealed input of a keyed MFA command ID that another owner
  already retired, such as an expired request key, keeping that retirement.
  StageUserAnonymizeMFAUnclaimedInputRetirement handles both cases.

- Add StageUserAnonymizeMFARequestInputErasure and
  UserAnonymizeMFARequestInputMigrationSource: identity/mfa erases the
  sealed request input of a terminal keyed MFA command (enable,
  factor-update, disable, totp-uri, otp-send, otp-verify and
  security-key-register-options) on the admitted user's own mapping. A
  pending command keeps its input. The migration adds its own guard and
  preserves the installed sibling guards.

- Add StageUserAnonymizeMFAUnclaimedInputRetirement: a keyed MFA input
  resolved but never executed is erased together with the permanent
  retirement of its command ID, so the command can never start. The MFA
  request input migration gains a validated claims marker,
  mfa_preparation_retired_by, with its own immutability guard and a
  deferred check that the input was erased in the same transaction.

- A duplicate command or counted attempt that arrives while the original
  holds the journal and has not attached its plan yet reports InProgress
  with the journal's retry-after; it was reported as unavailable. Once the
  plan is attached, a different payload still conflicts.

- A read or commit cancelled at the caller's deadline is reported as a
  deadline even when the driver cancels before the context's timer fires;
  it was reported as unavailable, or as an unknown commit outcome.

- Add `LockStatusCascadeConsumer`, `AcknowledgeStatusCascadeConsumer` and
  `ReadStatusCascadeSettlement` for consumers of the password compromise
  status cascade, plus `StatusConsumerAcknowledgementMigrationSource`, an
  append-only acknowledgement ledger that runs after
  `PasswordCompromiseCascadeMigrationSource`; a trigger refuses every update
  and delete. A consumer records `applied`, `not_applicable` or `limited`
  (with a registered limitation code) once; a replay, including one racing
  a concurrent commit, returns the original and a different acknowledgement
  conflicts. The admission reports the user's live legal hold, which a
  consumer that erases data must honour. Settlement is derived from the ledger and
  stays pending while any frozen consumer lacks an acknowledgement; the
  cascade row itself stays pending.

- Add `UserAnonymizeOAuthProxyApplication`, the kernel's application of the
  identity/oauth/proxy anonymization acknowledgement. It applies only the
  consumer's exact checkpoint 1, applied or not-applicable, read through a
  trusted
  `UserAnonymizeOAuthProxyCompletionSource` such as oauth/postgres
  `ProxyPreviewAnonymization`, once under the original admission locks. It
  needs `UserAnonymizeConsumerOwnerMigrationSource` and no migration of its
  own.

- Request-key preparation now passes the native provider access-token owner's
  `identity.ProofDeniedError` (HTTP 403) instead of redacting it to
  unavailable (HTTP 503). Every other failure from that owner stays redacted.
- Add `UserAnonymizeImpersonationApplication`, the owner application for the
  identity/impersonation anonymization consumer. It records the original
  acknowledgement from a trusted same-primary completion source and accepts
  only a first-checkpoint Applied or NotApplicable closure.
- Request-key preparation passes the session OTP send owner's
  `ProofDeniedError` through as a typed denial.
- Add `ExemptionVersion` to
  `UserAnonymizeAbortedPasswordPreparationMigrationSource`: a forward step
  that moves the aborted preparation exemption into
  `identity.aborted_password_preparation_exempt` and calls it from the guard
  trigger, after checking its inline predecessor is live. The landed first
  step is unchanged. `RequireAbortedPasswordPreparationErasure` now refuses
  with Forbidden unless that function's source is exactly this release's
  and the guard trigger depends on it, so a later migration that replaced
  the guard without it is caught at composition.

- Add `SSOSAMLLogoutSubjectRevokedRetirementOperation` and
  `SSOSAMLLogoutSubjectExpiredRetirementOperation`, two more bases for
  retiring an original SAML logout subject after provider deletion: its
  session durably revoked by any revocation, or past its absolute expiry.
  They share the logout basis's descriptor and lifecycle.

- Add `ErrUserAnonymizeCompletionPending`, the one retryable error class a
  user anonymization completion source wraps when its native store holds no
  acknowledgement yet. Owner applications return it unchanged from Apply, so
  callers retry on it.

- Add `UserAnonymizeWebAuthnApplication` and `UserAnonymizePasskeyApplication`,
  the kernel owner applications for the `webauthn` and `passkey` anonymization
  consumers. Each records one authenticated, already-durable native
  acknowledgement from its trusted same-primary completion source
  (`ReadUserAnonymizeWebAuthnCompletion`, `ReadUserAnonymizePasskeyCompletion`)
  and accepts not-applicable only as the native first checkpoint. Install
  `UserAnonymizeConsumerOwnerMigrationSource` first.

- Add `CoordinatorConfig.EraseAbortedPasswordPreparations`,
  `UserAnonymizeAbortedPasswordPreparationMigrationSource`,
  `RequireAbortedPasswordPreparationErasure` and
  `RetireAbortedPasswordPreparations`. With the opt-in, a reset, phone reset
  or email-OTP reset completion or admin password set that ends aborted,
  including through recovery rollback, clears its retained preparation in
  the terminal write. The composition check refuses the opt-in until the
  migration's exemption is installed; the bounded sweep clears rows that
  were already aborted. Every earlier preparation guard exception is
  carried forward. Pending rows keep their preparation.

- Add `NewUserAnonymizeSSOApplication` and `UserAnonymizeSSOCompletionSource`,
  the kernel application of the `sso` user-anonymization consumer. Apply
  records the original signed acknowledgement that go-sso's `SSOAnonymization`
  stored for the exact scope and frozen contract, without signing again or
  erasing anything. Only a first-checkpoint applied or not-applicable
  acknowledgement closes the consumer; not-applicable is signed only by
  go-sso's not_applicable consumer, which refuses while the host stores
  retained SSO token custody for the user. Rows rely on
  `UserAnonymizeConsumerOwnerMigrationSource`, which admits `sso`.

- Add `UserAnonymizeOAuthApplication`, the kernel's application of the
  identity/oauth anonymization acknowledgement. It applies only the
  consumer's exact applied checkpoint 1, read through a trusted
  `UserAnonymizeOAuthCompletionSource` such as oauth/postgres
  `UserAnonymization`, once under the original admission locks. It needs
  `UserAnonymizeConsumerOwnerMigrationSource` and no migration of its own.

- Add `UserAnonymizePasswordRetainedPreparationIndexMigrationSource`: three
  concurrent partial indexes that keep the Password residue gate's
  tenant-wide unattributed probe within one tenant. Uncommitted commands
  with retained preparation and uncommitted admin password sets are found
  in a few buffers. Retained admin password set inputs whose command row
  was never created (a crash between key resolution and reservation) are
  found by reading the tenant's retained admin set inputs, so that arm's
  cost grows with them, about three buffers per input.

- Add `UserAnonymizeConsumerOwnerMigrationSource`, one forward widening of
  the anonymization owner-application allowance to every frozen consumer, so
  each consumer's application service needs no widening of its own. Apply it
  after `UserAnonymizeMFAApplicationMigrationSource`; it refuses any other
  predecessor, and no per-consumer application source may follow it.
  `RequireUserAnonymizeConsumerOwners` checks at startup that the live
  allowance admits every frozen consumer and nothing else. Session
  application reads now refuse an unknown consumer as invalid input.

- Add `StageUserAnonymizePasswordFirstSetInputErasure` and
  `UserAnonymizePasswordFirstSetInputMigrationSource`. They erase the sealed
  request input of one committed first password set (OTP or OAuth), which
  is attributed only by the admitted user's own keyed mapping; first
  password set keeps no feature preparation output. The installed SCIM
  update guard predicate and every sibling request-key guard are kept.
  Aborted and uncertain first password sets are not covered yet.

- Add `Coordinator.RecoverUserAnonymizeOTPConsumer` for the anonymization
  worker: under the pending identity/otp admission, and after the registered
  OTP owner locks and confirms the user's reserved challenge, it runs the
  existing journal recovery for one consuming command. A live lease answers
  InProgress; an expired lease rolls back through the contributor's own
  recovery and ends the journal aborted.

- Add `ObserveUserAnonymizePasswordKernelResidue`, the kernel-owned half of
  the `identity/password` anonymization residue gate. Under the caller's
  locked admission it reports whether any password-change input, generated
  change, reset, email-OTP reset, phone reset or signup output, signup input
  or attributed phone reset input for the user still holds a live payload,
  and separately whether the tenant holds phone reset inputs that only the
  native owner can attribute. A hold returns Held before any storage read;
  families without installed storage are skipped.

- Judge clocks per the identity clock policy. The authenticated
  session-issue reservation and its checks judge the application-stamped
  sign-in proof at `identity.DeadlineInstant(dbNow, Proof.IssuedAt)`. The
  first user-list page's 15 minute cap, the status suspension cap, the
  restored unlink proof's parent order and `SealObject`'s manifest creation
  time each admit a stamp up to `identity.MaximumStampLead` ahead of database
  time, and still refuse one further ahead.

- Admit the password compromise lifecycle cascade in the compromise's own
  commit. `PasswordCompromiseCascadeMigrationSource` extends the status cascade
  scope (expansion then validation, after every other scope rebuild; factor
  reset and phone removal or change now refuse to follow it). An owner selects
  `PasswordCompromiseCascadePolicy` through `PasswordCompromiseCascadeContributor`
  and binds `PasswordCompromiseCascadePolicyField` into its command; an owner
  without it cannot commit a password compromise. Every consumer stays pending.

- Add `SSOSAMLPreparationRefusalContributor` and
  `SSOSAMLIDPConfirmationPreparationRefusalContributor`. A SAML ACS callback
  or an unsolicited SAML confirmation whose owner authenticates its sealed
  output as a refusal now settles through the same refusal terminal as the
  enterprise OIDC and OAuth 2.0 callbacks: owner cleanup erases the original
  custody, and the denial audit, the release of the original one-use
  reservation and the denied terminal receipt commit together. The call
  returns `ForbiddenError`; a retry returns the stored not-committed receipt
  without generating again. An owner without the interface keeps the old
  path.

- Add `Work.RequireMFAOAuthCredential`: the exact original OAuth provider
  credential (enabled, current epochs, still linked, unexpired) for the
  subject frozen in an anonymous MFA completion plan (totp, otp,
  recovery-code or security-key), after the child is consumed. It keeps the
  command anonymous and grants no authentication.

- Add `PhonePasswordResetSuppressedRequestOperation`, the record-free phone
  password reset request a native phone owner runs for a number without an
  eligible account. Its plan is admitted only bound to an anonymous flow
  without a user, with subject type `otp_request`, the lifecycle event
  `PhonePasswordResetSuppressedRequestEvent` at versions 0/0, consuming
  subjectless phone reset initiation evidence, and with no OTP, capability,
  delivery, counter or CAPTCHA effect. `FeatureFailureOTPSendLimited` is now allowed on
  it and on the native phone password reset request, so both journal a
  send-limited refusal of the number's send family alike.

- Add `OAuthSigninMFARefusalContributor`. When the OAuth signin owner
  reports that its authenticated refusal is the sealed mfa-required output,
  the refusal keeps the existing denied terminal but its audit carries reason
  `step_up_required` instead of `not_authorized`. No other operation can use it,
  and the refusal charges no counter or risk signal.

- Register the organization owner's deletion closure as a record-subject
  feature. `OrganizationDeletionCloseRegistration` admits the
  `organization.deletion.close` operation from the organization/postgres
  membership contributor only: subject `organization`, one
  `organization.deletion-closed.v1` event for both closure outcomes, and
  recovery authorized for the reconciler service account on the exact
  `organization` resource. It grants no operator authority, deletion or
  waiver.

- Add `OAuthMFAChallengeOperation` (`identity.oauth.mfa-challenge`) with its
  registered owner, the `OAuthMFAChallengeContributor` interface and
  `Work`/`RecoveryWork.OAuthMFAChallenge`. The challenge runs under the
  original OAuth browser flow after a signin that ended with a sealed
  mfa-required output, and creates only the continuation and its
  `identity.mfa.complete` child: no session, no primary capability.
  Its required record is the sealed signin command (never the challenge
  command itself), which the journal scope and plan fingerprint bind and
  which the child carries as its correlation.

- Add feature-declared extra audit attributes. A
  `FeatureAuditAttributeContributor` declares, per registered operation, up
  to eight `FeatureAuditAttribute`s (a dotted key outside the kernel's
  reserved namespaces, the text `FeatureField` it copies, a `SafeID` or
  `CommandID` value syntax, and whether that field is required); the
  registry validates and freezes them at composition. The kernel copies
  each declared field present in the original command onto the success
  audits it composes for the operation, and `StageAudit` admits exactly
  those values there; abort and denial audits never carry them, and a
  command missing a required field cannot succeed. Operations that declare
  nothing keep their records and binding digests byte for byte.

- Add `Coordinator.TerminalReplayError`: the error an aborted terminal
  command's original attempt returned, read from its journaled class
  (typed feature failures keep their code; a plain conflict is
  `ConflictError{}`). Reservation and feature preparation keep replaying
  as the persisted receipt without an error. `DeletionService` and
  `UserAnonymizeService` now use it, so a replayed refusal answers like the
  original attempt: user anonymization's admin route answers 403 instead of
  409 on replay.

- Add `LockOneTapGlobalConsumer`, `AcknowledgeOneTapGlobalConsumer`, their
  logout variants and `OneTapGlobalConsumerMigrationSource`. The
  identity/oauth/onetap consumer acknowledges a global compromise or logout
  by a proof-only closure: every One Tap callback requires its start's
  directory authority versions to be current. Install the migration after
  `RiskGlobalConsumerMigrationSource`.

- Add `RequestKeyConfig.PhonePasswordResetRequestSuppression`, which requires
  `PhonePasswordResetRequestPreparationProvenance` and an applied
  `PhonePasswordResetRequestSuppressionMigrationSource`. Its native phone
  reset-request owner implements
  `PhonePasswordResetRequestKeySuppressionContributor` and reports either the
  recipient or a suppressed request; a suppressed request is stored without a
  subject and with the suppression marker set. Call
  `Coordinator.CheckPhonePasswordResetRequestSuppressionStorage` at startup so
  a binary deployed before the migration refuses to start.

- Add `PreparationDeniedError` and the opt-in
  `FeatureAdmissionDenialContributor`. An allowlisted request (the
  `identity.otp.send` issued and suppressed sends and the
  `identity.magic-link.request` operations) whose gated admission returns a
  risk denial or throttle before the generation start marker is journaled
  as its terminal `NotCommitted` result with its failure audit, under the new
  `FeatureFailurePreparationDenied` and `FeatureFailurePreparationThrottled`
  codes. The call and every same-key replay return the refusal; a throttle
  names the wait still remaining. A refusal that fails to journal stays a
  plain `ForbiddenError` and its lease expires.

- Add `PhonePasswordResetRequestSuppressionMigrationSource`. It adds the
  immutable `phone_reset_request_preparation_suppressed` marker to
  `identity.request_key_mappings`, lets the phone provenance cutoff admit a
  subjectless phone reset preparation only when the marker is set, and builds
  `request_key_mappings_phone_reset_historical_input_v2`, which excludes
  marked rows from historical-input selection. Historical phone input readers
  already accept both catalog states, so ship them before applying it. The
  index step runs `CREATE INDEX CONCURRENTLY` alone; if it is interrupted,
  readers ignore the invalid index and keep using the original one, while
  PostgreSQL keeps maintaining it on every write until it is dropped. Recover
  with `DROP INDEX CONCURRENTLY
  identity.request_key_mappings_phone_reset_historical_input_v2` and rerun the
  unapplied step.

- Allow the selected magic-link CAPTCHA request to release a refused
  attempt's unstarted lease, and accept any valid single CAPTCHA use distinct
  from the consumer instead of a command-derived issuance identity.

- Breaking: `DeletionServiceConfig.Ownership` is required. Self-service
  deletion request and confirmation ask the same `AdminUserDeleteOwnership`
  port administrator user deletion composes, inside their Work after the
  user row is locked, and refuse the sole owner of an organization in any
  state. The refusal is journaled under the new
  `FeatureFailureDeletionSoleOwner` code and answers, first time and on
  replay, as `identity.SoleOrganizationOwnerError`. An unbounded ownership
  read is journaled likewise under `FeatureFailureDeletionOwnershipUnbounded`
  and answers as `identity.OrganizationOwnershipUnboundedError`. A
  composition without organizations passes a port that always answers
  false.

- Add `FeatureFailureOrganizationDeletionHeld` and
  `FeatureFailureOrganizationDeletionHoldUninitialized`. Only go-organization's
  native deletion admission (`identity.organization.delete`,
  `organization-deletion` v1), acting for a user on an organization subject,
  may journal them, so a held or uninitialized-hold refusal is an audited
  terminal outcome that same-key replays return.

- Remove the unreleased `Work.CompromisePasskeyCredential`,
  `CheckCompromisedPasskeyCredential` and `PasskeyCredentialCompromiseFields`.
  Breaking for any caller, though none exists: passkey compromise uses the
  existing credential-compromise path (`identity.passkey.mark-compromised`,
  lifecycle `passkey.compromised.v1`, credential epoch successor), as v1
  requires.

- Allow `FeatureFailureOTPSendLimited` on the MFA OTP active step-up send.

- `DeletionService` journals a definite refusal inside its Work, such as a
  spent password proof on a new request or a version that moves under the
  user lock on confirm, as denied and returns `ForbiddenError` (HTTP 403);
  it returned `UnavailableError`, which HTTP answered as a 503 outage. A
  request journals every abort class; a replay returns it (`ForbiddenError`,
  `UnavailableError`, `CancelledError` or `DeadlineExceededError`). A
  confirmation journals only denials and conflicts, which spend it; an
  outage inside its Work returns `UnknownCommitError` and leaves the journal
  pending with the capability reserved, so repeating the same confirmation
  completes it.

- `ExecutePreparedFeature` refuses a hook-selected operation's command that
  no request key mapped for its tenant, actor and route
  (`CoordinatorConfig.HookOperations`), before any
  durable effect and without running After. A direct execution could skip
  a Before rejection and give After an unkeyed command.

- Test-only: pin `identitytest` at its user-delete helper. Through minimum
  version selection this also raises the test-only `session` requirement to
  `0fc235c54d2f` and the indirect `delivery` requirement to `9dd5ec3f3fc6`;
  the root module pin is unchanged.

- Allow `FeatureFailureOTPSendLimited` on the MFA OTP enrollment send and
  the MFA login challenge's send, whose plan subject is the factor.

- `Repository.PrivacyExportRequestState` refuses an absent subject with
  `ForbiddenError` instead of `ErrUserAbsent`, which HTTP answered as an
  outage (503).

- Release only allowlisted operations (the anonymous pre-auth OTP sends). The
  coordinator returns `PreparationRefusedError` only when the release
  committed; an unreleased refusal stays a plain `ForbiddenError`.

- Add `PreparationRefusedError` and the opt-in
  `FeatureAdmissionReleaseContributor`. A definite gated-admission refusal
  before the generation start marker releases only that attempt's own live
  lease, by generation and owner, writing no result, so the same idempotency
  key can be admitted again at once. Started or foreign leases never release.

- Let the selected anonymous pre-auth `identity.otp.send` preparation retain
  one signed CAPTCHA use in its final plan, for issued and suppressed sends
  alike, without adding any other one-use effect. Ordinary sends and their
  bytes are unchanged.

- Add `Repository.DeletionRequestState`: a primary observation of the
  user, authority, privacy-epoch and legal-hold versions a self-service
  `DeletionRequestCommandSpec` freezes. It refuses an owner that is not
  active and idle, is absent, or whose user, authority or privacy version
  can no longer advance with `ForbiddenError`; `DeletionService` rechecks
  every version under its user lock.

- Allow `FeatureFailureOTPSendLimited` on the phone signup verification send
  (`identity.phone.send-verification`, signup schema).

- Allow `FeatureFailureOTPSendLimited` on the email OTP password reset
  request (`identity.OTPPasswordResetRequestOperation`), whose plan subject
  is the user.

- Add `ErrAdminDeleteOwnershipUnbounded`: an ownership port's refusal of a
  target owning more organizations than it reads, journaled as
  `FeatureFailureAdminDeleteOwnershipUnbounded` and returned as
  `AdminUserDeleteOwnershipUnbounded`.

- An `AdminUserDeleteOwnership` port's `identity.ConflictError` is a
  definite refusal: the admin user deletion journals it and a same-key retry
  returns the same Conflict.

- Add `PlatformCatalogSetup.UpgradeBuiltins` and
  `PlatformBuiltinUpgradeMigrationSource`. Deploy tooling runs it on every
  release after `InitializeCatalog`: one fresh, audited operator command adds
  every built-in statement the catalog lacks, replaces every built-in
  statement whose body differs from this release's with its next version,
  and gives the built-in platform.administrator role every built-in
  statement it lacks, in one new revision, and writes no revision when
  nothing differs. It never removes a statement or role or touches an
  operator-made one, and refuses a built-in ID held as an operator
  statement. platform.administrator's built-in actions now include
  `identity.admin.user-delete`.
- Fix the built-in platform statements' resource types: user-role-set and
  user-delete are now granted on `identity.user` and permission-check on
  `identity.admin.permission-check`, the types their owners decide on, so
  the built-in role actually grants them. Existing catalogs get the
  corrected statements through `UpgradeBuiltins`.
  **Privilege change for operators to review:** replacing a built-in body
  also changes what every operator-made role holding that statement, and
  every direct assignment of it, grants. `UpgradeBuiltins` reports each
  replaced statement with its operator role count (listing up to 8 roles)
  and direct assignment count, in its result, its history row and its audit
  (`platform.builtins.replaced_impact`); review those roles and assignments
  after upgrading.
- Add `FeatureFailureOTPSendLimited`, the journaled definite refusal of an
  OTP issuance by its send family's resend interval or hourly limit. It is
  allowed only for the OTP owner's send operations (user and anonymous flow)
  and is the one code that also admits an anonymous-flow binding; every other
  user-actor code still requires a user actor.

- Add `AdminUserDeleteService`, the owner of `identity.admin.user-delete`.
  One original command, decided by policy at the catalog revision, suspends
  an active, suspended or banned target as deletion-pending, advances its
  user, authority, privacy, identifier and credential versions, clears its
  role assignment and admits the existing identity_delete cascade with every
  consumer pending, audited and with its lifecycle event. The existing
  consumers drain it through `LockDeletionConsumerAdmission` unchanged. An
  administrator cannot delete themselves (they use the self-service deletion
  request). The required `AdminUserDeleteOwnership` port refuses the sole
  owner of an active organization, and deleting the last active holder of
  the catalog's administrator role is refused: the other holders' users rows
  are share-locked before they are counted, and the catalog revision is
  locked exclusively against role sets. The receipt records the target's
  prior status and suspension expiry, and a same-key retry with another
  reason is a conflict. Both refusals, and a failed session recheck through
  `AdminUserDeleteWithAdmission`, are journaled and replayed on the same
  key. `PlatformCatalog.LockAdministrators` implements the catalog side.
- Add `AdminUserDeleteMigrationSource`: widens the deletion cascade operation
  to the admin operation, lets only admin rows omit `request_key` (both NOT
  VALID, validated in the next migration) and adds the
  `identity.admin_user_deletions` receipt table.
- Add `PlatformCatalogSetup.BootstrapAdministrator`, the out-of-band
  `identity.platform.bootstrap-administrator` operation, never routed. A
  one-time capability whose SHA-256 the deployment provisions
  (`PlatformCatalogSetupConfig.BootstrapCapability`) admits one original
  command, audited with the operator as service actor, that seeds the catalog
  when absent, gives an existing active control-plane user the platform roles
  (platform.administrator by default) beside any it holds, advances its user
  authority version and records the bootstrap in the new append-only
  `PlatformBootstrapMigrationSource` table, after which bootstrap is disabled.
  It returns the catalog policy version, the user authority version and the
  audit record ID. `BootstrapStatus` reports the recorded bootstrap so deploy
  tooling can confirm an unknown outcome, and the request redacts its
  capability. The setup phase is shared with `InitializeCatalog`.

- Add `PlatformAdmission`, an optional `Admission` on every platform catalog
  request (statement and role create, update and delete). It runs first in
  each command's Work, including every drain command, so a transport can
  recheck the administrator's session custody there. A definite refusal is
  journaled as `FeatureFailurePlatformSessionRefused` and returned as
  `ErrPlatformSessionRefused` (also `identity.ForbiddenError`) on the call and
  a same-key retry; a refusal stops a drain batch. Drain commands are now a
  fresh command per attempt, fenced by the user's authority version, so a
  refused attempt never blocks a holder.

- Add the two-phase platform deletes `DeleteRole` and
  `DeletePermissionStatement` to `PlatformCatalogService`, carrying no request
  key. Each call takes the next step: the first marks the item retiring and
  records its disposition (a replacement role, or detaching a statement from
  its roles) in the new append-only `PlatformDeletionMigrationSource` history;
  later calls report the direct assignments still holding it; once none do,
  the item is removed to a tombstone version, a statement is detached from
  every role still binding it, and the finish is recorded. Repeating a
  finished delete returns the same result. Built-ins are refused, and a
  deleted role ID is never created again. A delete is keyed by its start and
  the retiring flag, so a role that a statement's detach gave a new version
  still finishes, with its tombstone after that version; a statement delete
  reports the roles it detached.
- Drain platform deletes: while holders remain, a delete step rewrites up to
  100 of them, across tenants, each through its own
  `identity.platform.catalog-drain` command in the holder's tenant, with the
  same update history, audit, lifecycle event and authority advance as a role
  set. Its authority is the deletion's recorded start and the
  `identity.platform` decision; it can only drop the deleted item or put the
  recorded replacement role in its place. Holders it cannot rewrite are
  reported per tenant (`BlockedTenants`) and retried by the next step: a
  refused, unknown or once-unavailable holder does not stop the batch. A
  stopped batch (cancellation, a moved platform actor, whose authority is
  fenced before every holder, a second consecutive outage) returns its
  progress with the error. A reason that blocks every holder is typed in
  `DrainBlock`: a retired replacement, which catalog deletes now prevent by
  refusing to retire a role an unfinished delete names, or a receipt policy
  that refuses the platform actor `identity.platform.catalog-drain` on
  `identity.user`, a configuration error returned as
  `ErrPlatformDrainReceiptPolicy`.

- Report a platform catalog command that failed inside its Work and was
  journaled as not committed as `identity.UnavailableError`, or as
  `identity.CancelledError` for a journaled cancellation, on the first call
  and on every same-key retry, instead of an unknown commit.

- Add `PlatformCatalogSetup.InitializeCatalog`, the deployment-setup entry
  that seeds the platform catalog inside its own original command, journaled
  in the control-plane tenant for the first administrator user and audited
  with the setup service account as actor. `PlatformCatalogSetup` is a
  separate type for deploy and bootstrap code, outside the request-serving
  graph; it decides no policy. The command is keyed by the setup tool's
  idempotency key, so a repeat replays the version 1 snapshot and a failed
  attempt retries with a new key; seeding still happens once, and an existing
  catalog is a conflict. A journaled cancellation is reported as
  `identity.CancelledError`.

- Add the native `identity.platform.role.create` and `.update` owners to
  `PlatformCatalogService` (`CreateRole`, `UpdateRole`). Create takes the
  caller's stable role ID (the `platform.` prefix is reserved for built-ins),
  name and sorted statement IDs, which must exist and not be retiring. Update
  fences the expected version, refuses built-in roles, may drop but not add
  retiring statements, and returns the assignment impact: added and removed
  statements and the number of direct assignments holding the role, across
  tenants, counted under the exclusive catalog lock and truncated past 1000.
  `PlatformRoleImpactMigrationSource` adds the append-only impact history a
  same-key retry replays. Role commands use a digest of the role ID as their
  RecordID and audit subject, since role IDs may hold characters audit
  subject IDs refuse; their receipts are authorized on that key, and the audit
  names the role in `platform.role.id`. The impact count is exact only if
  every tenant's `AdminRoleService` uses the same `PlatformCatalog`. The
  platform catalog denial log field `statement_id` is now `record_id`, with
  a new `subject_type` field.

- Add `AdminRoleService.AdminUserRoleSetWithAdmission`: an `admit` hook runs
  first inside the role set's Work, before the catalog check and the user
  locks, and receives the exact request, so a transport can recheck the
  administrator's session custody and its bound request intent there, as the
  admin session revoke owner does. A definite refusal
  (`identity.ForbiddenError`) is journaled as
  `FeatureFailureAdminRoleSessionRefused` and a same-key retry returns the
  same Unauthenticated error; any other admit error aborts as a journaled
  dependency-failure and returns Unavailable on every same-key attempt
  (retry with a new key). A cancellation journaled inside the Work returns
  Cancelled on every same-key attempt, and a journaled deadline expiry
  DeadlineExceeded; a caller deadline that leaves no time to journal stays
  an unknown commit for recovery. admit may only take FOR SHARE locks on the
  administrator's own session rows.

- Add `PlatformCatalogService` with the native
  `identity.platform.permission-statement.create` and `.update` owners. Each
  is keyed, decided at the catalog's current policy version for a
  control-plane actor, and commits the statement, its history row and the
  next policy version with a digest recomputed from storage in one original
  command. Create assigns the stable statement ID from the command; update
  fences the expected version, refuses built-in statements and returns the
  roles that bind the statement. A same-key retry replays the original
  result, also after the catalog moved. A catalog that moved after the
  decision, or an actor whose authority moved after its pre-decision read, is
  a 409 that also matches `ErrPlatformCatalogMoved` or `ErrPlatformActorMoved`,
  journaled as `FeatureFailurePlatformCatalogMoved` and
  `FeatureFailurePlatformActorMoved`. The intent binds the body's digest, so
  bodies up to 64 KiB are accepted. Create grants must be type-level, and each
  write loads the whole catalog. Receipts for these commands are authorized on
  the `identity.platform` resource and the statement ID. `PlatformCatalog`
  now refuses a global authority ID with control characters.

- Add the native `identity.admin.permission-check` owner:
  `AdminRoleService` now implements the whole go-authorization v5
  `AuthorizationService`. Only an active user the policy allows on
  `identity.admin.permission-check` in this tenant may ask, only about this
  tenant and only at the catalog's current revision. The answer is Allow or
  Deny at that revision and nothing else: reasons, matched policy IDs and
  traces are dropped, and NotApplicable is reported as Deny. A refused actor
  gets Forbidden without the question being evaluated, and the refusal is
  written to `SecurityLog`.

- Add the platform authority catalog foundation: `PlatformCatalogMigrationSource`
  (deployment-wide current revision, append-only immutable policy version and
  item version history, current roles, statements and their bindings) and
  `PlatformCatalog`. `InitializePlatformCatalog` seeds the built-in
  `platform.administrator` role and its statements at policy version 1 inside
  the caller's command and refuses an existing catalog. `CurrentRevision`,
  Work-scoped `ContainsAssignment` (FOR SHARE on the revision, stale revision is
  `authorization.ErrRevisionConflict`) and `Retiring` implement the
  administrative role catalog port. `Snapshot` reports the policy version,
  counts and the catalog digest.

- Support two-phase catalog deletion in the admin role set owner:
  `AdminRoleCatalog.Retiring` reports which IDs are retiring at a revision.
  A role set may keep a retiring role or statement a user already holds but
  is refused with InvalidInput when it adds one (journaled as
  `FeatureFailureAdminRoleRetiringID`, so a same-key retry matches), and
  `RewriteRemovedAssignment` drains an ID while it is retiring or after it is
  gone, never a live one. A rewrite requires only the IDs it adds, such as
  the replacement, to be live, so a user holding several deleted IDs drains
  one at a time.

- Declare the identity/oauth RP-Initiated Logout operations:
  `OAuthLogoutStartOperation` (`identity.oauth.logout-start`) and
  `OAuthLogoutCompleteOperation` (`identity.oauth.logout-complete`) with their
  `oauth/postgres` contributor descriptors and exact registry entries, and
  `Work.RequireOAuthLogoutStartScope`, which admits only the original self-user
  session revocation, as the enterprise OIDC logout does.

- Add `NewOneTapLinkOriginRetirementCommand` and
  `OneTapOriginRetirementScope.OriginUserID`. A provider-disable retirement
  can now name a signed-in One Tap link start's user; its scope retires the
  link grant and recovers only that user's committed link start. Anonymous
  retirements are unchanged.

- Add `CoordinatorConfig.Hooks` and `HookOperations`. For selected operations
  on the prepared-request path, before hooks run after request-key
  authorization and before the first durable write; after hooks run once on
  the returned outcome, with `Replayed` for terminal journal replays.
  Selection is limited to operations whose path runs both sides; other
  request-key entry points refuse a selected operation. Conflicts are
  observed as unknown.

- Keyed request preparation passes the signed-in One Tap link start owner's
  bare `ProofDeniedError` (a user with enrolled MFA or no MFA authority row) instead of
  redacting it. The anonymous One Tap start stays redacted.

- Add the native `identity.admin.user-role-set` owner: `AdminRoleService`
  implements go-authorization v5 `AdminUserRoleSet` as a kernel Work
  contributor. An actor can add or remove only roles and statements it holds
  itself, targeting itself needs a separate policy allow, and only active
  users can be targeted. Inside the Work the actor and target rows are locked
  in user order before their assignments are read, and the actor's authority
  version must still be the one checked before reservation, so an actor
  demoted meanwhile is denied. A same-key retry returns the original result,
  including an explicit Deny. The catalog's `CurrentRevision` selects the
  policy revision per command and is frozen into its intent; its
  `ContainsAssignment` validates every referenced ID inside the Work before
  any user row is locked. A moved catalog revision is a conflict that also
  matches `ErrAdminRoleCatalogMoved`. A committed change advances
  `identity.users.authority_version`, which stays the single authority
  version, so existing sessions re-evaluate; the audit records the assignment
  counts and digest. A refusal inside the Work for an unknown ID or a moved
  catalog is journaled with its own finite failure code
  (`FeatureFailureAdminRoleUnknownID`, `FeatureFailureAdminRoleCatalogMoved`),
  so a same-key retry returns the same InvalidInput or Conflict. Escalation
  denials refused before reservation go to the required `SecurityLog` as one
  structured warning. `RewriteRemovedAssignment` drains a catalog-deleted
  role (detach or reassign) or statement from up to 100 users per call, each
  as its own role set command with history, audit and version advance; it
  resumes from `AfterUserID`, and reports definite denials in `Refused`
  without stopping. GIN indexes on `role_ids` and `statement_ids` serve
  those lookups.
  `AdminRoleAssignmentMigrationSource` adds the forward-only
  `identity.user_role_assignments` and `identity.user_role_assignment_updates`
  tables; a missing assignment row means no assigned roles.

- Require go-authorization v5.1.0. Through minimal version selection this
  raises github.com/jackc/pgx/v5 to v5.13.0 (and puddle to v2.2.4,
  golang.org/x/sys to v0.51.0 and golang.org/x/text to v0.45.0) for consumers
  of this module.

- Pass through the native keyed anonymous self-deletion owner's dedicated
  `ProofDeniedError` from request-key preparation.

- Add `TenantLifecycleExecutor` with `Disable`, `Restore` and `Recover`, and
  `TenantLifecycleMigrationSource`. An authorized operator service account
  disables or restores a tenant's directory authority through the native
  Coordinator: the tenant version advances, an immutable transition row, one
  protected audit record and one `tenant.disabled.v1` or `tenant.restored.v1`
  lifecycle event commit together, with exact replay and recovery. Decisions
  are evaluated in the operator's control-plane tenant, not the target.

- Add `LockRiskGlobalLogoutConsumer` and `AcknowledgeRiskGlobalLogoutConsumer`,
  the identity/risk consumer's proof-only acknowledgement of an
  `authority.global_logged_out.v1` cascade, refusing compromise cascades and
  vice versa.

- Pass through the native keyed MFA OTP enrollment send owner's dedicated
  `ProofDeniedError` from request-key preparation.

- Resolve keyed administrator suspend and restore through
  `ResolveAdminStatusKey`: suspend binds a reason and optional expiry, restore
  the caller's exact expected version.

- Pass through the native keyed MFA security-key registration options owner's
  dedicated `ProofDeniedError` from request-key preparation.

- Pass through the native keyed MFA enrollment owner's dedicated
  `ProofDeniedError` from request-key preparation.

- Pass through the native keyed MFA OTP step-up send owner's dedicated
  `ProofDeniedError` from request-key preparation.

- Pass through the native keyed OAuth sign-in start owner's dedicated
  `ProofDeniedError` from request-key preparation.

- Pass through the native keyed OAuth reauthentication start owner's
  dedicated `ProofDeniedError` from request-key preparation.

- Admit exactly two closed API-key verify-time reduction pairs: Narrow with
  `api_key.permissions_changed.v1` and the `identity.api_key.update` audit, and
  Revoke with `api_key.revoked.v1` and the `identity.api_key.delete` audit. The
  owner selects the pair from its configured disposition; verification effects
  record the planned lifecycle instead of assuming Narrow.

- Add the `identity/risk` global-compromise consumer:
  `LockRiskGlobalConsumer` reads the original committed compromise and frozen
  contract, and `AcknowledgeRiskGlobalConsumer` records only that consumer as
  applied once, without a writer drain. `RiskGlobalConsumerMigrationSource`,
  installed after the proxy consumer migration, widens the acknowledgement
  shape (NOT VALID, then validated).

- Add `SSOBreakGlassIssueIntent.ExpiresAt`, which shortens a break-glass grant
  to a whole-second UTC expiry after issuance and at most fifteen minutes
  later. It is bound into the intent as `sso.break-glass.expires-at`, so the
  plan and the signed grant must carry exactly that expiry and a retry cannot
  change it. Zero keeps exactly fifteen minutes and the original three-field
  intent, so existing journaled intents decode unchanged; an expiry exactly at
  the bound encodes as that same three-field intent, the only canonical form.

- Pass through the native keyed OAuth account link start owner's dedicated
  `ProofDeniedError` from request-key preparation.

- Add the signed-in One Tap link profile: `OneTapLinkStartOperation`,
  `OneTapLinkCallbackOperation`, `OneTapExplicitLinkIntent`/`Field`,
  `Repository.ApplyOneTapExplicitLink`, `Work.OneTapExplicitLinkConsumption` and
  `OneTapExplicitLinkContributor`. The start issues one callback grant scoped to
  the signed-in user and flow under its own purpose,
  `identity.oauth.onetap-link-callback`, so sign-in and link grants are never
  interchangeable; the callback consumes it, audits `identity.account.link` and
  links a previously unseen provider subject to that user under the generic
  collision policy, creating no session. Linking supports only the JS callback
  mode.
- Pass through the native keyed anonymous upgrade preparation owner's
  dedicated `ProofDeniedError` from request-key preparation.

- Add `RiskReplayCompletedLifecycle`, the closed outbox projection of
  `risk_valkey.replay_completed.v1` on the `risk_velocity_replay` subject.
  BeforeVersion is zero because the version is a non-contiguous lease
  generation. Pin the root module with the replay completion arm.

- Pass through the native keyed MFA factor update and disable owner's
  dedicated `ProofDeniedError` from request-key preparation.

- Pass through the native keyed username rename owner's dedicated
  `ProofDeniedError` from request-key preparation.

- Pass through the native keyed OAuth-source first-password owner's dedicated
  `ProofDeniedError` from request-key preparation.

- Pass through the native keyed phone removal owner's dedicated
  `ProofDeniedError` from request-key preparation.

- Pass through the native keyed phone enrollment owner's dedicated
  `ProofDeniedError` from request-key preparation.

- Pass through the native keyed phone-change send and update owners'
  dedicated `ProofDeniedError` from request-key preparation. Phone enrollment,
  removal and every helper `ForbiddenError` stay redacted.

- Pass through the native keyed email address-removal owner's dedicated
  `ProofDeniedError` from request-key preparation.

- Pass through the native keyed email add, change-request and resend owner's
  dedicated `ProofDeniedError` from request-key preparation. Address removal,
  current-address change and every helper `ForbiddenError` stay redacted.

- Pass through the native keyed first-password owner's dedicated
  `ProofDeniedError` from request-key preparation, so a foreign caller or an
  explicit policy Deny is a definite denial instead of `UnavailableError`. The
  OAuth-source variant and every helper `ForbiddenError` stay redacted.

- Pass through only the native password-change owner's dedicated
  `ProofDeniedError` from request-key preparation. A stale, consumed or
  foreign proof on a still-active session was redacted to `UnavailableError`
  and surfaced as HTTP 503; a `ForbiddenError` from any helper stays redacted.

- Add `FeatureFailureOneTapOriginAlreadySettled` and
  `Work.MarkOneTapOriginAlreadySettled`, gated to the exact One Tap origin
  retirement operation and owner. The native owner journals a NotCommitted
  no-change terminal for an already consumed or released original, and exact
  retries replay it.

- Expose exact phone-MFA user/version projections on the four owned OTP phases
  so selected factor fences cannot reinterpret ordinary phone signin.

- Add the selected phone-OTP MFA continuation plan and exact same-Work child
  issuance scope, preserving ordinary OTP admission and existing MFA profiles.

- Add exact opt-in Group-add/source-repair preparation registration using the
  existing protected candidate custody and committed-original recovery, without
  changing withdrawal framing or admitting a membership effect.

- Add the closed current-confirm-v1 email-change continuation: retain original
  proof and candidate custody, fence the exact previous verified primary, and
  consume/finalize its one-use grant in the attachment Work before child
  verification issuance. No primary replacement or session issuance is added.

- Add the closed native risk-policy service-record registration and canonical
  same-Work lifecycle arm, retaining original event IDs through durable replay
  and rejecting legacy outbox fallback. Native provisioning remains explicit.

- Add selected current-address email-change request admission: retain the exact
  verified primary address and original candidate intent, fence the same Work
  before generation and permit only a one-use old-address challenge without
  attaching a candidate or advancing its address version.

- Activate exact native email OTP password-reset request/preparation and joined
  consumption through existing owners, preserving generic preparation denial.

- Admit exact original UserCreate reservations in the selected SCIM Bulk
  component owner, preserving GroupCreate custody and whole-component denial.

- Project explicitly selected guarded canonical family revocation through the
  original Work and exact native receipt. Require the current service-actor
  source check and family-capable outbox; scalar and single-session profiles
  are unchanged.

- Extend existing output disposition markers to explicitly selected email-code
  reset requests and completions, preserving ordinary profiles, original
  receipts and closed reset execution gates.

- Add exact SP-initiated SAML JIT identity ingress and original-Work creation
  receipts through the existing directory owner; retain separate OAuth2/OIDC
  purpose fences and leave linked-only callbacks unchanged.

- Expose a bounded committed-account-unlink observation through the original
  event and command history, retaining the original independent social-link
  generation for selected native consumers without changing authority.

- Stage explicitly selected anonymous display-name transfer via the existing
  target profile writer and require its exact committed effect before source
  disposal. Other target fields, authority and legacy no-transfer are unchanged.

- Add exact selected email OTP reset-request issuance metadata and original
  recipient/credential Work fences; keep native preparation explicitly closed.

- Bind selected email OTP password-reset custody and closed plan/owner metadata
  through the existing Kernel contracts; keep native reset execution disabled.

- Stage explicitly selected canonical session-revoked metadata through the
  original Work and exact participant receipt, preserving scalar publication.

- Add an explicit configuration-only CAPTCHA site 2→3 Kernel plan profile;
  preserve legacy 1→2 bytes and disable and secret transitions.

- Add the explicit native OAuth2 JIT creation profile and original-Work
  receipt, without relabelling OIDC input or adding membership authority.

- Support terminal exact canonical username filtering using the existing
  tenant and identifier uniqueness boundary.

- Add forward-only user credential requirement storage and exact-generation
  forced administration/change-only transitions in the original Work. Preserve
  ordinary admission denial, original input preparation, one-use consumption,
  audit reason custody and atomic clearing by an eligible exact password reset.

- Expose the selected risk epoch-unavailable audit metadata through the
  existing canonical lifecycle projection.

- Project the selected native HIBP configuration transition through original
  Work and its exact canonical writer capability, preserving original causal
  identity, service actor and retained recovery metadata.

- Dispatch the selected birth-tracked email projection through a closed typed
  lifecycle invocation bound to the original sealed snapshot and staged Work,
  without another store, transaction or contributor rebinding.

- Admit the selected user-key deletion checkpoint through the original bounded
  lifecycle Work, preserving current acting authority and ownership.

- Expose the selected redacted email delivery metadata read through the
  original bounded privacy-export transaction and retained history cut.

- Retain the selected OAuth continuation's original positive freshness deadline
  through the native preparation history and authenticated current outcome.

- Carry the selected canonical CAPTCHA provider-secret-rotation event through
  the original retained command and Work, requiring its exact outbox capability
  before admission. Preserve existing site/configuration and legacy profiles.

- Admit exact service-owned HIBP configuration cache resets through existing
  Work and canonical outbox capability. Project the actual native receipt and
  original event; metadata alone grants no cache or mutation authority.

- Add opt-in birth-tracked email verification metadata and a separate staged
  history-export profile, preserving original writer authority and legacy
  current-contact exports.

- Add opt-in birth-only native phone verification-history tracking in the
  original identifier Work, with a forward-only metadata schema and explicit
  canonical-phone/history staged export. Preserve legacy contact fragments and
  fail closed for untracked users, gaps, stale cuts and obsolete worker authority.

- Add closed native email deletion retirement for the original confirmed
  cascade, while preserving the separately admitted anonymization profile.

- Add selected exact-set email anonymization retirement under the original
  cascade admission, with forward-only keyed history uniqueness expansion.

- Admit the closed service-record CAPTCHA verifier configuration transition
  through the existing Work and exact canonical outbox capability, without
  legacy fallback or another lifecycle owner.

- Preserve the original bounded reason in committed administrative password
  audits, with exact immutable-command staging checks and unchanged legacy audit
  profiles.

- Expose the exact opaque canonical risk-epoch outbox projection with original
  command, transport identity, epoch and revision metadata.

- Admit the dedicated OAuth account-selection owner only with exact original
  and committed native source scopes; recheck both journals in the same Work.

- Admit the opt-in native CAPTCHA site-disable owner without inventing a user
  subject. Retain its original event ID and canonical typed envelope in the same
  audited Work; reject legacy-only outbox composition before admission.

- Admit the explicitly registered administrative existing-password transition
  through the native credential owner, with a forward-only operation suffix.

- Extend the existing signup domain with explicit original One Tap creation
  authority and a closed signed-unverified-mail refusal, never an ordinary
  callback alias or incumbent-mailbox account selector.

- Add closed selected-generation SSO domain proof consumption preparation and
  exact optional installed provider/version binding. Preserve original command
  custody, one-use execution and domain-only legacy intent bytes.

- Accept the native locale consumer's original authenticated proved-absence
  checkpoint for deletion, preserving every event/generation/contract/time
  binding and all other consumers' applied-only interpretation.

- Add exact startup-selected provider/issuer account projection and current
  authority fencing for native direct-assertion One Tap callbacks. The original
  Google-only decoder and operation/command custody remain unchanged.

- Opt in to canonical identity-created lifecycle publication through the same
  audited Work. Retain the distinct original event ID in command preparation
  and reject legacy-only outbox composition instead of falling back.

- Add an opt-in global proxy consumer suffix and exact committed-compromise
  admission/acknowledgement hooks. Retain the original global authority owner
  and all other pending consumers; no epoch transition is added.

- Admit native identity deletion requests and one-use confirmations on the
  original Work. Retain the suspended identity and generation-bound pending
  consumers; exact acknowledgements do not terminalize deletion.

- Add the closed native SSO domain-challenge preparation and retained issuance
  identity, bound to the original browser, claim and generation.

- Bind opt-in generic OIDC first-account creation and signed unverified-email
  refusal to the original native signup Work and callback custody.

- Allow selected native self-profile admission on the original Work transaction.
  Recheck authority before commit without exposing the transaction to consumers.

- Add opt-in creation recovery deadline alerts from the original primary journal,
  retaining unresolved custody and failing closed after escalation.

- Let the native SSO owner recheck the original OIDC token-custody lineage
  during local erasure and before commit. Require the exact retained start
  and callback; this does not authorize remote revocation or settlement.

- Opt in to recording the authenticated original session subject of new direct
  active-TOTP step-up preparations after native admission. Keep the subject
  unchanged through later preparation phases; do not attribute older histories
  or change existing OTP tracking and default selection.

- Add closed native preparation and original-result recovery for one managed
  SCIM reconciliation withdrawal. Keep parent Apply, the exact child and
  DryRun authority separate; an uncertain result cannot authorize new work.

- Add native administrative recovery issuance guards for the original committed
  reset, independently captured approval, current approver and exact verified
  recipient. Preparation and execution retain separate checks; the guards do
  not issue capabilities, deliver recovery material or create sessions.

- Reject a privacy export request plan that also declares a SCIM dry-run
  version or phone signup acceptance. The closed profile accepted those
  declarations and then dropped them from the stored plan instead of
  refusing it. The privacy encoder now also rejects a session bearer source
  version or OAuth provider token generation itself; the kernel plan
  encoder already refused both before routing privacy plans.

- Read request-preparation recovery input from one read-only REPEATABLE
  READ snapshot. A same-key original that committed its claim between the
  command observation and the mapping read made recovery fail with
  ErrUserAbsent instead of reporting the mapped original as unknown.

- Record the exact pending factor-reset cascade in the same Work as the
  administrative reset. Fence the original independent approval and verified
  recovery channel without issuing a replacement credential.

- Dispose of the retained preparation input of an exactly admitted, original
  pre-generation MFA OTP denial. Preserve its denial receipt and risk charge;
  pending, started and unattributed histories remain ineligible.

- Dispose of copied output from an exactly authorized OTP enrollment
  confirmation. Preserve the native OTP consumer's original envelope,
  activation history and receipt.

- Dispose of copied output from an exactly authorized original OTP enrollment
  send. Keep both earlier and latest native send receipts, delivery and
  challenge history, and the original factor state.

- Dispose of the generated envelope for one original active OTP send or
  verification under the admitted MFA cascade. Keep native receipts and proof
  records intact, including recovery of earlier replaced sends.

- Erase copied retained output from one committed trusted-device revoke under
  the original MFA anonymization admission. Keep the native proof-use history,
  revocation tombstones and original receipt. Requires opt-in forward migrations
  and upgraded replay readers; does not complete the MFA consumer.

- Opt in to recording the authenticated subject of newly prepared direct MFA
  OTP sign-ins. Keep the subject immutable through recovery and disposal, and
  leave earlier unattributed histories unchanged.

- Apply an already-durable authenticated native MFA anonymization acknowledgement
  through the existing kernel application history, with exact-scope recovery
  and opt-in forward schema expansion. Native MFA completion and separate
  WebAuthn/Passkey acknowledgements remain independently required.

- Register the exact SSO source-pass advance command for a native generation.
  Bind recovery, audit, lifecycle and the final authority check to that
  generation without changing the existing finish operation.

- Preserve the canonical managed OAuth client update/delete preparation
  denial without treating it as a dependency outage. Other preparation
  errors and all durable replay paths retain their existing handling.

- Authorize native SSO source-pass finish against the exact generation, not
  the initiating user. Require the registered service-account contributor
  to recheck original authority before commit, and keep recovery, audit, and
  lifecycle scoped to that same generation.

- Page bounded candidate mappings for retained password-change outputs under
  current subject admission and legal holds. Input disposal does not erase
  the mapping; the read does not prove inventory completeness or clear output.

- Opt in to attributing an exact original legacy password-change output to
  its subject. Attribution respects current admission and legal holds; it
  does not enable default enrollment, clear inventory, or dispose of output.

- Let an opt-in privacy export contributor require its exact staged companion
  during cut capture and fragment staging, without delegating Work authority.

- Add optional forward-only subject attribution and a live-output index for
  newly retained keyed password changes. Legacy output is not backfilled;
  disposal behavior and default migration selection are unchanged.

- Add an optional forward-only guard against retaining new keyed password
  change output after native subject suspension. Install it before
  relying on stable output inventory; disposal and recovery are unchanged.

- Offer an opt-in staged identity export that includes the current native
  username and its actual verification state. The profile-only, email and phone
  export selections are unchanged.

- Stage portable enterprise account links at their tracked subject cut.
  Exclude native data-only and social accounts, and retain no provider subject,
  issuer, credentials or token data in the export.

- Stage exact empty privacy-export evidence for owners with no portable V1
  row schema, using the original tracked subject cut. Missing portable data
  owners still prevent export admission.

- Observe original bearer authorization and issuance commands that stop
  before final preparation. An unattached declaration cannot prove a
  committed effect or release a credential.

- Read exact native privacy export request state and restore authenticated
  original intent from the existing receipt. Preserve original versions
  without adding a second request journal.

- Retain the original session version in native bearer command plans so
  protected audit and recovery agree without implying a session update.

- Declare closed command plans for native session bearer authorization and
  issuance. Retain the dedicated one-use continuation and exact protected
  audit without enabling an executor or issuing a bearer.

- Admit the selected native provider access-token read with a protected
  audit and an unchanged original vault generation. Require the exact
  current provider-account check in Apply and again before commit.

- Retain the original anonymous scope for selected passkey CAPTCHA use.
  Preserve that scope and evidence through native MFA preparation before
  reserving the final command; existing CAPTCHA encodings are unchanged.

- Retain the original managed SCIM dry-run result with a protected audit.
  Require the native owner to confirm the same result in the borrowed
  transaction. Do not advance the connection version or stage lifecycle work.

- Keep keyed SSO break-glass issuance bound to its retained request while
  requiring the signed grant to name the original command for consumption.

- Offer an online first-install history for identifier normalization. Add
  constant defaults and immediate checks without scanning under the exclusive
  lock, then validate retained identifiers separately. Legacy SQL is unchanged.

- Offer a two-step online phone-signup registration migration for populated
  databases. Bound the constraint replacement lock, validate retained rows
  separately, and keep the published legacy migration history unchanged.

- Stage verified phone signup through the original anonymous challenge.
  Create the account, attach its verified identifier and record both
  lifecycle events in the same protected PostgreSQL transaction.

- Retain the original opted-in anonymous-signin CAPTCHA use through native
  preparation. Preserve the original anonymous request and checked session
  output while enlisting the existing risk owner in the protected commit.

- Retain the original opted-in magic-link CAPTCHA request through gated
  preparation. Bind its accepted proof to distinct original issuance and
  preserve recipient acceptance, request fields and ordinary request bytes.

- Keep the original phone-signup Send receipt when the checked number is
  occupied or retired, without staging delivery. Recheck availability in
  the same transaction before commitment; a changed result rolls back.

- Select the prospective phone-signup schema under the existing verification
  send operation. Check availability in the original preparation and write
  transaction using the existing tenant and identifier-retirement policy.
  No account, phone credential or delivery is issued by these checks.

- Fence a known human password-session source during explicitly selected
  device authorization in the original Work. Preserve the client actor and
  anonymous device record; this source check does not grant consent.

- Select a distinct protected OAuth first-password declaration. Keep the
  original cookie, verifier and action proof in the keyed command, require
  proof consumption before initial material creation, and keep final checks
  in the same Work. The existing Email OTP declaration remains unchanged.

- Settle an authenticated definitive refusal from the exact native OAuth
  reauthentication callback. Erase original preparation custody, release its
  reservation and retain audited noncommit in one transaction. Unknown provider
  responses still do not release custody or permit a second exchange.

- Admit a separate prepared OAuth reauthentication start and one-use callback
  without mixing either with ordinary signin or account linking. Keep the
  original command and grant, and clear temporary prepared custody only on a
  definitive outcome. Install the optional forward erasure migration.

- Find known-custody TOTP enrollments with retained preattachment output in
  bounded subject pages. A current hold returns no original IDs or progress.
  Discovery does not settle a lease or dispose of output; those operations
  require their own exact-original transactions.

- Erase only the generated output of a known unattached TOTP enrollment
  after its audited noncommit, with exact MFA admission and original custody.
  Preserve sealed input, provenance and retryable receipts. Install the two
  optional journal phases before dispatch and honor current legal holds.

- Settle an exact native TOTP enrollment with retained preparation output
  but no final attachment after its lease expires. Require authenticated
  original custody and an unheld MFA cascade. Preserve the retained output
  and original provenance; this only records the audited noncommit.

- Discover attached-denied native TOTP enrollment output in bounded,
  authenticated same-account pages without reading generated output or
  changing custody. Honor current holds and refuse foreign cursors; exact
  erasure remains a separate transaction, not MFA acknowledgement.

- Dispose the generated output of one known native TOTP enrollment with
  an attached, audited denial under its exact MFA anonymization admission.
  Authenticate the sealed original input without requiring the session
  bearer. Keep legal holds, the original input and terminal replay intact.

- Dispose the retained encrypted factor copy from a committed authenticated
  TOTP step-up under admitted MFA anonymization. Preserve the signed
  verification, terminal receipt and credential-free recovery.

- Dispose the retained encrypted input of one exact committed native OTP
  completion under admitted MFA anonymization. Preserve the final plan,
  terminal replay, output, receipt and pending preparations.

- Dispose of one known-original TOTP provisioning URI under the exact MFA
  anonymization admission. Honor current lawful holds and keep the original
  factor, command, receipt and credential-free recovery. The optional journal
  migration preserves populated relations and validates its marker separately.

- Offer a TOTP replacement output migration source that avoids rewriting
  populated commands. Select it only if the legacy expansion was never
  applied; existing or partially applied histories retain the original source.

- Dispose of one known-original committed OTP replacement's generated
  output under the pending MFA anonymization admission. Keep the original
  factor, recovery history and receipt intact, honor legal holds, and preserve
  the independently selected TOTP replacement disposition.

- Dispose of one known-original committed TOTP replacement's generated
  output under exact pending MFA anonymization admission. Preserve the
  original history and credential-free recovery, and honor legal holds.

- Retain the exact selected username registration operation and original
  CAPTCHA issuance in the protected signup preparation profile.

- Dispose of one original committed recovery-code regeneration's encrypted
  output under its pending MFA admission. Preserve credential-free outcome
  recovery, original effects and current legal holds.

- Dispose of one original committed OTP enrollment's generated output under
  exact MFA anonymization admission. Preserve input, factor/recovery history
  and terminal replay; current legal holds and other methods remain untouched.

- Dispose of one original committed TOTP enrollment's generated output under
  exact MFA anonymization admission. Preserve input, factor/recovery history
  and terminal replay; current legal holds and other methods remain untouched.

- Let the exact first-password feature owner check original command custody
  during OTP input admission without allowing protected Apply or renewal.

- Admit the closed typed first-password command only through the existing
  protected OTP execution. Keep ordinary OTP shapes unchanged and require
  its native input-admission owner before binding the one-time reservation.

- Add the native existing-user first-password initial reference effect and
  keyed typed-command custody. Require an absent password and fence the
  original authority in the same Work. This does not select a Password
  caller or consume an OTP.

- Fence the original verified identifier during native OTP attempt,
  reservation, and protected apply. Terminal checks retain the same Work's
  original admission without treating a new credential epoch as authority.

- Recheck and lock the exact user before retaining generated email or phone
  reset completion output or subject-bound phone reset request output.

- Discover retained audited, unattached password-change noncommits in bounded
  same-account pages without opening generated output or changing custody.
  Current holds hide candidates and progress; exact erasure stays separate.

- Atomically erase both retained ciphertexts for an exact unattached native
  password change already settled as an audited noncommit. The opt-in
  history preserves original refusal, the receipt, and current legal holds.

- Recover the original audited noncommit for an expired password change
  interrupted before its execution plan attached. Live preparations remain
  in progress; recovery leaves the retained preparation payload unchanged.

- Require the exact password-change subject to remain active before storing
  newly generated preparation output. Retention and account suspension now
  serialize on the same user row.

- Discover authenticated unclaimed password-change inputs in bounded
  account pages. Observe only; retire each original in a new transaction.

- Atomically erase and permanently refuse an authenticated, unclaimed keyed
  password-change input under its admitted anonymization cascade. Preserve
  committed change recovery, legal holds and other owners' data.

- Discover pre-cutoff unclaimed phone-reset inputs in bounded pages under the
  exact Password admission. Return only originals authenticated by the native
  owner; discovery neither retires inputs nor acknowledges cleanup.

- Observe bounded pages of provenanced phone reset inputs under the exact
  pending Password admission. Page before inspecting global command claims;
  a current hold exposes neither candidates nor cursor progress.

- Retire one exact modern recipient-provenanced phone-reset request under
  Password anonymization admission, authenticating its native input before
  atomic refusal and erasure. Preserve historical cleanup and erased retries.

- Let admitted Password anonymization atomically retire one exact unclaimed
  historical phone-reset request and erase its input. Recovery of the same
  retirement does not open the erased input or acknowledge Password cleanup.

- Observe one original unclaimed phone reset input under locked Password
  anonymization admission. Require the installed native cutoff and
  authenticated owner before returning a match or different recipient.

- Offer an explicit phone reset-request preparation cutoff after all active
  writers record subject provenance. Keep original historical mappings and
  their retries intact; do not erase or attribute older input.

- Opt in to storing authenticated phone reset-request recipients alongside
  original keyed input. Fence late preparation against pending anonymization
  while preserving historical mappings and existing retries.

- Observe retained keyed password-change input under the admitted cascade.
  Fence late preparation and use an optional live-input index without
  acknowledging the Password consumer.

- Persist exact phone password reset-request output cleanup progress for
  an admitted cascade. Keep other histories and consumer acknowledgement
  separate.

- Persist separate, generation-bound progress for admitted email password-reset
  request output erasure. Keep canonical text ordering and advance the exact
  predecessor in the same transaction as the erasure page.

- Persist a separate generation-bound phone password reset completion output
  cursor for the admitted Password consumer, with atomic page progress and
  no account-level acknowledgement.

- Admit the distinct trusted-device completion command through the existing
  prepared journal. Bind its original browser, child and counters, and retain
  safe history without restoring a device credential.

- Install optional durable progress for email password-reset completion
  output erasure under its original anonymization admission. A native page
  can commit erasure and exact cursor advancement in one transaction.

- Install optional durable progress for password-change output erasure under
  the original anonymization admission. A native page can commit its exact
  predecessor and exhaustion atomically; this is not Password acknowledgement.

- Dispose only the retained input of an admitted keyed phone-reset request.
  Exact keyed lookup can still return the original authorized receipt without
  restoring input, generating output, or acknowledging the Password consumer.

- Stage exact output-only erasure for an admitted original keyed phone-reset
  request. Preserve its receipt, grant and other custody and select the
  migration separately from the other password-output histories.

- Validate retained native SCIM terminal command, event and audit bindings
  for exact admission replay after settlement, even after payload pruning.

- Let the protected native SCIM acknowledgement and settlement participants
  read legacy standalone PATCH custody in their existing transaction. The read
  never attributes custody or authorizes an acknowledgement.

- Add an optional indexed tenant-snapshot check for retained legacy SCIM
  standalone PATCH preparation with unknown connection provenance.

- Stage erasure of an admitted original password-signup input together with
  a separately sealed historical browser proof. Preserve exact request-key
  correlation and committed history without retaining the signup payload.

- Lend the exact original committed password MFA challenge association to an
  admitted, unheld password-retention worker in its existing transaction.
  The read returns no proof or current authentication authority.

- Let the protected SCIM retirement owner erase a managed standalone PATCH
  preparation after an exact native precondition abort, when the original
  provenance is known and the forward migration is selected. Keep the original
  command claim and typed result unchanged; other aborts still refuse erasure.

- Stage erasure of generated preparation from an exact committed email reset
  request, including the selected CAPTCHA profile. Verify the original native
  grant and recipient before erasure. Preserve the keyed replay and scoped
  recovery receipt, and leave the delivery and grant with their owners.

- Let the protected SCIM retirement owner erase a managed standalone PATCH
  preparation that never started, when the original provenance is known.
  Permanently fence the original command ID in the same transaction. An
  existing claim or unknown original profile is not treated as unstarted.

- Keep the original managed SCIM standalone User PATCH connection scope,
  preparation profile and policy revision with its immutable request mapping.
  Install the forward provenance history before selecting the writer or
  historical reader. Legacy rows remain unknown; only the existing protected
  disposition owner can read and authenticate the original preparation.

- Bind a native SCIM connection settlement command to its reserved terminal
  event and original cascade. The binding does not authorize or change
  native connection state.

- Stage erasure of generated output from one committed phone password reset
  against its exact admitted cascade. Preserve original recovery custody and
  keep the email reset route separate. Select the forward phone-output history
  after email-output and native phone-reset history.

- Stage erasure of generated output from one committed email password reset
  against its exact admitted cascade. A live hold retains the output and
  proof-free original recovery remains available after disposition. Install
  the additive reset-output history after signup and change output history.

- Stage erasure of one committed password-change request input against its
  exact admitted cascade. Preserve original command recovery and shared SCIM
  disposition while ending initiating-key replay after erasure.

- Stage erasure of one committed password-change generated output against
  its exact admitted cascade. Preserve native keyed replay, original input
  and receipt, and leave held accounts unchanged.

- Read the exact pending anonymization cascade after current administrator
  authorization. Report frozen consumer contracts, recorded owner
  applications, live hold and deadline without changing the original
  receipt or implying cleanup has completed.

- Read the original recipient class for a queued magic-link effect from its
  exact committed native command and retained grant. A historical signup
  request without positive classification remains unknown; the read grants no
  cleanup authority and does not change the journal.

- Resume pending native magic-link requests whose final plans were attached
  before recipient classification. Reuse the exact original bytes and digest
  only when the newly proposed class is the sole difference.

- Accept a durable magic-link recipient class only when it matches the native
  issuance fence. Existing histories remain readable and encode unchanged.
  Upgrade journal readers before native requests begin writing the marker.

- Record the original locale anonymization acknowledgement in the identity
  owner's existing application history. This does not erase preferences,
  issue another acknowledgement, or finalize the account.

- Stage disposal of the admitted subject's original committed signup output
  without clearing the separately retained request input, receipt or effect.
  Install replay-aware binaries before the optional migration is used. A
  current hold retains the output; this is not password-wide acknowledgement.

- Return the original command ID and frozen manifest version already verified
  by the anonymization consumer lock. They identify evidence recorded only
  within the existing borrowed transaction and grant no additional authority.

- Record the authenticated Valkey acknowledgement separately from the native
  session acknowledgement. Apply and validate the forward owner constraint
  first; the exact exhausted evidence is read within the owner transaction.
  The original account remains pending.

- Record the authenticated PostgreSQL session acknowledgement on the exact
  owner anonymization generation. Apply the forward owner migration first;
  retries recover one immutable record without changing the original request,
  cache consumer, or pending account.

- Verify original committed SSO browser pre-auth issuance from the admitted
  session cleaner's transaction, without reconciling pending commands or
  disclosing browser data.

- Fence the active recipient of the native SSO recovery browser issuance in
  the original anonymous command's transaction. Keep historical recovery
  independent of recipient status.

- Verify exact committed SSO recovery-session provenance inside the admitted
  session consumer's transaction. Keep unsettled or held history intact;
  this does not return a credential, current authority or receipt payload.

- Verify the original committed organization selection for an admitted unheld
  session subject inside the caller's native transaction. This preserves the
  original command binding and grants no power to recover or erase history.

- Verify an admitted unheld subject's original committed session rotation in
  a borrowed native transaction. Distinguish pending history without recovering
  or changing it, and return no custody for other operations.

- Let the native session owner verify exact committed update custody under
  a borrowed pending-anonymization transaction before disposing snapshots.
  Held or nonterminal commands gain no disposal authority.

- Lock an admitted anonymization generation, its selected consumer contract,
  and the current primary hold in the native consumer's transaction. The
  lookup preserves the original committed trigger and grants no cleanup or
  settlement by itself.

- Read all original scheduled export-object erasure requests covered by an
  exact pending anonymization. A bounded primary check supports initializing
  only the local never-held fence, without granting deletion or claiming
  completion.

- Process bounded pages of older privacy exports for an admitted user
  anonymization. Current holds retain encrypted objects; unheld objects
  receive durable erasure scheduling. Retries preserve existing operations.
  Scheduling does not contact storage or complete user anonymization.
- Keep one original anonymization intent and its exact primary versions under
  the authorized administrator's request key. Retries reuse durable custody
  without preparing the target again or issuing a password proof.
- Prepare an original anonymization intent from an authorized primary read of
  the target's current versions. Preparation neither reserves the command nor
  authorizes execution or issues a password proof.
- Add opt-in administrative anonymization admission and original receipt
  recovery. The native coordinator commits one-use password proof, target
  authority changes, pending generation, protected audit and outbox together.
  Cleanup remains pending; this does not add a route or erase held records.
- Stage the exact target's `identity-self` authorization advance and lend
  original transaction scope to selected MFA and passkey authority owners.
- Add a typed password phase for the reserved anonymization transaction.
  The phase borrows the original claim and primary locks; it cannot start or
  commit anonymization independently.
- Stage account denial, target epoch advances and the exact pending
  anonymization cascade in one PostgreSQL statement. The public writer
  remains disabled pending the complete proof and authority transaction.
- Add opt-in pending anonymization cascade storage and a deterministic digest
  for the exact configured consumer snapshot. No writer or cleanup is enabled.
- Bind administrative password proof issuance to the exact anonymization
  intent and fence both users in the verification Work. A stale privacy,
  hold, user or authority version prevents issuance.

- Add exact anonymization intent and pending receipt to the existing command
  journal codec. Add the independently validated forward privacy fence so a
  status-only write cannot restore an account with pending destructive work.
  No anonymization writer is enabled by these prerequisites.

- Add the selected email reset preparation schema with exact original CAPTCHA
  issuance binding and atomic one-use finalization. Retain the ordinary reset
  command and recovery encoding unchanged.

- Keep the exact managed SCIM User DELETE registration when a Bulk child
  records its original command audit, User lifecycle and retry result. This
  does not enable managed User Bulk or add a new transaction owner.

- Preserve the provider revocation choice for the explicitly selected native
  unlink owner. The kernel receipt remains pending until provider processing;
  local unlink never performs provider I/O.

- Let the enlisted account unlink owner retain and read the original keyed
  request inputs through the existing immutable request-key store. The read
  neither reserves a command nor supplies mutation authority.

- Admit a protected Audit Export as one audit-only Identity Work operation.
  The exact registered Audit participant must supply bounded metadata and
  check complete protected custody before commit. No export content enters
  the command receipt. Preserve original linked enterprise credentials in
  the same Work when the investigator authenticated through selected SSO.

- Confirm eligibility to initialize a never-held archive's local fence only
  for its original, expired publication with pending cleanup and no attempt.
  The primary check alone does not grant deletion authority.

- Confirm an archive hold release from its exact committed primary receipt
  and current unheld version. A superseded release cannot authorize the
  storage side to reopen its fence.

- Add closed native Work profiles for privacy archive hold placement and
  release. Placement denies earlier downloads and retains current export
  custody in the same transaction as the protected audit and receipt.
  Release never restores the earlier export or grants storage permission.

- Let the audit retention-policy update use the same registered contributor
  for its native mutation and its mandatory protected audit. The existing
  domain and lifecycle participants remain required.

- Resume cleanup of a retained export object under a newer released hold
  version. The worker schedules one fresh erasure operation without renewing
  an existing successor or contacting storage.

- Finalize a known privacy export failure under its exact live worker lease.
  Close the job and schedule cleanup of its retained objects atomically;
  retries recover the committed state without renewing cleanup or deleting
  storage directly.

- Recover an exact sealed reservation under its live worker lease after a
  lost seal acknowledgement. Report existing custody without reopening
  writes or producing a new reservation.

- Derive the archive manifest from the exact retained admission and original
  reservation when sealing a rendered export. The worker no longer needs to
  carry the original admission receipt or calculate expiry across a restart.

- Recover exact scheduled erasure for both abandoned staging reservations and
  sealed archives. Retain the original generation, snapshot and claim before
  contacting trusted storage; a lost acknowledgement is not proof of erasure.

- Advance the source guest's lifecycle position when a native anonymous
  upgrade disposes it. Keep the permanent target's event and original replay
  binding unchanged; both positions commit with the upgrade.

- Let native staged export contributors read the original subject's tracked
  primary lifecycle position inside borrowed Work and verify it against the
  fragment's captured checkpoint. Untracked and journal cuts cannot use it.

- Count a tracked native session issuance for its actual user when the
  original anonymous command has no user in the lifecycle envelope. The
  terminal position update preserves outbox events and command identity.

- Reproduce an exact historical privacy-export cut through its registered
  journal owner under the original primary lease. Bound private output and
  reject changed authority or unproved absence without granting publication.

- Expose the exact leased staged-fragment read to trusted export processors.
  Retain older wrapping keys across rotation and stage privately; reading does
  not extend the worker lease or make an archive downloadable.

- Cancel an exact retained privacy-export incarnation in its existing audited
  transaction. Deny downloads and schedule every retained object without
  touching storage or falsely reporting erasure; the optional migration bounds
  the object generations per job.

- Read the redacted status of the exact privacy-export job and its current
  object generation from the original authenticated primary records. The read
  reports a retained erasure operation without touching archive storage.

- Resolve the current generation of an authenticated ready privacy export
  without a browser-supplied version. Trusted server decryption can use the
  original verified snapshot, manifest, and admission byte limit.

- Add the native single-use privacy-download transaction profile. It rechecks
  a separately staged, authenticated ciphertext observation before commit and
  records the protected completion audit without changing the publication.

- Add a protected native download-grant issuance plan. Only the exact session
  participant can select the current ready archive in its existing Work, and
  it must recheck the original publication before commit. No download is enabled.

- Capture OAuth-owned linked account IDs and provider names at the original
  tracked privacy cut. Enterprise accounts and provider credential data
  never enter the exported account rows.

- Atomically publish an exact sealed archive and mark its job ready after a
  final primary-authority check. Known stale custody instead retains a bound
  erasure request or a legal hold; the operation does no object-store I/O.

- Seal a reserved private archive on the primary with its original
  authenticated manifest and exact stored ciphertext receipt. The job stays
  running and the object remains private.

- Reserve one private archive object per running export generation on the
  primary before storage I/O. Exact retries retain the original object and
  creation time. Reservation does not mark the export ready.

- Read exact private export fragment rows with bounded allocation and
  strict framing. Verify the retained native profile and both contacts
  against the published portable renderer and sealed manifest.

- Stage the native identity's ID, active status, and optional built-in name
  at the tracked privacy cut, excluding raw image URLs and attributes.

- Reopen exact encrypted staged privacy fragments under the current worker
  lease and original primary expiry, without renewing worker custody or
  publishing partial bytes.

- Add staged native email and phone projections for the original privacy
  export cut, limited to scoped portable identifier data.

- Claim and heartbeat an exact committed privacy export job on the primary.
  Recover the original live lease after an uncertain response without
  extending it; never take over expired custody implicitly.

- Add opt-in forward migrations for privacy export worker claim custody on
  existing job rows. Existing queued jobs stay unchanged; no worker starts.

- Require the committed native password verification origin for queued privacy
  export proofs. Generic issuance cannot establish fresh-human admission.

- Queue an exact privacy request using one native transaction for proof
  consumption, export storage, current-session checks, audit and command receipt.
  Recover the original receipt through the live-session, unsigned intent path.

- Stage encrypted, bounded privacy export fragments at an exact sealed cut in
  the original PostgreSQL Work. No public admission or download is enabled.

- Add configured operator-only deployment invalidation. An exact epoch advance
  commits the audit, lifecycle event, retained consumer snapshot and original
  recoverable receipt in one transaction.

- Admit a separate advancing lifecycle event when an authenticated retained
  browser member explicitly chooses its own slot. Keep ordinary no-op and
  cross-account selection rules unchanged.

- Admit only the exact protected native commands for browser account-set
  enrollment and selection, each with a mandatory pre-commit current check.

- Admit exact session transfer redemption using the existing one-use
  participant. A prepared native child requires final authority checks;
  historical recovery matches the original capability and returns metadata.

- Preserve the original session-transfer outcome while its proof preparation
  is pending or aborted, before a final issuance plan has attached.

- Admit the exact native session-transfer proof preparation with frozen
  self-user scope, one-use issuance and a required final authority check.

- Enable the configured native directory-user importer. It uses the existing
  PostgreSQL coordinator for current deployment, tenant and actor authority,
  source ordering, audit, initial lifecycle notification and exact receipt
  recovery. Mapping updates never reactivate a user or change its version.

- Add opt-in forward-only storage for canonical user directory mappings. The
  mapping keeps exact tenant, source and user ownership; installing it does not
  change existing users, versions, or migration checksums. This schema does
  not enable a directory import command by itself.

- Add opt-in storage and protected Work for one terminal managed SCIM User
  PATCH preparation. Erasure leaves the original request identity, command and
  result intact and cannot restore erased input on a retry.

- Use authentication v3 proof and authority types for authenticated command
  and query custody. Existing v2 bearer input, stored proof bytes and
  transaction behavior are unchanged.

- Recognize one exact committed original SSO Group child in authorized
  SCIM deletion cleanup Work without re-running the provisioning command.

- Expose the original committed managed SCIM deletion audit declaration
  only inside its exact native audit acknowledgement Work. The native owner
  must still prove pending admission and retained audit storage.

- Allow the exact SCIM administrator cleanup Work to recover one expired
  ready Group creation. Require unanimous original noncommit evidence and
  stage the original terminal receipt without closing cleanup's transaction.

- Let SCIM deletion cleanup verify a canonical original dependency-failure
  rollback of one Bulk child without replaying or disclosing that command.
  Pending, typed, retired and foreign outcomes remain ineligible.

- Let the exact native SCIM deletion cleanup command check the absence of
  one original Bulk child claim without taking over its identity or returning
  its command data. Live and retired claims stay unresolved for cleanup.

- Bind a managed SCIM connection deletion request to its original pending
  cascade and exact version in feature Work. Reject unbound or premature
  deletion events without changing unrelated lifecycle events.

- Bind the SSO provider settlement event to the original cascade and
  generation under its separate native Work contract. Preserve the original
  deletion admission event and reject settlement without the binding.

- Let native SAML subject retirement prove the exact historical local logout
  inside its authorized administrator Work. Keep the administrator and the
  original user distinct, and return no receipt or recovery authority.

- Bind the exact SSO provider deletion request event to the original admitted
  cascade and generation in the native transaction. Reject the event when the
  owning command did not stage its pending cascade. No cleanup is acknowledged.

- Preserve the original browser deadline at nanosecond precision during SSO
  recovery. The primary database still supplies the issuance time.

- Admit exact SSO break-glass redemption in the existing one-use capability
  transaction. Require the original browser flow and a staged, time-bounded
  recovery session from its native owner before finalizing the protected
  use audit and receipt. Do not change organization policy or issue an
  ordinary session.

- Recover the exact unchanged enforcement revision from a committed
  break-glass issuance receipt, without inventing a lifecycle transition.

- Commit one exact SSO emergency-recovery capability with a protected issuance
  audit. The owner must recheck original admission at commit. No organization
  policy change, lifecycle event, credential disclosure or consumption occurs.

- Let a feature fence the original opaque command in both its apply and
  final commit checks. Existing apply-only custody stays unchanged.

- Fence the complete ordered set of original impersonation reviewers inside
  native configurable Start. Compare each current account and authorization
  epoch in the original coordinator transaction.

- Retain the original aggregate and authority versions for keyed administrative
  ban and unban. Matching retries recover the same command and preconditions
  from the existing status request-key history without rereading the target.

- Fence both frozen impersonation participants during native activation and
  the reviewing administrator during approval. Preserve the original actor
  and target and reuse the current account and authorization row locks.

- Recheck the original impersonation requester's account and authorization
  versions inside the exact native approval. Keep the requester's role
  separate from the authenticating approver and the target account.

- Preserve an OAuth proxy retirement's no-change outcome on replay when the
  native owner confirms another command already retired the exact origin.

- Recover the exact OAuth proxy retirement grant locator from the original
  committed Start or Bind plan, even after proof expiry or ciphertext erasure.

- Scope native OAuth proxy retirement to the original Apply invocation,
  tenant, flow, issuing command and exact grant role. Keep retirement
  separate from authentication and uncertain provider exchange outcomes.

- Add a closed native OAuth proxy initiation plan. Only the prepared proxy
  owner can stage its single forward grant, bound to the original request
  and encrypted custody. Append the optional start erasure migration before
  enabling the writer; pending output remains recoverable.

- Erase duplicate OAuth proxy callback preparation only with its definitive
  terminal receipt. Preserve undecided custody and original tokenless replay;
  append `OAuthProxyForwardPreparationErasureMigrationSource` after existing
  preparation-erasure history before selecting the native proxy writer.

- Admit the exact OAuth proxy callback into the existing preparation and
  single-use capability phases. Reserve original state before provider work,
  fence the proxy-only outcome, and keep state pending for reconciliation
  when an external exchange may have occurred before local rollback.

- Erase One Tap callback preparation only when its original receipt becomes
  terminal. Retain pending and uncertain custody, and keep replay tokenless.

- Fence the original linked Google account and provider credential during
  One Tap callback Apply and final commit using the existing primary owner.

- Select the distinct Google One Tap callback consumption plan inside the
  existing provider preparation and capability work. Scope its original flow,
  counted admission, single-use proof, One Tap audit and session lifecycle;
  generic OAuth and enterprise profiles cannot borrow that grant.

- Select an admission-gated Google One Tap start plan that may stage only the
  original anonymous flow's one-use callback grant through the existing owner.
  Ordinary reservation is denied; terminal outcomes erase temporary ciphertext.

- Retain a failed dependency for an original malformed Bulk child without
  granting resource authority or any mutation effect.

- Retain the original snapshot-derived SCIM Bulk PATCH `noTarget` denial
  without a resource update or lifecycle effect.

- Preserve exact pre-Prepare SCIM Bulk validation denials for supported User
  and Group writes in the protected child journal, without mutation authority.

- Bind a resource-free malformed Bulk child to its own protected terminal
  denial, without granting a resource or lifecycle effect.

- Admit the exact protected no-effect Bulk Group-create schema denial without
  a resource write, lifecycle entry or successful command result.

- Retain protected SCIM Bulk User replace, PATCH, and delete audits against
  the original child command. Permit exact no-effect User denials without a
  core update intent or lifecycle effect, while preserving ordinary updates.

- Settle a started, protected native SCIM Bulk child on confirmed dependency
  rollback in the original fenced terminal transaction. An unknown outcome
  still does not record a child failure or advance the parent's error count.

- Admit protected Bulk child audits and ordinary User lifecycle effects for
  the exact native SCIM User-create operation. Settle its retained uniqueness
  denial through the same fenced Bulk child callback used for Group results.

- Allow the exact committed SCIM Bulk parent to checkpoint a blocked child or
  resolve its audited cutoff skip. A confirmed failed dependency retains a
  no-effect denial under the original child, not the parent.

- Execute an exact native SCIM Group-create component in one root transaction.
  Each child retains its original command, audit and lifecycle. A confirmed
  Group denial rolls back all provisional changes before recording the
  component's dependency failures.

- Retain the exact protected no-effect 404 or 428 for Group Bulk mutations
  without a successful lifecycle or outbox participant.

- Retain a Group Bulk replace, patch, or delete precondition failure with the original denial audit and terminal receipt.

- Allow the original SCIM Bulk child to own its protected audit when a native
  Group is replaced, patched, or deleted. Keep the ordinary Group lifecycle
  target and distinguish a changed PATCH from an unchanged PATCH.

- Allow exact historical Group Bulk denials to settle a missing native
  checkpoint with a new protected reconciliation audit. The original
  command, terminal receipt, audit binding, and execution lease are unchanged.

- Allow the native SCIM Bulk failure callback to append protected cutoff
  audits for the exact skipped children before the failure commits. Each skip
  uses its own command binding without altering the trigger's frozen audit plan.

- Allow the exact registered native SCIM Bulk child owner to record a finite
  Group denial in the guarded failure-audit and terminal receipt transaction,
  after the original mutation has rolled back. Owners without the optional
  contribution retain their existing behavior.

- Reserve the protected `identity.scim.bulk_admit` audit action for the exact
  registered native SCIM Bulk parent. Historical parent audit plans retain
  their original action and replay unchanged.

- Bind the protected native SCIM Bulk child security event to its own command
  and original parent correlation. Keep the separate Group lifecycle target
  and ordinary Group audit bindings unchanged.

- Select canonical request correlation with optional retry-key aliases only
  for the exact native SCIM Bulk POST. Existing POST, DELETE and SAML start
  modes retain their original namespaces and rules. Install the additive alias
  migration before enabling this correlation mode.

- Expose the existing exact SAML account namespace derivation for owners
  that must compare the linked account against an installed organization and
  provider. Existing account identifiers are unchanged.

- Prepare an SP-generated SAML logout request through the existing gated
  command journal. The signed request may only narrow the original expiry.
  Install the matching forward erasure migration before enabling the native
  issuer; definitive receipts erase temporary signed custody.

- Admit the separate signed SAML logout response settlement. Reserve its
  original one-use capability and finalize it in the same transaction as the
  native settlement, audit, lifecycle event and receipt. This adds no route.

- Admit a separate SAML logout remote-request issuance command, fenced to its
  local correlation, installed provider, exact request digest, and one
  settlement grant. It carries no browser credential or session effect.

- Fence the registered service command for IdP-initiated SAML logout. Its
  original request and complete session set stay bound through Apply and the
  final check; browser custody cannot select this command.

- Admit the exact SAML logout-start owner to fence the authenticated user's
  original session and linked provider credential. This does not enable a
  logout route or let another protocol select the session transition.

- Register an internal unsolicited SAML arrival that creates the linked user's
  pending confirmation and stages exactly one confirmation grant together.
  This command is not an SP request, callback or session issuance.

- Fence the original linked account and credential epochs in the exact
  unsolicited SAML confirmation Work. The paired command must name the same
  user, tenant and pending arrival; SP and other callback profiles stay separate.

- Admit the separate unsolicited SAML confirmation command only through its
  registered gated owner and one-use capability. Fingerprint both original
  inputs, require both unchanged after preparation, and expose provisional
  consumption only during exact Apply. Erase temporary prepared custody only
  with a definitive receipt. No SAML route is enabled by this profile.

- Map the exact SAML browser start GET to one server-owned original command.
  An optional retry key can alias that command but cannot select another;
  existing keyed, canonical POST and canonical DELETE custody are unchanged.

- Select a distinct SP-initiated SAML start with its original browser-scoped
  capability and forward-only terminal preparation erasure.

- Select the original native SAML ACS capability, account fence and gated
  preparation independently of OIDC and OAuth 2.0. Erase temporary sealed
  output only with a definitive receipt. This does not enable a SAML route.

- Reserve the native enterprise OAuth2 grant refresh preparation profile and
  allow the definitive settlement to erase temporary encrypted token custody.

- Select the separate native enterprise OIDC logout-completion contributor with
  its exact user-targeted, record-required schema. Completion uses the existing
  coordinator lifecycle without widening logout-start or session authority.

- Select the native enterprise OIDC logout-start contributor and require the
  original self-user session transition before taking linked-account locks.
  Ordinary single-session revocation retains its separate admission profile.

- Settle authenticated enterprise OAuth 2.0 callback refusals through the
  existing preparation transaction. Denial audit, native cleanup, original
  one-use reservation release and receipt remain atomic; uncertain exchanges
  cannot become refusals or authorize another provider attempt.

- Admit the separate native enterprise OAuth 2.0 callback to the existing
  one-use coordinator and linked-account fences. Erase temporary preparation
  only with a definitive receipt, keeping OIDC and social custody independent.

- Select a separate anonymous enterprise OAuth 2.0 start schema for one
  OAuth-only callback grant bound to the original browser flow, tenant,
  transaction and correlation. Existing OIDC and social custody are unchanged.

- Select a separate authenticated enterprise OIDC explicit-link start schema.
  Require the self-user session and prepared authority gates and issue one
  original-member callback grant without changing anonymous start behavior.

- Admit explicit enterprise OIDC account linking in the original authenticated
  callback Work. Fence the actor, new SSO-owned credential and consumed state;
  neither anonymous sign-in nor JIT can select the explicit-link schema.

- Offer an explicit offline retired-subject index migration for atomic schema
  installation. Preserve published concurrent history; offline creation blocks
  writes until its enclosing transaction commits.

- Add the enterprise OIDC JIT identity owner. Bind the exact prospective
  verified mailbox and provider subject to original callback Work; reject
  occupied or retired ownership and expose provisional creation only to the
  callback's enlisted effects.

- Settle an authenticated enterprise OIDC preparation refusal under the
  original reservation. Record a denial and erase temporary callback custody
  atomically; an uncertain provider response still cannot be retried blindly.

- Erase the exact native enterprise OIDC callback's temporary encrypted
  preparation at terminal commit or abort. Keep the original receipt and
  pending/unknown custody; install the forward callback erasure migration
  after enterprise start erasure and before enabling the callback writer.

- Read the current `sso`-owned provider association for an issued enterprise
  session. The exact native same-user revoke-one owner can lock that association
  and recheck expiry without widening social provider credential checks.

- Resolve and transactionally fence an existing enterprise OIDC account with
  an `sso`-owned provider credential. Freeze the account, link and credential
  epochs in the exact anonymous callback command without changing its actor or
  flow. Social account admission remains separate. This does not link users,
  establish organization membership or issue a session.

- Support the separate admission-gated enterprise OIDC callback profile.
  Reserve the original state before provider preparation and consume and
  finalize it with the registered SSO contributor's native effects. Unattached
  recovery retains the original reservation and does not infer rollback.

- Support the exact admission-gated enterprise OIDC start profile and its
  original, one-use callback state purpose. Install the additive
  `SSOOIDCPreparationErasureMigrationSource` before opting in to an enterprise
  writer; terminalization erases temporary output without changing the receipt.

- Add explicitly selected canonical POST correlation without a client key or
  alias. Versioned repeat operations retain one original command and prepared
  input; prepared-input recovery and namespace isolation continue to use the
  existing coordinator. No new migration is required.

- Report an original stored OAuth refresh as in progress when its protected
  declaration exists but the provider outcome has not attached. This read-only
  observation does not grant generic recovery or another provider attempt.

- Add forward journal support for erasing encrypted refresh preparation at
  commit or abort while preserving the original result. Install
  `OAuthProviderRefreshErasureMigrationSource` after account-unlink preparation
  validation and before enabling native provider refresh. Existing preparation
  profiles and installed migration history are unchanged.

- Read an exact owner's linked provider account and advance its social-link
  version only within the registered native refresh transaction. The account
  record and login credential remain unchanged.

- Add conservative primary unlink snapshots, retained tombstone/credential
  retirement storage phases and typed provisional unlink result ownership.
  Original password/session preparation is distinct from an issued command;
  restoring a child cannot change frozen intent or expand its proof interval.
  Only retained, issuer-attached preparation may enter the protected transaction;
  current/final owner checks, both audit actions, lifecycle, capability
  consumption and original counter/proof expiry close through the same
  coordinator. Public native unlink composition remains unavailable pending
  genuine fresh-proof, token-cleanup and session-effect integration. These
  APIs alone do not authenticate remaining access or consume a password proof.

- Add explicit original-command fingerprint capture for organization-owned
  API-key permission maintenance. The separate anonymous-flow/service-actor
  profile preserves owner/actor separation and original recovery custody;
  USER maintenance and verification declarations retain their existing gates.

- Return the actual matched original command fingerprint for the closed native
  service-account API-key permission-maintenance profile. Live original leases,
  retained-key rotation and uncertain acknowledgements keep their original
  recovery correlation; no prospective hash, new journal or authority is minted.
  Existing generic preparation and verification APIs are unchanged.

- Preserve original SCIM Group uniqueness, version and resource-conflict
  denials through the existing protected journal. Group create/replace/PATCH
  also retain finite invalid-member denials; User operations and Group DELETE
  reject that classification. Existing result codes and zero-detail bytes are
  unchanged. Upgrade all journal readers before enabling these Group writers.

- Retain finite SCIM uniqueness, version-precondition and generic-conflict
  denials in the existing terminal journal result after known rollback and a
  fenced failure-audit commit. Original reserve/prepared replay, query and
  recovery preserve the classification without reevaluating today's resource.
  Public root receipt structs and zero-code journal bytes are unchanged. Deploy
  these readers to every journal consumer before enabling detailed writers;
  older strict readers deliberately reject detailed records.

- Preserve the same positive SCIM projection version for an accepted no-op
  PATCH, using its unchanged registered operation. Effective kernel updates
  still require sequential versions; historical scope decoding retains the
  exact explicit policy. No-op replay does not fabricate a core mutation.

- Add closed same-command SCIM typed user-field updates through the existing
  registered-schema merge and aggregate-version CAS. Native projection versions
  remain independent; no-op and projection-only commands do not change the core
  aggregate. Exact command/participant custody, final admission, atomic rollback
  and original-version recovery are required. No global status or membership
  effects are introduced.

- Add protocol-canonical DELETE original-input custody with optional immutable
  retry-key aliases to the same command. The explicit mode requires its own
  namespace and additive alias migration before activation. Existing command
  execution/recovery remains authoritative; legacy request-key APIs and
  installed migration history are unchanged.

- Add a closed SCIM user-creation domain seam that inserts kernel-owned users
  and attributes inside the native projection's existing command transaction.
  Exact original-command/input/participant custody and a final-check owner are
  required; missing or duplicate kernel effects deny. SCIM creation recovery
  inspects the kernel effect rather than assuming the feature touched no user.
  This does not provide the SCIM native store, credentials or mapping policy.

- Fence OAuth session reads and logout against the current linked provider
  credential and account association. Support anonymous provider denial as a
  distinct atomic callback profile without changing existing user-owned history.

- Preserve the distinct native confidential OAuth client-registration schema
  during original preparation observation/recovery. Public history cannot be
  reinterpreted as confidential, and protected counters/effects remain required.

- Admit the closed OAuth callback through the existing retained authentication
  admission owner without reclassifying it as a protected counter operation.
  Its original state/declaration stays durable before provider work; missing
  external admission denies. Existing counted histories keep their encoding.

- Admit exact native existing-account OAuth callback-state consumption through
  the existing capability/coordinator phases, with a closed historical plan and
  Apply-only consumed-state custody. Reserve its original state before provider
  preparation; retained-output takeover transfers that same reservation once.
  Metadata recovery preserves unattached external-exchange uncertainty instead
  of inferring rollback or releasing state. This is not a standalone signin
  service.

- Observe and recover the exact native public-client registration declaration
  when a crash occurs before final preparation attachment. Original scope,
  protected counters, lease/generation, audit and noncommit fences remain with
  the existing coordinator; unrelated or externally effectful preparations do
  not gain this recovery profile. No new migration or execution authority.

- Fence the original provider account and credential during the exact native
  anonymous OAuth-signin callback without changing its flow, actor or command
  custody. The closed scalar account projection preserves independent link and
  security epochs; invalid input and current denial poison the existing Work.
  Provider proof and complete signin/session composition remain native-owned.

- Resolve an exact existing provider subject to its linked account, associated
  provider credential and independent user epochs using one bounded primary
  snapshot. Ineligible, ambiguous and foreign associations never select a user;
  the observation still requires protected current-authority admission.

- Require the registered OAuth denial owner to erase exchange secrets before
  abort or negative recovery releases state and records noncommit. Missing or
  failed cleanup retains pending custody. Authenticated retained link refusal
  can settle through the original journal without restoring execution authority.

- Recover abandoned attached account-link preparation after its final proof
  expires without restoring execution authority. Proven noncommit atomically
  erases provider custody, releases both inputs and retains the refusal receipt;
  an uncertain exchange remains pending.

- Erase temporary prepared-link provider-response and issuance ciphertext with
  its terminal receipt, retaining pending/unknown custody and exact replay.
  Install the new forward erasure and validation migrations before enabling the
  writer; published preparation and RP-start migration checksums are unchanged.

- Persist the exact OAuth callback and account-link audit actions together with
  the kernel account-link event, including terminal refusal and recovery. Their
  closed declaration preserves existing single-event journal history.

- Erase original RP secrets on protected-counter denial before exchange and
  after proven rollback even when the final execution proof has expired.
  Cleanup uses scoped historical custody and never renews mutation authority.

- Let trusted prepared-link owners erase exchange secrets after proven rollback
  inside the coordinator's fenced terminal transaction. Erasure, failure audit,
  proof release and noncommit remain atomic; failed cleanup preserves uncertainty.
  Existing contributors without provider-owned cleanup remain compatible.

- Hand prepared account linking to a one-use storage-neutral unit of work.
  Exact intent, owner selection and the original deadline remain binding; the
  invocation-local authoritative writer uses the existing atomic coordinator.
  Existing `Execute` and `ExecutePrepared` use the same route.

- Admit only the closed provider-error callback profile to atomically consume
  original state and erase RP exchange secrets. Durable cancellation records a
  denied authentication outcome, not a successful signin, and issues no session.

- Support the closed native OAuth RP-initiation profiles with one original
  callback-state grant scoped to the actual user or anonymous pre-auth flow.
  Install `OAuthRPPreparationErasureMigrationSource` after preparation history
  before enabling these profiles. Terminal starts erase duplicate encrypted
  journal output while preserving receipts; pending/unknown output remains
  recoverable, and erased terminal secrets cannot be restored. Ordinary
  installations still work without optional preparation columns. Native
  OAuth/session/HTTP composition remains in development.

- Add original OAuth account-link preparation to the existing command journal.
  State reservation, counters and the acknowledged start precede exchange;
  authenticated retained output preserves its original generation. The actual
  issuer attaches the separate final grant without becoming false evidence of
  account commitment. Both one-use inputs finalize with the link or release on
  proven rollback. Install the forward account-link preparation migration after
  counter preparation. Concrete OAuth/session/HTTP composition remains required.

- Add the protected explicit-self account-link unit of work using the existing
  coordinator, counters and one-use capability phases. Identity link/credential
  changes, provider effects, account-target audit and lifecycle commit together;
  ignored denials and late admission/finalization failures roll back. Exact
  replay preserves the original receipt, and expired pending recovery requires
  unanimous native noncommit evidence before release. Complete typed provider,
  current-risk and recovery phases are mandatory; this does not yet supply an
  OIDC callback/session workflow or implicit/administrative/unlink execution.

- Bind the canonical protected account-link command's original counter network,
  preparation time and retained key aliases into its keyed command intent.
  Raw attribution is not persisted; existing bare-link history is unchanged.
  Fingerprinting alone does not enable reservation or protected link execution.

- Add the private locked account-link storage phase: conserve exact provider
  ownership and tombstone history, atomically advance account/user/credential
  versions, and keep credential associations in the original transaction.
  Rollback, retired credential collisions and concurrent subject claims leave
  no partial link. Public linking remains disabled until provider proof,
  session/policy, risk, required effects and recovery are composed.
  Exact relinks retire disabled current associations without deleting credential
  tombstones; disabled unassociated provider references no longer consume the
  current-method budget. Enabled missing and malformed associations still deny.

- Add a trusted native current-provider-account fence under the existing Work.
  Exact link/association/credential versions and kernel epochs remain locked;
  expiry is checked after link-lock acquisition and ignored denials still abort.
  The check grants no provider proof, linking policy, session or new validity.

- Keep provider-reference reads scoped to unique credential/account lookups
  even before populated history has fresh planner statistics. Retained links
  no longer cause repeated whole-owner joins; exact history, corruption and
  current-method bounds are unchanged.

- Add forward-only identity-owned provider-account storage, live subject
  uniqueness, retained link versions and credential associations. Trusted
  account listing and explicit-link state reads are complete bounded primary
  snapshots; overflow, corruption and missing authority fail without partial
  results. Installing the source does not activate linking, authentication or
  implicit-link policy, and reference metadata does not grant login usability.

- Admit an explicitly registered organization-owned API-key verification schema
  without fabricating a human owner. Retain the actual key actor/version,
  authentication and conditional narrowing audits, original command commitment
  and uncertain preparation recovery. Existing user/unknown schemas and retained
  bytes are unchanged; native producers still own current organization authority.

- Preserve explicit snapshot-import source versions through native command,
  request preparation, plans, lifecycle and journal recovery. Only absent-local
  zero-to-positive transitions are admitted by that trusted policy; existing
  sequential policy and canonical history remain unchanged. Importing adapters
  still own source authorization and the atomic absence fence.

- Add native API-key attempt commitment observation and fingerprint-bound
  recovery through the existing coordinator. Retained-key retries preserve
  original identity; a different fingerprint cannot terminalize pending work
  or disclose terminal history. Prepared native submission returns the actual
  locked original commitment even after lost acknowledgement or concurrent
  fingerprint-key rotation; restoration cannot replace its original key-version
  fence. Generic command metadata is unchanged.

- Add a closed native API-key verification profile with an independent typed
  authentication result and mandatory final authority fence. Ordinary attempts
  persist authentication audit only; a strict permission reduction can commit
  its own update audit/lifecycle even when authentication denies. Required
  effects remain atomic, rollback records no fictional update, and command
  commitment/recovery does not itself grant fresh authentication. Expired
  attempts close only after unanimous noncommit proof, with authentication-only
  failure evidence; composed authentication/update audits retain distinct
  causation. Unrelated generic feature history keeps its original decoding.

- Add `Work.RequireActiveUserStatus` for a live feature's command-bound user
  owner. Fence active status and the independent user-security epoch under
  the existing lifecycle row lock without inventing password/identifier
  dependencies or treating metadata revisions as security epochs. This does
  not authenticate an API key or replace credential-specific admission.

- Add optional expiry of an authenticated, never-started prepared request.
  After its immutable original deadline, the existing global command-ID claim
  permanently prevents execution and exact retries return metadata-only
  noncommit. Existing commands keep their recovery owner; lost acknowledgement
  stays unknown. Install the forward `RequestKeyExpiryMigrationSource` before
  selecting this API; generic missing/retired query privacy is unchanged.

- Check original passkey eligibility during native TOTP input preparation,
  before generating session output. Keep this non-consuming fence separate
  from the protected Apply/final-commit guard and preserve anonymous scope.

- Fence original passkey credentials for the exact protected anonymous TOTP
  completion subject, including final checks and counted-attempt admission.
  Preserve original browser/journal scope and fail closed on foreign, disabled
  or stale authority without manufacturing identifier-possession evidence.

- Add explicit original prepared-request recovery through its exact registered
  authenticated native decoder. A real mapping before its command claim retains
  the original unknown outcome; it never proves rollback or permits another
  execution. Existing journals retain current authorization and sole recovery
  ownership; generic missing/denied query behavior is unchanged.

- Admit an explicitly owned passkey-primary MFA challenge profile through the
  existing journal, original-output preparation and child issuance. Require
  original browser custody, exact self-user assertion ownership and a
  challenge-only lifecycle; native assertion/factor/session composition remains
  mandatory. Historical queries disclose child scope only for a committed
  exact original primary and never renew authentication or repeat verification.

- Admit exact current-session passkey assertion removal in the original Work,
  preserving disabled-reference reservations and independent user epochs.
  Options and aliased schemas cannot remove credentials; canonical removal
  requires event index zero. Native UV, usable recovery, protocol/mapping
  effects and passkey-session invalidation remain required in that same Work.

- Admit initial credential creation in the exact current-session additional-
  passkey enrollment profile. Preserve original user security epochs and require
  the canonical creation lifecycle; the historical lifecycle alias remains
  confined to the existing password-proof profile. Session, UV and intent
  validation remain native-owned in the same transaction.

- Stage original passkey-signup session creation beside account and credential
  lifecycles in the same Work, using the command-bound session ID and existing
  deterministic event indexes. Duplicate or substituted staging aborts; account-
  only profiles and existing encoded plans remain unchanged. Native session
  persistence and all three outbox effects remain required for usable signup.

- Add original-command passkey-only account creation inside the native signup
  transaction, with an initial passkey reference, admitted attributes and
  separate account/credential lifecycle events. Append
  `PasskeyRegistrationMigrationSource` after existing selected registration
  histories. Existing accounts cannot be retargeted or resurrected; no email,
  password or recovery factor is invented. WebAuthn verification, pre-auth,
  signup policy, MFA, authorization and session composition remain native-owned.

- Remove an exact passkey reference through its original native Work, preserving
  the terminal disabled successor and independent password authority. Native
  fresh-proof, recovery, protocol, mapping and session fences remain required.

- Admit the canonical `identity.passkey.create_credential` lifecycle for initial
  passkey references while retaining the earlier native lifecycle name.

- Add an exact native passkey enrollment Work seam for initial kernel credential
  references, binding original user security epochs without changing them.
  Existing or disabled references conflict rather than being replaced. WebAuthn
  verification, fresh proof, mapping, admission and session orchestration remain
  native passkey responsibilities in the same transaction.

- Admit retained consuming OTP attachment for the exact authenticated native
  MFA step-up schema and factor-verification lifecycle. Preserve counted
  denials, original input/risk and one native OTP owner without enabling login,
  enrollment substitution or generic consuming preparation.

- Fence an approved human device-grant source during client-authenticated
  polling without relabeling its client actor or anonymous command. The exact
  native profile locks current credential and authorization epochs, denies
  withdrawal and expiry after lock waits, and prevents ignored denials from
  committing. Native session, directory, client and consent checks remain required.

- Admit four exact device-authorization schemas through the existing OAuth
  native contributor. Authenticated device approval records its independent
  consent mutation and lifecycle event in the same protected transaction;
  polling and denial cannot record consent. These optional owner contracts
  alone do not enable device authorization or change base bootstrap.

- Add a distinct service-authorized expired-guest disposal profile, preserving
  original kernel/hold generations and retained recovery evidence. Append
  `AnonymousExpiryDisposalMigrationSource` after selected disposal/upgrade
  histories; existing browser deletion and target-bound upgrade remain separate.
- Admit the exact OIDC end-session schema through the existing OAuth native
  contributor, not a generic cross-owner registration. Session invalidation
  and required protocol effects remain their actual owners' responsibilities.

- Add a closed internal anonymous-upgrade preparation profile that durably
  issues one original-target grant through the existing capability owner.
  Typed native authentication and original-deadline fences remain mandatory;
  preparation cannot consume proofs or mutate guest/target/session state and
  does not expose an additional public HTTP operation.

- Add a closed one-use anonymous-upgrade profile with a distinct permanent
  target and guest resource, typed native admission and original proof recovery.
  `AnonymousDisposalDomain.ApplyUpgrade` disposes only the guest in the same
  Work; append `AnonymousUpgradeDisposalMigrationSource` after existing disposal
  history. Native target/guest authentication, merge and session effects remain
  mandatory; these contracts alone enable no upgrade endpoint.

- Add closed kernel-owned anonymous disposal with original legal-hold and
  independent authority-generation fencing, retained command evidence and
  terminal tombstones. Native anonymous/session/risk/retention admission remains
  mandatory. Append `AnonymousDisposalMigrationSource` after creation and status
  histories; delete/anonymize erase only this owner's attributes and profile.

- Add closed kernel-owned anonymous creation in the original native transaction,
  with complete intent binding, non-contact placeholder and retained original
  creation correlation. No permanent credential is fabricated; native lifecycle,
  risk and session composition remain required before enabling anonymous signin.

- Add a forward-only anonymous-placeholder namespace migration, preserving
  existing identifier history and contacts. Database constraints forbid contact
  verification, primary selection and deliverable/display values; email/phone
  recipient discovery remains separate. Anonymous lifecycle is not enabled.

- Retain exact phone/password MFA challenge provenance through canonical plan
  encoding, decoding and original command recovery, without reinterpreting an
  email/username challenge or adding a second primary capability.

- Admit original phone-reset SMS preparation with immutable initiation risk,
  then attach one canonical phone-reset grant and encrypted delivery together.
  Recipient overrides, consuming OTP, altered risk and partial final effects
  deny; existing phone-domain risk declarations remain compatible. Native
  recipient/factor/risk/issuance ownership is still required.

- Admit the closed joint phone-reset plan through retained preparation,
  counted denial, consuming execution and original recovery, preserving atomic
  capability/OTP/risk participation. Final OTP checks correlate actual native
  MFA replay receipts with their exact originating protected Work, not copied
  metadata or today's versions. Install `PhonePasswordResetMigrationSource`
  after canonical credential-reset history. Complete native workflow composition
  remains required; no reset endpoint is enabled by these contracts.

- Preserve OAuth authentication-age expiry as a distinct denied/noncommitted
  terminal outcome. The exact native continuation owner may atomically advance
  its existing attempt pointer only after the coordinator proves the previous
  same-human/flow attempt terminal reauthentication-required. Unknown, pending,
  committed and unrelated failures never permit restart. Install the forward
  OAuth reauthentication migration before selecting this continuation profile;
  original journal records, continuation intent and expiry remain unchanged.

- Bind compound phone-reset password/verifier, canonical capability, phone OTP
  and independent TOTP in separate keyed command-intent domains. Plain metadata
  and generic execution cannot drop factors. Dedicated atomic phone recovery
  orchestration remains unavailable; this change enables no reset endpoint.

- Require the phone-replacement consuming profile's canonical identifier-change
  event with standard self-service audit retention.

- Admit the exact phone-replacement consuming OTP plan with its required
  old-number notice. Denial and reservation still cannot stage delivery;
  complete registered phone-domain and notice validation remains mandatory.

- Admit the exact organization invitation-resend preparation, successor-grant
  and history profile through the existing coordinator. Bind the positive
  invitation predecessor/successor, canonical standard-retention resend audit
  and informational resent event; accept consumes the exact positive issued
  version. Native organization ownership still must enforce original expiry,
  recipient, supersession and current authority atomically. Existing send and
  origin encodings and schema histories are unchanged.

- Add the exact consuming verified-phone replacement transition: lock the
  original target before OTP metering, atomically retire its old value and
  persist the verified successor, and admit a pending identifier-change cascade.
  Install the forward phone-change cascade constraint migration before selecting
  this profile. Genuine proof/session/recovery/risk and OTP/delivery orchestration
  remain the native workflow owners' responsibility; no route is enabled.

- Add exact typed phone-removal admission, directory/tombstone CAS and pending
  identifier-removal cascade through the existing coordinator. Install the
  forward cascade constraint suffix without rewriting existing email/status
  histories; no downstream cleanup acknowledgement is fabricated.

- Bind the closed phone SMS-code signin profile exclusively to the existing
  native OTP participant. Alternate owners, schema versions and record profiles
  cannot replace its consuming transaction; generic OTP/password ownership stays
  unchanged.

- Allow explicit stored normalization binding during recipient discovery and
  protected admission. Missing or incompatible profiles suppress selection;
  profile changes deny the original transaction. Unselected legacy channel
  projections and pre-normalization schemas retain their existing behavior.

- Retain exact phone/password-signin paired custody and hash-upgrade fences in
  the existing coordinator. Only the existing password participant may own this
  closed phone profile; scalar metadata cannot replace password/cookie custody.
  No phone login route or credential authority is created by this extension.

- Add closed initial-phone confirmation admission and the OTP-backed identifier
  verification transition. Bind the original enrollment and exact pending
  number/profile/CAS before code metering; only the kernel's own persisted
  successor advances final OTP identifier expectations. Native orchestration,
  actual possession, factor/risk policy and public transport remain required.

- Add a closed pending-phone enrollment participant to the sole coordinator.
  Bind exact metadata/profile and directory predecessors, conserve original
  candidate custody for OTP/SMS issuance, and commit only the applied pending
  identifier. Native phone orchestration must still supply proof, session,
  factors, risk and delivery; this is not a standalone verification service.

- Preserve exact username-signin MFA challenge preparation and query history
  under its distinct original profile. Existing password, magic-link and
  verification command bytes remain unchanged; cross-origin decoding denies.

- Add typed native username rename intent and the sole atomic identifier/CAS
  writer, preserving display-only verification and keyed predecessor cooldowns.
  The registered workflow still owns fresh proof, current factor/risk policy and
  final checks. Add advisory primary occupancy/cooldown reads that fail closed
  on unavailable retained-key history; these reads are not reservations.

- Add exact comparison-bound username lookup and transaction-scoped admission
  without admitting usernames as verified channels. Fence original ownership
  and security epochs; allow the closed username-signin profile to perform an
  atomic credential hash upgrade through the existing owner.

- Retain exact username signup/signin password custody through the existing
  password contributor, without route relabeling or generic cross-owner aliases.
  Add forward registration/email-verification purpose storage and exact origin
  lookup; legacy password command bytes and installed migration history remain
  unchanged. Native workflow composition still owns policy and public exposure.

- Add optional forward identifier normalization metadata without reinterpreting
  existing values or requiring the migration for legacy reads. Preserve bound
  identity through locked reads, mutations and password registration. Selected
  registration can atomically reserve a supplementary username with its email;
  native username workflow composition is still required before consumer use.

- Retain exact original invitation-send organization correlation in the existing
  preparation journal and expose it to the current-authorized native owner for
  recovery before a domain row exists. Historical plans remain readable; absent
  original correlation never proves rollback or grants recovery authority.

- Preserve code-free invitation declarations through counter preparation,
  denied receipts and restart recovery without admitting them as final token
  issuance. Generated issuance still requires the complete native final plan.

- Add closed native organization invitation issuance and one-use acceptance
  profiles. Fence the existing verified recipient and original grant scope in
  the sole transaction, preserving exact expiry and actual membership versions.
  Required invitation/membership outbox composition remains adapter-owned.

- Stage independent OAuth consent creation/reconfirmation events alongside the
  grant transition. Require the exact native mutation and dual-event outbox
  owner; consent IDs and versions cannot be replaced by grant metadata.

- Add command-bound active target-user admission for native feature adapters,
  checking the exact user record version under the existing lifecycle lock
  without treating that aggregate version as a security epoch.

- Coordinate verification-origin MFA challenge issuance separately from its
  committed verification parent, with typed historical scope and recovery.

- Add explicit first-primary OTP fields while preserving existing primary-only
  fields. Lock the no-primary, sole-verified predecessor partition before code
  comparison; promotion retains the old mailbox and its verification history.

- Admit required notification custody at OTP preparation only for the exact
  genuine-primary change operation. Verification-only/check/other consuming
  profiles remain delivery-free. Original change recovery uses its own current
  disclosure action without gaining mutation or fresh session authority.

- Allow the exact OTP email-change request/confirm actions to read a committed
  native change origin under current disclosure policy. Ordinary verification,
  resend, foreign and noncommitted origins remain unavailable as change custody.

- Add a distinct OTP primary-replacement declaration through the existing
  identifier writer. Require separate change/send origins, actual old primary,
  consuming OTP, protected change audit and atomic old-address notice; ordinary
  pending-email verification remains nonprimary-only. Native composition is pending.

- Admit the exact native pending-email OTP verification profile through the
  existing identifier writer and protected audit. Fence target before comparison
  and permit only this transaction's persisted identifier successor in final
  authority checks, without renewing other authority or session lifetime.

- Fence human actor credential/authorization independently of the target during
  administrative email removal. Lock directory authority and both user rows in
  canonical order before participant admission; self-removal custody is unchanged.

- Atomically promote an explicitly nominated verified replacement during native
  primary-email removal. Bind both independent predecessor versions, preserve
  legacy original-input encoding and reuse existing migrations and CAS writes.

- Add typed native email removal through the existing partition-locked directory
  writer. Commit exact retirement, identifier authority, audit/lifecycle and the
  complete pending consumer manifest together. Install the forward identifier
  cascade migration after status admission; existing histories remain unchanged.

- Adopt authentication v2, authorization v3, password v2 and the matching
  identity kernel source. Consumers supplying primitive values must use those
  major imports. Correct the existing migrations pseudo-version to Go's
  canonical public version for the same source commit; no migration bytes or
  stored ledger identity change.

- Adopt capability v2 public proof/grant types and explicit trusted issuer
  policy. Update capability imports and issuer-owned keys/configuration; token
  framing and native transaction/recovery ownership remain unchanged.

- Conserve original old-email predecessors under the complete partition lock for
  native change requests and confirmation. Verify/promote through the shared
  identifier writer and require old notification in the distinct persisted change
  plan. Fixed-depth decoding cannot alias signup or verification-only history.

- Fence selected managed-email request/confirmation families before directory
  locks and retain exact successor versions in managed confirmation and recovery.
  The initial-only registration confirmation contract remains unchanged.

- Bind pending verification restart to a distinct native resend schema and exact
  mailbox/version predecessors through the shared identifier writer. Resend
  cannot become attachment, possession or primary selection; complete protected
  native orchestration and issuance/delivery remain required.

- Verify pending managed addresses through a distinct typed native profile,
  preserving shared identifier CAS, original proof consumption and recovery.
  Persisted management plans cannot alias signup verification or enter generic
  execution; required directory, capability, audit and lifecycle effects share
  the sole transaction.

- Read committed native email-management preparation for the actual currently
  authorized confirmation caller. Preserve the signed original user/address,
  historical human actor, request-to-confirmation mapping and encrypted journal
  generation without requiring the historical session or renewing proof custody.

- Attach pending managed email addresses through a typed native email owner and
  the sole coordinator. Preserve exact directory predecessors, canonical reuse
  restrictions, current verified primary and atomic proof/audit/lifecycle effects;
  generic identifier execution remains unavailable. This storage contract does
  not itself deliver or confirm a link.

- Admit sealed original/generated password-signup commands through the existing
  native feature selector instead of the intentionally unavailable generic
  accessor. Preserve registered-owner, transaction and invocation-lifetime
  checks; this fixes registration failing before its protected mutation.

- Reconcile abandoned native secondary-OTP preparations without replaying a
  code, browser cookie or generated credential. Preserve live leases and
  original protected attempt charges; only claim/journal exclusion, validated
  immutable declaration and absent atomic attachment permit audited abort.
  Attached commands retain complete participant recovery, and ordinary kernel
  receipt reads do not require optional preparation migrations.

- Retain native OTP completion metadata alongside the immutable pre-generation
  declaration and restore it under original code/browser intent. Matching
  retries conserve the same attempt, counter preparation and child scope across
  restart/key rotation; changed metadata conflicts before generation. Add
  authorized OTP receipt/preparation reads and native joined counted-denial
  attachment. This coordinator support does not itself expose OTP login or
  deliver an authenticated session.

- Lend original resolved-account/browser scope to the exact native counter
  participant only through the registered anonymous MFA OTP-send owner. Other
  profiles, caller-selected subjects and returned/foreign custody deny without
  introducing a session, child-consumption plan or another journal.

- Couple counted secondary-OTP denial to the registered MFA owner's original
  shared budget in the existing transaction. Admit/lock MFA and protected risk
  before native OTP comparison; debit MFA only after actual OTP denial. Correct
  probes and failures roll back both owners; terminal replay invokes neither.
  OTP MFA declarations without this native budget participant fail closed.

- Retain audited terminal denial for a definitively rejected first OTP
  enrollment attachment after acknowledged savepoint rollback. Preserve the
  competing credential owner and keep failed acknowledgements unknown; losing
  confirmations no longer strand output without a recoverable final plan.

- Add scoped native original-input admission before OTP-backed MFA comparison,
  debit and reservation, with a final original-validity fence. Retain one
  consuming enrollment attempt in the existing preparation journal while
  preserving original risk/lifecycle/audit intent and exact retry history.
  Wrong-attempt denial and protected activation use the existing native OTP
  phases; no new journal, general callback grant or session profile is added.

- Persist audited terminal conflict receipts when first prepared capability
  attachment is definitively denied. Roll back provisional reservation writes
  without releasing another command's capability; uncertain commits remain
  unknown and never permit credential delivery.

- Add closed recovery-code counted-attempt admission and authorized original-input
  history alongside TOTP. Preserve original code/browser identity across validated
  risk-counter enrichment and retained preparation. Recovery and TOTP custody
  cannot cross method-specific entry points; ordinary execution still denies.

- Bind original recovery-code submissions separately from OTP in command
  fingerprints. Ordinary structural reservation rejects recovery custody;
  protected native completion remains required for recovery-code consumption.

- Fence original password credential authority in the sealed counted TOTP
  callback before charging or comparison, without exposing general Work or
  changing anonymous journal scope.

- Add authorized closed password-MFA history projection from the existing
  canonical frozen plan. Disclose challenge scope only after known commitment;
  pending or failed observations expose no primary subject or challenge data.

- Permit protected password hash upgrades within the closed native MFA challenge
  transaction as well as completed SFA signin. Other events/owners still deny;
  original predecessor locks, successor versions and final checks are unchanged.

- Add a closed password-primary MFA challenge declaration to the existing
  command journal and child-capability issuance path. Require the exact native
  password owner, preserve original generated scope, and reject synthetic
  primary capabilities, incomplete scope and session-producing variants.

- Expose original frozen MFA challenge scope only to its exact native recovery
  participant, preserving complete-plan validation and journal ownership.

- Permit selected user/policy/factor-only MFA challenge declarations solely in
  journal-owned preparation. The original generator supplies child ID/scope/
  lifetime after its acknowledged marker. Ordinary execution/history reject
  incomplete challenges, and final issuance preserves selected authority.

- Keep submitted opaque MFA input as journal identity while independently
  validating native server-prepared counters and the complete frozen plan.
  Matching denial history survives fingerprint-key rotation without another
  factor comparison or charge; generic command codecs remain exact.

- Allow the native counted TOTP callback to charge its declared protected-risk
  counters once in the same transaction. Missing charging or ignored risk
  denial aborts. Wrong-code denial commits charge/budget/audit together;
  correct-code probing rolls the provisional charge back before generation.

- Fence original directory and recipient authority during native counted TOTP
  callbacks, before factor locks. Denied live checks poison the transaction;
  the restricted handle never exposes general mutation Work.

- Add authorized exact-input TOTP command history lookup using retained keys
  and the original frozen completion plan. Matching denied retries do not need
  a current continuation version; changed input conflicts. The read grants no
  factor authority or session delivery and does not charge another attempt.

- Add a native TOTP denial-only phase using the existing command journal.
  Commit native wrong-attempt accounting with required denial audits and the
  aborted command receipt; replay skips comparison and charging. This phase
  grants no factor proof, capability consumption or session authority.

- Preserve opaque TOTP submissions through native retained MFA completion
  without admitting them through ordinary command execution or enlisting an
  unrelated OTP challenge. Native factor verification remains required.

- Bind session-producing MFA factor operations to the original continuation
  purpose without relaxing other capability-purpose checks. Preserve original
  scope and attempt/factor/policy versions through preparation and recovery;
  consume/finalize the child alongside native effects in one transaction.
  Native factor verification and session composition are still required.

- Retain a distinct magic-link MFA challenge declaration containing the original
  primary consumption and one bounded continuation issuance. It cannot produce
  a session, create an account or extend the original proof expiry. Original
  preparation conserves the complete challenge scope before child signing.
  Require the exact challenge owner and its original-scope validation rather
  than admitting existing session-only owners; public MFA composition remains
  incomplete until native persistence and issuer custody are connected.

- Bind MFA child issuance to the frozen challenge subject after primary proof
  consumption. Reject signed tenant, scope, resource, time or caveat substitutions
  and prevent incomplete challenge preparation from beginning domain work.

- Classify prospective signup mailboxes during the exact original preparation
  invocation without allocating identity or granting creation authority. Include
  unverified and banned occupants and retained retirement policy; recheck at
  final request Apply after preparation releases its locks.

- Preserve an explicit neutral branch in the original signup-by-link request
  declaration. A protected final mailbox collision can suppress unstaged token
  issuance and encrypted delivery while committing the required request audit
  and lifecycle. Missing declaration or admission still aborts; historical
  password-signup and signin request declarations remain unchanged.

- Classify occupied or retired prospective magic-link mailboxes without aborting
  the protected request, allowing neutral no-delivery acknowledgement. Generated
  account/identifier conflicts and unavailable authority still abort; selection
  neither creates an account nor authorizes later consumption.

- Preserve the issuer's explicitly verified capability profile during staging,
  rather than reapplying unrelated default parser limits. Bind every staged
  grant to its exact declared authenticated envelope fingerprint; the enlisted
  issuer retains selected-policy validation before durable issuance.

- Reject prepared magic-link restoration that adds, removes or changes the
  original signup declaration, including its distinct creation-event identity.

- Fence unused prospective magic-link recipients under the original anonymous
  request, including account/identifier collisions and retained retirement
  policy. Staged signed custody must match its complete creation digest and
  mailbox policy; issuance neither creates nor verifies the future account.

- Read the newly created verified email for magic-link session composition
  inside the original consuming Work. Preserve anonymous scope and constrain
  selection to its frozen account and identifier, without renewing grant expiry.

- Add genuine passwordless account creation under the original consuming Work,
  with frozen prospective identity and mailbox-policy custody, verified email,
  retirement/uniqueness fencing and no invented password credential. Require
  typed native creation/outbox owners and command-linked recovery evidence;
  public signup-by-link, factor and session composition remains in progress.

- Preserve prospective magic-link account creation, identifier, creation digest
  and email-possession policy in a distinct consuming declaration. Existing
  signin bytes remain unchanged; native signup execution stays closed until
  account creation, lifecycle and recovery are connected.

- Add forward-only magic-link registration evidence after the password
  registration/acceptance history. Preserve existing receipts and distinguish
  genuine passwordless creation from password creation and neutral acceptance.
  This storage suffix does not enable signup or grant email-possession authority.

- Fence an original verified email or phone identifier inside the protected
  transaction without inventing a persistent credential. Require its exact
  identifier and verification versions plus all original user security epochs;
  reassignment, removal, blocking and stale authority deny and poison the Work.

- Allow the closed consuming magic-link owner to prepare one prospective
  session through the existing retained-output journal. Keep original one-use
  proof, exclusive expiry and charged counters unchanged across restoration;
  preparation cannot add issuance or delivery. Public consuming login remains
  under development.

- Add the closed anonymous magic-link consumption transaction profile. Require
  native original-input validation, command counters and protected effects;
  finalize the existing one-use capability atomically with the login effect.
  Original expiry remains exclusive, replay returns the retained receipt and
  failures roll back provisional consumption. Public magic-link orchestration
  and native session composition remain separate consumer contracts.

- Bind anonymous magic-link request issuance to its own verified-email recipient
  profile and same-invocation primary fence. Preserve original anonymous scope
  and historical password plan bytes; recipient/version substitutions deny.
  This is a kernel prerequisite, not complete passwordless login composition.

- Select reset-request recipient and password-reference snapshots inside the
  exact native preparation Work, without exposing verifiers or granting factor
  permission. Missing/ineligible selections suppress; malformed primary state
  denies. Final execution must retain the original credential/factor fences.

- Read retained native preparation output under current disclosure policy and
  exact registered ownership without allocating a request-key command. Preserve
  original generation for pending/resumed and terminal caller-command workflows;
  missing output does not permit regeneration or prove rollback.

- Fence the exact reset password predecessor before preparation can screen or
  hash a replacement. Reuse the same account/version/enablement/primary-expiry
  checks as final reset execution; preparation does not consume or mutate.

- Prepare reset replacements through the canonical pre-credential Authentication
  admission path without fabricating session-bound counters. Bind original
  raw password/proof custody, preserve the exact one-use consumption declaration,
  and reject execution without retained admission and generated output. Historical
  counter-bound reset plans remain decodable; native public composition is pending.

- Fence disabled password predecessors during anonymous reset initiation using
  a reset-only recipient contract. Preserve current status, expiry and independent
  version checks; sign-in fences still deny disabled references.

- Bind anonymous password-reset issuance to an existing recipient independently
  fenced in the native transaction. Selected-user history remains distinct from
  signup's new-user target; foreign purposes and predecessor substitutions deny.
  Complete reset orchestration and durable integration remain in development.

- Add a distinct native password-reset transaction with explicit expected
  credential enablement, locked predecessor checks and atomic capability
  finalization, verifier mutation, audit and lifecycle effects. Append the new
  forward-only reset migration after credential replacement; historical schema
  checksums are preserved. This supplies the kernel profile required by the
  earlier reset-intent entry; public password/session orchestration remains
  separate work.

- Bind the exact original reset proof and replacement verifier in keyed command
  intent without consuming or requiring current token validity. Reject generic
  reset metadata that drops custody; reset execution remains closed until its
  typed atomic capability, credential and session profile is implemented.

- Execute original signup email confirmation through typed native admission and
  kernel-owned identifier mutation, with one-use proof finalization, protected
  audit and outbox committed atomically. Bind original signup provenance and
  current versions; counter denial leaves the proof unreserved. Enable with the
  additive email-verification migration and native/capability contributors;
  public email orchestration and session issuance remain separate contracts.

- Preserve original signup verification proof metadata in the exact native email
  confirmation plan and retained history without rewriting its signed purpose.
  Require protected audit, identifier lifecycle and command-counter declarations;
  other feature proof profiles remain unsupported. This additive preparation
  profile does not enable reservation or execution before atomic phases exist.

- Add confirmation-authorized access to original encrypted registration input
  without impersonating the initiating actor or requiring a live pre-auth flow.
  Match the committed anonymous signup and positive selected user under current
  query policy, preserving original namespace, owner and retained-key provenance.
  No input regeneration, identity mutation or credential consumption occurs;
  existing original-actor recovery and storage contracts remain compatible.

- Read retained original native request input without passwords or initiating
  keys through QueryRequestPreparation, including before generation and after
  rollback. Authenticate original mapping provenance and current disclosure
  policy without executing, regenerating or classifying an outcome. The native
  owner must authenticate encrypted subject/flow scope and original possession;
  existing committed-output and command recovery contracts remain unchanged.

- Bind original anonymous signup passwords and cookies before hash generation
  through the existing retained-key claim and preparation journal. Use
  PrepareFeaturePreparationPlan for original input; ordinary reservation remains
  closed until the native owner restores generated verifier custody.

- Add an explicit anonymous signup acceptance branch under the original command.
  Commit neutral acknowledgements for occupied or live-retired canonical values
  without account creation, credentials or delivery; retain protected audit,
  truthful lifecycle and original recovery evidence atomically. Enable through
  the frozen plan flag and additive acceptance migration. Historical strict
  creation plans remain unchanged; compatible readers are required before
  enabling the new profile. Complete native signup orchestration remains pending.

- Allow authenticated restored anonymous signup preparations to enlist their
  original new-user verification issuance and optional delivery in the existing
  transaction. Preserve original admission, journal identity, generation and
  contributor ordering; consumption and other protected profiles remain closed.
  Native issuer restoration and complete signup orchestration remain required.

- Permit explicitly frozen new-user verification grants in anonymous native
  password signup, only after that same transaction has created the selected
  user. Preserve original command scope, rollback and recovery metadata;
  existing command-user issuance and historical plan bytes remain unchanged.
  Older readers reject this opt-in plan extension. Native capability issuance
  and keyed email/password orchestration must adopt it before use.

- Bind native signup's prepared verifier and original pre-auth cookie in
  separate retained-key command-intent domains. Require the paired signup
  command for password-signup v1; scalar or cookie-only commands cannot stand
  in for it. Other registered schemas remain unchanged, and raw custody is
  never stored in the command journal. Native password policy, flow admission
  and complete delivery/session composition remain required.

- Add an explicit native password-registration domain operation. Create the
  user, prepared attributes, unverified identifier and password reference in
  the original signup transaction, with exact command/participant custody and
  frozen intent, canonical uniqueness and retained identifier-reuse policy.
  An additive forward migration retains original domain bindings for primary
  recovery. Existing structural creation remains unchanged. Native password
  material, risk/HIBP, pre-authentication and selected delivery/session effects
  remain their owners' responsibility; this is not a complete signup service.

- Add exact original-command admission for native feature adapters. Reject
  reconstructed or substituted payloads and poison the transaction even when
  a caller ignores the denial. Existing metadata accessors remain compatible.

- Add an original-signin hash-upgrade transaction seam for the registered
  password owner. Lock predecessor authority exclusively, advance distinct
  credential/reference and aggregate versions atomically, preserve original
  observation freshness, and deny unapplied or expired upgrades at final commit.
  Native material CAS and session/proof composition remain the password and
  session owners' responsibility; this seam does not enable signin upgrades
  on its own. Existing password-change and credential-admission APIs are unchanged.

- Add an optional exact-owner native feature check at the final SQL commit
  boundary, after audit/outbox and journal writes. Original admission expiry
  or failure rolls back provisional effects without renewing facts; callback
  scope cannot regain Apply-only command authority. Existing contributors and
  commit APIs remain compatible.

- Add kernel-owned credential eligibility for an original selected email/phone
  recipient, retaining anonymous command scope and locking current identifier,
  user and credential authority until transaction closure. Expose original
  command identity only to the exact protected Apply participant for native
  transactional correlation. Existing exact-user credential admission is
  unchanged; these checks do not authenticate or issue a session by themselves.

- Bind original password-signin password and pre-auth cookie to separate
  retained-key intent domains, preserving user/anonymous scope through native
  preparation and final-plan attachment. Changed secrets conflict without
  rewriting the journal; busy/destroyed owners and plain signin metadata deny.
  Existing CAPTCHA-protected signin schemas retain their mapping. Raw custody
  is not persisted. Native password comparison and atomic login
  policy/session composition remain required; this does not enable login alone.

- Preserve the explicitly admitted password-custody command variant when
  attaching prepared output to its final transaction. Generated hash-only and
  authenticated password changes retain their scope and original replay result;
  legacy accessors stay closed and native proof policy remains required.

- Support explicit protected counters in native prepared feature execution.
  Commit the original charge before generation, conserve it across restart and
  retained-key rotation, and keep final current-authority checks. Denied attempts
  retain their audit/result without generating output. Install the additive
  CounterPreparationMigrationSource after admission preparation history before
  enabling this profile; old readers fail closed and existing history is unchanged.

- Bind authenticated password-change hash, source bearer and complete upstream
  proof to separate retained-key command intent. Preserve original nanoseconds
  and full versions without journaling raw custody. Existing hash-only intent
  stays unchanged; native policy validation and atomic proof consumption remain
  required before an authenticated password-change workflow can execute.

- Bind opaque password-hash change intent with the retained command key, without
  retaining verifier bytes in journal metadata. Require the exact native
  replacement participant; changed material cannot replay an original result.
  Existing hash-free command encodings remain unchanged.

- Add a typed kernel-owned existing-password change effect through the original
  coordinator. Lock exact primary predecessors and commit independent user,
  credential-authority and reference successors with native material, audit,
  outbox and retained recovery evidence. Install the additive replacement
  migration and select the native replacement/outbox traits. Existing history
  and denial-only compromise APIs stay unchanged; complete password workflows
  and their proof/session policy composition remain under development.

- Allow one feature owner to compose user and anonymous-flow variants of the
  same schema/version. Preserve exact descriptor selection and reject duplicate
  or conflicting policies within each subject namespace. Existing command and
  stored-plan encodings remain unchanged.

- Add code-free consuming OTP feature recovery that matches the full original
  attempt before disclosure and again under recovery locks. Preserve committed
  and classified aborted outcomes without comparing codes or charging again;
  unavailable reconciliation remains unknown. Existing recovery APIs retain
  their profiles. Public OTP sign-in composition remains under development.

- Expose checked OTP consumption scope only inside the exact protected feature
  invocation, so composed session effects can bind to the original reservation
  without a separate authentication commit. The projection contains no code or
  bearer and never authorizes credential delivery before commit.

- Let the exact native preparation owner select committed encrypted input and
  output by the original server command ID under current query authorization.
  Preserve original policy/key versions and output generation; never allocate,
  regenerate or take over work during lookup. Missing or incompatible custody
  fails closed. Existing metadata-only command queries remain unchanged.

- Add opt-in external preparation admission through the existing command
  journal, outside SQL and before acknowledged generation. Recheck original
  local facts after waits and before final commit; matching replay conserves
  output without provider work. Install AdmissionPreparationMigrationSource
  after preparation history before selecting this profile. Its immutable
  profile prevents legacy admission bypass; existing profile-1 history and
  APIs are unchanged. Concrete public OTP Send remains under development.

- Retain code-free native preparation input atomically with request-key
  correlation. Matching restart recovers original encrypted input; races cannot
  overwrite it and legacy mappings are not enrolled. Install the optional
  forward request-key preparation migration. Existing APIs remain unchanged.

- Add exact tenant-scoped email/phone recipient lookup and native transaction
  fencing of the original identifier, verification and user security epochs.
  Ineligible recipients are uniformly suppressed; infrastructure failures are
  not absence. Install existing identifier/status/credential migrations first.
  This does not authenticate callers or provide a public OTP Send workflow.

- Let the exact registered prepared-feature owner read its original retained
  ciphertext and output generation during final execution. Owned copies retain
  restart/takeover provenance without shared per-request state or new command
  encodings. Ordinary, admission, foreign and expired invocations deny access.

- Add opt-in native generated-feature execution through the original command
  journal. Current primary admission precedes acknowledged generation start;
  matching retries conserve retained output and its original generation.
  Final execution binds generated custody separately without replacing caller
  intent, commits effects atomically, and returns original terminal replay.
  Install the existing preparation extension before enabling this profile.
  One-use/protected-counter preparation profiles remain closed; public OTP
  Send composition remains under development.

- Add optional immutable preparation custody to the existing command journal.
  Native preparation can fence generation before entropy and retain the original
  encrypted output across lease takeover. A missing output after a committed
  generation marker remains uncertain and cannot authorize a replacement.
  Historical command and migration profiles remain unchanged. Public OTP Send
  composition and authenticated output recovery are still under development.

- Add opt-in, current-policy-authorized retry-key correlation before generated
  command preparation. Matching scoped retries retain one random command ID
  across fingerprint-key rotation and ambiguous commits; changed intent denies.
  Immutable forward-only storage never expires or reassigns unknown work.
  This is correlation only, not reservation, execution or an OTP Send service.
  Compose through a separate opt-in constructor, preserving the existing
  coordinator configuration and default-disabled behavior.
  Construct request configuration with opaque lookup-key custody to prevent
  disclosure through nested diagnostics as well as direct formatting.

- Native feature participants can admit a passwordless user's active primary
  status and original security epochs through the live transaction, without
  inventing a credential reference. Returned or foreign invocations cannot
  borrow admission; credential-specific checks remain unchanged.

- Bind code-free pre-auth-cookie and session-token feature custody into the
  existing private command fingerprint domains without storing bearer bytes.
  Code-free custody cannot enter OTP comparison or reservation phases;
  current original-flow admission remains the native workflow's obligation.

- Add explicit native metered OTP check execution and authorized historical
  recovery through the existing command journal. Correct checks commit only
  metering and a redacted receipt, not authentication or domain/session effects;
  wrong checks retain denial classification. Exact retry does not compare or
  charge again. Existing denial and consuming participant interfaces are
  unchanged; implementations opt in through the additive check interface.

- Bind submitted session tokens into a distinct private OTP command fingerprint
  domain, preserving retained-key replay and existing code/pre-auth encodings.
  Protected OTP checks/finalization lend only the original session token to
  the exact live owner; returned, foreign and pre-auth handles deny. Tokens and
  codes remain absent from scalar, receipt and recovery projections.

- Admit passwordless OTP users without fabricated credential references by
  locking primary status and comparing all three original security epochs.
  Keep credential-specific admission unchanged. Protected OTP apply/finalize
  now lend the separately submitted pre-auth cookie to the exact live owner
  without exposing the code; returned handles lose access. Native workflow
  composition remains under development.

- Bind separately submitted pre-auth cookies into versioned private command
  fingerprints without persisting bearer bytes or changing existing command
  encodings. Different cookies cannot borrow a code-only command's replay.

- Expose existing primary directory, credential and user-authorization checks
  to sealed OTP denial, reservation, protected-use and finalization handles.
  Bind checks to the exact live owner and original command; ignored failures
  poison the transaction. Proven noncommit release remains possible after
  revocation. Native session/pre-auth orchestration remains unfinished.

- Add OTP current checks, same-transaction terminal finalization and proof-bound
  release for the exact native reservation owner. Keep submitted codes out of
  domain/recovery handles, recheck before commit without another attempt charge,
  and retain reserved custody when noncommit cannot be proven. Production OTP
  storage and authenticated final-login composition remain unfinished.

- Add native consuming OTP reservation and exact predecessor rebind in the
  existing command transaction. Preserve live replay without another comparison
  and roll back failed participant prefixes. Domain execution and release stay
  disabled until current-check/finalize/recovery phases exist.

- Add frozen OTP attempt plans and coordinator-owned counted-denial transactions.
  Wrong-attempt charges, denial audits and aborted commands commit atomically;
  retries preserve exact attempt identity without another comparison. Code-free
  recovery requires current policy and the complete original attempt. Consuming
  OTP phases and the production OTP adapter remain unavailable.

- Bind opaque one-time submissions into retained-key canonical command intent
  without storing code bytes or changing ordinary command encodings. Reject
  generic admission until native counted OTP reservation/finalization exists.

- Add native CAPTCHA consuming current-check/finalize and proof-bound release
  phases in the shared coordinator. Protected effects and evidence finalize
  atomically; denial rolls back effects and releases only after proven rollback.
  Unknown outcomes retain reservations until unanimous primary noncommit proof.
  Reservation-only owners remain closed to domain execution and recovery.

- Add invocation-bound CAPTCHA evidence reservation and exact predecessor
  rebind in the shared command transaction. Native scope validation precedes
  SQL; failed participant prefixes roll back together. Domain consumption and
  pending release/recovery remain unavailable until their typed phases exist.

- Add typed CAPTCHA consuming-plan custody with exact signed linkage, original
  validity and risk-policy version, separate from issuance replay reservation.
  Historical encoding binds every declared role and shares one risk owner with
  phone evidence or counters. Existing plan bytes are unchanged when absent;
  executable admission remains closed until native consuming phases are wired.

- Expose sealed current CAPTCHA replay fingerprint/generation linkage only to
  the active declared native feature or recovery participant. Foreign, returned
  and undeclared handles fail closed; linkage does not grant replay ownership,
  current authorization, commitment or predecessor-transfer authority.
  Primary recovery separately exposes the exact previous participant generation
  being reconciled; a new recovery owner cannot falsely require an old replay
  winner to have already transferred ownership.

- Add explicitly declared native CAPTCHA replay reservation and exact-generation
  rebind through the sole coordinator before domain work. Preserve historical
  plan bytes when unselected and keep user/anonymous-flow namespaces distinct.
  This typed phase supports durable alias custody across domain rollback;
  production CAPTCHA storage and protected consumption remain pending.

- Persist and recover explicit anonymous-flow feature scope through the existing
  coordinator, with current-policy authorization against its own resource
  namespace and exact actor/scope matching. Preserve legacy user command and
  plan encodings; record-free audits and lifecycle events retain the flow target.

- Add current-policy authorized historical feature-command recovery with exact
  retained transition versions and audit metadata. Reuse the sole primary
  reconciliation owner without reserving missing commands, exposing kernel
  payloads or granting fresh credential authority; generic lookup is unchanged.

- Add current-policy authorized original-input final-authentication receipt
  query and recovery. Match exact retained-key command/proof intent and frozen
  plan without renewing expired proof authority, reserving missing commands
  or disclosing credentials. Preserve generic metadata-only command lookup.

- Add proof-bound final-authentication command preparation and reservation with
  an explicitly configured trusted authenticator. Ordinary reservations reject
  authenticated session issuance. Preserve original credential/proof metadata
  across retained-key replay, check current native eligibility before effects
  and terminalization, and consume proof atomically with protected effects.
  Native session issuance remains pending; this does not expose a login service.

- Add forward-only final-authentication proof-use tombstones and private
  same-Work staging. Conserve original versions and nanosecond expiry; deny
  proof reuse across commands, tenants and versions, including expiry during
  uniqueness-lock waits. Provisional use rolls back with protected effects.
  Public session issuance remains disabled pending complete native admission,
  session effects and recovery.

- Reject privacy command receipts that differ from the retained original request
  during journal persistence and request-bearing replay. Preserve scope-only
  observation for separate retained-key integrity verification; replay does not
  renew expired proof authority or alter recorded snapshots.

- Bind privacy command claims to the complete original intent and opaque proof
  envelope through retained-key fingerprints. Exact replay survives key rotation;
  changed scope, session, versions, projection choices or proof cannot acquire
  the original command ID. Encoding consumes no proof and renews no authority;
  public privacy execution stays closed pending protected composition.

- Add transaction-bound native privacy session-admission invocations with exact
  registered-owner custody, copied original intent and ordered initial/final
  checks. Denied, retained, substituted or repeated phases cannot leave usable
  Work or renew session/proof freshness. Public export execution remains closed
  pending complete native session/proof/cut/effect and recovery composition.

- Capture all exact V1 privacy-export contributor positions in the original
  locked Work using frozen projection choices and scoped, expiring read handles.
  Missing owners or incomplete cuts fail closed. No export job is activated.

- Add the forward-only empty user lifecycle-position table. Applied migrations,
  existing users and outbox records are unchanged. Tracking is not enabled by
  installing this migration.

- Track exact committed user lifecycle positions in opted-in coordinators.
  Count all native registration events for the actual created account without
  rewriting their payloads. Replay or rolled-back Work cannot advance a cut.

- Add bounded native privacy job/snapshot persistence tied to the same Work's
  allocation and frozen intent. Preserve sealed bytes, retained key version and
  full-width cuts; reject stale eligibility, duplicate staging and command-ID
  rebinding. Epoch and metadata roll back together. Public admission, workers
  and downloads remain disabled pending the complete protected composition.

- Add forward-only privacy epoch and pending-destructive-state fences, with
  private same-Work export allocation under the exact user lock. Preserve
  aggregate/security versions, imported IDs and full-width counters; rollback
  discards the provisional epoch. Public privacy execution remains disabled
  pending native session/proof checks, complete cuts and queued admission.

- Adopt the committed identity privacy request/recovery and integrity contracts
  without downgrading the PostgreSQL adapter's capability dependency.

- Atomically terminal-release reserved capability custody with the failure
  audit and aborted receipt after proven domain rollback and a live-owner
  recheck. Preserve that owner's generation, including takeover, without
  widening reservation authority. Failed release leaves pending/unknown
  custody; protected identifier workflow activation remains unfinished.
  Audit persistence panics now return redacted failure rather than escaping
  the coordinator; provisional audit writes roll back with terminal release.

- Reject protected identifier reservation plans whose proof fingerprint differs
  from the exact verified capability envelope, including another signature of
  the same payload. Historical command fingerprints and frozen plan decoding
  retain their original representation.

- Bracket provisional identifier persistence with initial and final session
  admission, denying duplicate or out-of-order checks. Final comparison exposes
  only the exact transaction-owned identifier epoch successor; denial prevents
  proof finalization and commit without renewing session freshness. Public
  execution remains disabled pending complete native workflow composition.

- Publish stable owner-derived global, tenant, user, identifier and aggregate
  credential scope keys for exact session-vector comparison. Framed keys avoid
  delimiter aliases; historical custom scope keys are not silently replaced.

- Bind an optional read-only session admission role into protected identifier
  plans without treating it as a durable recovery participant. Invocation-only
  checks borrow existing kernel authority queries; ignored denials prevent
  commit. Historical role-free plans retain their bytes. Public identifier
  execution remains disabled pending complete native workflow composition.

- Couple provisional identifier writes to the enlisted capability consumption
  phase and exact owned receipt; finalize consumption before terminal receipt
  persistence in the sole transaction. Public identifier execution remains
  disabled pending complete session/current-authority and recovery composition.

- Enlist optional subject-bound capability issuance under the original command,
  with frozen metadata, exact-owner staging and invocation-only persistence and
  recovery custody. Issuance, domain mutation, audit, lifecycle and command result
  share one commit; missing grants, phase failures and late expiry roll back.
  Historical no-issuance plan bytes and consuming-token phases remain unchanged.
  Native capability persistence and end-user issuance workflows remain separate.

- Preserve required authorization APIs under Go minimal version selection and
  consume the committed identity kernel contracts used by the current adapter.
  Dependency archives use canonical Go module checksums.

- Add an explicitly allocated forward identifier-retirement migration and
  native provisional persistence for attach, verify, primary switch, replace
  and remove. Record and verification fences, keyed reuse cooldowns and
  permanent retired-ID history share the protected transaction. Public
  identifier execution remains disabled pending complete current-authority,
  proof consumption, audit and recovery composition.

- Add distinct invocation-only capability apply and finalize custody for the
  exact registered participant and current coordinator generation. Retained,
  foreign and wrong-phase handles fail; callback failures poison domain work.
  Capability-bearing domain execution remains disabled until its native
  identifier mutation and complete transactional owner are implemented.

- Add effective-user authorization epoch admission under the original native
  participant and coordinator transaction. Missing/stale authority and ignored
  invalid input prevent commit; actor or workload identity cannot substitute
  for the command user. The additive authorization owner remains responsible
  for storage and locks. This does not activate session issuance.

- Add opt-in explicit deployment/tenant authority bootstrap and bounded primary
  reads. Native participants can compare exact epochs under coordinator-owned
  row locks; missing, disabled or stale tenant authority denies without default
  creation. Existing migration bytes and ordinary user writers are unchanged.
  This prerequisite does not enable sessions or provide lifecycle mutation APIs.

- Add active-participant credential admission under the existing coordinator.
  Exact credential and independent user, identifier and credential epochs are
  checked under primary row locks, with expiry sampled after lock acquisition.
  Denial invalidates the work; this prerequisite neither issues sessions nor
  replaces proof consumption or other owners' current-authority checks.

- Add owner-checked delivery staging under the frozen original participant.
  Identically configured unenlisted contributors cannot stage their custody;
  existing trusted low-level staging remains compatible.

- Enlist optional encrypted delivery effects under the original mutation and
  command receipt. Frozen logical intent and exact participant identity survive
  replay and recovery; missing custody, failed persistence or expired effects
  roll back the mutation. Historical no-delivery plan bytes remain unchanged.
  The production queue, sender processing and envelope verification belong to
  the separate delivery adapter and remain in development.

- Add opt-in one-use risk current checks and terminal finalization in the same
  domain transaction as protected feature, audit, lifecycle and command receipt.
  Late denial rolls back every provisional effect before proved-noncommit
  release; committed replay never consumes again. Reservation/release-only
  owners remain unsupported for domain execution until native checks exist.

- Add opt-in native current counter checks before protected feature mutation and
  final domain commit. Late denial rolls back domain, audit and lifecycle effects
  while preserving the independently committed charged attempt. Missing native
  admission support keeps counter-bearing execution closed; phase custody and
  original evidence cannot be retained or renewed.

- Add protected-command counter reservation phases with invocation-only native
  authority. Allowed charges commit with pending command ownership; denied
  charges commit with the matching failure audit and aborted receipt, and exact
  replay/takeover does not charge again. Native durable counter algorithms and
  current domain admission remain pending; counter-bearing Begin stays disabled.

- Release exact risk custody during proved nonretryable owner rollback in the
  same guarded transaction as its failure audit and aborted receipt. Live-owner
  release preserves generation, including after takeover; recovery still
  requires unanimous noncommit and a successor. Failed release retains pending
  custody without a durable audit prefix. Domain apply/finalize remains pending.

- Add typed reset-initiation risk recovery and terminal release. Every frozen
  participant must prove noncommit before release, failure audit and aborted
  receipt commit together. Missing phases or unresolved custody retain pending
  ownership; expiry alone never releases evidence. Domain consumption remains
  unsupported until its complete native apply/finalize checks are present.

- Freeze signed reset-initiation risk declarations and enlist exact native risk
  reservation/rebind phases in the command reservation transaction. Failures
  roll back ownership together; existing feature plan profiles remain unchanged.
  Phone domain execution and mutating recovery remain disabled until their
  complete one-use phases are implemented.

- Add separately opt-in, current-authorized primary command admission
  observation for native adapters. Only a genuinely absent global claim is
  reported absent; ordinary lookup retains its enumeration-resistant behavior.
  Historical metadata grants no reservation, rollback proof or native replay
  authority. Adapters still match their retained intent and protected result.

- Add an explicit denial-only credential compromise phase to the existing
  coordinator. Native verifier disablement, reference disablement, independent
  user/credential version successors, protected audit, lifecycle metadata and
  the original replay receipt commit together. An allocated forward migration
  retains kernel recovery evidence; missing or conflicting evidence cannot prove
  noncommit. Credential activation and password set/reset remain unsupported.

- Read exact credential references and independent user credential epochs from
  one bounded primary snapshot, preserving full-width versions and blocked,
  disabled and expired states. Explicit forward `CredentialMigrationSource`
  retains installed history and initializes only the new epoch for old writers.
  Adopt the committed core eligibility port; mutations and proof consumption
  remain separate unfinished phases.

- Persist suspend/ban and restore/unban through the existing coordinator, with
  a separate user-security epoch, locked owner policy, exact pending consumer
  contracts, audit, lifecycle and replay receipts. Primary `GetStatus` never
  derives security authority from profile versions or auto-restores expiry.
  Explicit forward `StatusMigrationSource` preserves installed history and
  initializes epoch 1 without changing existing status or aggregate versions.
  Admission does not claim consumer acknowledgement or completed cleanup.

- Add invocation-only feature scope checks for native adapters and recovery.
  Matching descriptors cannot substitute another enlisted instance, and a
  returned phase cannot reuse its scope to authorize a later native mutation.

- Execute typed native non-one-time feature mutations through the sole command
  coordinator, atomically persisting domain effects, every required audit slot,
  lifecycle and exact replay receipt. Bind subject type and explicit retention
  into a new canonical plan profile; preserve kernel and historical v1 bytes.
  Forged receipts, callback failures and cancellation cannot commit a domain
  prefix. Abandoned recovery requires unanimous retained non-commit evidence;
  ambiguous commits remain unknown. Expose owned multi-slot audit declarations
  only during audit recovery. Production session issuing and one-use proof
  consumption remain separate unfinished phases.

- Observe feature-owned historical command receipts through authorized primary
  queries, preserving their exact owner, schema and record policy while exposing
  no native payload. Reject scope/plan/receipt substitution and malformed history.
  Kernel observations remain unchanged. Unsupported expired feature recovery
  stays pending without takeover; this does not enable feature execution.

- Reconstruct bounded canonical feature-plan history with exact binding,
  fingerprint, contributor order, audit slots and lifecycle versions. Malformed
  history fails closed without returning a partial plan. Historical decoding
  does not enable feature reservation, receipt disclosure or recovery execution.

- Prepare exact registered feature plans through the existing coordinator,
  binding ordered contributors, bounded required audit slots, lifecycle and
  keyed command intent. Match safe receipts to their exact feature descriptor
  and include feature owner policy in collision-check scope. Kernel plan bytes
  remain unchanged; feature reservation, native policy and execution stay disabled
  until their typed phases and historical recovery are implemented.

- Map immutable feature command scalars into the existing keyed command codec,
  preserving full-width versions, UTC instants, exact kinds and owner policy.
  Digest all values conservatively and retain prior-key replay semantics.
  Adopt the committed feature command contract; feature execution admission
  remains disabled pending its owned schema, receipt and lifecycle phases.

- Freeze optional feature operation declarations in the existing contributor
  registry with exact adapter ownership, supported schemas, record policy and
  bounded conflict checks. Legacy contributors remain unchanged; registration
  does not enable feature execution. Adopt identity's additive operation-binding
  contract as the adapter dependency baseline.

- Recover abandoned identifier-attachment reservations through frozen primary
  participant evidence. Only unanimous non-commit proof grants terminal capability
  release; release, failure audit and aborted receipt commit together. Unknown,
  missing or conflicting evidence and callback failures retain the reservation.
  Capability expiry alone never grants release or reactivation. Domain execution
  and the production capability adapter remain unfinished.

- Atomically reserve or CAS-rebind a registered capability participant with
  exact identifier intent and the command journal. Invocation-bound SQL handles
  preserve original fingerprints/generations and expire on return; participant
  failure or panic rolls back all reservation prefixes. Capability domain Begin
  remains disabled until the remaining workflow phases exist. Existing kernel
  mutation and historical plan contracts are unchanged.

- Freeze typed one-use capability inputs into command-plan digests and bounded
  historical codecs without changing existing audit/lifecycle bytes. Unsupported
  execution rejects the input rather than silently omitting it. Atomic capability
  reservation/consumption phases remain pending; this declaration grants no
  workflow or transaction authority.

- Add primary identifier/verification partition reads and forward migration9.
  Reads preserve canonical values, full uint64 versions and tenant scope,
  returning no partial state when limits or consistency checks fail. Database
  constraints enforce tenant-local canonical and record-ID uniqueness, verified
  primary selection and consistent verification state. Existing structural
  users and writers receive initial identifier authority version1. Coordinated
  identifier mutations, proof consumption and retirement remain pending.

- Add opt-in durable administrative typed-field updates through the existing
  UserUpdateAdminService and sole Coordinator. Exact schema/version fencing
  preserves omitted and output-denied values, lifecycle status and original
  replay/recovery receipts. Protected audits and lifecycle effects commit with
  the mutation; failed/panicking phases leave no domain prefix. Terminal users
  cannot be updated, and missing or changed recovery evidence stays unresolved.
  Self-profile and creation APIs retain their separate opt-in boundaries.

- Add opt-in durable self-profile updates through the existing ProfileService:
  active/version-fenced name, image and partial typed-field replacements commit
  with mandatory audit, lifecycle and immutable replay/recovery receipts. Current
  disclosure policy still applies to historic results. Failure/panic leaves no
  domain prefix; unknown outcomes retain conservative frozen-participant recovery.
  Handle concurrent command-claim insertion through either existing unique key
  without losing exact scope/intent checks or returning spurious unknown outcomes.

- Add opt-in, schema-bound self-profile reads through the existing public
  ProfileRepository/ProfileService. Primary aggregate snapshots preserve typed
  fields and respect output selection without fabricated defaults; incompatible
  schemas and corrupt documents fail without partial disclosure. Forward
  migration 8 stores bounded name/image values while preserving old users and
  writers. Profile writes and lifecycle erasure remain under development.

- Add durable status-filtered user listing through the existing public directory
  service. Snapshot pages retain exact bytewise IDs, statuses, full versions
  and original expiry across live changes and process replacement. Finite
  per-tenant size/quota limits fail without truncation; explicit primary-time
  cleanup removes expired snapshots. Forward migration 7 preserves history
  and populated users. Identifier-filtered listing and field projection remain
  pending the owned identifier and attribute read profiles.

- Add primary creation recovery with exact frozen participant selection,
  generation takeover and invocation-bound typed evidence queries. Proven
  absence closes with required failure auditing and an aborted receipt in one
  transaction; partial/unknown evidence stays pending. Other command profiles,
  recovery-deadline alerting and production participant integration remain open.

- Reject malformed, noncanonical or misbound frozen participant plans before
  returning primary command outcomes. Historical audit-only plans remain
  readable without today's contributor registry or retained key selection.
  Observation does not acquire execution ownership or reconcile participants.

- Add owned creation UnitOfWork composition for core creation and historical
  recovery without caller-written plans, audit builders or transaction glue.
  Required failure auditing survives poisoned SQL Work without reviving writes;
  ambiguous closure remains unknown. Pending recovery is observation only.

- Add opt-in, current-policy-authorized primary command lookup with exact
  historical scope and receipt preservation. Missing, wrong-scope and denied
  callers receive the same protected response and decision/read work shape.
  Pending lease expiry never becomes rollback proof; queries do not acquire
  ownership or renew authority. Frozen-plan reconciliation remains pending.

- Add bounded decoding of immutable historical command scope for primary
  recovery composition, preserving original policy/schema versions and exact
  identifiers. Alternate or corrupt encodings fail closed; public command
  lookup and reconciliation remain under development.

- Persist declared versioned scalar/list attributes atomically with user
  creation, preserving empty values, full int64 values and exact UTC instants.
  Registered schemas are copied and immutable within a tenant/version; changed
  definitions and undeclared fields fail closed. Migration 6 preserves old
  structural users without fabricated defaults. Indexed/secret profiles and
  public field projection remain pending, never plaintext or silent fallbacks.

- Add single-use Coordinator.Begin, enlisted structural user creation and
  Commit/Abort. Successful creation commits the user, required audit, lifecycle
  effects and terminal receipt together; failed prefixes roll back. Forged
  receipts, missing evidence, foreign handles and expired ownership fail closed.
  Known denial requires matching atomic audit evidence; commit ambiguity stays
  Unknown. Full attributes, recovery and the UnitOfWork bridge remain pending.

- Add primary Coordinator reservation for user creation with mandatory typed
  audit/lifecycle plans, retained-key replay and opaque generation ownership.
  Forward migration 5 freezes the exact canonical plan in the command journal;
  changed plans conflict and legacy NULL plans fail closed. Reservation never
  claims a user mutation; domain execution and scoped recovery remain pending.

- Add typed lifecycle staging, stable command/class/index effect IDs and
  outbox phase admission. Safe scalar-only events must match the successful
  audit's aggregate/version transition; no payload secrets or external-success
  claim is admitted. Durable outbox/Coordinator execution remains pending.

- Expose complete owned audit-staging snapshots and an open AuditContributor
  persistence phase for same-transaction adapter composition. Snapshot access
  never conveys commit authority or a durable receipt.

- Add bounded kernel CommandPlan digest and private registry-bound admission.
  Command scope, authoritative fingerprint, ordered contributors and every
  audit declaration are frozen before execution; changed inputs and foreign
  Work are rejected. Typed feature inputs and public Coordinator remain pending.

- Add pre-SQL required kernel audit plans and Work.StageAudit with exact
  binding, profile, byte-budget, duplicate and lifetime enforcement. Builder
  event IDs and outcome classifications are preserved. This stages owned
  records only; durable contributor delivery and Coordinator commit enforcement
  remain unfinished.

- Add generation-bound Work SQL execution with owned result cursors, exact
  scope, conservative lease deadlines, closed scalar parameters/destinations,
  bounded results and failure poisoning. Extended-protocol execution rejects
  multi-statements without exposing raw connections or transaction closure.
  Work issuance, mandatory audit/effect staging and the public Coordinator
  remain under development; this is not yet an adoptable command pipeline.

- Add private domain-begin fencing against the exact retained-key command,
  pending generation and lease owner. Database time is read after lock waits
  so expired, stale and terminal reservations cannot reenter domain work.
  Complete public Work/Coordinator and participant staging remain unfinished.

- Add immutable, bounded contributor identity registration with exact-version
  admission, duplicate rejection and owned descriptor snapshots. The open
  interface is implementable by independently owned adapters; transaction
  phases and the public Coordinator remain under development.

- Persist versioned terminal command receipts with generation/owner/lease
  fencing and immutable committed/aborted replay. Unknown remains a caller
  observation. This private journal phase does not provide the unfinished
  public Coordinator, mandatory audit or atomic participant orchestration.

- Add durable pending command leases with database-time heartbeats, rollback-safe
  generation takeover and stale-owner fencing. Foundation-only rows retain
  unclassified metadata and fail closed. Full participant rebinding, terminal
  receipts and the public Coordinator remain unavailable.

- Complete typed canonical encoding of account link/unlink and identifier
  mutations, binding version fences, proof authority and continuation choices
  while keeping provider/identifier values and private proof caveats digested.
  Encoding does not consume proofs or provide the unfinished Coordinator.

- Add private deterministic command encoding for creation, field updates,
  profile changes and status transitions, with framed private-field digests
  and stored-key regeneration during replay. Remaining command variants and
  the public Coordinator are not yet available.

- Add the global command-ID claim and scoped journal foundation with retained-
  key replay checks, scope collision rejection and retired-ID tombstones.
  This private admission step is not yet a complete Coordinator or command API.

- Supply immutable forward-only user schema migrations through `go-migrations`,
  enforcing tenant/user uniqueness, bounded case-sensitive IDs, registered
  lifecycle states and full-width positive integer versions without rounding.

- Add bounded primary tenant/user reads with lossless uint64 version decoding,
  strict projection validation and redacted failure classifications. This
  initial development adapter does not yet include its durable mutation
  coordinator and is not ready for adoption.
