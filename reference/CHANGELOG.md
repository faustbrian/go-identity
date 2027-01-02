# Changelog

## Unreleased

- Every time range check bounds the year in UTC. A time inside year 9999
  only in its own zone, which is year 10000 in UTC, is now refused like its
  UTC instant. Behaviour is unchanged for UTC inputs.

- `HTTPSocialOAuthConfiguration.FormPost` with `LinkStart` and `Callback`
  links accounts of a form_post provider: link-start issues the
  frontchannel correlation, the form-post callback seals the link
  transaction's form into a one-minute result cookie, and GET
  /v1/oauth/callback completes the link for the starting session. The
  catalog adds the `identity_social_form_post_link` and
  `identity_social_form_post_link_receipt` histories; apply them before
  serving form_post link starts.

- Breaking: readiness now also guards identity_request_key_expiry_guard and
  identity_request_key_expiry_truncate (organization kernel) and
  request_key_mapping_preparation_insert_guard (request preparation
  disposition) where their history is composed. Before upgrading, check
  those triggers in pg_trigger, and re-create any saved, unapplied migration
  plan that includes either history: their source digests change.

- `OAuthDeviceConfiguration` composes beside password MFA: the device flow
  reads browsers through the same MFA-capable session reader as the
  confidential OIDC issuer, so a password session completed with TOTP, OTP
  or a security key can approve a device code and its approved grant's polls
  issue tokens; a poll after that factor is disabled answers access_denied.
  A recovery-code session is refused, and a browser still awaiting its
  second factor holds no session and is refused as invalid_request.
  The Reference pins go-oauth-server/postgres d49570b.

- A migration catalog that selects one ledger namespace twice is refused as
  `InvalidInputError{Field: "reference_migration_namespace"}`, and the native
  runner's `ErrInvalidConfig` maps to an incompatible apply with
  `InvalidInputError{Field: "reference_migration_configuration"}`. Both used to
  surface as a retryable pending or unavailable apply.

- Composition refuses, with the new `CounterKeyMismatchError` naming both
  owners and the operation, a selection in which two owners charge the same
  counted MFA operation (`identity.mfa.enable`, `identity.mfa.otp-send`,
  `identity.mfa.otp-verify`, `identity.mfa.totp-verify`,
  `identity.mfa.recovery-use`) with different counter key material. Such a
  graph used to compose and then refuse the second owner's charge at
  runtime. This covers the social sign-in MFA completion and recovery
  owners too. Owners of disjoint operations may still hold different keys.
  A standalone `PasswordOTPLoginSendConfig` is outside the store
  configuration, so composition cannot compare its keys.

- With OAuth MFA composed, the redirect and form-post callbacks now hand an
  enrolled user's MFA challenge to the app: a 303 to the original callback
  with `status=mfa_required` and the continuation, and the one-time bearer
  only in the `__Secure-identity_mfa_handoff` cookie, which the oauth
  http/mfa arms read with the token omitted. Composition refuses OAuth MFA
  when no selected social mode can deliver the challenge, and requires the
  oauth arms for every advertised method in every delivering mode. Pins
  oauth/postgres, http/oauth and http/mfa at the handoff.

- The managed confidential OIDC issuer's delegated human-code exchange admits
  an access token from a password/TOTP session and stops once that
  session's factor is disabled. The Reference pins go-oauth-server/postgres
  c21d13a and go-identity/mfa/postgres 508f7f571.

- A guard trigger can carry its WHEN condition, compared exactly with the
  condition pg_get_triggerdef deparses under search_path pg_catalog, so
  every name is schema-qualified. That text can change between PostgreSQL
  major versions: after a major upgrade, a conditional guard trigger whose
  deparsed condition changed makes Reference not ready until its guard is
  updated.

- With OAuth MFA composed, popup signin now hands an enrolled user's MFA
  challenge to the opener: popup complete answers `mfa_required` with the
  one-time `X-MFA-Token`, completed through the oauth http/mfa arms with
  the popup flow's browser. The redirect and form-post callbacks refuse an
  enrolled user without sealing a challenge until their delivery lands.
  Composition requires the oauth http/mfa arms for every method advertised
  through signin-token or popup. Pins oauth/postgres and http/oauth
  together at the popup delivery.

- Breaking: 11 identity histories (user anonymization applications and the
  password change, password reset, phone reset, phone reset request and
  reset request progress histories, password change unclaimed retirement,
  SCIM standalone preparation, and authorization, delivery and SSO
  anonymization) now guard 15 more triggers, so readiness refuses a
  deployment whose copy of any of them has drifted. Before upgrading, check
  those triggers in pg_trigger, and re-create any saved, unapplied migration
  plan that includes one of these histories: their source digests change.

- Breaking: the six platform catalog histories (catalog, role impacts,
  deletions, builtin upgrades, bootstraps and deletion cancels) now guard
  their 21 immutability and revision triggers, so readiness refuses a
  deployment whose copy of any of them is dropped, disabled, replica-only,
  conditional, argument-carrying or repointed. Before upgrading, check those
  triggers in pg_trigger, and re-create any saved, unapplied migration plan
  that includes a platform catalog history: their source digests change.

- Durable last-login history now composes with password MFA graphs whose
  allowed methods include OTP or a security key, not only TOTP. Each
  allowed method must be in the policy and record through its completion:
  an OTP completion records `otp` and an email/password security-key
  completion records `security-key`. The last-login preference owner then
  admits those MFA sessions. Recovery codes still refuse the composition.

- A graph that composes any MFA continuation owner (TOTP, recovery-code,
  secondary-OTP or security-key completion) now requires the kernel
  terminal and preparation command columns: Initialize refuses with
  mfapostgres.ContinuationKernelSchemaError naming the missing columns,
  and Readiness reports schema_incompatible, instead of every MFA read
  failing as unavailable at request time.

- OAuth MFA signin can complete with a recovery code: set
  `SocialOAuthMFAConfiguration.Recovery` and `HTTPMFAConfiguration.OAuthRecoveryUse`,
  with the challenge's AllowedMethods exactly ["totp", "recovery-code"].
  The OAuth browser's /v1/mfa/recovery-use arm completes the continuation
  under the consumed-browser fence and shares the recovery-code counters.
  Composition refuses AllowedMethods that the selected completions or
  HTTP arms do not cover, so no continuation seals a method no route
  completes.

- Username and phone password sign-in now deliver the readable OIDC logout
  synchronizer when the confidential OIDC issuer selects RP-initiated logout,
  so those users can confirm logout, including after password TOTP. Selecting
  OIDC logout together with username or phone sign-in CAPTCHA is refused with
  `reference_oauth_confidential_oidc_logout_username_profile` or
  `reference_oauth_confidential_oidc_logout_phone_profile`. The Reference pins
  http/password at 96c42f1c.

- `SecurityKeyConfiguration.Disable` selects the account holder's own MFA
  disable over their sole confirmed security key, keeping the emailed
  password reset as the recovery path. It requires
  `StepUp.Native.Disable`, which requires it, and the removal history,
  selected or retained. The security-key factor history gains versions 58
  to 60 (expand, validate, cutover), and the disable session disposition
  joins the removal's. Initialize refuses the disable until the cutover
  has left validated canonical CHECKs admitting identity.mfa.disable.
  `FeatureSet.MFASecurityKeyDisable` returns it.
  `HTTPMFADisableConfiguration.SecurityKeyDisable` routes security-key
  proofs on the disable route. Without `MFAEnrollment.Disable` the route
  is security-key only, with the relying party's origins. Its proof-age
  bound is the stricter of the two owners'. `HTTPMFASecurityKeyStepUpConfiguration`
  admits identity.mfa.disable when the disable is selected, and
  `RetainSecurityKeyDisableHistory` keeps the history when it is
  deselected.

- Breaking: readiness now also checks guarded triggers. Each must be
  attached, enabled for ordinary sessions, unconditional and argument-free,
  and still call its guard function with its timing, events and UPDATE OF
  columns; a dropped, disabled, replica-only, conditional, argument-carrying
  or repointed guard trigger makes Reference not ready. The shared identity
  history now guards 26 immutability and lifecycle triggers (command plan,
  attribute schemas, request key namespaces and the delivery tables). Before
  upgrading, check those triggers in pg_trigger. The shared history's source
  digest changes, so re-create any saved, unapplied migration plan that
  includes it.

- The Reference pins identity/postgres 5acefd07f: a social signup whose
  mailbox or provider subject another signin attaches concurrently is
  refused as 403 "denied" too, not 409.

- `HTTPMFAFactorUpdateConfiguration.SecurityKeyRemoval` no longer needs
  TOTP management: without `MFAEnrollment.FactorManagement` the
  factor-update route is security-key only, with no TOTP Actions and the
  security-key relying party's origins. Security-key removal is advertised
  apart from Actions, so TOTP Remove again requires the TOTP email removal
  owner. The route's proof-age bound is documented as shared. The removal selects the
  session disposition history with its factor-update extension, reusing
  the one TOTP or OTP management selected.

- `SecurityKeyConfiguration.Removal` selects the account holder's own
  security-key removal. It requires `StepUp.Native.FactorUpdate`, and
  that requires it. The graph supplies the session owner, the session
  effect and, with `EmailRecovery`, the email recovery a last-factor
  removal keeps. The security-key factor history gains versions 55 to 57.
  Initialize refuses the removal until the four step-up target CHECKs are
  validated and the effect table exists.
  `HTTPMFAFactorUpdateConfiguration.SecurityKeyRemoval` routes security-key
  proofs on the factor-update route, and `HTTPMFASecurityKeyStepUpConfiguration`
  admits identity.mfa.factor-update when the removal is selected.
  `RetainSecurityKeyRemovalHistory` keeps that history when the removal is
  deselected.

- A graph that composes an MFA completion owner without the counter
  history its charge needs is refused wherever the migration catalog is
  assembled: readiness reports `schema_unavailable`, and migration check,
  plan, apply and schema generation return
  `reference_mfa_completion_counters`. Composition itself still succeeds.
  TOTP owners (magic-link, password, verification, passkey, username,
  phone, phone OTP and OAuth signin TOTP) need `identity_mfa_counters`,
  recovery-code completion `identity_mfa_recovery_counters` and
  secondary-OTP completion `identity_mfa_otp_counters`. Previously such a
  graph reported ready and answered every completion attempt unavailable.
- OAuth MFA readiness takes the expected continuation origins from the
  origins the selected native continuation steps declare
  (mfa/postgres `ContinuationOriginPurposes`) instead of scanning their
  SQL, so a format()-built origin counts and another table's CHECK does
  not; an undeclared step that changes the origin CHECK makes readiness
  refuse.

- OAuth MFA readiness reports `schema_incompatible` when an installed
  OAuth origin, session or issuance CHECK refuses the graph, and keeps
  `schema_unavailable` for checks that could not read the catalog.

- An OAuth signin-token signin that requires MFA now completes with TOTP:
  `HTTPMFA.OAuthTOTPVerify` composes POST /v1/mfa/totp-verify with
  `X-MFA-Variant: oauth` over `SocialOAuth.Signin.MFA`, issuing the session
  bound to the original signin. The composition installs the OAuth
  continuation origin, the OAuth MFA session records and issuance purposes
  (namespaces `identity_oauth_mfa` and `identity_oauth_mfa_session`) and the MFA completion counter
  history, and readiness refuses the graph until the OAuth origin, session
  and issuance CHECKs are installed. The origin CHECK is parsed fail-closed.
  The Reference pins session/postgres and http/oauth 277c353d4.

- A social signup callback presenting an occupied provider subject or an
  already used verified email answers 403 "denied", with no cookie or
  session, where it answered 409 and revealed that the account existed. The
  Reference pins identity/postgres 508c3d639.

- With the OTP anonymization completion composed, Reference now installs the
  native OTP delivery origins (namespace `identity_otp_delivery_origins`)
  and the origin erasure as erasure step 3, so anonymizing a user also
  erases the anonymous phone sign-in challenges sent to them. A database at
  erasure step 2 applies both forward-only; until ReferenceMigrationApply
  installs them, readiness reports not ready.

- Document the velocity prune as an operator obligation: Reference runs no
  background loop, so the deployment must call
  `VelocityRetentionWorker.Prune` for every velocity tenant on a schedule
  shorter than the maximum velocity window. After a native store expiry, a
  tenant with an unresolved pending attempt fails closed in recovery until
  the prune retires it at `riskpg.VelocityPruneAge` (about two hours plus
  the stamp lead); without the schedule it stays blocked. The prune history
  from `VelocityPruneMigrationSource` gains a second step, the
  `velocity_retirements` audit. Apply it immediately before switching
  traffic to the new code: until it is applied, readiness denies with
  `schema_incompatible`, because a prune batch holding an aged unresolved
  attempt, and with it the identity/risk anonymization wait for that
  tenant, fails. Applied earlier, while older code still runs, the table
  fails that code's closed risk schema vetting, so global compromise and
  global logout cascades reconcile as pending until the new code runs, and
  attempts the older prune retires in that gap are not audited. Audit rows
  are never pruned and hold no identifiers.

- `APIKeyConfiguration.RetainedRevision` now composes with
  `OrganizationValkey`: keys of the retained revision pass through the
  organization cache to the native verifier and are never cached, as with the
  USER projection. The Reference pins apikey/postgres and apikey/valkey at
  e7d5e6f1.

- Signup input erasure, and password completion, which selects it, can now
  be enabled after MFA completion. A database whose shared request
  preparation disposition history already installed MFA request input
  installs signup input at version 5213 instead of 5203; a database that
  installed the original signup input step is adopted through an exact-match
  accepted history (version, name and checksum). Any other ledger is still
  refused.
  With signup input selected, readiness also fails when the shared request
  preparation guard lacks an installed input disposition's route exclusion,
  which the original signup input step drops when it runs after one; the
  error names the routes and the repair to run.

- A repeat ReconcileOrganizationDeletion of a deletion closed as
  archived-held answers archived-held. It failed with a conflict, because
  the consumers a held deletion closes without ran again; the Reference
  pins organization/postgres 5e6b0ff8a, whose AdmissionEvent ends at the
  closure.

- The baseline command's default graph screens signup, reset and change
  passwords through `NewHIBPScreening` instead of a bare HIBP client: every
  provider query is attributed to its command and policy and audited
  fail-closed through the baseline audit custody, which the default graph
  now always opens. The baseline screening policy's HIBP cache lifetime
  changes from 1 hour to 24 hours, which that composition requires. The
  provider client profile changes with it: range responses are now cached
  in memory (10,000 prefixes for 24 hours, single-flight) where the cache
  was disabled, outbound concurrency rises from 1 to 8, and the total
  timeout from 2 seconds to 10 seconds.

- The organization deletion SCIM cascade closes a deleted connection's open
  directory sync generations, through SSO's organization deletion close,
  before SSO's acknowledgement, so a generation left open at archive no
  longer keeps the deletion pending. A generation still open after the two
  transitions a close can take fails the reconcile.

- The self revoke-other and revoke-all routes admit enterprise-signed-in
  callers (OIDC, OAuth2, SAML) when those enterprise sign-ins are
  selected, with the same enterprise admission revoke-one uses. The
  Reference pins session/postgres 55f738c98; postgres stays at
  9049b172d or newer and mfa/postgres keeps main's newer pin.

- An OTP-enrolled organization owner can delete organizations. With
  organization deletion composed, the OTP step-up may select
  `identity.organization.delete`, and the deletion plan and admission use
  its OTP profile (`DeletionPlanConfig.OTPPrimary`). The HTTP OTP step-up
  arms may select delete. Without deletion composed, a delete selection is
  still refused as `reference_mfa_otp_organization_delete`.

- Durable admission refuses any velocity field left set beside it, such as
  `Velocity.Native.ClusterHosts` or `Topology` alone, with
  `reference_counter_ownership`, instead of ignoring the fields that the
  previous field-by-field check did not list. An empty but non-nil slice,
  such as `Tenants: []string{}`, also counts as set.

- The signup, password change, password reset and phone reset output
  dispositions can now be enabled in any order relative to the MFA and other
  preparation dispositions: selecting signup output after MFA completion no
  longer fails with an incompatible migration apply. A database that already
  installed the original output steps is adopted through an exact-match
  accepted history (version, name and checksum) and never re-plans them; any
  other ledger is still refused.

- `APIKeyConfiguration.CommandEvidenceRetention` ages API-key command and
  verification-attempt evidence, and `FeatureSet.PurgeAPIKeyCommandEvidence`
  purges it past a retry horizon, pool-wide. Apply the native-only
  `APIKeyCommandEvidenceMigrationSource` (namespace
  `identity_api_key_command_evidence`) with the native runner before
  Initialize. Readiness reports `api_key_command_evidence_missing` while
  its age index is missing. An exact retry of a purged command gets 410
  `retry_horizon_expired`. With it, a retained API-key revision can be
  fully retired. The Reference pins apikey, apikey/postgres and
  http/apikey 262742a2.

- With admin authorization selected, the Reference installs and guards
  `PlatformDeletionCancelMigrationSource` (version 10600, namespace
  `identity_platform_deletion_cancels`) after the platform bootstrap step.
  Readiness fails until it is applied, so apply it before serving. The
  platform catalog gains delete cancel from go-identity/postgres; the
  Reference pins postgres 9db0bdc35.

- A password session that completed TOTP can register managed OIDC
  clients through the issuer. Once its TOTP factor is disabled, the grant
  ends and registration is refused. The Reference pins go-oauth-server
  4da824de and postgres 8f7dced5.

- `OrganizationDeletionClosureConfiguration.SCIMCascade` has the
  organization deletion reconciler delete a deleted organization's SCIM
  connections, managed and bootstrap, through the SCIM connection deletion
  cascade as the closure's service account, with SSO's acknowledgement
  produced for it. It requires `SCIMConnectionDeletionFinalization`,
  `DirectorySync` and the scim consumer, and SSO producer keys equal to the
  finalization's `SSOKeys`; it installs SSO's source retirement and absent
  source storage. Connections with a blocked Bulk child or a standalone
  preparation stay pending.

- `StoreConfiguration.HTTPMFAOTPActiveStepUp` selects the authenticated
  `X-MFA-Variant: step-up` arms of `POST /v1/mfa/otp-send` and
  `POST /v1/mfa/otp-verify` over the graph's OTP step-up. Its purposes must
  be ones the native OTP step-up issues and
  its origins native allowed origins. The verify arm keeps its own
  challenge quota (`VerificationNamespace`, `VerificationKey`); sends use
  the shared HTTP rate.

- Add `UserAnonymizationConfiguration.DeliveryCompletion`, the
  identity/delivery anonymization consumer and its owner application on the
  queued delivery worker (`Complete`, `CompletionStatus`, `ApplyToOwner`,
  `ApplicationStatus`). It records its acknowledgement only once the user's
  attributable delivery payloads are erased, so it requires `QueuedDelivery`
  with expired erasure and the signup, reset and magic-link erasers exactly
  when those flows are composed, and is refused without `Delivery`. Its
  checkpoint history installs in
  `UserAnonymizationDeliveryCompletionMigrationNamespace`. It is opt-in for
  now: a cascade over composed delivery stays pending until it is selected.
  delivery/postgres is raised to 1ff60848.

- Breaking: user anonymization now always composes settlement.
  `UserAnonymizationConfiguration.SettlementSubject` (the service-account
  subject the sweep acts as) is required, and the admission policy must
  allow it `identity.user.anonymize-settle` on `identity.user` in each
  tenant. The catalog installs the never-composed absence history, the
  settlement history and the full privacy export history (a forward suffix
  of `identity_privacy_archive` for fence-only installs), all transactional;
  apply `StoreSet.UserAnonymizationSettlementIndexMigrationSource()` (the
  concurrent pending-cascade index) with the native runner in
  `UserAnonymizationSettlementIndexNamespace` after the Reference plan.
  Startup and readiness require the settlement and absence constraints and
  the index. Schedule `FeatureSet.UserAnonymizationSettlement().Sweep`
  (limit 1..64, resume from `Next` until `More` is false); Reference runs no
  loop for it. Composing settlement selects the owner-application chain and,
  with it, the email and phone owner applications and their storage.

- The managed OIDC issuer composes with password MFA. Its browser reader
  admits completed password/MFA sessions beside single-factor ones; the
  go-oauth-server store fences the session's TOTP, OTP or security-key factor
  on every grant-issuing step and on introspection; ID tokens carry `amr`.
  Recovery-code sessions get `login_required` at authorize. The
  password-primary TOTP, OTP and security-key completions deliver the
  RP-logout CSRF cookie, so an MFA-signed-in browser can confirm logout.

- Add `FeatureSet.RetireAPIKeyConfigurationRevision`, the trusted step that
  retires the selected `APIKey.RetainedRevision` after its cutoff so a later
  revision can be adopted. It needs the command-effects key index from the
  user-anonymization API-key history and refuses while a retained key or its
  command effect remains; Reference does not yet purge command evidence.

- Breaking: add the capability/postgres anonymization consumer:
  `UserAnonymizationConfiguration.Capability`,
  `FeatureSet.UserAnonymizationCapability` (Contribute,
  AcknowledgementStatus, ApplyToOwner, ApplicationStatus), its checkpoint
  history and the native-only usable-subject index
  (`StoreSet.UserAnonymizationCapabilityIndexMigrationSource`). It is
  required whenever user anonymization and a capability-issuing feature are
  both composed, and refused without one, so such a graph refuses at
  catalog build until upgraded. To upgrade: set `Capability` (evidence keys
  and batch size) and keep the capability/postgres entry in
  `ConsumerContracts`; apply the `identity_capability_user_anonymization`
  checkpoint history; then run `UserAnonymizationCapabilityIndexMigrationSource`
  through the native runner in the
  `identity_capability_user_anonymization_subject` namespace.

- `APIKey.RetainedRevision` composes with `QuotaReduction` and with
  `PermissionNarrowing`. Retained keys are reduced and narrowed under their
  own revision within the retained lease.
- `APIKey.RetainedRevision` composes with the USER `APIKey.Valkey`
  projection. The cache is given the same retained configuration and passes
  retained keys straight to the primary, never caching them; current keys
  are cached as before. Organization Valkey with a retained revision stays
  refused.

- OTP-enrolled organization owners archive, restore and transfer ownership
  with an action-bound OTP step-up proof. Listing the actions in
  `MFAOTPEnrollmentConfiguration.ActiveStepUp.Native.OrganizationActions`
  selects the go-organization OTP owner profiles under the step-up's
  audience (an audience mismatch is refused with
  `reference_organization_otp_primary`), lets the OTP issuer send those
  challenges, resolves their proof IDs in the OTP proof store, and installs
  the OTP proof-purpose history in its own ledger
  (`MFAOTPOrganizationActionNamespace`, versions 43-45) together with its
  OTP predecessor histories. An OTP-only graph composes these profiles
  without a TOTP step-up. The OTP step-up has no HTTP route yet; its proofs
  come from `FeatureSet.MFAOTPActiveStepUp`.
  Operators: each OTP step-up costs two CredentialMutation risk charges (its
  send and its verify), so the velocity policy's limit must allow at least
  twice the owner actions expected per session and window.

- Add `OrganizationDeletionManifestFor` and
  `OrganizationDeletionExternalConsumersFor`, which take the new
  `OrganizationDeletionOAuth` value: the deletion manifest and external
  consumers of a graph built by a `ComposeStoresWith...` entry point that
  adds the OAuth server (and its OpenID Connect provider), which
  `OrganizationDeletionManifest` leaves out and composition then refuses.
  Each such entry point documents its value; an unknown value is refused
  with `reference_organization_deletion_oauth`.

- Breaking: the deletion closure records an acknowledgement only under its
  own consumer's evidence keys. Each composed consumer the reconciler does
  not run needs its own keys in
  `OrganizationDeletionClosureConfiguration.ExternalConsumerKeys`
  (`OrganizationDeletionExternalConsumers` names them) and must seal with
  them; one sealed with the organization's or another consumer's key is
  forbidden. A composed consumer without keys, an entry for a reconciled or
  uncomposed consumer, or the same key material twice at any version is
  refused with `reference_organization_deletion_consumer_keys`.

- Organization deletion now composes with password/TOTP sign-in; an MFA
  graph with `Organization.Deletion` is no longer refused with
  `reference_organization_profile`. A TOTP-enrolled owner proves the
  deletion plan and the admission with delete-bound TOTP step-ups, so list
  `identity.organization.delete` in
  `MFAEnrollment.ActiveStepUp.OrganizationActions`. A deletion without a
  usable delete TOTP primary (an active step-up whose audience is the
  deletion primary's) is refused with
  `reference_organization_totp_primary`. Without `Deletion` that action
  is still refused with `reference_mfa_organization_delete`. Owners
  without TOTP keep password proofs.

- A BearerSignin password/OTP graph now completes OTP natively with
  bearer-only sessions (`PasswordOTPLoginCompletionConfig.BearerSessions`),
  as password/TOTP does, so a password/OTP session can select an active
  organization. The completion's transport follows the sign-in transport; a
  bearer graph refuses a CSRF key, trusted devices, the phone primary, HTTP
  password sign-in and the HTTP OTP send and verify. Bearer completion has
  no HTTP form.
- A BearerSignin password/security-key graph likewise completes the
  security-key assertion with bearer-only sessions, so a password/
  security-key session can select an active organization. A bearer graph
  refuses a CSRF key, the phone primary, HTTP password sign-in and the
  HTTP security-key options and verify.
- A bearer sign-in graph now refuses every password MFA HTTP route,
  including the password/TOTP verify (email, username and verified-phone
  primaries) and recovery-code use forms
  (`reference_http_mfa_transport`): bearer completion has no HTTP form.

- Breaking: user anonymization erases passkey mapping state. A composition
  that selects `UserAnonymization` beside `Passkey` must set
  `UserAnonymizationConfiguration.Passkey` (current key version and
  retained lifecycle acknowledgement keys) and is refused with
  `reference_user_anonymization_passkey` otherwise; the setting is refused
  without a passkey store. `FeatureSet.UserAnonymizationPasskey` returns the
  passkey consumer worker (`Contribute`, `AcknowledgementStatus`,
  `ApplyToOwner`, `ApplicationStatus`).
  `StoreSet.UserAnonymizationPasskeyMigrationSource` now continues the
  passkey anonymization ledger past the authority index (version 4) with the
  consumer's checkpoint and concurrent subject indexes (5-7, and 8 with
  passkey signup); apply it natively after the Reference plan as before.
  go-passkey/postgres is raised to 9b5a594.

- Breaking: `UserAnonymization.Audit` is required. It holds the audit
  consumer's evidence keys; the audit store is always composed, so every
  cascade would otherwise stay pending on audit. Add
  `FeatureSet.UserAnonymizationAudit`, the worker that erases the free text
  go-audit keeps about the user and applies the audit acknowledgement to the
  identity owner. Admin password set records written before go-audit
  migration 000016 hold their reason inside the record; the worker counts
  them across every password reference, enabled or not, and they leave only
  through retention deletion. Grant the identity primary go-audit's
  `FreeTextPrivilegeSQL` eraser and `UserAnonymizeAuditPrivilegeSQL`;
  startup refuses user anonymization without them. Run `Contribute` on a
  bounded schedule while held records keep a scope pending.
- Breaking: user anonymization erases WebAuthn state. A composition that
  selects `UserAnonymization` beside `Passkey` or `SecurityKeys` must set
  `UserAnonymizationConfiguration.WebAuthn` (current key version and
  retained lifecycle acknowledgement keys) and is refused with
  `reference_user_anonymization_webauthn` without it; setting it without a
  WebAuthn store is refused too. The webauthn worker
  (`FeatureSet.UserAnonymizationWebAuthn`) contributes, acknowledges and
  applies the webauthn consumer to the owner, which selects the
  owner-application chain and with it the identity/email and identity/phone
  owner applications, so such a composition also needs their
  operator-installed anonymization storage (see the owner-chain entry
  below).
  The operator installs the native webauthn anonymization history from
  `StoreSet.UserAnonymizationWebAuthnMigrations` under the
  `UserAnonymizationWebAuthnMigrationNamespace` namespace with a
  non-transactional runner (its indexes are built concurrently); readiness
  reports `schema_incompatible` until it is installed. Retained user
  handles hold only the opaque handle and the anonymized user ID.

- Password compromise now also selects the kernel's status consumer
  acknowledgement ledger (`identity_status_consumer_acknowledgement`,
  version 5502, after the 5500/5501 cascade), and readiness requires it
  beside the compromise evidence and cascade ledgers, including its
  immutability trigger function. Every committed compromise acknowledges its
  synchronous consumers there.

- Breaking: a graph that composes both One Tap and user anonymization now
  requires `UserAnonymizationConfig.OneTap` (its evidence keys) and a
  `UserAnonymizationConfig.ConsumerContracts["identity/oauth/onetap"]` entry;
  construction refuses the graph without them. The identity/oauth/onetap
  consumer erases the user's One Tap link custody:
  `FeatureSet.UserAnonymizationOneTap` returns its worker (Complete,
  AcknowledgementStatus, ApplyToOwner, ApplicationStatus), history
  `identity_onetap_user_anonymization` holds its acknowledgements, and the
  One Tap link grant step is installed with it. Before Initialize, apply
  `StoreSet.UserAnonymizationOneTapIndexMigrationSource` with the native
  runner under `UserAnonymizationOneTapIndexNamespace`; Initialize refuses an
  absent or invalid concurrent index.
- `StoreSet.UserAnonymizationCompositionMigrationSource` and
  `UserAnonymizationCompositionMigrationNamespace` install the composition
  ledger after `MigrationSource` with the native runner. Until it is
  installed, Check reports identity/postgres as MigrationRequired.
- Every graph installs the lifecycle composition ledger (history
  `identity_user_anonymization_composition`, owner identity/postgres, right
  after the shared history in the base identity catalog) and records the
  consumers it composes at Initialize, whether or not it selects user
  anonymization:
  `identity.composed_lifecycle_consumers` and the single-row
  `identity.composition_ledger`, whose `predates_users` records whether
  accounts existed when it was created. Initialize records every lifecycle
  consumer the graph composes, after its other startup checks and before
  any feature serves, under an update of the ledger row. The graph's
  never-composed absence proof (`postgres.UserAnonymizeConsumerAbsence`)
  answers true only for a consumer that no graph on the database recorded
  or installed a history for and whose storage holds no rows for the user;
  it takes FOR SHARE on the ledger row, so a concurrent composition waits.
  Consumers whose storage lives in a configured schema with no default
  (identity/oauth, identity/oauth/onetap, oauth-server, oauth-server/oidc)
  are never proven absent, nor are off-database consumers (their storage
  cannot be searched for the user's rows) or consumers without a
  witnessing native history once the ledger predates the accounts.
  Password signup's identity_registration history records identity/email
  as composed, and the email probes include the email verification
  ledger and its history and tracking tables.
  These limits fail closed: such a consumer stays open and named, so
  settlement stays pending rather than closing on an unproven absence.
  Owner application Apply and Status answer a consumer settlement closed
  as never composed with the terminal
  `UserAnonymizationConsumerNeverComposedError`.

- The velocity prune watermark history (`identity_risk_velocity_prune`) is no
  longer part of the Reference plan, so existing velocity graphs keep
  exactly their installed histories: apply `StoreSet.VelocityPruneMigrationSource`
  with the native runner. Until it exists the velocity prune and the
  identity/risk anonymization wait are unavailable and readiness reports
  `velocity_prune_watermark_missing` as degraded. The risk-owned Reference
  histories were renumbered above the risk prefix (prune 2100, durable
  retention 2101-2104, risk checkpoint 2105); a database that applied the
  earlier numbers needs a fresh migration.

- Admin password set reasons are now kept beside their audit record
  (go-audit migration 16, `audit.record_free_text`); the record holds
  only the `free-text:v1` reference, so anonymization can erase the reason.
  Reference guards audit migration 16. Upgrade note: the role audit appends
  run as needs `auditpg.FreeTextPrivilegeSQL` (EXECUTE on
  `audit.append_record_free_text`); without it a deployment whose audit
  writer is not the migration owner answers admin password set with 503
  `not_committed`. The eraser role grant comes with the audit anonymization
  wiring.
- Breaking: `UserAnonymization.Risk` is required whenever
  `UserAnonymization` is selected, since the risk store is always composed.
  It composes the identity/risk consumer over the graph's risk schema, its
  checkpoint history in the Reference plan, and its owner application when
  another consumer selects the owner chain. The consumer waits after
  admission for the policy's counter window bound (with Valkey velocity, the
  longer Valkey replay horizon) and for the velocity journal or durable
  counter prune. Composition refuses a pool of fewer than two connections
  (`reference_user_anonymization_risk_pool`). `FeatureSet.VelocityRetention`
  runs the same prune as a standalone retention worker. The velocity prune
  watermark and the durable retention column are Reference histories; the two
  durable prune indexes come from `StoreSet.DurableCounterPruneIndexMigrationSource`,
  and readiness reports `durable_counter_prune_index_missing` as degraded
  until they exist.

- Breaking: `UserAnonymizationConfiguration.Authorization` is required with
  user anonymization, because authorization is always composed; a graph
  without it is refused. It composes the kernel authorization owner and the
  `authorization` and `authorization/valkey` owner applications through the
  `UserAnonymizationAuthorization` worker (`Erase`, `CompleteCache`,
  `ApplyToOwner`, `ApplyCacheToOwner` and their status reads). `Erase`
  deletes the user's role assignment, the role-set evidence whose subject is
  the user and the user's authority epoch in every namespace of the tenant;
  `authorization/valkey` is cited NotApplicable. Apply
  `UserAnonymizationAuthorizationMigrationSource` with the native runner
  after Reference's plan, in namespace
  `identity_authorization_user_anonymization`: the acknowledgements, the
  concurrent go-authorization authority subject index and, with
  administrative authorization, the concurrent role-set evidence index.
  `Initialize` and readiness refuse until they are installed and valid. The
  owner-application chain is now composed with every user anonymization, so
  every such graph needs the identity/email and identity/phone owner
  applications and their operator-installed storage.

- `UserAnonymizationConfiguration.PasswordCompletion` selects the native
  identity/password checkpoint and its owner application, through the
  `UserAnonymizationPasswordCompletion` worker (`Complete`,
  `CompletionStatus`, `ApplyToOwner`, `ApplicationStatus`). It implies every
  Password erasure sweep and its cutover history (verifier, sign-in records,
  reauthentication records and MFA primaries) plus the password-change input
  observation history. Each cutover still needs its staged preparation
  committed by an earlier plan, so deploy the four `PreparePassword*` flags
  first; `Initialize` and readiness refuse until every implied history is
  installed. It is opt-in: identity/password is frozen into every cascade, so
  a graph that composes the owner-application chain without it cannot
  complete anonymization. Settlement stays pending for every cascade, and
  `Server.Readiness` stays ready but reports the degradation
  `password_owner_application_missing` until it is selected. The HTTP
  readiness probe does not carry degraded codes.

- Remembered-device sign-in, email and phone, records the durable
  last-login method of its primary, and remembered-device issuance and use
  no longer refuse durable last-login history. Remembered-device sessions
  can read and withdraw their history.

- Username and verified-phone password sign-in record the last-login method
  ("username", "phone-password") when the policy allows it, their TOTP
  completions record "totp", and their routes carry the hint cookie,
  including under username and phone sign-in CAPTCHA.


- Add `WorkerSet.ExpireAbandonedAdminPasswordSetKeys` for a composed
  administrative password set. Composing user anonymization with
  administrative password set now erases a never-started keyed set's sealed
  input with its expiry fence (kernel `EraseExpiredRequestInputs`): the
  graph installs request-key expiry if no selection did, the shared request
  preparation guard split, and the expiry input guard
  (`identity_request_key_expiry_input`); Initialize and readiness refuse
  until it is live.
- Breaking startup prerequisite: any composition that selects the user
  anonymization owner-application chain now requires the operator-installed
  identity/email and identity/phone anonymization storage
  (`EmailAnonymizationRetirementMigrationSource`, email
  `LifecycleCheckpointMigrationSource`, the phone verification history and
  `PhoneAnonymizationMigrationSource`), because the email and phone owner
  applications are implied with the chain. `Initialize` and readiness verify
  its exact shape and refuse with `UserAnonymizationOwnerStorageError`
  (readiness reports `schema_incompatible`); Reference never installs or
  adopts this storage. The owners repeat the check inside each operation.

- Composing the global-authority advance with One Tap now composes One
  Tap's global-cascade consumer: the advance's ledger installs the proxy,
  risk and One Tap acknowledgement-shape steps after 1500 and readiness
  requires them. Call `WorkerSet.AcknowledgeOneTapGlobalCompromise` or
  `AcknowledgeOneTapGlobalLogout` for each committed cascade; One Tap flows
  started before it already fail, so the acknowledgement is proof-only.

- Breaking: a graph that composes the global-authority advance now owns the
  global-consumer acknowledgement-shape chain. Its ledger installs the proxy,
  risk and One Tap suffixes after 1500 (1501-1506), readiness requires them,
  and an install found outside the ledger is refused by name. Stop
  installing `OAuthProxyGlobalConsumerMigrationSource` and
  `RiskGlobalConsumerMigrationSource` yourself on that primary; keep the chain
  listed with `RetainGlobalConsumerShapeHistory` after deselecting the advance.
  A primary that already carries a self-installed suffix is refused at startup
  and is never adopted; the platform is pre-production, so recreate that
  database rather than reconciling it.
- With One Tap composed beside the advance, call
  `WorkerSet.AcknowledgeOneTapGlobalCompromise` or
  `AcknowledgeOneTapGlobalLogout` with the separate operator-owned pool for
  each committed cascade. One Tap flows started before it already fail, so
  the acknowledgement is proof-only.
- `ReconcileOrganizationDeletion` settles the identity/impersonation
  consumer not applicable: impersonation holds no organization authority.
  Set `OrganizationDeletionClosureConfiguration.ImpersonationEvidenceKey`
  when impersonation is composed beside deletion.

- ReconcileOrganizationDeletion observes the scim and scim/organization
  consumers: a deleted organization's SCIM connection that is not deleted
  keeps its consumer pending, and each acknowledges once none blocks it.
  A graph composing SCIM with organization deletion requires
  OrganizationDeletionClosureConfiguration.SCIMEvidenceKey,
  SCIMOrganizationEvidenceKey and SCIMBatchLimit. The SCIM connection
  deletion cascade admits only an active organization, so delete an
  organization's SCIM connections before archiving it: a connection left
  behind keeps the deletion pending, and no SCIM consumer produces a
  limited acknowledgement yet, so a waiver cannot release it. Add
  FeatureSet.OrganizationDeletionWaivers, the privacy administrator's
  waiver of an external consumer's limited unsupported external delete,
  after which the deletion closes as completed locally with an external
  limitation.

- ReconcileOrganizationDeletion runs the identity/delivery consumer. It
  retires the deleted organization's queued invitation payloads, including
  a send a resend replaced, and erases expired ones already with the
  provider; an unexpired one with the provider keeps the deletion pending.
  A graph composing delivery with organization deletion requires delivery
  state tracking and the new OrganizationDeletionClosureConfiguration
  Delivery* keys, batch limit and audit attribution, and installs
  go-organization's invitation delivery index under
  OrganizationDeletionDeliveryMigrationNamespace
  (StoreSet.OrganizationDeletionDeliveryMigrationSource), outside any
  transaction, before readiness. The audit identifiers must be 1..64 of
  [A-Za-z0-9_-]. Keep delivery payload envelope and digest keys until
  every queued invitation intent sealed with them has expired or settled:
  a retired key leaves that organization's deletion pending.

- Phone/password sign-in over HTTPS completes with the account's remembered
  device whenever PhoneSignin.TrustedDeviceUse is selected, and the
  phone-password TOTP completion issues one when PhoneSignin.TOTP selects
  trusted-device issuance. Phone sign-in CAPTCHA composes with remembered
  devices; the device never replaces the CAPTCHA response.

- Add `UserAnonymization.OAuthServer`, which composes the `oauth-server` and
  `oauth-server/oidc` anonymization consumers over every composed OAuth server
  schema, a retained user API-key exchange history included, with their
  owner applications. It is required whenever such a schema is composed.
  `FeatureSet.UserAnonymizationOAuthServer` runs them and
  `StoreSet.UserAnonymizationOAuthServerMigrationSources` returns their
  native-only checkpoint and index histories. Keep the composed OAuth server
  schemas unchanged while an anonymization cascade is pending.

- Email/password sign-in CAPTCHA composes with Session.LastLoginMethod, under
  the same history and TOTP-only MFA rules as without CAPTCHA.

- Organization deletion reconciles the API-key consumers in every graph.
  Without organization-owned keys they settle not applicable after a check
  that no key belongs to the organization (a key found is refused as a
  configuration fault). Organization-owned keys without
  `APIKey.OrganizationArchive` are revoked by
  `OrganizationDeletionClosureConfiguration.APIKeyRevoker`, required in
  exactly that case.
- `ReconcileOrganizationDeletion` now runs the `oauth-server` and
  `oauth-server/oidc` consumers, so an organization deletion in a graph with
  the OAuth server closes instead of pending forever. Set
  `OrganizationDeletionClosureConfiguration.OAuthServerEvidenceKey`,
  `OIDCEvidenceKey` and `OAuthBatchLimit` (1..1000) when those consumers are
  composed. The `oauth-server` consumer revokes the deleted organization's
  API-key exchange grants and membership session-access grants in every
  composed OAuth schema, whichever of that storage it holds; a schema no
  longer composed at all is not swept.
  `StoreSet.OrganizationDeletionOAuthMigrationSources` returns the concurrent
  index histories for the organization API-key exchange schema (selected or
  retained) and the membership session-access schema. Readiness requires
  them: apply each natively, outside a transaction, after the Reference
  histories and before readiness.
- Sign-in CAPTCHA selection also moves the OTP-factor and security-key
  enrollment counters to the selected admission policy, so they compose
  beside CAPTCHA like TOTP enrollment.

- CAPTCHA and MFA can be selected together on email, username and phone
  password sign-in. The CAPTCHA-verified attempt of an enrolled account
  continues to the selected MFA challenge, which consumes the CAPTCHA use;
  completion asks for no CAPTCHA.

- The local baseline OAuth registration issues RFC 9068 ES256 JWT access by
  default and advertises `jwks_uri`; set `accessFormat` to `opaque` in the
  registration file to keep opaque access. With JWT access,
  `provision-oauth-registration` makes the original signing key the durable
  active key, so readiness holds once serving restores it. Public and
  confidential OIDC administration gain `PublishSigningKeys`. Upgrading: an
  existing registration file without `accessFormat` now selects JWT access;
  run `provision-oauth-registration` again before `serve`, or set
  `accessFormat` to `opaque` to keep opaque access.

- Breaking: organization deletion now reconciles the authorization,
  authorization/valkey and audit consumers. `OrganizationDeletionClosureConfiguration`
  requires `AuthorizationEvidenceKey`, `AuthorizationBatchLimit` (1..1000),
  `AuditEvidenceKeys` with `AuditEvidenceKeyVersion`, and
  `AuthorizationCacheEvidenceKey` when the SSO provider deletion
  authorization cache is composed. The reconciler removes the deleted
  organization's grants, fences the composed provider role projection, and
  the closure proves the admission's retained audit in its own Work. The
  organization deletion history gains step 8 (kept admission bindings) and
  audit migration 15 is guarded; the closure Work's role needs
  `OrganizationDeletionAcknowledgementPrivilegeSQL`.
- The ORGANIZATION API-key exchange issuer accepts RFC 9068 JWT access with
  `OAuthOrganizationAPIKeyExchangeConfiguration.AccessSigning`, on the same
  terms as the USER exchange: an ES256 authority covering the access
  lifetime, the HTTP routes with `EmergencyMaximumKeys` and `Degraded` for
  the JWKS route, its own signing migration namespace, `access_signing_custody`
  readiness and `FeatureSet.OAuthOrganizationAPIKeyExchangeAdministration`.
  Its userless access tokens carry the client subject.

- The USER API-key exchange issuer accepts RFC 9068 JWT access: set
  `Protocol.AccessFormat` to JWT with
  `OAuthUserAPIKeyExchangeConfiguration.AccessSigning`, an ES256 authority
  covering the access lifetime, and select `HTTPOAuthUserAPIKeyExchange` with
  `EmergencyMaximumKeys` and `Degraded` for the JWKS route it mounts. The
  signing step installs in its own migration namespace, readiness reports
  `access_signing_custody` until a held key is active, and
  `FeatureSet.OAuthUserAPIKeyExchangeAdministration` installs, publishes and
  activates keys. Opaque access is unchanged.

- Composing password reset, email-OTP reset or phone password reset now
  retains each completion's preparation declaration (kernel
  `RetainResetCompletionDeclarations`), so the abandoned completion
  reconcilers can roll back one lost before its final plan attached. The
  graph installs the counter preparation history and a declaration
  widening copy (`identity_reset_declaration`), plus one copy after each
  selected reset output history (`identity_reset_declaration_reset`,
  `identity_reset_declaration_phone`). Initialize and readiness refuse
  until it is live; readiness reports `reset_declaration_retention_lost`
  when the declaration column is missing, a reset output step ran after
  the last copy, or bytea does not read as hex. Recovery for a plan
  stopped at the phone output validation is in the go-identity postgres
  changelog. Limitation: completions prepared before this release keep no
  declaration and stay unrecoverable when abandoned before plan attachment.
- Add `WorkerSet.ReconcileAbandonedEmailOTPChanges` for abandoned email OTP
  primary change confirmations.
- Register email OTP primary change as an OTP anonymization recoverer.
- Add `WorkerSet.ReconcileAbandonedAdminPasswordSets`: whenever
  administrative password set is composed, the deployment can schedule it
  to roll abandoned native or keyed sets back to an aborted terminal, one
  bounded page per call, keeping the page's cursor.
- The OAuth device issuer accepts RFC 9068 JWT access: set
  `Protocol.AccessFormat` to JWT with `OAuthDeviceConfiguration.AccessSigning`,
  an ES256 authority covering the access lifetime, and select
  `HTTPOAuthDevice` with `EmergencyMaximumKeys` and `Degraded` for the JWKS
  route it mounts. The signing lifecycle installs in its own migration
  namespace, readiness reports `access_signing_custody` until a held key is
  active, and `FeatureSet.OAuthDeviceAdministration` installs, publishes and
  activates keys. Opaque access is unchanged.

- Phone/password MFA over HTTPS: HTTPPhoneSignin delivers the challenge
  whenever PhoneSignin.TOTP is selected, and HTTPMFA.PhonePasswordTOTPVerify
  completes it with X-MFA-Variant: phone-password.

- Register phone change as an OTP anonymization recoverer.
- Register phone enrollment as an OTP anonymization recoverer, so a graph
  with phone enrollment no longer refuses the OTP anonymization worker.

- Add `OneTapConfiguration.Link`: the signed-in One Tap link profile over
  the existing One Tap routes, with direct assertion completion. A
  password-signed-in user starts a link flow with the `X-CSRF-Token` header and
  the callback links the provider identity to them without issuing a session;
  a retried callback after a lost answer is recovered as linked. It installs
  the link grant column and pins http/oauth and oauth/postgres with the link
  mode and flow-bound recovery. The deployment's authorization policy must
  admit a signed-in user (SubjectUser) for `identity.oauth.onetap-start` and
  `identity.oauth.onetap-callback` on `identity.request-admission`, their own
  `identity.user` and `identity.anonymous-flow`, or every link is Forbidden.
  `Link.CSRFKeys` must be session synchronizer keys; `RetainLinkHistory` keeps
  the link grant step listed after Link is deselected.
- Username and verified-phone password sign-in can offer security keys:
  list "security-key" in Username.TOTP.Challenge.AllowedMethods or
  PhoneSignin.TOTP.Challenge.AllowedMethods with SecurityKeys.Assertion
  and Completion selected. The existing assert-options and assert-verify
  routes serve each continuation with the owner whose browser flow began
  it.

- Add `WorkerSet.ReconcileAbandonedEmailOTPResetCompletions`, and register
  email OTP reset as an OTP anonymization recoverer.
- Add `WorkerSet.ReconcileAbandonedPhoneResetCompletions`, and register
  phone password reset as an OTP anonymization recoverer, so a graph with
  phone password reset no longer refuses the OTP anonymization worker.
- Add `WorkerSet.ReconcileAbandonedResetCompletions`, available whenever
  password reset is composed: one bounded page per call of email-link reset
  completions abandoned with an expired lease, rolled back to an aborted
  terminal. The deployment schedules it and keeps the returned cursor.
- Add ComposeStoresWithPasswordSecurityKeySessionRefresh for graphs whose
  password MFA uses security keys, and select security-key rotation on the
  password MFA refresh profiles whenever SecurityKeys.Completion is set.

- MFA completion installs the retired MFA input step, so inputs of expired
  MFA request keys are erased before the acknowledgement.

- Add `UserAnonymization.MFACompletion`: the MFA material worker gains
  SweepSecurityKeys, Complete and CompletionStatus for the native
  identity/mfa acknowledgement, and ApplyToOwner and ApplicationStatus for
  its owner application through the shared owner chain. It requires
  EnableMFAMaterialCleanup and EnableMFAContinuationScopeSweep, selects the
  TOTP URI, step-up, aborted and unattached enrollment output erasers its
  graph needs (refusing them when explicitly disabled), installs the
  acknowledgement table and adds no routes or automatic dispatch. The worker
  also gains SweepRequestInputs for sealed keyed MFA inputs and, on an OTP
  graph, SweepOTPOutputs for OTP send and verify outputs, with their kernel
  disposition histories.

- Add `WorkerSet.DrainDisabledOneTapProviderOrigins`: one bounded page of the
  One Tap provider-disable drain. A deployment that composes the
  provider-disable cascade must schedule it after each committed disable,
  resuming from the returned cursor until exhausted, so a disabled provider's
  pending originals are retired and their custody erased.
- Breaking: every composition with the OTP schema installs the
  `identity_otp_decoy` ledger (`otppg.DecoyChallengeMigrationSource`), which
  every OTP send service requires at startup. Run the new
  `WorkerSet.PurgeExpiredOTPDecoys` on a schedule so the decoy challenges that
  suppressed sends keep do not accumulate.
- HTTP self revoke-one, revoke-other and revoke-all now serve password MFA
  graphs (TOTP, OTP, recovery-code and security-key sessions). Trusted-device
  sessions stay excluded. HTTPS journeys prove a TOTP and a security-key
  session revoke the same user's sessions by ID and cannot revoke another
  user's.
- Breaking: select the OAuth preview clock lead for every preview deployment,
  and require its shape check at readiness in every case. An existing
  preview deployment without it is not ready until Apply installs it. Preview retirement,
  selected directly or through proxy maintenance, now installs
  `oauthpg.ProxyPreviewLeadRetirementMigrationSource` after the clock lead in
  the `identity_social_oauth_preview_lead_retirement` namespace (versions
  2004–2006), which accepts the base or the clock-lead shape check. A
  deployment that already installed the plain preview retirement keeps its
  recorded stages, and the clock lead swaps their shape check. To enable
  preview retirement outside the catalog after the clock lead, apply the lead
  retirement source; the plain one drops the base check by name and fails.
- Add `UserAnonymization.OAuthProxy` and `FeatureSet.UserAnonymizationOAuthProxy`,
  the trusted identity/oauth/proxy worker with its owner application through
  the shared owner chain. User anonymization with `OAuthProxyPreview` now
  requires it. A preview that retains account associations selects the
  applied consumer; one that does not keeps no user-keyed proxy state and
  selects the not-applicable consumer. Both install the proxy acknowledgement
  history after the kernel cascade. The association table stays
  operator-owned: the applied consumer refuses startup and each completion
  unless it exists with the exact `ProxyPreviewAssociationMigrationSource`
  shape.

- Add `UserAnonymization.ImpersonationReasons` and
  `FeatureSet.UserAnonymizationImpersonationReasons`. A composition with the
  impersonation store and user anonymization must select it. Selecting user
  anonymization now installs the full v1-v13 impersonation chain for every
  impersonation profile. Run the worker's `Resume` pass on a bounded schedule,
  at least once per approval lifetime, so scopes held pending by live grants
  complete.
- Breaking: `OrganizationDeletionConfiguration.Profile.Consumers` must name
  exactly the deletion consumers this graph composes
  (`FeatureSet.OrganizationDeletionComposedConsumers`, today only
  `organization`); leaving one out or naming one the graph does not compose
  is refused at composition. Each admitted deletion freezes that manifest
  (step 7 of the `identity_organization_deletion` history adds the frozen
  manifest and the privacy administrator's waivers).
  `FeatureSet.ReconcileOrganizationDeletion` runs every composed consumer,
  the organization's own acknowledgement and closure, in Go only.
  `OrganizationDeletionClosureConfiguration.EvidenceKey` seals the
  organization's acknowledgement.

- Composing user anonymization with password reset, email-OTP reset, phone
  password reset or admin password set now ends aborted completion
  preparation in its terminal write on the password reset and password
  signin coordinators. The two exemption steps register last in the
  migration catalog under `identity_aborted_password_preparation`, and
  Initialize and readiness refuse while the exemption is not live.
- Breaking: add `StoreSet.RiskClockLeadMigrationSource` and
  `RiskClockLeadMigrationNamespace`: the risk clock-lead swaps are an
  independent native history after `MigrationSource`. A deployment that
  installs `MigrationSource` with the native runner installs this source in
  its namespace too; until then Check reports `identity/risk/postgres` as
  `MigrationRequired`, server readiness denies with `schema_incompatible`,
  and velocity recovery stays unavailable when
  `VelocityStoreConfiguration.PublicationLifecycle` is set. Plan and Apply
  include it. Apply's discovery no longer reads the clock-lead readiness
  guards as collision guards, so those guards no longer make Apply over a
  single-connection pool wait for a second connection; other collision guards
  still read through the pool. Check still reports an unrecorded clock-lead
  CHECK as incompatible.

- Add `UserAnonymization.OAuth` and `FeatureSet.UserAnonymizationOAuth`,
  the trusted identity/oauth erasure worker: Complete crypto-erases the
  user's provider custody and records its signed acknowledgement, and
  ApplyToOwner records it with the identity owner through the shared
  all-consumer owner chain. User anonymization with `SocialOAuth` now
  requires it, and it requires `SocialOAuth` with unlink revocation
  history. It installs the oauth/postgres anonymization history after the
  kernel cascade and adds no routes or automatic dispatch.

- Any composition that records an anonymization owner application now
  installs the whole owner-application chain in one fixed order: the
  applications table, the cache, locale and MFA allowances, then the
  all-consumer widening. Startup and readiness call
  `RequireUserAnonymizeConsumerOwners`, and the migration catalog refuses a
  per-consumer application history placed after the widening.
- Add `UserAnonymizationConfiguration.OTPCompletion` and
  `FeatureSet.UserAnonymizationOTPCompletion`: the identity/otp anonymization
  worker settles each pending OTP consuming command through the composed
  service owning its operation, then erases the user's OTP custody and records
  the acknowledgement. Startup refuses it while a composed OTP consuming owner
  has no recoverer.

- Freeze a session schema's MFA record lineage once its clock lead is
  applied, and keep the applied clock lead in the catalog from its installed
  CHECK. Enabling a session record feature afterwards (passkey MFA, trusted
  device, security key, phone OTP MFA, organization MFA password) is refused
  before any SQL runs with `reference_mfa_clock_lead_frozen`. There is no
  down migration, and rolling code back past the cutover is an outage; select
  every record feature before the clock lead is first applied. Readiness
  reports any missing, wrong or replaced clock-lead pair as
  `schema_incompatible`. See the README section on the MFA session record
  clock lead for recovery.

- Add `APIKey.PermissionNarrowing` and `WorkerSet.NarrowAPIKeyPermissions`:
  a scheduled page of the API-key permission narrowing sweep, for user keys
  and, with `OrganizationOwned`, organization keys.

- The Reference organization deletion proof also deletes an isolated
  organization fixture through identitytest's `IdentitytestOrganizationDelete`
  and a test deleter that drives the real archive, legal hold, plan,
  admission, acknowledgement and closure owners: Completed, then Completed
  on repeat, Absent for an unknown organization.

- Judge the MFA sign-in steps (TOTP and recovery-code check, password OTP
  send and completion, security-key completion, trusted-device use) at the latest of the reading and
  the continuation, pre-auth flow and native send stamps, each within
  `identity.MaximumStampLead`, so a step reading database time no longer
  refuses a continuation the application clock stamped ahead of it, or the
  reverse.

- `SecurityKeyConfiguration.Completion` and
  `HTTPMFAConfiguration.PasswordSecurityKeyVerify` select security-key login
  completion at `POST /v1/mfa/security-key-assert-verify`. The assertion,
  the ceremony and child consumption, the continuation completion and the
  session commit in one transaction; a retry returns metadata only.
  `FeatureSet.MFASecurityKeyCompletion` exposes the composed service. The
  graph installs the security-key session record history (schemas 23 and 24)
  after the password MFA session history. PasswordSignin MFA offering
  "security-key" now requires SecurityKeys.Assertion and
  SecurityKeys.Completion, so every offered continuation can complete.

- JWT access issuers (workload and OIDC) refuse at composition a signing
  authority whose maximum TTL is shorter than `Protocol.AccessTTL`; before,
  every issuance failed at runtime.

- Passkey sign-in now records a WebAuthn clone verdict as a kernel credential
  compromise, so selecting it also selects the shared
  `identity_credential_compromise` migration ledger at version 10000, and
  readiness requires it. A deployment that already selects password compromise
  installs nothing new; one with only passkey sign-in must apply that step
  before upgrading.

- The Reference proves over HTTPS that a Magic-link request for an
  unregistered address answers, throttles and journals exactly like one for
  a registered address, and that a throttled request keeps the earlier link.
- SAML provider registration over HTTPS accepts a submitted IdP metadata
  document, and the Reference proves it stores the imported IdP fields with
  the document's digest pinned.
- The confidential and public OIDC profiles support RFC 9068 JWT access:
  set `Protocol.AccessFormat` to `AccessFormatJWT` and `Discovery.JWKSURI` to
  the canonical `/.well-known/jwks.json`. Tokens are signed by the issuer's
  existing `SigningAuthority`, served by the OIDC child's JWKS route, and
  carry the ID token's sub. JWT access requires the HTTP profile, and
  readiness reports `access_signing_custody` until this process holds the
  durably selected key.

- The Magic-link public-error locale proof now classifies the journey's
  unknown-flow requests strictly: five definite 403 denials, then one
  transport 429. Every other request error must still be the language
  conflict.
- Breaking: `OrganizationDeletionConfiguration.Closure` is required. It
  selects the deployment reconciler (service account and authorization for
  `organization.deletion.close`) that records consumer acknowledgements and
  closes admitted deletions through `FeatureSet.OrganizationDeletionClosure`,
  in Go only. The closure tables append to the `identity_organization_deletion`
  history as step 6. A closed deletion leaves a final tombstone whose former
  sole owner can be deleted.

- `SecurityKeyConfiguration.Assertion` and
  `HTTPMFAConfiguration.PasswordSecurityKeyOptions` select security-key
  assertion options for a password-MFA continuation at
  `POST /v1/mfa/security-key-assert-options`. The Reference authenticates the
  continuation, flow cookie, primary, directory and policy authority, as for
  an OTP send, and requires PasswordSignin MFA to allow "security-key".
  `FeatureSet.MFASecurityKeyAssertion` exposes the composed service.
  PasswordSignin MFA may offer "security-key" only with SecurityKeys
  selected.

- Judge the administrator status freshness of a password+TOTP session at
  the latest of the service clock, the session's stamps and the factor's
  `VerifiedAt`, and audit freshness with `Session.LifetimeAcross`, so a
  session the database stamped up to `identity.MaximumStampLead` ahead is
  admitted.

- Wire phone password reset `Request.Suppression`. Selecting it requires
  preparation provenance and the user-anonymization phone reset request-input
  and historical-input retirement histories; composition refuses it otherwise.
  The kernel suppression steps install in the native-only
  `PhonePasswordResetSuppressionMigrationNamespace`, exposed by
  `StoreSet.PhonePasswordResetSuppressionMigrationSource`, and the risk
  issued-evidence suppression steps in the Reference plan, each behind its v1
  guards. Initialize runs the native suppression storage check. Add
  `HTTPPhonePasswordResetConfiguration.ReportSendLimited`, which answers a
  send-limited request with 429 and Retry-After; composition refuses it
  without Suppression, since only registered numbers are limited then, and
  Initialize refuses it unless, for every configured tenant, the risk
  coordinator's query and admission policies allow `identity.risk.evaluate`
  on `identity.anonymous-flow` and `identity.user` and the command query
  policy allows `identity.phone.password-reset-request` on
  `identity.anonymous-flow`.

- `StoreConfiguration.PasswordCompromise` (`PasswordCompromiseConfiguration`)
  selects the native password compromise owner, reached through
  `FeatureSet.PasswordCompromise` and `PasswordCompromiseService`
  (`MarkCompromised`, `Recover`). It requires `PasswordSignin` and the
  canonical link `PasswordReset` and is refused without them: an email-code
  reset never restores a compromised password, so without the link reset a
  compromised user would have no way back. No route is mounted, as v1 lists no
  operation for `identity.password.mark-compromised`. The selection adds the
  kernel's credential-compromise evidence as the independent
  `identity_credential_compromise` migration ledger at version 10000, and
  readiness requires it.
- `PasswordCompromiseConfiguration.Cascade` selects the v1 password compromise
  cascade policy each compromise admits in its own commit, and
  `PasswordCompromiseResult.CascadeID` names it. The selection adds the
  `identity_password_compromise_cascade` ledger at 5500/5501 after the native
  cascade storage prefix (phone removal 1900, phone change 1901, factor reset
  5400/5401), which it selects whenever it is missing, so those can never
  follow the compromise cascade.

- `SSODomainVerificationConfiguration.HTTPSEngine` optionally admits the
  HTTPS well-known domain proof method. Domain challenge and verify bodies
  carry `method`; the Reference proves the HTTPS journey end to end with the
  real bounded fetcher: a redirect to another host or a 500 never proves the
  domain, and only the exact published body commits an HTTPS proof.
  A provider holds one pending domain, so an HTTPS claim needs its own
  pending provider.

- Select CAPTCHA on `POST /v1/phone/signin` with
  `PhoneOTPSigninConfiguration.Captcha`. The SMS-code signin then requires
  `captchaToken`, verifies it before the code and consumes it with the
  session; it cannot yet be combined with `TOTP`.

- Breaking: go-oauth-server 74ed1a2 never emits a raw user ID as an
  external sub. The workload, device, session-access and both API key
  exchange profiles gain `AccessSubjectKey`, required with JWT access or
  owning-client introspection and never rotated; they use the keyed subject
  source. The OIDC profiles use the projected source, so introspection and
  JWT access report the ID token's sub. Introspection now reports an opaque
  sub for user grants, the machine identity for workloads (including the
  workload JWT `sub`, previously `client:<id>`), and `client:<id>` for
  organization keys. Existing deployments of those profiles that use JWT
  access or introspection must supply a new dedicated `AccessSubjectKey`
  (not the intent key or a token digest key) or composition fails. Resource
  servers that map an introspected or JWT `sub` to an internal user ID must
  change: `sub` no longer carries it.

- A BearerSignin password/TOTP graph now completes TOTP natively with
  bearer-only sessions (`MagicLinkTOTPCompletionConfig.BearerSessions`), so
  they can select an active organization. The completion's transport follows
  the sign-in transport explicitly; a bearer graph refuses CSRF, trusted
  devices, the phone primary, HTTP sign-in, and the cookie-only recovery-code
  and OTP completions. Bearer completion has no HTTP form.

- The composed SSO enforcement update serves the v1 browser request through
  `EnforcementUpdateKeyedService.Update`, so one update can require SSO for
  several verified domains, each on its own enabled provider.

- `SSOEnforcementUpdateConfiguration.MaximumProviders` sets the enforcement
  router's provider window per organization, disabled rows included. Zero
  selects `DefaultSSOEnforcementMaximumProviders` (128, the v1 domain bound);
  above 128 is refused. The composed router previously read one provider, so
  a v1 update could enforce only one domain in an organization with one
  provider; each enforced domain needs its own enabled provider.

- Compose `GET /v1/user/get` and `GET /v1/user/list` behind
  `UserStatusAdministration.Directory` and `HTTPUserStatusAdministration.Get`
  and `.List`, on the shared administrative quota. An unknown user, a user
  outside the mapped tenant and a refused target return the same 404.

- `OrganizationConfiguration.Deletion` selects native organization deletion
  up to deletion-pending: the identity.organization.delete password action
  (same audience as Lifecycle, which it requires), the deletion consumer
  manifest and the membership-free legal-hold administrator. It installs the
  `identity_organization_deletion` history (legal hold, deletion cascade,
  plan index with its transactional unique lookup) and the
  `identity_organization_deletion_actions` password purpose. It refuses graphs
  whose password history already replaced the lifecycle predicate
  (anonymous upgrade, passkey password, user anonymization).
  `HTTPOrganization.DeletionPlan` and `Delete` select the HTTPS routes, and
  `FeatureSet.OrganizationLegalHolds` returns the Go-only hold owner.
  `OrganizationDeletionConfiguration.CascadeKey` is the required plan-route
  deployment secret, and the no-database deletion checks run at startup.

- Provider-deletion session storage now uses the native order-independent
  purpose-guard selector. Selecting enterprise OIDC or SAML logout before or
  after provider deletion no longer changes the installed history's SQL or
  checksum, which `BuildStatus` used to report as incompatible. The guard
  accepts any known purpose-guard name that admits the deletion purpose,
  and readiness treats it as one of the mutually exclusive purpose guards.
  A database that applied the earlier provider-deletion session steps
  (versions 1 and 2) is marked `MigrationIncompatible` and refuses to boot
  until its ledger checksums are repaired. This is pre-release and no
  deployed environment has applied those steps. Pins session/postgres
  ba1865c4.

- OTP send and Magic-link request report a journaled risk denial as 403
  `denied` and a risk throttle as 429 `rate_limited` with `Retry-After`; a
  same-key retry returns the same refusal. Localized OTP send catalogs need
  `identity.otp.send.denied`.

- The selected Magic-link CAPTCHA request reports a provider rejection as 403
  `captcha_rejected`; the same key then succeeds with a new token.

- Breaking for consumers: `SelfDeletionConfiguration.Organizations` is
  required, with the same `OrganizationsShared`/`OrganizationsAbsent`
  choice as administrator user deletion. Self-service deletion now refuses
  the sole owner of an organization in any state with 409 `sole_owner`, on
  request and again on confirmation, through the same ownership port as
  administrator deletion. Shared organizations make the organization
  owner's base history required for readiness, as for administrator
  deletion.

- Prove over PostgreSQL that redeeming a used break-glass grant, with its
  original command or a new one, gets the same refusal as a never-issued
  grant (forged or validly signed but never committed), both natively and
  over HTTPS with an identical status and body, so a retry cannot tell
  whether the grant was used. Pins go-sso/postgres 1ab2017.

- The workload issuer supports RFC 9068 JWT access. Set
  `Protocol.AccessFormat` to `AccessFormatJWT`, `OAuthWorkloadConfiguration.AccessSigning`
  to its ES256 authority, and the HTTP JWKS rate owner
  (`EmergencyMaximumKeys`, `Degraded`). The issuer then mounts its only JWKS
  route bound to that authority and store, installs the signing lifecycle in
  its own migration namespace, and `FeatureSet.OAuthWorkloadAdministration`
  publishes, installs and activates keys. JWT access requires the HTTP
  profile. Private signing custody is per process: after a restart the
  issuer reports `access_signing_custody` and is not ready until the
  selected key is installed and activated again. Opaque access is
  unchanged.

- Administrator user delete now refuses the sole owner of an organization in
  any state, archived and deletion-pending included, not only an active one.
  Deleting an archived organization's sole owner would leave nobody able to
  delete that organization.

- `HTTPSocialOAuthConfiguration.FormPost` mounts the form_post callback for
  a provider whose profile selects form_post, installs its migration and
  admits the provider's cross-site POST from its exact issuer origin. Such a
  provider completes only there: the query callback, linking, token and
  popup modes are refused for it.

- Breaking for consumers: go-oauth-server is pinned at b987232, where
  `oauth.Config.AccessFormat` is required. Set `oauth.AccessFormatOpaque` to
  keep opaque access tokens; every Reference configuration selects it.

- Organizations now compose with password/TOTP sign-in: completed TOTP
  sessions and single-factor password sessions both mutate organizations.
  In an MFA graph, active selection, active team selection, owner transfer
  and lifecycle are still refused (`reference_organization_profile`).

- Expose the administrative MFA reset over HTTPS with
  `StoreConfiguration.HTTPAdminMFAReset`, mounted on `AdminMFAResetService`.
  It needs `AdminMFAReset`, `Session` and `HTTPRate`, and an explicit
  `Timeout` of 1ms to 5s. A stale expected factor authority, a spent
  approval or an approval for another intent is a 403 denial.

- Install the platform bootstrap record (migration 10500) with the admin
  authorization histories, so deploy tooling can make the deployment's first
  platform administrator through `PlatformCatalogSetup.BootstrapAdministrator`.
  No route or serving-graph handle reaches it.

- A self-service deletion confirmation refused inside its Work answers 403
  and spends that confirmation, and repeating it replays the 403; the user
  requests deletion again. An outage inside its Work answers 202 and keeps
  the confirmation reserved, so repeating the same confirmation completes
  it. The confirmation's rate budget is keyed on the origin request.

- Document the OTP send CAPTCHA profile in `otp_send_captcha.md`, including
  its rollout note.

- Compose CAPTCHA-required email OTP send with
  `ComposeStoresWithOTPSendCaptcha` and `FeatureSet.OTPSendCaptcha`. The HTTPS
  send route then requires `captchaToken`. The OTP coordinator needs an
  explicit `QueryPolicy`, and plain Send fails closed.

- Select self-service deletion with `StoreConfiguration.SelfDeletion`: the
  fresh single-factor password-cookie profile over the native
  `DeletionService`, with `SelfDeletion.HTTP` serving POST
  `/v1/deletion/request` and POST `/v1/deletion/confirm` in the core
  identity feature. A request takes the `/v1/password/verify` proof for
  action `identity.deletion.request`; its command ID is derived from the
  Idempotency-Key and session under `KeyAuthority`, so a keyed replay
  returns the receipt without a new confirmation. A confirmation rebuilds
  the request intent from the grant's issuance origin and is refused unless
  it is byte for byte the one the grant binds. A confirmation after the
  session is dead answers 401; no receipt is disclosed. It requires
  `Session`, cookie `PasswordVerification` with a target for the proof
  audience, and `UserAnonymization`. The `identity_user_deletion` history
  now carries the deletion admission (10500) for either deletion profile;
  the password proof consumption (10510–10512), stacked on the
  anonymization consumption, has its own `identity_user_self_deletion`
  history, so either profile can be enabled after the other. Startup
  refuses query and admission policies with different versions or another
  authorization service, and a policy no request command could carry.

- The password MFA login OTP send refuses a send inside the factor's
  resend interval or over its hourly limit as `otp.SendLimitedError`
  (HTTP 429 with Retry-After).

- Compose keyed `POST /v1/user/create` behind
  `UserStatusAdministration.Create` and `HTTPUserStatusAdministration.Create`.
  The new user's ID is derived from the request key's CommandID with
  `CreateUserIDKey`; rotating that key makes a retry of an earlier key
  conflict instead of creating a second user.

- Add `AdminAuthorizationConfiguration.UserDelete` and
  `HTTPAdminAuthorizationConfiguration.UserDelete`: the native admin user
  deletion owner and POST `/v1/admin/user-delete`, with the same in-Work
  administrator session recheck as the role set. It requires
  `UserAnonymization` and a complete identity_delete consumer manifest,
  retention policy and reason set, validated at startup, and installs the
  deletion admission schema and admin deletion receipt in the new
  `identity_user_deletion` migration namespace after the anonymization
  fence. `AdminUserDeleteConfiguration.Organizations` declares where
  organizations live: `OrganizationsShared` reads the organization owner's
  tables, whose base history is then a required native-only migration
  (`OrganizationMigrationNamespace`) unless this graph composes that owner;
  `OrganizationsAbsent` deliberately declares none. The check share-locks
  every active membership of the target with its organization, so a
  promotion or owner transfer to the target waits for the deletion, and a
  target with more than 200 active memberships is refused as
  `ownership_unbounded`.
- Install the built-in platform catalog upgrade history in the admin
  authorization migrations. Deploy tooling runs
  `PlatformCatalogSetup.UpgradeBuiltins` on every release, after
  `InitializeCatalog`.

- Serve the platform catalog routes (permission statement and role create,
  update and delete) on the control-plane tenant when
  `HTTPAdminAuthorizationConfiguration.Platform` is set, with
  `AdminAuthorizationConfiguration.ControlPlaneTenantID`. Each command
  rechecks the administrator's session and request intent inside its Work.
  Adds the platform deletion history at migration 10400.

- `HTTPSocialOAuthConfiguration.Popup` mounts popup signin: the popup mode
  of signin-start, the popup result page at the callback and
  `POST /v1/oauth/popup-complete`. It requires SigninStart and
  existing-account Signin without Signup.

- Add `StoreConfiguration.AdminAuthorization`: the administrative role set
  and permission check owners over one platform authorization catalog, and
  their `/v1/admin/user-role-set` and `/v1/admin/permission-check` routes.
  The role set adapter rechecks the administrator's session, stored CSRF
  synchronizer and bound request intent inside the role set's Work; HTTP
  only reaches that admission-checked entry point. Role sets charge the
  shared administrative quota and permission checks rate.safe. The role
  assignment, platform catalog and role impact migrations install in one
  chain. Reference never seeds the catalog: until deploy tooling runs
  `postgres.PlatformCatalogSetup`, both routes answer unavailable.

- Durable last-login history records successful email OTP signins as
  `email-otp` when the policy allows it, and refuses a policy naming any
  method no wired signin records.

- Add the opt-in `HTTPSocialOAuth.LinkToken` selection: token-mode link-start
  and `POST /v1/account/link-token` for signed-in platform clients that
  present a generic OIDC provider ID token. It requires `LinkStart` and a
  provider with platform audiences.

- Add `FeatureSet.Localization()`, the direct `identity.i18n.resolve`
  operation over the selected resolver: caller-supplied locale inputs, the
  configured fallback for an empty default, and a localized envelope keeping
  machine code, message ID and the original error chain.

- `StoreSet.RecoverVelocity` probes the velocity endpoint once with
  `riskvalkey.VelocityRecovery.CheckTopology` before recovery and refuses a
  topology mismatch (such as a standalone profile against a primary with
  replicas) without retiring the native owner. Server readiness reports
  `velocity_topology` while the probe fails; results are reused for 5s.

- Prove over HTTPS and PostgreSQL that password-proof passkey delete with a
  fresh key for the caller's own removed key reports already-deleted while
  the original key keeps its committed metadata.

- Add `FeatureSet.RecordDeliveryReceipt` and `FeatureSet.ReconcileDelivery`:
  signed provider receipts and outcome reconciliation for user-bound and
  flow-bound deliveries. Grant the provider service account
  `identity.user/<user>` or `identity.anonymous-flow/<flow>` by subject kind.

- Add `StoreConfiguration.OperationHooks`: one `identity.HookRunner` on
  password signup and email OTP send. A rejection is `403 rejected` with
  nothing written; After observes each outcome once, replays included.

- Prove over HTTPS and PostgreSQL that session-bound passkey delete options
  for the caller's own removed key report already-deleted, while an unknown
  reference, another user's revoked reference and the caller's own active
  reference keep their denials or normal path. The route's existing CSRF and
  Origin denials run before this state is read.

- The keyed HTTPS break-glass issue passes the optional `expiresAt` through to
  the native owner, which binds it into the original request and replays an
  exact retry even after a shortened grant expired.

- Add the opt-in `HTTPSocialOAuth.SigninToken` selection: token-mode
  signin-start and `POST /v1/oauth/signin-token` for platform clients that
  present a generic OIDC provider ID token. It requires `SigninStart`,
  existing-account signin without signup and a provider with platform
  audiences, with PostgreSQL and HTTPS proofs of success, one-use replay
  refusal and cross-mode refusal in both directions.

- Add `StoreSet.RiskGlobalCascade`, the identity/risk consumer of the
  global compromise and logout cascades over the store set's own velocity
  journal and native owner. `Checkpoint` records a sealed observation of
  every configured tenant's activated velocity pair; `Acknowledge` records
  the identity/risk consumer once every tenant is checkpointed and every risk
  schema, `RiskSchemas`, passes the no-global-binding proof. `Checkpoint`
  attempts every tenant, records each it can and returns
  `identity.UnavailableError` for an inactive one. Durable store sets are
  refused; `Close` drains in-flight calls.

- Opt into keyed administrative field updates with
  `UserStatusAdministration.UpdateAdmin` and
  `HTTPUserStatusAdministration.UpdateAdmin`.

- Opt into keyed administrator suspend and restore with
  `HTTPUserStatusAdministration.Suspend`/`.Restore` over the existing status
  owner, quota and original-session authentication.

- Opt into `GET /v1/otp/check` with `HTTPEmailSigninConfiguration.Check`,
  composing the native check owner over the graph's own Send owner and a
  `rate.verify` limiter. False mounts no check route.

- Select native member role and team sets through `Organization.MemberRoles`
  and serve them on the selected member.update route through
  `HTTPOrganization.MemberUpdateRoles`.

- Install `EnforcementPolicyDomainsMigrationSource` (version 3 of the SSO
  enforcement history) and pin go-sso postgres with recorded enforcement
  domains. The HTTPS enforcement-update disable now carries the current
  domain; a different domain is a conflict. The required-SSO password denial
  test now expects the concealed wrong-password result, since password sign-in
  hides failures after a matched password.

- Opt into one retained API-key configuration revision with
  `APIKeyConfiguration.RetainedRevision`, its own migration history and the
  trusted `FeatureSet.AdoptAPIKeyConfigurationRevision` step before startup.
  User-deletion revocation covers keys of both revisions and tenants provisioned
  directly at the current revision. It cannot be combined with Valkey
  projections or quota reduction. After adoption, confirm each tenant with
  `apikey/postgres` `Service.CheckRevisionMigration` before startup.
- The `apikey/postgres` pin also changes verification without a retained
  revision selected: verification reads current configuration authority once
  more before returning a principal, replay of an unlimited original under a
  disabled configuration returns an undisclosed unknown outcome instead of its
  committed receipt, and expiry and user deletion decode each key row under
  its own stored revision.
- Let signup and password signin CAPTCHA opt into the managed site with
  `ManagedSite`, so the served verifier is admitted only while the committed
  configuration revision names it.

- Add `VelocityPublicationLifecycleConfiguration.UnavailableLifecycle`, which
  makes every velocity acquisition withdraw an ended publication head once
  through the canonical outbox (`risk_valkey.epoch_unavailable.v1`) with its
  `identity.risk_valkey.retire_epoch` audit. Install
  `VelocityUnavailableLifecycleMigrationSource` (versions 1017 and 1018) in
  `VelocityUnavailableLifecycleMigrationNamespace`; recovery also requires
  the canonical outbox index. An outbox outage refuses acquisition;
  `RetainUnavailableLifecycleHistory` keeps the history when deselected. Pin
  risk/postgres with the withdrawal, root with the retirement event, and the
  canonical outbox, whose exported `CanonicalLifecycleIndexSQL` the readiness
  gate runs.

- Add `StoreConfiguration.SecurityKeys`, the one selection of security-key
  MFA storage for the whole graph. It sets `FactorProfiles.SecurityKeys` on
  TOTP and OTP enrollment, their disable, the email-OTP reset fences and
  administrative reset, which then erases confirmed security keys and revokes
  their credentials. It installs the WebAuthn protocol history with its
  security-key effect extension (module `webauthn/postgres`) and the factor
  history in `SecurityKeyMFAMigrationNamespace`. Apply that history from
  `StoreSet.SecurityKeyMFAMigrations` with the native runner after
  `ReferenceMigrationApply` and before `Initialize`: its subject index is
  built CONCURRENTLY. No enrollment or sign-in route is selected yet.
  `MFAEnrollment.Native.Profiles` and `MFAOTPEnrollment.Native.Profiles` must
  be left zero; the graph supplies them and refuses caller-set profiles.
  `SecurityKeys` with `AdminMFAReset` requires OTP factor storage, which the
  graph installs.
- Every MFA owner now counts pending OTP factors whenever the graph installs
  OTP factor storage, so TOTP enrollment and replacement share the one limit
  of eight with OTP and security keys. A composed graph whose OTP storage and
  selection disagree is refused at migration planning. This deliberately
  tightens existing TOTP and OTP deployments: TOTP enrollment and replacement
  are now refused once eight pending factors of either method are live.

- Opt into old-address-confirmed email change with
  `EmailConfiguration.CurrentAddress` and `HTTPEmailRequests.CurrentAddressChange`
  over the keyed native owner. The existing change-confirm route promotes the
  new address; unselected graphs expose no current-address stage.

- Add `ComposeStoresWithOAuthResourceVerification` and
  `FeatureSet.VerifyOAuthResourceAccess`. The human code exchange issuer's
  origin becomes the protected resource of one configured Basic human client:
  native code-grant access tokens verify in process, and the same verifier's
  RFC 9728 document is served at `/.well-known/oauth-protected-resource`.

- Add `VelocityPublicationLifecycleConfiguration.ReplayCompletion`, which
  records each recovery lease generation's replay completion and its
  `risk_valkey.replay_completed.v1` event through the canonical outbox in the
  covered closure. Install `VelocityReplayCompletionMigrationSource` (versions
  1015 and 1016) in `VelocityReplayCompletionMigrationNamespace`; recovery
  also requires a valid `velocity_epoch_tenant_lineage` index.
  `RetainReplayCompletionHistory` keeps the history when unselected. Pin
  risk/postgres and the canonical outbox with the replay completion arm.

- Add `ComposeStoresWithOAuthServerDiscovery`, which mounts RFC 8414
  authorization-server metadata at `/.well-known/oauth-authorization-server`
  on the selected managed Basic or public HTTPS issuer. It serves the native
  discovery projection under the shared safe-read admission. Other routes are
  unchanged.

- Let `SSOProviderCredentialsConfiguration.EnabledCutover` also select the
  OAuth2 and SAML SP-signing credentials routes. Each composes the native aware
  browser copy only for an `enabled-immediate` request; revoke OAuth2 grants
  before a cutover, because pre-cutover grants can no longer be refreshed or
  revoked.

- Add `SSOProviderUpdateConfiguration.SAMLTrustedOrigin` so the browser
  provider-update route also accepts the static SAML profile (IdP
  HTTP-Redirect endpoint and mapping only) for providers registered under that
  SP origin, revalidated with `saml.ValidateRegistration`. Unselected routes are
  unchanged.

- Add `SSOProviderCredentialsConfiguration.EnabledCutover` for the browser
  credentials route. It accepts overlap mode `enabled-immediate` for an
  already-enabled static OIDC provider and composes the native aware browser
  service; OAuth2/SAML compositions reject it and unselected routes are
  unchanged.

- Prove velocity digest-key rotation across an owner replacement on real
  Valkey: after rotating to a new key version that retains the old one, the
  original window keeps counting; removing the old version while replayed
  history names it refuses recovery with `risk.ErrInvalidCounterCommand`
  instead of resetting counters, and a tenant without old-key history still
  recovers. Retiring an old key remains unproven.

- Prove velocity admission on the native replicated-primary and
  cluster-single-shard Valkey topologies through `StoreConfiguration.Velocity`,
  each failing closed after a real topology loss (replica detach, cluster epoch
  change). Pin risk/valkey with both profiles.

- Select the canonical identity outbox history for native lifecycle owners
  with `StoreConfiguration.CanonicalLifecycleOutboxHistory`, and let the local
  baseline screen signup, reset and change through the managed HIBP lifecycle
  with `--hibp-lifecycle`. The selection is one-way once migrated.

- Opt into a [managed HIBP lifecycle](hibp_lifecycle.md): one composition of
  the native cache-reset, configuration and risk-policy owners with production
  audit and canonical outbox, its migration source, and the current-policy
  screening that password flows can use. Screening refuses a disabled or
  missing directory tenant, uses the current configuration's Client, and its
  signal normalization, audit attribution and fences follow the native risk
  policy; the flow's own risk decision keeps its startup policy.

- Add `FeatureSet.CanonicalSessionFamilyCachePublisher`, a wrapper for the
  deployment's outbox relay publisher. It publishes every envelope first, then
  applies each served `session_family.revoked.v1` event to the Valkey cache and
  returns any Apply error so the relay retries. Revoked families leave the cache
  about one relay poll after revocation.

- Fence HIBP configuration screening on the whole native current
  observation, including the kernel directory versions, before and after
  provider IO, so a tenant disable and restore or a global epoch bump during IO
  denies. Pin risk/postgres with tenant disablement; the executor now needs
  `GlobalAuthorityID` and seeded directory authority for each HIBP tenant.

- Opt into [managed CAPTCHA configuration](captcha_configuration_successor.md)
  revisions 1 to 2 and 2 to 3 through the original native command, audit,
  canonical outbox, migration and recovery owners. No HTTP or provider calls.

- Opt into the original guarded canonical session-family action and graph-owned
  TLS cache confirmation, with retained native history and trusted-worker
  CheckReplay/Apply/Status. `HTTPSession.FamilyReplayRevocation` runs the guard
  on the existing refresh route, so a replayed rotated-away cookie revokes its
  whole family. Single-session selection and original expiry stay unchanged.

- Send the required password-change `sessionDisposition` from the baseline
  exercise (`revoke-all`, its startup minimum) and prove request-selected
  revoke-other over HTTPS and PostgreSQL: the source session survives, an
  independent session is revoked, a weaker selection is denied before HIBP
  screening and a changed selection under the original key conflicts.

- Serve the static and custom role directory on the selected HTTP role list
  through `HTTPOrganization.RoleListDirectory`.

- Publish the selected passkey registration algorithms in OpenAPI from the
  native `Protocol.Algorithms`; the default documents only ES256.

- Exercise explicitly selected RS256 passkey compatibility through the
  public HTTPS signup, signin and current-session management graph, and deny
  RSA registration under the default ES256 profile. No algorithm fallback or
  HTTP surface is added.

- Compose explicitly enabled durable HTTP last-method preferences with the
  original password/TOTP keyed command owner, retaining current cookie/CSRF,
  Origin, original-key replay and ordinary default behavior.

- Select public pairwise issuer/client metadata updates through the existing
  HTTPS, subject-key, bearer locator and native management owners, retaining
  stable subjects, no-secret custody and original keyed recovery.

- Opt the existing managed SCIM reconciliation route into one exact native
  Group source add/repair through the registered SSO contributor. Preserve
  original candidate/replay custody, independent local/source grants and the
  separate default and withdrawal profiles.

- Opt into HIBP current native risk-policy/configuration composition through
  the existing Client switch/drain owner and original observation dependencies.
  Preserve cached age and current native assessment without a shadow policy,
  cache, store or default activation.

- Opt into retained original MagicLink request profiles for authenticated
  historical signup refusal, preserving installed signup history without
  enabling current signup. Current graph risk/callback/query owners remain
  authoritative; existing HTTPS consumption distinguishes `signup_disabled`
  and real fresh `risk_denied` without credentials or consuming effects.

- Opt the existing durable last-method policy into genuine password/TOTP
  completion and ordinary password fallback, with explicit current-TOTP
  preference authority and unchanged consent, rollback and replay semantics.

- Select bounded native API-key usage observation with current owner last-used
  metadata and its independent additive history. Existing TLS positive metadata
  stays native-first; default composition and credential/cache deadlines remain.

- Opt the existing managed SCIM reconciliation route into one preadmitted
  Group source withdrawal through the public native SSO contributor. Preserve
  cookie/keyed parent custody, original checkpoint recovery and independent
  local/source grants; default dry-run and User selection remain unchanged.

- Opt into [SP-initiated SAML first-login JIT](enterprise_saml_jit.md) through
  the original signed ACS and atomic native identity, ordinary membership,
  known-empty MFA and session owners. Retain the forward-only provenance
  history when disabling provisioning; linked-only remains the default.

- Select generic enterprise OAuth2 role snapshots through the existing
  registered callback and original role owner, preserving default-off
  behavior, complete observation denial and retained reader history.

- Opt into [signed public authorization before password sign-in](oauth_authorization_prelogin.md)
  through the original issuer, independent host cookie and atomic native session
  consumption, retaining ordinary consent/code S256 and bearer UserInfo authority.

- Opt into anonymous KeepSource display-name transfer using the graph's actual
  signin/signup schemas and same protected native upgrade owner. Independently
  selected HTTP exposes only the bounded name decision; append native CHECK
  expansion and validation histories separately. Default KeepTarget remains.
  Retain `DisplayNameTransferHistory` when disabling runtime transfer so the
  reopened graph preserves exact installed history and successor readiness.

- Select ordinary typed team fields through the existing native original-key
  owner, optional forward history, existing HTTPS create/update and separate
  graph-guarded field reads, preserving raw team and organization-field wire.

- Opt into [USER API-key creation metadata](apikey_user_create_metadata.md) on
  the existing create route and native original Work. Preserve default and
  independent organization selection, omitted versus empty metadata, exact
  original-key replay/conflict and reveal-once custody.

- Expose exact selected original-unlink preview retirement through the existing
  graph and native owner, retaining historical provider replacement/removal
  and original replay without asserting terminal cascade acknowledgement.

- Borrow the closed [managed SCIM connection service](scim_connection_service.md)
  through explicit request-bound factories on the existing native graph, with
  separately selected cookie reconciliation and graph startup/Close guards.
  Preserve existing HTTP selection and original command/retry custody.

- Add an opt-in [canonical session cache consumer](session_canonical_cache.md)
  using the original native revocation checkpoint and unchanged graph-owned
  positive cache, with retained forward history and bounded Apply/Status ports.

- Select original registered provider-connection epochs through the existing
  neutral One Tap Start/callback graph, denying disabled or stale epochs while
  preserving defaults. This does not select lifecycle retirement or acknowledgement.

- Support explicitly selected discovery-backed rotating enterprise OIDC signing
  keys through the existing native callback owner, with bounded freshness and
  fail-closed issuer/outage handling. Preserve static signing-key selections.

- Adopt independently approved active SAML metadata refresh through the existing
  native provider owner, selecting an immutable successor graph only after
  committed or recovered completion while preserving ordinary static profiles.

- Expose the selected legacy organization API-key source through the existing
  Reference authority, retaining original bare-digest verification, observation
  and revocation without changing modern issuance.

- Compose explicitly selected generic enterprise OAuth2 first-login through
  the existing native owner, including populated-history readiness and original
  terminal replay. Retain ordinary linked-only and history-only modes.

- Select ordinary typed organization fields through the existing native
  original-key owner, optional forward side-table history and explicit HTTP
  create/update/field-view opt-in, preserving raw requests and default reads.

- Opt into canonical original-event publication on ordinary-cookie sibling
  session revocation through the existing HTTP/native owners. Preserve legacy
  wire/defaults and retain the shared canonical outbox history when disabling
  runtime; no cache event consumer is selected.

- Expose explicit committed anonymous-upgrade notification through the guarded
  original recovery owner, with stable mapping retries and separate callback
  acknowledgement.

- Add opt-in bounded display-only session enrichment caching over immutable
  source and external snapshot inputs, without renewing session authority.

- Expose the independently selected active-role display HTTP profile through
  the graph-bound native reader while preserving the active-member route.

- Expose detached retained delivery policy metadata through the selected
  Reference configuration diagnostics, separate from worker capacity.

- Select the retained native enterprise grant revocation owner through an
  explicit optional graph configuration and guarded consumer handle.

- Expose explicit selected ordinary notification processing through the
  retained worker and shared graph capacity.

- Expose the selected native current-member role display through a guarded
  Reference reader with exact resource/effect and policy metadata.

- Select the recipient invitation-detail HTTP view through the existing
  graph-bound native reader while retaining the manager-default route.

- Include the selected localization owner in the existing diagnostics summary,
  preserving detached locale lists and explicit absence.

- Select the existing native enterprise OAuth2 grant refresh owner through
  an opt-in guarded handle and retained forward-only migration history.

- Select the native ordinary notification reconciliation retry profile with
  its forward-only shared migration, preserving unselected histories.

- Expose the selected retained localization catalog locales and default
  through detached owner metadata without exposing template content.

- Select [recipient invitation detail](organization_recipient_invitation_detail.md)
  directly through the existing native invitation owner and ListMine policy,
  without altering the manager Get profile or exposing an HTTP route.

- Select six retained configuration metadata sections through the existing
  diagnostics summary, preserving owner-specific absence and detached copies.

- Expose detached selected session lifetime and organization limit metadata,
  retaining each owner's policy semantics and explicit absence.
- Expose the selected domain-proof method and independent retained evidence
  and challenge duration metadata.
- Expose selected SCIM protocol limits as detached owner-specific metadata,
  distinguishing retained Bulk selection from server validation.
- Expose the retained router transport limits and configured handler timeout.

- Compose the selected retained PostgreSQL pool and delivery worker metadata
  through the existing direct diagnostics summary without I/O.

- Opt into borrowed domain observation counters through the existing native
  domain verification selection without altering proof outcomes.

- Allow selected OTP/TOTP MFA listing and trusted-device metadata to share
  the existing authenticated inventory, preserving native mutation gates.

- Expose offline `ValidateConfig` with deterministic redacted validation codes
  and the existing selected graph construction checks, without starting services.

- Compose the selected status-filtered organization invitation HTTP listing
  with native stable continuation and existing disclosure rules.

- Expose the retained PostgreSQL pool's configured open-connection ceiling
  through detached StoreSet metadata without acquiring a connection.

- Expose immutable migration execution limits and explicit offline Apply
  selection through opt-in Reference diagnostics without executing migrations.
- Expose detached delivery worker selection and the actual graph-wide sender
  ceiling without claiming readiness or individual policy concurrency.

- Compose registered pairwise selected positive authentication age through the
  existing native owner, stable sector binding and original deadline/retry custody.

- Compose registered pairwise account selection with explicit immediate
  same-account reauthentication while retaining original actor and stable subject.

- Opt in to bounded approved-provider discovery configuration reuse through
  the existing OIDC registration resolver, preserving uncached defaults and
  native authorization, keyed retry snapshots and transport restrictions.

- Opt in to HIBP native configuration custody before cache/provider access and
  after IO, binding actual immutable Clients rather than version labels and
  preserving original provider observation and expiry.

- Add direct, bounded Reference deployment diagnostics exposing only the
  selected profile, validated handler timeout, effective probe budget and
  startup lifecycle. Returned summaries are detached and contain no
  configuration secrets, endpoints or identifiers. This adds no readiness
  probe or transport.

- Opt into imported USER administrator revocation through a separate native
  handle and exclusive existing delete route; ordinary modern selection stays
  unchanged and caller-supplied profile/digest overrides remain unsupported.
- Explicitly select native USER-key deletion checkpoints, additive migration and
  readiness through the API-key graph without a new HTTP or terminal deletion path.

- Prove selected typed email lifecycle export through genuine signup and
  managed-email history, with exact original policy/snapshot binding and
  unchanged encrypted fragment custody.

- Select fixed employment-aware native SCIM Bulk with
  `SCIMBulk.UserEmployment`. Preserve current authority and original Schema1–4
  results; fresh Schema5 requires selected readers and adds no migration.

- Compose the SCIM User employment fields `title` and `userType` with the
  selected managed User profile and updated schema discovery.

- Expose the opt-in typed organization role directory with separate static
  policy provenance and exact dynamic-role statements.

- Opt in to the existing native replay audit transaction for configured
  velocity recovery, preserving original progress and admission outcomes.

- Compose selected redacted delivery metadata within the original privacy-export
  snapshot, using actual retained delivery history and current native pins.

- Compose the explicitly selected signed SAML authentication-context profile
  through the native SP and IdP consumer paths.

- Compose selected default-subject positive-age account selection and native
  migration readiness, retaining the original freshness deadline.

- Expose explicit recovery of an original pending velocity counter through
  the configured activated journal without renewing current authority.

- Expose the opt-in scoped unfiltered member directory through its original
  native member/policy owner, preserving graph guards, raw and searched readers.

- Opt in to canonical native HIBP cache reset on one configured tenant/profile.
  Stale, foreign and revoked control cannot clear the current cache; duplicate
  application preserves newly warmed provider evidence and original freshness.

- Preserve inbound signed IdP logout plural local-revocation results alongside
  native typed errors and fresh signed response fields, without new wire data.

- Prove selected native email verification-history export with genuine signup
  and managed-email transitions while retaining original staged ciphertext.

- Preserve native SP logout response local-revocation projections alongside
  typed errors, independently of provider navigation and remote completion.

- Expose the opt-in scoped own-team directory through its original native
  current-binding owner, preserving graph guards and legacy raw team reads.

- Compose opt-in default-subject `select_account` with `max_age=0` using original
  actor custody, genuine selected-account password reauthentication and native
  current-session/CSRF fences; positive-age and pairwise variants remain closed.

- Prove selected native phone verification-history export through genuine
  signup, phone verification, replacement/removal and original staged custody;
  leave production routes and default graphs unchanged.

- Compose explicit canonical risk epoch publication through the existing
  PostgreSQL/Valkey recovery owner. Require native migration readiness and
  trusted worker attribution; audit and canonical outbox join the original
  publication transaction before activation. Legacy confirmation stays default.

- Expose the opt-in scoped team directory through its original native manager
  owner, preserving graph tenant/lifetime guards and existing raw team reads.

- Compose the explicitly selected native SP SAML no-wire-RelayState profile
  through the same HTTP option, original browser custody and one-use settlement.
  Existing emitted-relay and IdP-initiated defaults remain unchanged.

- Compose the selected native email deletion checkpoint with original
  confirmation authority, atomic retirement and retained retry evidence.

- Expose the opt-in scoped team roster through its current native owner,
  preserving graph tenant/lifetime guards and existing raw team reads.

- Select original organization API-key creation metadata explicitly through
  the native create Work and HTTPS route, with current manager/owner separation
  and original retry/reveal custody. Keep ordinary USER creation unchanged.

- Compose the selected native email anonymization checkpoint with genuine
  two-address retirement, retained original scope and atomic rollback/retry.

- Compose explicit confidential pairwise account selection through the existing
  native subject/account owners and actual HTTPS graph, without changing defaults.

- Add opt-in canonical HIBP screening with the prescribed User-Agent, padded
  bounded memory cache, observed audit/telemetry and existing neutral risk
  provider. Adopt public original-command audit binding; password acceptance
  and durable configuration/cache-reset lifecycle remain with their owners.

- Compose opt-in keyed non-forced administrative password replacement, its
  native migration/readiness suffixes and independent HTTPS route over genuine
  password/TOTP/CSRF ownership. Preserve original receipt retries and bounded
  immutable audit reasons; forced-change enforcement remains unselected.

- Compose explicit modern USER quota capacity reduction with the existing
  native-first TLS Valkey positive projection. Retain native quota/authority,
  original attempt and deadline fences; legacy and organization quotas stay out.

- Extend selected anonymous password upgrade with the forward-only collision
  journal suffix and explicit target-preserving display-name/email/phone/
  username decisions. Keep existing no-transfer paths and opt-in flags.

- Compose explicit public OIDC browser account selection through the existing
  native account-set owner and HTTPS authorization graph; leave defaults and
  combined login/consent behavior unchanged.

- Compose explicit invitation lifecycle status filtering and original native
  pagination, preserving legacy raw IDs and selected continuation scope.

- Compose the native member UserID search through the original organization
  lookup and preserve legacy raw continuation behavior.

- Demonstrate explicitly selected ES256 packed self-attestation through the
  existing native Reference HTTPS signup/signin graph, preserving none defaults,
  original custody and credential-free retries without device-provenance trust.

- Forward the native original optional OIDC UserInfo policy through the selected
  start/callback adapter. Preserve signed mapped observations and distinct
  same-subject partial-fill provenance; defaults remain ID-token-only.

- Select modern USER capacity reduction and its existing owned quota migration
  explicitly. Reject legacy and organization combinations without fallback.

- Expose the opt-in locale anonymization worker through the consumer-owned
  preference lifecycle contract without changing native acknowledgement ownership.

- Opt into the native fixed address-aware Bulk profile with trusted startup
  `SCIMBulk.UserAddresses`. Preserve default Schema3 and exact retained older
  requests through the same HTTPS routes, authority and transaction owners.

- Opt in to fresh email-OTP recovery-code regeneration through the native MFA
  graph, with original proof consumption, whole-set replacement and session
  revocation. Select no default behavior or HTTP route.

- Compose the native SAML profile's immutable NameID-format allowlist for SP and
  IdP responses. Leave the existing two-format default unchanged and preserve
  the signed original subject and format through verified login/logout custody.

- Select neutral One Tap first-account signup with `OneTap.Signup` only beside
  direct-assertion completion. Install the selected MFA expansion/validation
  after narrower histories; exercise native creation, denial and retry through
  the real HTTPS handlers and shared session getter.

- Opt into exact-user administrative API-key revocation separately from all
  self, organization and metadata management routes, with native actor authority.

- Explicitly select provider-bound native initial DNS challenge and canonical
  HTTPS verification. Keep Organization as the proof owner, consume the original
  signed grant in that proof Work, and recover the original keyed result without
  repeated DNS. Domain policy remains disabled without this selection.

- Opt into generic OIDC One Tap direct assertions with `OneTap.DirectAssertion`.
  Existing-linked-account callbacks retain original browser/grant/session custody;
  no named driver, exchange, signup, linking or MFA bypass is selected.

- Exercise both combined OIDC login/consent prompt orderings through genuine
  password reauthentication, protected consent and the existing HTTPS issuer.

- Document the test-only OTP capture clear helper and native purpose projection.

- Return authenticated exact MagicLink expiry as HTTP 410 without exposing an
  expiry oracle, consuming a foreign flow, or issuing another credential.
- Select native device-code collision recovery only for known noncommit.

- Select administrator-to-user API-key metadata reads independently of self and
  organization management, retaining the native target policy and owner status.

- Compose the globally bound OAuth proxy and its selected two-origin compromise
  consumer. Keep legacy remote initiation unchanged; use control protocol v2
  only for the explicit production-global binding.

- Select the published native SAML logout-start denial projection, preserving
  the exact selected session without representing revocation as committed.

- Opt into the existing cookie-refresh route for completed password/recovery
  sessions, retaining historical recovery evidence, current enrolled-factor
  authority, original lifetime and credential-free recovery.

- Require the Reference device verification URI to name the registered inspect
  endpoint. Returned complete URLs now follow that route; navigation remains
  read-only until explicit approval, and HTTP opt-out keeps the route absent.

- Exercise native MagicLink browser denial, preserving original proof and
  session custody on rejected foreign browser flow.

- Select configured SCIM Group roles from exact native Group and member
  observations without mutating directory or organization state.

- Demonstrate genuine native cookie-session and bearer-organization consumers
  using the public credential header and cookie fixture helpers.

- Opt into configurable username enrollment bounds while retaining the stored
  comparison profile for existing users. Native signup, availability, signin
  and rename use the same explicitly selected profile.

- Preserve optional native verification of digest-only imported legacy API
  keys beside modern API-key Valkey metadata. Do not cache legacy authority.

- Opt into native email OTP CAPTCHA signin and its selected HTTP token wire.
  The original OTP, CAPTCHA and session use the same protected transaction;
  original-flow possession, graph lifetime and outcome-only recovery remain.

- Opt into one native cookie-refresh owner for completed password/TOTP and
  verified-email OTP sessions. Preserve each original method's authority and
  lifetime without widening the default or other selected profiles.

- Demonstrate independent Reference session-cache graphs retaining the original
  membership admission cutoff after native removal and readmission.

- Exercise native TOTP enrollment through the optional external identitytest
  consumer without promoting its original ordinary session.

- Independently select Go-only pending device issuance bound to existing native
  consent and the genuine session subject. Missing consent denies without
  fallback; the existing optional HTTP approval and polling routes are unchanged.

- Add a generic enterprise OAuth2 Basic consumer walkthrough and PostgreSQL/HTTPS
  happy and terminal-denial proof using the existing opt-in SSO composition.

- Opt into the confidential email issuer's client-update HTTPS operation with
  existing fresh-session, CSRF, native management and shared rate admission.

- Opt into confidential `openid phone` UserInfo through
  `ComposeStoresWithOAuthConfidentialOIDCPhone`; native verified phone claims
  stay out of ID tokens and disappear on scope narrowing.

- Mount a configured strict generic OAuth2 UserInfo provider through the
  existing opt-in linking and signin routes, preserving native browser/state
  custody and one-time exchange without a named provider driver.

- Explicitly select generic OIDC first-account creation at the existing
  signin endpoints. Keep existing-account mode as the default and reject
  unverified email without creating local identity or session authority.

- Expose the current session's active organization member through the
  separately selected native and bearer HTTPS read, retaining current
  membership and session authority.

- Opt the selected enterprise OIDC provider into native and HTTPS discovery.
  Reuse current organization domain proof, native counted and audited risk,
  protected browser-device custody and the shared authentication IP limiter.

- Demonstrate managed SCIM User phone numbers through the existing selected
  HTTPS routes without granting verified phone or sign-in authority.

- Select configured directory User targets from genuine inventory
  observations without advancing checkpoints or applying changes.

- Demonstrate managed API-key metadata replacement, preservation and explicit
  clearing through the selected native HTTPS management graph.

- Require the shared audited administrative quota when opting into approved
  HTTP impersonation Start. Reuse an existing selected quota or configure its
  namespace, key and denial auditor on `HTTPImpersonation`; metadata-only
  retries consume the original actor's quota without issuing credentials.

- Opt into the original-session keyed self-profile update over HTTPS, using
  selected field policy, stored CSRF and native Work authority fencing.

- Expose the selected session owner's primary-read freshness gate through the
  initialized Go graph, bypassing optional cached admission.

- Opt into withdrawing one SCIM-managed membership contribution over HTTPS.
  The existing route defaults to DryRun. The selected profile reuses native
  authorization and reports the committed outcome on same-key retries.

- Independently select localized public phone OTP completion errors, including
  alongside Send localization. Keep original SMS delivery, machine outcomes,
  fresh credentials and historical recovery unchanged.

- Opt into administrative MFA recovery issuance over HTTPS. The configured
  endpoint uses the existing native approval, delivery, and quota owners and
  returns only command metadata, not the recovery credential.

- Opt into Go-only administrative MFA reset with independent approval and
  separately selected recovery issuance. Retain the original committed result
  on retry without granting a replacement session or mounting HTTP routes.

- Opt into finalizing deletion for a never-enabled static OIDC provider only
  after all nine native consumer acknowledgements. Retain the original
  terminal result on retry without restoring deleted authority.

- Select native credential retirement for a never-enabled static OIDC
  provider. Retry the original retirement and signed acknowledgement without
  settling the provider or mutating the other deletion consumers.

- Opt into the native scoped direct-plus-provider organization role projection
  with deployment-bound Valkey transport and envelope custody. Current durable
  authority and permission evaluation remain mandatory; SSO cache
  acknowledgement is a separate selection.

- Select native SSO provider-deletion authorization-cache acknowledgement
  independently, using the exact graph-owned role projection and retained
  authorization proof. Retain the native phased schema without enabling the
  writer or sibling consumers.

- Add an independently selected session-cache consumer for SSO provider
  deletion. Remove only the provider's retired sessions from the native
  cache, and keep the original checkpoint and acknowledgement on retry.

- Let the separately selected SCIM organization consumer retire a deleted SSO
  provider's retained directory membership and team contributions. Preserve
  independent access and recover the same acknowledgment after a retry.

- Add separately selected SCIM and authorization consumers for deleting an
  SSO provider. SCIM settles only the provider's managed connections, and
  authorization requires the organization consumer's applied proof.

- Allow explicit native retirement of retained input from an admitted MFA
  OTP denial before credential generation. Preserve the refusal on retry
  without adding a route or completing the wider MFA anonymization cascade.

- Let explicitly configured directory source passes withdraw eligible
  retained ordinary Group contributions without removing independent local
  access. Keep the existing HTTPS routes, positive-only mode and native
  restart behavior.

- Allow CAPTCHA-protected browser password sign-in to use the optional
  public error localization without changing native verification or expiry.

- Honor configured scope and resource defaults when a confidential Basic device
  client sends no optional form fields.

- Select public phone OTP Send error localization independently of SMS
  delivery and keep Signin and Recover unchanged.

- Opt in to retained SCIM source passes for configured directory workers.
  The existing authenticated Start opens the original inventory; the direct
  worker advances its Users and Groups, then finishes the same generation.
  The ordinary mixed worker and HTTP route selection are unchanged.

- Opt in to managed confidential-client secret rotation over HTTPS with the
  original password session and synchronizer. Reuse native exact-version
  rotation, immutable overlap and keyed recovery with the canonical shared
  secret-rate quota; only fresh known commitment reveals the successor secret.
  Default and public issuers expose no rotation route.

- Allow explicit public error localization for password reset requests.
  Keep default machine errors, native outcomes and reset-email language
  independent of this option.

- Allow explicit public error localization for browser-device bearer password
  verification without changing default machine errors or selected routes.

- Opt in to localized public Magic-Link request and consume errors while
  preserving machine outcomes, neutral acknowledgements, delivery-language
  selection and native authentication. Keep unselected errors machine-only.

- Opt in to saved-language reads and writes with the original single-factor
  OAuth session and synchronizer. Keep password defaults, exact preference
  replay and current session authority unchanged.

- Let Reference deployments opt in to selecting the email OTP delivery
  language from the request and configured templates. Requests without a
  supported language retain the existing default, and retries retain the
  original delivery.

- Make selected OAuth dynamic registration runnable with the Reference
  executable. Provision the initial token explicitly and serve the
  existing opt-in public-client registration endpoint over HTTPS.

- Let an explicit native operator provision the selected OAuth registration
  initial token through Reference before startup. Do not mount a provisioning
  route or perform provisioning during normal initialization.

- Select native OAuth registration readiness and opt-in RFC 7591 HTTPS on the
  public-aware issuer. Check preprovisioned initial-token custody at startup.
  Keep the route disabled by default and retain custody and clients when it is
  disabled again.

- Select managed OAuth client update and deletion independently on the Basic
  or public issuer. Keep current browser authority, shared quotas, original
  keyed replay and redacted results. Only update adds its native migration.

- Opt into configured-human opaque access exchange on the managed Basic issuer's
  existing token endpoint. Preserve managed code/refresh, select exact native
  authority and migration custody, and leave defaults unchanged.

- Select saved-language GET for a current native trusted-device password
  session, without selecting a preference writer or a fallback session.

- Opt into managed OAuth client creation on either default-subject issuer.
  Require the original fresh password session, stored synchronizer, native
  management permission and the shared administrative quota.

- Opt into authenticated public OAuth client metadata on the managed Basic or
  public HTTPS issuer. Ordinary current password sessions can read only the
  identifier and registration class; prelogin and private metadata stay excluded.

- Opt into private OAuth client detail and paginated list on the managed
  confidential issuer. Use its primary password session and configured
  owner; do not enable client mutations or public metadata.

- Opt into target-bound bearer issuance and lookup on exact trusted HTTPS
  origins. Keep replays credential-free and disable the routes by default.

- Opt into HTTPS refresh for the original completed password and OTP
  session. Rotate only through its native factor and leave the default
  refresh profile unchanged.

- Opt into paged Role-only withdrawal using retained role attribution.
  Preserve original recovery without requiring ordinary member storage.

- Use the native Go worker to withdraw one ordinary directory Group
  contribution across bounded retained inventory pages. Recover the exact
  original before reading another page; preserve local membership.

- Opt in to native and HTTPS saved-language reads and writes with a completed
  password/TOTP browser session. Require its original factor and synchronizer
  for writes without changing single-factor profiles.

- Opt in to native and HTTPS saved-language writes with a single-factor
  MagicLink session. Preserve original cookie/CSRF, keyed recovery and logout.

- Opt in to localized error text for selected password changes without
  changing native proof, recovery, success or session invalidation behavior.

- Opt in to localized public errors for selected email OTP signin through
  `ReferenceConfig.EmailOTPSigninLocalization`, using a bounded response-language
  header. Keep routes, machine outcomes, Send, recovery and credentials unchanged.

- Opt in to a GET-only saved-language route for a single-factor magic-link
  session. Require current verified-email authority and the original cookie;
  keep password, OTP and passkey selections separate.

- Opt in to native and HTTPS active-team selection for the original password
  browser session. Keep session authority and sibling sessions unchanged;
  report the current preference without reapplying an original keyed change.

- Verify native organization reads and logout with genuine phone OTP and
  magic-link Reference sessions using the published organization readers.

- Opt in to managed public OIDC profile UserInfo. Return the current consented
  display name when present; `openid`-only grants remain subject-only.

- Opt in to native and HTTPS saved-language writes with a single-factor
  passkey session. Preserve the original session, synchronizer, and replay.

- Opt in to native and HTTPS saved-language writes with email or phone OTP.
  Keep the original command on replay and retain the password profile for
  existing password-authenticated delivery consumers.

- Opt in to stored provider access-token retrieval for a freshly authenticated
  owner in Go or over HTTPS, without refreshing the token at the provider.

- Expose selected role-backed Group withdrawal to the direct Go directory
  worker, with validated role inventory and retained original recovery.

- Opt in to managed public OIDC email on bearer-only UserInfo. Preserve
  explicit consent and subject-only responses for `openid`-only grants.

- Opt in to one-use CAPTCHA for passkey sign-in in Reference. Verify
  the original browser flow and signed assertion before binding evidence,
  and preserve selected TOTP continuation and replay rules.

- Let saved-language GET explicitly use a native OTP or passkey session.
  The selected profile is read-only and never falls back to another
  session type or persists a negotiated default.

- Opt in to browser SSO break-glass recovery with an isolated original
  flow cookie. Redeem the original grant once without creating ordinary
  sign-in authority or delivering recovery credentials on replay.

- Opt in to managed SCIM connection dry-run reconciliation over HTTPS.
  Keep the original result available for exact retries without changing
  users, groups, or memberships.

- Let Reference select the native SSO break-glass recovery owner without
  mounting an HTTP route. Keep its flow and recovery session isolated.

- Let the selected phone signup server recover denied and committed Verify
  history from original browser custody without reissuing session credentials.

- Let Reference opt into keyed SSO break-glass issuance and independently
  mount its browser endpoint. Use native recovery custody and the existing
  rate limiter; exact retries do not reveal the grant again.

- Export exact native forward SQL and its digests for explicitly selected
  migration owners and target versions, without querying or applying a schema.

- Generate base64url or hexadecimal configuration secrets offline through Go.
  The result allows one scoped borrow and cannot be serialized or logged.

- Opt in to atomic verification of modern, uncached API keys with unlimited
  quota and permission narrowing over HTTPS. Verification is separate from
  key management and does not issue a session.

- Opt in to public phone signup using number-bound pre-auth, neutral SMS Send
  and atomic verified-phone/session issuance. Keep existing enrollment
  independent and apply compatible native migration histories before serving.

- Opt in to anonymous signin CAPTCHA with durable original-flow evidence and
  metadata-only retries. Independently selected guest read and deletion keep
  their existing behavior.

- Opt in to Magic-link request CAPTCHA using the existing durable evidence,
  delivery and rate owners. The selected request wire requires a write-only
  token; explicit link consumption and ordinary routes remain unchanged.

- Opt in to the original browser's immutable provider-deletion session profile
  for one co-selected OIDC/OAuth2 provider. Continue through native inventory,
  exact revocation, settlement and signed session-only receipt application;
  no cache owner, worker or additional HTTP route is selected.

- Opt in to Go-only recipient invitation listing with the original completed
  password/MFA cookie. Reuse the ordinary invitation owner's primary and
  policy; no membership, bearer fallback or new HTTP route is selected.

- Opt in to original-browser SP signing credential rotation for a disabled
  static SAML provider with a fixed trusted SP origin. Keep native keyed
  recovery, IdP pins, provider enablement and existing OIDC/OAuth2 defaults
  unchanged; rotation performs no provider calls.

- Opt in to trusted Go-only pending device issuance from the original password
  session. The native owner binds that session's subject without approval or
  consent; existing HTTPS inspection, explicit confirmation and token exchange
  remain required. Ordinary public and Basic device issuance is unchanged.

- Opt in to safe trusted-device metadata in the existing MFA inventory.
  Reuse actual password/TOTP issuance and selected indexed revocation storage;
  defaults, session authorization and HTTP route selection stay unchanged.

- Opt in to using the signed-in user's saved language for an email change
  confirmation link. Retries keep the prepared link in its original
  language; the old-address notice keeps its own configured language.

- Honor trusted prompts and login hints in managed enterprise OIDC
  configuration. Retained browser retries use the original options; the
  existing OIDC defaults and generic OAuth2 profiles stay unchanged.

- Combine native browser refresh with the opt-in Valkey read projection.
  Rotation still consults PostgreSQL and does not renew the predecessor's
  original cache admission.

- Opt in to original-browser credential rotation for a disabled generic
  OAuth2 provider. Reuse the native provider protocol history and keep
  ordinary OIDC rotation, provider enablement and provider calls separate.

- Opt in to named SCIM token revocation with the original session cookie
  and stored synchronizer. This selects a single browser route while
  leaving other managed operations and the default bearer profile unchanged.

- Opt in to listing the current actor's organization teams through the
  completed password/MFA cookie. The selected graph installs the native
  team history and mounts no sibling organization operations.

- Close the original directory Group's ordinary team contribution when the
  selected member-inventory scan no longer finds that Group. Leave the user's
  organization membership, local team grants and other directory sources intact.

- Opt in to using the signed-in user's saved language when preparing a
  managed verification email. Delayed delivery and exact retries keep the
  original rendering, even if the user later changes their preference.

- Opt in to bounded organization role retirement and signed receipt
  application for an original pending SSO provider deletion. Run the
  selected concurrent inventory index through the native migration runner
  after the Reference migration plan. No other consumer or route is enabled.

- Opt in to acknowledging and applying the audit receipt for an original
  pending provider deletion through the native Go API. Both operations use
  separately configured operator policies and retained signing keys. No HTTP
  route is added, and applying the audit receipt leaves the cascade pending.

- Opt in to submitting the first password over HTTPS from the original OAuth
  browser. This uses the private Go reauthentication flow, keeps the original
  cookie and synchronizer, and is separate from the Email OTP bearer route.

- Opt in to setting a first password through the Go API after fresh OAuth
  reauthentication. The original signed proof is consumed with the password
  write, exact retries return the same result, and existing sessions stay
  active. This option does not mount an HTTP route.

- Opt in to browser provider deletion admission with the native provider,
  organization and shared administrative owners. The route returns the
  original pending cascade without claiming that cleanup has finished.

- Select native credential rotation for one disabled static OIDC provider and
  opt into its separate HTTPS route. Reuse shared administrative admission;
  exact original retries recover one committed successor without enabling the
  provider or renewing an expired ingress reference.

- Opt in to standalone TLS Valkey projection for modern organization-owned
  API keys. Current native organization rules and quota still govern every
  use. Removing the creator does not remove a key owned by the organization.

- Opt in to current-self organization listing through a selected native
  passkey or social OAuth cookie. Existing read selections are unchanged.

- Let a retained directory worker find an explicitly withdrawn User on
  later native pages. The original child is still recovered first after
  uncertainty; the page limit does not attest to directory convergence.

- Let the selected retained directory worker apply or recover one explicitly
  inactive or deleted User withdrawal without a caller-created child request.
  The ordinary mixed worker and inventory omission grant no such authority.

- Find genuine unattached TOTP enrollments in bounded pages without
  supplying an original ID. Process each original through separate
  recovery and erasure before advancing; holds disclose no progress.

- Use the selected Reference first-password owner through
  `password.KeyedFirstPasswordService` without changing the existing native
  methods, accepting different proof, or mounting an HTTP route.

- Opt in to reconciling one known unattached TOTP enrollment and erasing
  its generated output through separate trusted Go calls. Retain the
  audited receipt and sealed input, and keep held custody unchanged.

- Opt in to Reference first-password creation using the genuine authenticated
  Email OTP session. Send the original step-up, create the keyed initial
  password and recover its outcome without mounting an HTTP route.

- Discover retained attached TOTP enrollment denials for an exact admitted
  cascade without collecting original command IDs first. Holds and ambiguous
  custody withhold progress; erasure uses a separate primary transaction.

- Erase retained output from an exact, attached, denied native TOTP
  enrollment through the opt-in Reference cleanup worker. Preserve the
  original sealed input, denied receipt and audit; honor holds and retries.

- Explicitly select `DirectoryGroupApplyConfiguration.TargetedUserPreview`
  with validated Group preview to resolve only each page's direct User IDs.
  Preserve native budget, edge, mapping, permission and epoch checks across
  rebuilt-graph sealed continuation. The default retains whole-User lookup;
  sealed cursor profiles remain separate and Apply is unchanged.

- Sweep retained authenticated TOTP step-up preparation from the opt-in
  Reference worker without collecting original command IDs. Keep credential-free
  recovery and native migration history intact.

- Reject late legacy preparation-trigger replacements that would remove an
  installed native TOTP step-up cleanup guard.

- Verify cleanup of the preparation retained by a genuine authenticated TOTP
  step-up, including exact holds, rollback and credential-free recovery.

- Dispose native MFA OTP completion input in bounded retained issuance pages
  from the opt-in Reference cleanup worker, without supplying original command
  IDs or acknowledging the MFA owner.

- Verify exact native OTP completion input disposal after genuine delivery
  and sign-in, preserving retained custody and credential-free recovery.

- Select and run bounded native TOTP provisioning output or trusted-device
  payload cleanup through independent opt-in Reference workers. Retain the
  native migration history when disabling dispatch; neither worker completes
  the MFA cascade.

- Prove opt-in native trusted-device disposal after genuine password/TOTP
  issuance, preserving the original session and issuance history under hold,
  rollback, completion and retry. This does not acknowledge the MFA cascade.

- Verify exact native TOTP provisioning output disposal against genuine
  Reference issuance, lawful hold release and credential-free recovery.

- Sweep retained TOTP and OTP enrollment output and recovery regeneration
  output in the existing trusted anonymization worker without supplying
  original command IDs or changing selected migration histories.

- Opt into bounded TOTP and OTP replacement-output discovery in the trusted
  anonymization worker without supplying original command IDs. Existing
  material cleanup and installed migration histories remain unchanged.

- Opt into the existing current-user organization list over HTTPS with a
  completed password/MFA cookie.

- Verify the native MFA organization self-list with genuine password/OTP
  completion and the published PostgreSQL module.

- Opt into organization Get and member listing with a current passkey-only
  or ordinary social OAuth cookie in the Reference HTTPS graph.

- Verify native organization reads from genuine passkey and ordinary social
  OAuth cookies using the published Organization PostgreSQL adapter.

- Opt in to the existing organization read and member-list routes with a
  current password/MFA cookie. The native reader checks factor, membership
  and operation policy without enabling writes or bearer fallback.

- Opt in to one-use CAPTCHA on the existing username signup route. Keep
  verification-only registration and the original pre-auth and retry inputs;
  ordinary email signup remains unchanged.

- Opt in to username/password CAPTCHA on the existing username sign-in route.
  Keep the original username pre-authentication, cookie and durable session
  owner. Ordinary username, email and phone selections remain separate.

- Verify the configured Auth0 provider against native PostgreSQL account
  linking, original callback recovery and a readable existing-account
  session. The witness adds no HTTP route or live-provider requirement.

- Opt in to phone/password CAPTCHA over the existing phone sign-in route.
  Bind provider evidence to the original phone flow and deliver credentials
  only for a fresh committed session. Leave ordinary phone and email unchanged.

- Verify native Discord stored-grant refresh with published dependencies,
  including successive durable rotation and exact retry. No new HTTP route.

- Opt into authenticated stored language for active OTP factor-action email.
  The existing password-only preference writer and exact OTP replay are unchanged.

- Opt into the authenticated user's stored language for pending MFA OTP
  enrollment delivery. Exact replay preserves the original message and code.

- Use the signed-in user's stored preference for the phone-change verification
  SMS when selected. Replay retains the original language; the old-number
  notice and HTTP route selection are unchanged.

- Opt into fresh trusted-device issuance at verified phone/password and
  TOTP completion, sharing the existing device policy and migration.
  Replays and recovery return no credential; no HTTP or device use is selected.

- Expose one opt-in trusted Go worker for native TOTP/OTP factor and proof
  disposition, recovery-code digests, and known-original MFA outputs.
  Keep the forward histories when disabling cleanup; no MFA acknowledgement
  or automatic dispatch is implied.

- Opt into trusted, bounded MFA continuation scope cleanup on Reference.
  Keep the native rollout selected when disabling dispatch. Only committed
  progress is returned, and cleanup does not acknowledge the MFA consumer.

- Prove native OTP factor erasure from genuine Reference enrollment and
  anonymization admission. A bounded page clears the target's factor
  material without changing the administrator or acknowledging all MFA data.

- Verify the opt-in API-key request extractor over HTTPS with the native
  PostgreSQL quota store. A request debits quota once, even when its principal
  is reused, and does not issue a browser session.

- Independently select bounded Group inventory preview and encrypted,
  read-only continuation. Reuse the same native SCIM epoch as User preview;
  Group selection does not enable User, Apply, HTTP, or a worker.

- Explicitly select validated native User inventory paging and encrypted
  read-only continuation across initialized Reference graph recreation. Keep
  native source authority, deadlines and the existing User executor, without
  changing default Apply/inventory behavior or adding HTTP or repair actions.

- Opt into strict browser revoke-other and revoke-all for ordinary password
  sessions. Keep the native set migration selected independently of the
  routes and clear the exact current cookie only after a committed revoke.

- Opt into browser sibling-session revocation with versioned inventory, the
  original password cookie and stored synchronizer. Keep the current session
  and default inventory response unchanged.

- Opt into Reference membership-bound OAuth session access for genuine
  organization-selected password bearer sessions. Keep private cookie routes
  disabled for the membership profile and reuse the native membership window.

- Opt into Go-only adoption of an already-enabled provider's missing native
  directory source. Apply expansion and validation separately. The existing
  provider keeps serving, exact retries recover their original receipt, and
  the graph selects no browser administration or backfill.

- Select last-writer provenance and retained membership-only Group preview
  through the native Go worker, without enabling role execution or HTTP.

- Opt the directory role worker into read-only retained role preview using the
  validated native provider-source history. The ordinary Apply profile and
  HTTP routes are unchanged.

- Use the native anonymous email reset guard and preserve the ordinary public
  acknowledgement when a selected account is suspended during preparation.

- Expose bounded positive direct Group membership drift through the selected
  worker without known Group IDs. Require separate inventory permission and
  never infer a withdrawal from omitted or nested references.

- Use the native subject-bound reset retention guard for email and phone
  completion and verified phone reset requests.

- Forward bounded, complete native User inventory drift through the selected
  direct User worker's initialized graph, tenant and lifecycle gate. Require
  separate inventory inspection permission without adding a route, repair or
  generation advancement.

- Opt in to finding audited, aborted password changes without a saved
  command ID. The exact eraser still revalidates each original separately.

- Opt in to exact paired erasure after a browser password change settles as
  an unattached audited noncommit. Holds preserve both ciphertexts and
  erasure leaves the original negative receipt unchanged.

- Recover the original audited noncommit for an expired browser password
  change interrupted before execution. Retained custody is not erased.

- Opt original password/TOTP sessions into cookie refresh without renewing
  their authentication or changing original factor, remember choice or expiry.

- Resume an opted-in mixed directory batch by known provider and configured
  connection when a freshly composed worker lacks the original generation ID.

- Opt in to verified-phone single-factor OTP refresh using the existing
  cookie route. Preserve the exact phone verification and original session
  expiry and remember choice.

- Resume an opted-in mixed directory batch by generation ID after
  rebuilding Reference. Current service authority remains required.

- Opt in to finding interrupted password changes without pre-known command
  IDs. The existing worker retires each exact original separately.

- Opt in to exact retirement of a prepared password change interrupted
  before execution. Refuse the original permanently and erase its sealed
  input together, without acknowledging Password cleanup.

- Preserve an original linked-member SAML login through an authorized drain.
  Revoke still withholds the session, and callback retries disclose nothing.

- Opt in to bounded discovery of prepared, unclaimed legacy phone reset
  requests through the actual Password owner. Retire each authorized original
  separately; exhaustion never acknowledges account cleanup.

- Opt in to browser remembered-device signin using the existing native
  device owner and password endpoint. Preserve TOTP when no device is
  sent, and never deliver credentials for an uncertain completion.

- Select static SAML shutdown on the existing browser provider-disable
  route. Require current authority and support drain or revoke without
  requiring a signing credential to remain usable.

- Opt in to bounded observation and exact retirement of modern provenanced
  unclaimed phone reset inputs. Preserve holds, prior native histories, and
  account finalization as a separate operation.

- Select static SAML on the existing browser provider-enable route. Use
  the verified domain and installed SP signing credential without
  changing the default OIDC profile or selecting SAML sign-in.

- Independently select static SAML browser provider registration. The
  disabled response includes stable SP setup identifiers, not signed
  metadata or an enabled SAML sign-in route.

- Opt in to retirement of one exact historical phone reset-request input
  through the native Password owner. Preserve holds, block the original
  request permanently on commit, and keep account finalization separate.

- Definitively deny fresh legacy USER-key exchange and strict token use
  when the current account owner is banned, even before invalidation is
  delivered. Unrelated owners remain unaffected.

- Independently select the keyed static OAuth2 browser registration route.
  Keep the configured tenant/organization, original browser, shared admin
  quota and native disabled-provider result separate from OIDC selection.

- Optionally register a disabled OIDC provider from deployment-approved
  discovery metadata on the existing browser route. Authorized retries return
  the original result without resolving metadata again.

- Opt in to legacy USER OAuth exchange for imported bare keys. Require the
  actual verify-only owner and current bootstrapped Basic client authority;
  modern USER exchange and issuance remain unchanged.

- Opt in to browser registration of a disabled static OIDC provider for one
  configured organization. Apply native authorization and the shared
  administrative quota; exact retries recover only the original result.

- Opt in to the static OAuth2 profile on the existing keyed provider
  enable route. Native enable and disable authorization are required;
  OIDC remains the default and no sign-in feature is enabled.

- Opt in to keyed browser enablement for one configured organization's
  static OIDC providers. Validate primary readiness natively and recover
  only the original result under current browser authority.

- Opt in to durable generated phone reset-request output cleanup. Resume at
  the committed cursor after an uncertain reply, without retiring original
  requests, input, or delivery custody.

- Opt in to keyed browser SSO enforcement updates for one configured
  organization. Require genuine password/TOTP and native lockout safety.
  Exact retries return the original successor policy.

- Opt in to durable email password reset-request output cleanup. Resume from
  committed progress after a lost reply without changing input, separate
  delivery custody, or account and consumer completion.

- Opt in to remembered-device completion for the original email/password
  browser continuation. Check risk on every use, rotate only a due device,
  and preserve ordinary session read and logout without adding fresh MFA.
  Keep installed migration history compatible when use is disabled.

- Opt in to browser shutdown of an existing configured OIDC or OAuth2
  provider. Preserve native drain/revoke selection and canonical repeats
  with current session, CSRF, organization authority and shared quota.

- Opt in to durable phone reset-completion output erasure with exact
  progress recovery after an uncertain commit reply. The existing sweep,
  email cleanup, retained receipts, and pending account state are unchanged.

- Opt in to browser provider lookup and pagination. Report each provider's
  actual enforcement revision under current organization read authority.

- Opt in to browser updates of disabled static OIDC and OAuth2 provider
  settings. Use the existing native keyed command and shared admin quota;
  exact retries return the original result under current authority.

- Opt in to durable email password-reset completion output erasure under an
  admitted anonymization. After an interrupted page, use the stored
  predecessor to resume without touching original inputs or receipts.

- Opt in to browser trusted-device self-revocation using the existing HTTPS
  TOTP step-up and current session. Existing configurations expose no new route.

- Opt in to durable password-change output erasure under actual admitted
  anonymization. Exact cursor recovery does not erase input or acknowledge
  the Password consumer. The existing non-durable sweep remains available.

- Opt in to native one/all trusted-device self-revocation and original outcome
  recovery. The graph requires the staged native indexes and real current
  session and TOTP owners. No HTTP route or device-based sign-in is enabled.

- Use one opted-in locale policy for the code and link in phone password
  reset. The selected HTTPS initiation accepts a language hint without
  changing the public acknowledgment or completion.

- Opt in to bounded phone password-reset request input erasure for an
  admitted, unheld account, even after generated output has been erased.
  Preserve original recovery receipts and keep lifecycle completion separate.

- Opt in to bounded phone password-reset request output cleanup for an
  admitted, unheld account. Original recovery receipts are preserved.

- Opt in to trusted-device issuance during original password/TOTP completion.
  Known fresh commits can deliver a dedicated host-only cookie; retries and
  unknown outcomes retain only original outcome history.

- Select bounded native password reauthentication cleanup after an admitted
  account hold is released, preserving original outcome-only recovery.

- Accept signed multi-audience SAML sign-in when every restriction explicitly
  includes the configured service provider. Existing replay protection remains.

- Select staged native SCIM connection-deletion finalization. Upgrade
  standalone PATCH writers before cutover, then settle the original cascade
  using native retained acknowledgements. No new HTTP route is enabled.

- Select native organization API-key exchange for configured Basic clients.
  Keep the original USER migration prefix and mount only selected routes.

- Select native CAPTCHA for verified-email browser password sign-in and
  mount its existing route only when HTTP sign-in is explicitly enabled.

- Opt public OIDC clients into RP-initiated logout without mounting routes
  by default. Confirm locally before revoking the original session and grants.

- Optionally rotate identified, single-factor user-verified passkey sessions
  on the original browser refresh route with existing passkey authority.

- Optionally refresh verified-email single-factor OTP sessions on the existing
  cookie route. OTP and magic-link can be enabled together; the original
  session method keeps its own native authority and remembered lifetime.

- Optionally refresh single-factor magic-link sessions on the existing
  browser refresh route. Preserve original authentication and expiry and
  retire the old cookie without changing the default password profile.

- Optionally expose persisted locale preferences to original password-cookie
  sessions. Saved preferences feed selected localization without changing the
  machine-readable error or writing a language cookie.

- Opt into disposal of the original committed keyed password-signup input.
  Preserve original-browser recovery, honor the current hold, and retain the
  migration history without enabling a job or HTTP route.

- Opt into paged disposal of retained non-final password MFA primaries after
  separate prepare, cutover and concurrent index installation. Respect the
  current hold and preserve original credential-free challenge recovery.

- Opt into paged disposal of retained signed password sign-in payloads after
  separate prepare, cutover and native index installation. Preserve original
  command and session history and respect the current privacy hold.

- Opt into bounded disposal of generated email reset-request output. Retain the
  original receipt, replay, grant and separate delivery owner under the live
  privacy hold, without enabling a job or HTTP route.

- Opt into bounded disposal of generated output from committed native phone
  password resets. Preserve original authorized recovery and the pending
  account state without selecting email cleanup or a phone HTTP route.

- Opt into bounded disposal of generated output from committed email password
  resets. Preserve proof-free recovery of the original receipt and keep other
  password workers and the account's pending state unchanged.

- Opt into bounded disposal of committed keyed password-change input. Share
  the native origin index without enabling output disposal, and preserve
  authorized original-command recovery after keyed replay ends.

- Opt into current password-verifier disposal for an admitted account. Validate
  the native guard before separately applying cutover, and retain structural
  credential identity, version and original command custody.

- Opt into disposal of the original committed keyed password-signup output
  using the existing transactional output history, without the password-change
  discovery index or changes to signup input, recovery, or delivery.

- Opt into bounded, trusted Go disposal of committed keyed password-change
  output for an admitted account. Preserve the original receipt and input;
  install the dedicated concurrent origin index before dispatch.

- Opt into a read-only Go view of the original pending anonymization cascade
  for the current authorized administrator. Show frozen contracts, recorded
  owner applications, live hold and deadline without changing the receipt.

- Opt into queued existing-account magic-link erasure with the native Go
  worker and a separate Capability origin index. Preserve original grants,
  receipts, and messages whose existing-account ownership cannot be proved.

- Opt into queued email/password-reset delivery erasure with the native Go
  worker and separate Capability origin index. Preserve original reset
  acknowledgements and grants; existing graphs need no new migration.

- Opt into cleanup of the original queued password-signup verification message
  through the native Go worker. Preserve signup recovery and existing delivery
  defaults; no route or new migration is needed.

- Restore phone enrollment and password reset in the composed graph. Retain the
  historical number profile and persist the original reset lifecycle event in
  the same transaction as the credential and session changes.

- Separately select erasure of expired in-flight delivery ciphertext.
  Install the native expiry index; existing queued-only installations keep
  their startup contract. Preserve provider outcomes, cursors and receipts.

- Opt into the native worker that erases queued user-profile delivery
  for an admitted, unheld account anonymization. Install its separate
  concurrent index before enabling the worker; no route, provider
  cancellation or account completion is added.

- Deny new account-bound delivery payloads once account anonymization or
  deletion is pending. Anonymous flows and original delivery receipt
  recovery are unchanged.

- Separately select identity-owner recording of the original locale
  acknowledgement. It can record proved absence, never missing or partial
  work, and does not finalize the account.

- Opt into the locale store's bounded account-anonymization contributor.
  The explicit Go worker returns only the native durable acknowledgement.
  It adds no routes, background work, or account finalization.

- Separately opt into recording the original signed Valkey acknowledgement
  with the identity owner. The explicit Go apply and status operations reuse
  the owner history without contacting Valkey or finalizing the account.

- Separately select signed evidence after the live Valkey invalidation worker
  confirms the original generation. The explicit Go acknowledgement does not
  apply the receipt to the identity owner or finalize the account.

- Opt into bounded anonymization invalidation through the existing ordinary
  session Valkey cache. Install the progress migration and native retained
  issuance index first. This exposes a Go worker without adding routes or
  acknowledging the cache consumer.

- Separately opt into applying the original session acknowledgement to the
  identity owner's admitted generation. `ApplyToOwner` and `ApplicationStatus`
  use the native PostgreSQL owner record and do not finalize the account.

- Opt into PostgreSQL session completion for an admitted anonymization
  generation. Select all eight cleanup workers and retain the evidence keys
  used by earlier acknowledgements. This adds no HTTP routes and does not
  complete account anonymization or acknowledge Valkey.

- Opt into bounded anonymization of redeemed and unredeemed SSO recovery
  browser data without enabling recovery workflows or routes. Requires the
  separately applied native recipient index and retains original outcomes.

- Opt into bounded removal of committed, unheld SSO recovery-only session data
  without enabling SSO enforcement or recovery routes. The separate recipient
  index is required; original outcomes and one-use history remain intact.

- Opt into bounded removal of committed organization-selection snapshots for
  an admitted, unheld subject. Install the separate disposition and native
  index history before enabling the worker. Organization workflows and HTTP
  routes remain independently selected.

- Opt into bounded removal of an admitted, unheld subject's committed
  session-rotation snapshots. Both native indexes must be ready before
  enabling the worker. Preserve historical outcomes and retired-token
  family protection without turning on HTTP refresh.

- Opt into bounded removal of committed session-update snapshots from an
  admitted, unheld subject. Preserve the original outcome and pending
  snapshots. Install the native concurrent index after the transactional
  disposition plan; neither selection enables an HTTP route.

- Opt into bounded deletion of last-login preferences under an admitted
  anonymization cascade without activating preference tracking or HTTP.

- Opt into bounded account-set membership removal from the Reference
  anonymization worker without enabling account switching. The native
  concurrent index is installed separately from transactional migrations.

- Opt into bounded anonymized session payload removal from the Reference
  worker without enabling HTTP refresh. Preserve legal holds, terminal token
  claims and pending cascade state.

- Drive scheduled exports from an admitted anonymization through the selected
  local archive worker. Preserve hold and operation custody and reconcile
  unknown outcomes without resending the erasure. No route or terminal
  anonymization status is added.

- Opt into administrative anonymization admission on HTTPS. The route uses
  the native keyed command, original cookie/CSRF and shared admin quota; its
  response records pending cleanup, never erasure or terminal completion.

- Offer keyed direct-Go anonymization admission. A matching authenticated
  retry recovers the original pending receipt without issuing another proof.

- Add opt-in native administrative anonymization admission. Its direct-Go
  service issues intent-bound password proof and returns a recoverable pending
  cascade after revoking the target's local authority. It does not expose an
  HTTP route or report cleanup complete.

- Honor the saved locale when `Email.OTPChange.UseStoredLocale` is selected,
  without changing prior-address notices or original send retries.

- Opt into fresh password sign-in over HTTPS for managed public OpenID.
  Continue the original authorization with the newly authenticated session.

- Opt into silent managed public `openid` sign-in with current session and
  original bounded consent. No silent renewal or preexisting expiry backfill.

- Compose the optional managed public `openid` issuer with secretless
  S256, refresh and bearer-only UserInfo over HTTPS. Keep existing Basic
  OAuth registrations and leave confidential OIDC profiles unchanged.

- Expose explicit own-consent scope narrowing on the managed Basic email
  issuer, with current native generation and original-key retry semantics.

- Expose opt-in own-consent withdrawal for the managed confidential issuer.
  The original password session and synchronizer authorize native withdrawal;
  authenticated replay preserves the original completion without a client key.

- Expose opt-in own-consent list and point reads for the managed confidential
  HTTPS issuer using its existing PostgreSQL authority and ordinary cookie.

- Compose the opt-in default-subject managed Basic profile issuer. Consented
  bearer UserInfo reads the current native display name; ID tokens and narrower
  `openid` grants omit it. The installed issuer history is unchanged.

- Compose the opt-in default-subject managed Basic email issuer. Keep email
  out of ID tokens and narrowed `openid` grants; serve consented email and
  native verification status only through bearer UserInfo.

- Compose opt-in private browser-session proof and JWT issuance with native
  consent, signing and current resource verification. Keep the two HTTPS
  routes separate from standard OAuth grants and discovery.

- Compose the opt-in managed confidential pairwise OIDC issuer with native
  subject-key custody and bearer-only UserInfo. The optional pairwise history
  does not rewrite the installed default issuer or browser logout history.

- Compose opt-in RP-initiated browser logout for the managed confidential
  OIDC issuer. Install the selected native histories and use the original
  password-session synchronizer to confirm logout of that session only.

- Opt in to native CAPTCHA-gated email reset initiation and, independently,
  its HTTPS route. Reuse the selected CAPTCHA evidence history and keep the
  original permit, reset delivery and replay in the native transaction.
  Classic reset completion and inspection are unchanged.

- Compose the opt-in PostgreSQL managed confidential OIDC issuer with the
  primary password session, protected consent, native signing and bearer-only
  UserInfo. Install only the selected OAuth history; HTTPS selection is
  independent and does not require device authorization.

- Select acyclic managed User PATCH through Reference Bulk with independent
  User mutation flags. Preserve the committed withdrawal and admission
  for later children and exact retries.

- Select acyclic managed User PUT through Reference Bulk with independent
  User POST and DELETE flags. Explicit deactivation withdraws its source
  and preserves original retry custody for later admitted children.

- Withdraw the exact directory membership source on explicit inactive managed
  User PUT. Standalone PUT selects the same Organization history as PATCH and
  DELETE, without enabling either route or changing Bulk selection.

- Select acyclic managed User POST through Reference Bulk with independent
  User DELETE selection. Group forward references use the committed native
  User allocation; User creation does not grant organization membership.

- Opt in to managed Group and acyclic User DELETE Bulk through Reference.
  Preserve exact-source membership withdrawal, original retry custody and
  selected discovery limits, without replacing the existing Group-only mode.

- Opt in to issued-bearer SCIM Group Bulk with native retry, shared protocol
  admission and truthful selected discovery limits. Keep User Bulk excluded.

- Opt in to exchanging modern user API keys through Reference and verifying
  their opaque OAuth access descendants for a configured resource. Preserve
  native lineage, original-request recovery, explicit client bootstrap and
  forward migration history. Select token, introspection and revocation
  routes independently.

- Opt in to HTTPS place/release of legal holds on private archives with the
  existing password/TOTP administrator, shared quota and native keyed receipt.
  Neither route enables physical erasure.

- Compose exact-session active organization for ordinary password-bearer
  sessions. Opt in separately to HTTPS set and get. Selected sessions keep
  native reads and signout, and installed selection history can be retained
  without enabling the runtime.

- Optionally select magic-link email templates from request language with a
  configured default and unchanged sign-in and acknowledgement behavior.

- Opt in to deferred refresh-token revocation for configured OAuth2 providers
  through the existing social unlink event and scheduled tenant cleanup.

- Select local account unlink with `SocialOAuth.Unlink.HTTP`. A signed-in
  user can read the linked account version, verify their password, then
  unlink it over HTTPS. An old cookie stays revoked; signing in again lets
  the same user recover the original result with the same request and key.

- Opt in to owned provider metadata over HTTPS. The read returns the exact
  stored token version separately from the account version.

- Compose native stored OAuth2 provider refresh and its forward PostgreSQL
  histories. Separately opt in to an HTTPS route returning metadata only.

- Optionally serve the current user's linked accounts over HTTPS using the
  existing native account policy and ordinary session rate budget.

- Optionally honor explicit language choice and a trusted browser language
  hint on the existing authenticated email-address lookup denial.

- Optionally use the signed-in user's saved language for pending-email
  verification codes. An exact retry retains the first prepared email.

- Optionally use a signed-in user's saved language for the existing email
  address lookup denial, without changing its status or machine-readable code.

- Compose native authenticated saved-language preferences on Reference's
  password cookie profile. Apply the owned PostgreSQL migration, then use the
  stored locale to render typed public messages without changing their codes.

- Export a retained audit investigation as bounded redacted JSON Lines or
  CSV. Protect the original output and access evidence in one command; an
  exact retry returns original bytes only under current authorization.
  Retain protected evidence for authenticated export-policy denials even when
  their audit append must be reconciled.

- Optionally return an investigation handle from direct and HTTPS Search or
  List after the sealed query and protected access record commit together.

- Compose native audit search as an explicitly selected HTTPS route using
  original cookie custody and the existing shared administrative quota.

- Add native permission-filtered audit search over exact indexed predicates,
  with a keyed query digest and an operation-bound continuation.

- Optionally serve chronological audit listing over HTTPS with the original
  session cookie, shared administrative quota, and native snapshot custody.

- List permission-filtered audit records with a stable chronological snapshot,
  an opaque session-bound cursor, and a protected audit record per page.

- Optionally serve the protected audit point read over HTTPS with the original
  session cookie and shared administrative admission before lookup.

- Opt in to direct tenant-scoped audit investigation. Govern each projected
  identifier separately, confirm the protected access record before
  disclosure, and reconcile retained audit events after a writer outage.

- Prepare the initial local fence for an expired never-held archive after
  exact primary confirmation. Reuse the attempt journal and storage guard;
  initialization alone never deletes an archive.

- Opt in to the Audit retention policy update HTTPS endpoint. The original
  session, native password/TOTP policy, and shared administrative admission
  protect each keyed request; successful retries return the original receipt.

- Opt in to direct Go Audit retention policy updates with native password/TOTP,
  CSRF, a protected audit, and exact keyed recovery. Future revisions remain
  inactive until their effective time. No HTTP or purge is enabled.

- Opt in to direct-Go deletion of a denied local archive after its exact
  hold release. The worker records one native attempt, fences the original
  archive against later writes, and reconciles by observing absence without
  deleting again. No HTTP route or scheduler is added.

- Select direct-Go archive hold administration with a protected local archive
  fence. Exact retries retain the original audit, and releases never revive
  earlier downloads. No HTTP routes or physical erasure are enabled.

- Seal an already leased privacy export using its original contributor vector,
  private encrypted staging and the fenced local archive store. Restarted
  workers verify existing ciphertext without replacing it. The caller still
  owns publication and worker scheduling.

- Restore Reference bootstrap for registration and device sign-in: the
  transactional capability plan leaves the optional concurrent privacy index
  to the native runner, while still validating its installed history.

- Preserve a durable local write fence before erasing a reserved export's
  staging or archive names. An erased reservation cannot accept another
  fenced write, and an unclosed or unreadable fence cannot prove absence.
  This does not start erasure or change public export status.

- Select authenticated HTTPS export cancellation independently or alongside
  status and download. Acknowledged cancellation never attests object erasure.

- Select owner-authenticated HTTPS export status on its own or alongside
  issuance and download. Status remains disabled unless explicitly selected.

- Explicitly compose the two HTTPS operations for already-ready privacy exports
  using native issue, secret rate admission and one-use verified JSON delivery.

- Offer an opt-in portable privacy downloader for trusted server callers.
  It authenticates and stages the original JSON in a private encrypted spool,
  then returns the plaintext and its checksum only after the native spend.
  This does not register an HTTP route.

- Offer a private local ciphertext reader for native one-use privacy
  downloads. The original protected command, not the file reader, authorizes
  release of the bounded stream.

- Add private removal and durable absence checks for the exact local staging
  and archive names. Lost sync acknowledgement remains uncertain. This
  collaborator does not authorize or start erasure.

- Store and reopen exact encrypted export objects in a private local root.
  The store does not overwrite existing bytes or turn an uncertain sync into
  a successful acknowledgement. Object custody grants no download authority.

- Add private streaming privacy archive encryption and verification with a
  fresh file key wrapped by the configured envelope service. This does not
  install object storage or enable an export or download route.

- Opt into translated display text for password-reset completion errors.
  Preserve machine status and recovery, existing successful responses and
  independent locale selection for the reset email.

- Explicitly opt into HTTPS durable last-login read, consent, clear and
  withdrawal with the existing primary session and request-key owners.
  Native-only selection and host-only hints remain separate.

- Opt ordinary password cookie sign-in into durable last-login recording after
  explicit consent. The native Reference service reads and changes the current
  user's preference without enabling a cookie hint or new HTTP routes.

- Opt in to the private deployment authority operator. It uses the installed
  native migration and commits through the existing primary, audit and outbox
  owners without exposing an HTTP operation or granting tenant authority.

- Opt ordinary browser sessions into an encrypted companion cache for GET.
  Keep the original credential and validity bound; native signout clears both
  selected cookie scopes only after success.

- Opt in to keyed browser session labels. A fresh edit or clear supplies the
  next synchronizer without changing the original cookie or its lifetime.

- Opt in to own-session inventory over HTTPS using the existing primary and
  retained device history. Responses do not renew or replace the session.

- Opt in to fresh browser-slot recovery. After a lost enrollment response,
  restore only the original cookie in its original native-assigned slot.

- Expose explicitly selected HTTPS account enrollment. Two real password
  sessions can enroll and switch using their delivered original slot cookies,
  without native application calls or a replaced session.

- Opt in to selected account reads and logout. Confirmed logout clears only
  the selected slot; explicitly choosing a surviving account restores it.

- Opt in to the keyed HTTPS switch for a browser already enrolled in the
  native account set. Keep both original sessions and their cookie custody.

- Opt in to server-sealed, pending account-set custody in the existing HTTPS
  password pre-auth flow. Deliver it before native account enrollment.

- Opt in to guarded native account enrollment and switching for the ordinary
  HTTPS password profile, independently of HTTP routes and retained history.

- Opt the verified password-browser graph into session transfer between two
  HTTPS origins on the same tenant. Install the selected PostgreSQL transfer
  history, then open a target flow, generate once, redeem once, and read the
  response-only bearer at that target without ordinary session fallback.

- Opt in to a host-only last-login method hint for direct email/password
  signin. Advisory read/check and authenticated clear share the session graph.

- Opt into display-only enrichment on authenticated session reads. Preserve
  the native principal, session validity, refresh and sign-out behavior.

- Select optional native device storage from `go-oauth-server/postgres/device`.
  Use that package's `Config` for `OAuthDeviceConfiguration.Device`; the
  existing device schema and HTTP routes remain unchanged.

- Compose selected MFA reauthentication, purpose and code inputs with
  Authentication v3. Stable v2 bearer inputs, opt-in routes and original
  proof deadlines remain unchanged.

- Compose optional request-selected password-reset email languages without
  changing public recovery acknowledgements or reset completion.

- Verify native external-ID cleanup against HTTPS-provisioned SCIM users,
  preserving sibling provisioning, local user state and browser delete replay.

- Keep pending managed SCIM connections readable over HTTPS after native
  mapping disposition without restoring provisioning or changing delete replay.

- Compose opt-in one-use CAPTCHA for email/password signup, using the existing
  velocity graph, HIBP screening and native verification delivery.

- Compose optional request-selected verification email languages in the public
  password signup graph, using its existing durable sender and confirmation.

- Opt browser directory-sync Start into the managed SCIM source fence.
  New starts require a live connection; exact authorized retries survive
  deletion and a reconstructed server graph.

- Compose opt-in managed SCIM connection deletion with the ordinary browser
  session and selected native PostgreSQL history. Return the pending cascade
  while immediately denying the original provisioning bearer.

- Compose opt-in localized public email signup errors over the existing
  PostgreSQL signup owner. Keep verification acknowledgements and sibling
  signup/signin routes unchanged.

- Stop advertising filtering or sorting to the configured SCIM Bulk-only
  client. Discovery retains the actual limits and versioned Bulk child
  capabilities and matches OpenAPI.

- Compose opt-in managed SCIM ServiceProviderConfig without Bulk. Derive the
  advertised capabilities from the mounted routes and their native limits.

- Add opt-in managed Schema and ResourceType discovery when both advertised
  User and Group collection reads are selected.

- Add independently selected managed mixed User and Group Search through
  the real PostgreSQL backend and the shared protocol rate owner.

- Compose optional managed Group search with the existing PostgreSQL owner,
  shared protocol quota and explicit Group member ceiling.

- Compose the optional managed SCIM User SearchRequest route with the existing
  native managed connection and shared protocol quota.

- Compose optional browser SCIM bearer rotation with original session CSRF
  custody, shared secret rate admission and a one-time successor response.

- Compose the optional browser SCIM mapping update using the graph's
  native managed connection, session synchronizer and administrative quota.

- Compose optional exact managed SCIM bearer revocation with the existing
  native PostgreSQL owner, current administrator authority and shared quota.

- Compose opt-in workload access token exchange through the Reference Basic
  endpoint with the native forward migration and separate client authority
  bootstrap. Existing machine authority and migration history are preserved.

- Compose the opt-in browser refresh route with the native PostgreSQL
  rotation, migration history, existing primary session reader and
  shared safe-rate admission.

- Plan and apply the opt-in required SSO and recovery histories through the
  Reference migration owner, reusing the existing organization and provider
  prefixes. Startup does not run migrations or activate policy.

- Reject Reference configurations that combine the selected native required
  SSO profile with alternate sign-in owners that do not enforce it.

- Recheck the selected password policy inside password-first MFA completion,
  including the final commit. Existing pending challenges cannot complete
  using only a policy decision from their original password step.

- Add opt-in indexed actor or target search to the Go impersonation inventory.

- Opt into audited, paged Go-only inventory of impersonation grants and
  derived sessions. No HTTP route or private reason disclosure is added.

- Expose typed Go impersonation operations and recovery through the Reference
  graph. Go-only keyed custody mounts no HTTP routes, and separately authorized
  private history never changes the safe HTTPS projections.

- Compose explicitly approval-free HTTPS Start and child-only Stop using
  the same native grant owner and shared administrative quota. Keep the
  approval-required HTTP profiles unchanged.

- Mount opt-in keyed HTTPS impersonation approval without enabling Start.
  Retain the distinct reviewer's original decision for an exact retry.

- Mount opt-in keyed HTTPS impersonation requests without enabling Start.
  Return one pending grant and recover its original receipt on exact retry.

- Opt into HTTPS impersonation revoke using the original administrator
  session and native grant owner. Immediately deny derived online use
  without changing either ordinary session.

- Compose an explicitly configured multi-reviewer impersonation policy
  with opt-in HTTPS Start, Stop, Deny, and quorum inspection. Keep the
  original one-approval profile and history compatible.

- Opt into HTTPS administrator revoke-all using the native session-set writer.
  Return each committed command's exact count and session-only version.

- Opt into HTTPS single-session administrator revocation over the native
  PostgreSQL writer and shared administrative quota. Preserve sibling sessions
  and return no version for an authorized no-op.

- Mount an opt-in administrator session list using native password/TOTP and
  PostgreSQL paging. Share the admin quota and select its existing schema.

- Mount HTTPS ban and unban independently over the existing status owner.
  Use the original administrator session and shared quota, and retain exact
  retry preconditions without adding public version fields.

- Compose opt-in direct Go user ban and unban using fresh password/TOTP
  sessions, stored CSRF, and the native keyed status journal.

- Independently select HTTPS quorum inspection for the single-approval
  impersonation profile. Reuse the existing audited administrative quota.

- Compose optional pending-grant denial over native password/TOTP. Select
  its HTTPS route separately, with the shared audited administrative quota.

- Compose approved impersonation over the native password/TOTP primary.
  Independently opt into HTTPS Start and child-only Stop with retained keyed
  retry custody and no ordinary-session cookie replacement.

- Add an opt-in server constructor for localized public email password-signin
  errors. Keep the native account, session and route selection unchanged.

- Add opt-in production/preview proxy maintenance over the native pair:
  separate schema expansion and activation, fenced writers, resumable local
  drains and an exact pair-only acknowledgement. No HTTP operator route.

- Opt into trusted retirement of exact disabled OAuth proxy origins on both
  deployments. Append the selected custody migrations without exposing an
  HTTP operator route or granting audit reads to callback roles.

- Opt into shared live provider authority for both OAuth proxy deployments.
  Keep callback routes separately selected and add an append-only production
  migration option for operators hosting the shared authority there.

- Bootstrap standalone production OAuth preview forwarding through the existing
  Reference Check, Plan and Apply runner, without a password or session graph.

- Select OAuth preview binding, completion and strict session logout in the
  existing Reference session graph. The trusted Go bridge releases provider
  authorization only after the original preview browser is bound.

- Compose a dedicated production OAuth preview owner with authenticated native
  Start and an independently selected provider callback. The production owner
  has no identity, account or session mutation service.

- Managed SCIM User PATCH deactivation now selects the existing directory
  membership history and withdraws the exact source with the inactive
  projection. Independent access and global user status are preserved.

- Select Google One Tap redirect-button sign-in independently of popup.
  Wire the trusted callback destination and original frontchannel proof into
  the existing session reader and strict logout profile.

- Opt into conditional managed SCIM Group DELETE over HTTPS. Reuse the
  selected native owner and quota, preserve canonical replay and optional
  aliasing, and leave member resources untouched.

- Opt into conditional managed SCIM Group PATCH over HTTPS using the
  selected native owner and quota. Preserve ordered typed member changes,
  atomic version checks and original replay independently of Group PUT.

- Opt into conditional managed SCIM Group PUT over HTTPS without enabling
  Group reads, creation or other writes. Reuse the selected native owner and
  protocol quota and retain original headerless replay.

- Opt into Google One Tap popup Start and existing linked-account callback.
  Compose the native session, counted risk and proof owners, with the ordinary
  session reader and strict logout available on the selected cookie profile.

- Opt independently into managed SCIM Group Create over HTTPS, sharing the
  selected native connection and protocol quota with co-selected Group reads.

- Opt independently into managed SCIM Group Get and List over HTTPS, using
  the existing native connection and protocol quota.

- Opt into conditional managed User PUT over HTTPS with the existing native
  owner and protocol quota. Replace the complete writable resource and replay
  an equivalent original request without a second mutation.

- Opt into conditional managed User PATCH over HTTPS using the existing
  native owner and protocol quota. Return the persisted User, ETag and
  Location; an equivalent original retry does not mutate it again.

- Opt into conditional managed User DELETE over HTTPS with the existing
  native owner and protocol quota. Preserve stale or missing If-Match errors
  and headerless replay of the empty acknowledgement.

- Opt into managed User Create over HTTPS with the issued managed bearer and
  authoritative native User, ETag and Location. Reuse the existing managed
  credential owner and any selected User/Bulk protocol quota.

- Opt into managed User Get by a canonical SCIM resource ID, with the exact
  native ETag and projection. List remains independently selectable.

- Opt into managed-bearer SCIM User listing over HTTPS without enabling
  writes or administration. Reuse the existing PostgreSQL managed credential
  owner and share the protocol quota when Bulk is selected.

- Opt into bearer-only managed SCIM connection creation with native keyed
  replay, reveal-once custody, and shared administrative rate admission.

- Opt into bounded localized errors on Reference's standalone public provider
  listing without changing default responses or enabling authentication.

- Select session-authenticated SCIM managed connection Get and List through
  Reference, with independent route selection, safe pagination and an additive
  managed-only migration. Configured SCIM Bulk remains independently selectable.

- Select standalone public configured-provider discovery over the existing
  PostgreSQL admission and HTTP-rate base, without an authentication feature
  graph. Preserve native opaque pagination, safe output and shared quota policy;
  public request lifetime joins shutdown without relaxing other tenant guards.

- Preview an ordered mixed directory batch through the direct Reference
  worker, with separate inspection authorization and no Apply effects.

- Preview the exact mapped directory role at its running checkpoint through
  the direct Reference worker, with separate authorization and no writes.

- Inspect exact SCIM User drift through the Reference directory worker with
  separate read authorization and no writes or HTTP route.

- Preview an ordered SCIM Group batch at the current directory checkpoint
  through the direct Reference worker. Reuse existing read authorization
  without writing grants or exposing an HTTP route.

- Opt into authenticated SCIM Bulk and matching discovery through the
  Reference HTTPS server and its shared PostgreSQL protocol quota. Add
  native migration suffixes without changing the installed SCIM prefix.

- Opt into ordered mixed SCIM User, Group and role reconciliation through the
  direct Reference worker, with exact restart recovery and no new HTTP route.

- Inspect a mapped SCIM Group grant through the direct Reference worker with
  separate read authorization and no mutation or HTTP route.

- Opt into directory-backed custom team roles. Apply an exact SCIM Group
  edge to the original generation and check the current source before
  granting permission, without enabling new HTTP routes.

- Opt into direct directory User Apply on the Reference primary. Grant or
  withdraw exact source-owned organization membership without enabling
  Teams or exposing an Apply HTTP route.

- Run explicitly mapped SCIM Group Apply on the Reference primary between
  directory Start, Status and Cancel. Resolve the opaque generation ID in
  the native worker and retain exact original-child retry custody.

- Select native directory administration and its additive generation migration
  independently of enterprise sign-in. Opt into current-cookie HTTPS Start,
  Status and keyless Cancel using the graph's shared quotas and PostgreSQL.

- Compose opt-in SAML SP role synchronization for a linked organization
  member. The ordinary ACS issues a session only when signed role evidence
  and the provider-owned role update commit together. Local organization
  grants remain independent.

- Compose opt-in SP-generated RelayState for SAML logout. Preserve signed
  Redirect custody after local revocation and settle the original handle once
  on the unchanged signed POST return path.

- Echo optional IdP RelayState in the fresh signed SAML logout reply.
  Changed state cannot reopen the signed request, and settled retries
  never return the form or the opaque value again.

- Compose opt-in SP-initiated SAML logout, with explicit local-only and
  signed provider Redirect modes. A provider POST can settle only its
  original outstanding request; local revocation does not wait for it.

- Compose opt-in IdP-initiated SAML Single Logout for the installed provider.
  Retain the exact signed subject on new sign-ins, revoke its matched local
  sessions through PostgreSQL, and advertise the POST endpoint only when
  selected. Keep active key versions and both additive migration histories
  when switching off HTTP exposure.

- Compose opt-in IdP-initiated SAML sign-in for a linked member. Keep signed
  arrival and browser confirmation separate, and issue the ordinary session
  only after native confirmation and replay settlement.

- Verify real signed IdP-initiated SAML evidence against current PostgreSQL
  trust without selecting an HTTP route or issuing a session.

- Verify native SAML provider registration from approved offline IdP metadata.

- Opt into public SP metadata for an installed SAML sign-in profile. Serve the
  exact ACS and active public signing certificate with the shared safe-read quota.

- Compose opt-in SP-initiated SAML sign-in for a linked organization member.
  Use the installed signing credential and IdP certificates through signed
  Redirect and POST, native replay/session settlement, and strict local logout.

- Add opt-in OAuth device authorization to the PostgreSQL Reference password
  graph. Install the native device history, then select the canonical HTTP
  authorization, browser consent, and device token routes. Workload-only and
  unselected password graphs retain their original routes and storage history.

- Compose opt-in enterprise OIDC provider logout and cookie-free one-use
  return. Apply additive provider and session histories before exposure;
  ordinary session signout and previously installed histories stay unchanged.

- Add independently selected standalone enterprise OIDC callback completion
  from the admitted parsed query, preserving native reservation, token, session,
  explicit linking, first-login provisioning and role synchronization policy.
  The default retains native completion; selected errors never fall back.

- Add opt-in standalone OIDC rendering for enterprise start while retaining
  the native callback, first-login provisioning, role synchronization and
  explicit account linking owners.

- Use the same standalone OAuth2 adapter for opt-in enterprise start and
  callback without changing the original PostgreSQL reservation or browser flow.

- Use the standalone enterprise OAuth2 adapter for the opt-in Reference
  callback. The existing PostgreSQL coordinator still reserves callbacks and
  atomically commits token, session and terminal state.

- Compose opt-in linked-member enterprise OAuth2 sign-in through Reference's
  pre-auth, start, callback, cookie read and strict logout. Reuse the native
  provider, vault and revocation owners; plan forward-only PostgreSQL
  expansions independently of optional OIDC features.

- Compose opt-in enterprise OIDC member account linking with the common
  browser endpoints, existing password cookie, and same-origin consent.
  Linking does not issue credentials. Ordinary sign-in and first-login
  provisioning retain separate behavior.

- Compose opt-in enterprise OIDC first-login provisioning. The Reference
  graph reuses its existing organization policies and browser routes, and
  applies additive native migrations for the new identity, member and session.

- Add opt-in enterprise OIDC repeat-login role synchronization. Reference
  composes the native provider mapping, grant-aware organization permissions,
  and additive migrations without exposing new routes. Signed withdrawals
  preserve independent grants and invalidate older organization-bound sessions.

- Compose opt-in linked-member enterprise OIDC browser sign-in over the native
  organization, provider, original-flow, and session owners. The selected graph
  wires forward migrations, native callback attribution, session read, and
  strict cookie signout. No enterprise routes are enabled by default.

- Add opt-in native social account unlink and recovery, using the configured
  password owner and forward journal/password migrations. No route is enabled.

- Explicitly select an encrypted standalone-TLS Valkey session cache for ordinary
  reads while protected metadata and signout retain the native primary. Validate
  cache configuration without IO, probe only at initialization, preserve the
  original at-most-20-second admission deadline and use bounded primary fallback
  during cache outages. Shutdown drains owned cache work without closing the
  borrowed PostgreSQL pool or key provider. Omission preserves native-only reads.

- Support configured OIDC providers that explicitly require POST client
  credentials through the existing linking/signin/session/logout composition.
  Public and Basic selections retain their original behavior; no built-in
  Google profile or automatic authentication-method fallback is added.

- Independently select native existing-account OIDC signin and its HTTP
  original-browser start/shared callback. Reuse real preauth, risk, session and
  migration owners; committed callbacks deliver an HttpOnly session plus a
  separate readable CSRF cookie for common session reads and strict logout.
  Original retries and provider denial never redisclose credentials. The
  linking-only profile remains unchanged; signup and MFA fallback stay disabled.

- Preserve original session authority across concurrent OIDC link flows and
  erase exchange secrets on known terminal refusal. Unsupported social-signin
  selection still fails at composition rather than advertising a login route.

- Select the risk owner's additive counter-alias history for native social
  linking. Recomposition with added retained keys preserves original initiation
  and committed-callback retries without renewing expiry or exchanging again.
  Existing non-social migration selections remain unchanged.

- Add independently selected native OIDC account-link and HTTP configuration
  over existing password/session authority, with forward account/preparation
  and RP/token-vault migrations. The link-only profile uses a fixed provider
  and exposes no social-signin route; full OAuth qualification is in progress.

- Add an explicitly selected configured-workload OAuth reference profile over
  the public PostgreSQL service. Owned migration planning/application, explicit
  one-time authority bootstrap, startup/readiness checks and independently
  selected token/introspection/revocation HTTP routes require no human session,
  OTP, delivery or device bootstrap. Existing profiles and histories are unchanged;
  unsupported mixed profiles are rejected rather than partially activated.

- Add guarded native API-key Update and independently selected strict-bearer
  HTTPS name/permission replacement. Current fresh self/organization authority,
  exact version and original-key custody remain native-owned. Renaming preserves
  credential authority; narrowing immediately restricts the existing credential.
  Safe original metadata and recovery preserve selected absent legacy expiry
  without generating or disclosing key material. No additional migration is needed.

- Add guarded native API-key Get/List and independently selected bearer HTTP
  metadata reads. Optional user/organization paging histories preserve existing
  keys and installed migration prefixes. Read-only composition borrows the
  existing safe limiter, requires no mutation ports or secret-rate credentials,
  and preserves legacy absent expiry and terminal metadata without exposing
  credentials, verifying keys or changing their state.

- Adopt explicitly selected absent-expiry legacy API-key import and verification
  through the native owner. Populated modern keys, original recovery, current
  authority and bounded evidence remain intact; existing HTTPS rotation creates
  finite modern successors. Default legacy and modern expiry policies do not
  change, and no HTTP import or unbounded issuance route is added.

- Compose explicitly selected organization-owned API-key issuance, verification,
  rotation, revocation and original status recovery with the actual organization
  repository. Creator removal denies that human's management without revoking
  independently owned keys. Native and HTTP selections remain independent;
  user-only HTTP uses a user-restricted native view before effects occur.
- Add optional organization credential-epoch and key-owner histories after the
  existing native owners without rewriting base/legacy migration prefixes or
  populated user keys. Selected handlers retain strict bearer/keyed custody,
  current member authority, required-effect rollback and reveal-once responses.

- Compose opt-in digest-only legacy API-key import, unchanged bare SHA-256
  verification and modern successor rotation through the existing guarded
  owner. Selected legacy history is additive to populated modern installations;
  startup checks exact configuration without reviving disabled authority.
  Existing bearer HTTP rotates imported canonical IDs to modern successors
  and revokes those successors.
  Native selection adds no import route or default legacy capability.

- Compose modern self-owned API-key issuance, atomic verification, rotation,
  revocation and original recovery through guarded native handles. Independently
  opt into strict-bearer keyed HTTP create/rotate/delete with shared rate
  admission. Selected native migrations preserve populated account/session
  histories; startup checks existing configuration without resetting authority.
- Admit explicitly configured native password bearer signin into the existing
  session reader using its actual lookup custody. Cookie issuers retain their
  own synchronizer checks. Browser password HTTP cannot select a bearer issuer.

- Preserve a redaction-safe router-construction failure category alongside
  the existing invalid-input field. Callers can distinguish cancellation,
  deadline and invalid transport metadata through standard error matching
  without retaining the original diagnostic or partial server.

- Compose guarded native team-role assignment and exact revocation behind
  `Organization.TeamRoleBindings`, independently of direct binding operations.
  A separate native lookup history preserves installed role/team/direct prefixes.
  Genuine member permission checks retain original-key recovery, readmission
  fences and terminal team identity; no binding mutation HTTP is introduced.

- Compose guarded direct role assignment/revocation behind explicit
  `Organization.DirectRoleBindings`, with independent native lookup history
  that does not prevent later team-role upgrades. Separately opt into bearer
  `HTTPOrganization.PermissionCheck` for exact-epoch current-member allow/deny
  decisions. Existing native authority, original keys, terminal-role denial,
  recovery and shared safe rates remain authoritative; no binding mutation
  HTTP route or reusable access lease is introduced.

- Compose custom-role CRUD/read and effective permission checks through guarded
  native handles, with independently selected bearer HTTP create/get/list/update/
  delete. Native catalog, exact epochs, original keys and terminal deletion stay
  authoritative. Separate role history preserves installed organization/team
  prefixes; optional team bindings require native team lifecycle. No binding or
  permission HTTP endpoint is enabled by this profile.

- Compose opt-in team creation, manager listing, rename and terminal deletion
  HTTP with the existing native owners. Guarded exact team reads stay native.
  Select `Core.Teams.LifecycleVersion: 1` for rename/delete and append native
  lifecycle/delete-lookup steps3/4 to the separate team history. Existing team
  bindings and original receipts survive upgrade; retired IDs cannot revive.

- Compose native empty-team creation, exact original-key admission, natural
  binding removal and scoped team pages through guarded handles. Four optional
  bearer HTTP routes retain shared rate admission and current native authority.
  Install the separate native team/removal history before use; existing
  organization/invitation/lifecycle histories remain unchanged. Organization
  readmission never revives old team bindings. No HTTP team lifecycle is enabled.

- Compose native local archive/restore and current owner-only lifecycle discovery
  through guarded handles and independently selected bearer HTTP. Real distinct
  password action proofs, original keys and current authority remain mandatory.
  Install the native forward lifecycle history before enabling writers; restore
  never revives terminal grants. No external cascade completion is claimed.

- Compose natural invitation expiry through guarded native handles and opt-in
  bearer HTTP with shared administrative admission and registered reasons.
  Current manager policy, atomic proof invalidation, original-history recovery
  and required audit/outbox effects remain native. Append native expiry
  correlation migration12 after the unchanged invitation prefix; its index
  build requires bounded write-blocking operator maintenance before use.

- Compose native original-key ownership transfer through guarded handles and
  independently selected bearer HTTP. The existing password-verification owner
  authenticates and atomically consumes the action proof; current owner policy,
  exact versions and singleton effects remain native-owned. Current-session
  original recovery does not renew a proof or grant another transfer. Apply the
  reused native action-proof history before selection; disabled routes remain
  absent and existing organization histories are unchanged.

- Compose owner-only invitation listing through guarded native handles and
  independently selected bearer HTTP. Explicit organization/limit and ID
  continuation retain current owner policy, safe-rate admission and bounded
  safe metadata; role withdrawal and logout deny subsequent reads. No new
  migration or application invitation reader is needed.

- Compose native natural-repeat self-leave and exact self-history recovery
  through guarded handles and independently selected safe-rate bearer HTTP.
  Departed users recover original metadata under current explicit authority;
  last-owner protection, readmission safety and atomic effects remain native.
  Apply the independent transactional self-leave lookup history before use;
  existing organization/invitation prefixes are unchanged.

- Compose current-user organization pages through guarded native handles and
  independently selected bearer HTTP. Explicit bounded limit/opaque cursor,
  current membership/policy and shared safe rates protect self-only metadata;
  errors withhold partial pages and disabled selection exposes no route or
  metadata. No new migration or application reader is needed.

- Compose native advisory slug availability through graph-owned direct handles
  and an independently selected bearer HTTP route. Current tenant/session and
  candidate policy plus shared safe-rate admission protect a boolean-only read
  without membership or reservation; retained handles honor graph drain and
  logout. No new migration or application store/handler is needed.

- Compose independently selected natural-repeat recipient rejection with
  shared safe-rate admission and native graph lifetime guards. Only the current
  verified intended recipient may reject or recover an exact original outcome;
  manager or membership authority cannot substitute. Append native correlation
  migration11 after the unchanged invitation history before enabling rejection.
  Existing raw rejection stays compatible; no separate workflow is introduced.

- Compose naturally repeatable invitation cancellation through independently
  selected HTTP and native graph handles. Exact original versions reconcile
  actual committed metadata after reconstruction without client keys, recipient
  proof or invented terminal success. Append the native correlation migration
  after the unchanged invitation history; apply it before enabling cancellation.
  Current manager/session checks and atomic revocation remain native-owned.

- Compose original-key invitation resend through independently selected HTTP
  and native graph handles. Preserve recipient, role, original expiry and
  original delivery recovery after successor acceptance. Append the native
  cancellation/rejection/expiry/resend migration suffixes after the unchanged
  invitation prefix; apply these forward histories before selecting resend.
  No cancellation/rejection HTTP routes are enabled by those prerequisites.

- Adopt the HIBP checker's original-expiry fence across shared publication and
  returning waiters, including overlapping clock observations. Existing provider
  policy and password-screening failure handling remain unchanged.

- Independently select organization metadata and static member-role updates
  through the native original-key owner and shared administrative HTTP rates.
  Preserve exact versions, current role authority, last-owner safety and
  metadata-only retries; existing organization migration histories are unchanged.

- Compose opt-in native organization membership and intended-recipient
  invitations over verified-password bearer sessions, with independently
  selected HTTP operations, encrypted delivery, once-only acceptance and
  original-outcome recovery. Add forward-only migration histories for fresh
  and populated backends; transactional index builds require a bounded
  maintenance window. Disabled selections expose no organization HTTP surface.

- Document and exercise opt-in HTTP resident-key removal from completed
  passkey/TOTP sessions. Require fresh UV and another usable key, invalidate
  prior sessions, then require surviving-key TOTP before original metadata
  recovery. Preserve last-key protection and the ordinary passkey profile.

- Document and exercise opt-in HTTP additional-key enrollment from completed
  passkey/TOTP sessions using the existing cookie, fresh-UV and registration
  owners. Keep current factor authority, original intent and metadata-only
  retries; a newly enrolled key still requires TOTP at signin.

- Document and exercise the opt-in HTTP safe-inventory and fresh-UV rename
  profile after genuine passkey/TOTP signin, using the existing native cookie
  session, current-factor and action-bound management owners. Preserve original
  intent, metadata-only retries and logout denial; no new auth workflow is added.

- Independently select resident-key removal from completed passkey/TOTP
  sessions with `Passkey.SessionDeletion.TOTP`. Preserve fresh UV, original
  factor/session authority and another usable key; invalidate prior sessions
  and require surviving-key TOTP before original metadata recovery. The graph
  rejects a missing native TOTP owner. No new HTTP selection is added.

- Independently select additional-key enrollment after completed passkey/TOTP
  signin with `Passkey.SessionEnrollment.TOTP`. Require the native TOTP owner
  and genuine fresh UV, retaining original factor/session authority, atomic
  registration and metadata-only retries. No HTTP route or MFA removal is added.

- Compose safe passkey inventory and explicitly selected fresh-UV label rename
  after completed passkey/TOTP signin. Require the native TOTP owner for that
  management selection, retain original factor/session authority and keep
  ordinary known-empty profiles separate. No MFA key enrollment/removal or
  other secondary-factor fallback is enabled by this selection.

- Reuse the transport's immutable operation catalog during graph construction,
  avoiding repeated full-catalog decoding while preserving canonical selection
  and independent deployment configuration.

- Independently select `HTTPPasskey.MFAContinuation` and
  `HTTPMFA.PasskeyTOTPVerify` for original UV-passkey/TOTP browser signin.
  Assertion success delivers only a reveal-once child header; exact passkey
  variant completion retains native factor/browser/one-use authority before
  session-cookie and CSRF delivery. Existing default transport stays unchanged.

- Select original passkey/TOTP completion with `Passkey.TOTP` and the guarded
  `PasskeyTOTP()` handle. Compose native assertion/child, counted factor and
  same-transaction session effects without a fabricated email recipient.
  Preserve original primary provenance and retry/recovery custody. Common
  session reading/logout retain real factor and RP mapping authority. This
  MFA-first existing-account profile enables no new HTTP route; generic passkey
  signin HTTP and already-installed passkey-before-MFA upgrades fail closed.

- Adopt native Ed25519 and ordered mixed-algorithm passkey profiles across
  signup, signin, additional enrollment, rename and safe removal/recovery.
  Nil keeps ES256; selected algorithms remain configuration-owned, never an
  HTTP request override. Add complete signed-authenticator HTTPS/OpenAPI
  journeys on fresh and populated-upgrade PostgreSQL; browser Ed25519 and
  enrolled-MFA qualification remain separate.

- Add an executable isolated-Chromium adoption journey for the selected
  passkey-only HTTP profile: browser-owned HTTPS/cookies and native WebAuthn
  JSON cover signup, second-key enrollment, rename, removal, surviving-key
  recovery and logout on fresh/populated PostgreSQL. Internal/USB virtual-device
  coverage does not claim physical-device or conditional-autofill certification.

- Select `HTTPPasskey.SessionDeletion` for password-free removal and metadata
  recovery on the existing delete route. Genuine current-session UV protects
  removal; after invalidation, sign in with the surviving key before recovering
  the original command. Closed options/complete/recover payloads preserve native
  custody and use shared keyed rates. Cookie/CSRF native selection is required;
  password-proof `Delete` is mutually exclusive. Native-only selection continues
  to expose no HTTP removal route or metadata.

- Select `Passkey.SessionDeletion` and the guarded
  `Passkeys().SessionDeletion()` handle for genuine current-session UV removal
  with another independently usable resident ES256 key. Removal and affected
  passkey-session invalidation commit together; a new surviving-key session
  can recover original metadata without repeating removal. Cookie/bearer
  transport is explicit. Install WebAuthn migration 6 through the owned graph;
  readiness checks its compound-effect storage. Native selection enables no
  HTTP route; existing password-proof deletion remains unchanged.

- Select `HTTPPasskey.SessionEnrollment` for password-free additional-key
  enrollment through the native graph and existing registration routes. Current
  cookie/CSRF custody authorizes genuine UV before registration; original intent,
  expiry, shared rates and metadata-only recovery remain native-owned. Signup
  retains its separate browser-flow profile. Password-proof Registration is
  mutually exclusive; native-only selection enables no HTTP behavior.

- Select `Passkey.SessionEnrollment` and the guarded
  `Passkeys().SessionEnrollment()` handle for additional resident credentials
  under genuine current-passkey-session UV, without password proofs. The graph
  supplies native owners, original keyed A/B custody, CSRF and migration history;
  C retains its original command without a retry key. Both credentials and the
  original session remain usable, while retries reveal metadata only. Install
  the selected WebAuthn history through migration 5. Native selection enables
  no enrollment HTTP route or browser UI; password-proof enrollment is unchanged.

- Select `HTTPPasskey.SessionUpdate` for password-free current-session UV
  rename through the native graph. The existing update endpoint accepts closed
  options/completion phases with distinct original header-only keys and stored
  session CSRF. Password-proof `Update` remains unchanged and mutually exclusive;
  disabled HTTP selection exposes neither this route nor its metadata.

- Explicitly compose current-passkey-session UV label management through
  `Passkey.SessionManagement` and the guarded `Passkeys().SessionManagement()`
  handle. The same native owner binds original keyed intent and atomically
  consumes the genuine assertion with the rename; retries reveal metadata only.
  It works in passkey-only deployments without password, OTP or delivery
  configuration. Existing password-proof management and migration histories
  remain unchanged. This native selection enables no HTTP route or browser UI.

- Expose guarded native conditional options and opt-in
  `HTTPPasskey.Conditional` for discoverable signin, including passkey-only
  deployments. Presentation shares the original command, flow, remember choice
  and expiry; retries return metadata only and completion retains ordinary
  discoverable validation. Existing identified/default profiles stay unchanged.
  No extra migrations or browser UI are introduced.

- Select a PostgreSQL-only passkey deployment with `Passkey.Standalone`:
  signup, discoverable signin, inventory and common session read/logout need
  no password, OTP, delivery or email-parser configuration. Bootstrap scope,
  risk/UV/browser custody and native authority remain mandatory. Select
  `HTTPPasskey.DiscoverableOnly` for identifier-free-only transport. Apply
  selected owner histories; unsupported mixed or password-proof management
  selections fail closed. Existing deployment selection remains unchanged.

- Explicitly compose `HTTPPasskey.Signup` with a distinct `passkey-signup`
  browser initiation method and the canonical registration route pair. Original
  flow/device custody, shared anonymous verification rates and native atomic
  account/session issuance remain authoritative. Enrollment keeps its original
  session/proof wire shape; no failure fallback or email/password is invented.
  Common session read/logout requires `Session.Passkey` and selected session
  HTTP. The existing deployment prerequisites remain explicit.

- Select native passkey-first signup with `Passkey.Signup`. The graph composes
  original browser/remember custody, protected risk, actual account/credential
  creation and session issuance without requiring an email or password for the
  new account. Keyed retries/recovery never redeliver authentication. Apply
  selected forward kernel, MFA, counter, native and session histories; existing
  migration prefixes and enrollment/signin behavior remain unchanged. Readiness
  requires the actual signup constraint successors. HTTP signup stays separate.

- Independently compose native passkey deletion and opt-in cookie HTTP deletion
  with genuine action-bound password proofs, the configured reset recovery owner
  and original request-key custody. Atomic removal denies affected passkey
  sessions while preserving password-session retries. Apply forward password
  proof suffix42 after retained enrollment40/management41; label management is
  not a runtime prerequisite and installed proof histories remain unchanged.

- Select self-service passkey label rename with `Passkey.Management` and
  optionally `HTTPPasskey.Update`. Genuine signed update proofs and original
  session CSRF feed the existing keyed mutation owner; retries expose only
  original command metadata. Authentication authority and protocol counters
  remain unchanged. Apply the native metadata suffix and selected management
  proof history before adopting the updated inventory reader.

- Select existing-account cookie passkey enrollment, identified or explicitly
  identifier-free signin and safe inventory with `HTTPPasskey`. The reference
  server composes real shared browser, session, proof and rate owners; options
  retries return original metadata rather than another challenge. HTTP remains
  off unless selected. Signup, conditional UI and credential management are not
  enabled by this profile.

- Explicitly select original-key passkey options with `Passkey.KeyedOptions`.
  Guarded enrollment and identified/identifier-free options retain one native
  command and reveal options only to its fresh committed winner. Matching
  retries return metadata, not another challenge. Original ceremony rate-source
  reads authenticate custody without granting execution or renewing expiry.

- Explicitly set `Session.Passkey` to admit the configured native passkey
  issuer into common session reads and logout, including independently selected
  existing HTTP session routes. Reads and revocation retain the same native
  RP/current-authority owner without method fallback. The default remains off;
  this does not enable passkey enrollment or signin HTTP routes.

- Select identifier-free resident passkey signin through guarded
  `DiscoverableAuthenticationOptions` and `DiscoverableSignin`. Enable
  `PasskeyDiscovery` explicitly in the graph's authentication risk policy;
  retain original browser-flow custody, atomic sessions and selected native
  read/logout behavior. No HTTP route or signup capability is enabled.

- Independently compose existing-account native passkey enrollment, identified
  signin, safe inventory, session reads and cookie-CSRF logout through selected
  `Passkey` configuration and guarded `FeatureSet.Passkeys`. Apply the public
  owner histories and retain the installed session CHECK lineage. Selection
  enables no passkey HTTP route, signup or identifier-free login.

- Separately compose native OTP disable through
  `MFAOTPEnrollment.ActiveStepUp.Disable` and `FeatureSet.MFAOTPDisable`.
  Supply real recovery/session owners and selected forward history; preserve
  one/all intent, atomic erasure and metadata-only recovery. Enable the disable
  step-up purpose explicitly. No HTTP, replacement or TOTP fallback is selected.

- Independently select sole-active email-OTP removal through native factor
  management's explicit email-recovery policy. Require selected password-reset
  request/completion owners, append OTP removal history and preserve atomic
  erasure, session revocation and metadata-only recovery. No HTTP route, disable
  or replacement is selected by this addition.

- Independently compose native authenticated OTP step-up and optional OTP factor
  rename through `MFAOTPEnrollment.ActiveStepUp`. Supply actual session, risk,
  OTP/delivery and revocation owners, append selected forward histories and
  retain graph/tenant lifetime. Safe inventory reads selected OTP labels. No new
  HTTP routes, removal, disable or replacement are selected implicitly.

- Independently select authenticated native OTP/TOTP factor inventory through
  `MFAOTPEnrollmentConfiguration.Listing`, including pending/confirmed state
  and safe recovery counts. Existing opt-in MFA-list HTTP uses that same owner;
  selection adds no mutation or login route and retains graph/session lifetime
  and post-read authority checks. TOTP-only composition remains compatible.

- Independently compose native secondary-OTP enrollment, delivery, confirmation
  and original recovery with graph/tenant/lifetime guards. Password-origin OTP
  login and HTTP remain separate selections. Follow selected OTP session
  constraint successors for readiness; apply the actual owned migrations before
  initialization and use matching MFA/session adapters for usable self-logout.

- Independently select native abandoned-guest maintenance without browser
  deletion or HTTP. Guard cleanup/recovery by initialized tenant and graph
  lifetime; append actual expiry histories and follow selected successor
  constraints for readiness without changing installed migration bytes.

- Independently compose native anonymous signin/read, self-deletion and the
  existing-password, no-resource-transfer upgrade profile, with opt-in HTTPS
  routes and metadata-only native recovery handles. Selected native forward
  migrations retain installed predecessors; apply them before initialization.
  All mutations require original retry keys and browser possession. Upgrade
  consumes both original proof and capability once, revokes guest sessions,
  and delivers permanent credentials only for its newly acknowledged commit.
  Reject upgrade issuance incompatible with the selected permanent cookie,
  session-reading and signout keys before serving; retained keys remain valid.
  Expose native anonymous preauth without HTTP and include atomic-rate history
  when anonymous deletion/upgrade is the only HTTP secret-rate consumer.

- Add separately selected native phone/password recovery composition and opt-in
  request/completion HTTP with a target-bound no-remember recovery browser.
  The graph supplies actual SMS, delivery, confirmed-TOTP and durable counter
  owners; selected forward histories retain installed predecessors. Recovery
  requires explicit carrier-risk acceptance and enables no signin fallback.

- Explicitly compose verified-phone/password plus independently confirmed TOTP
  through native primary, factor and session owners. Selection enables no TOTP
  HTTP route or weaker-factor fallback. Apply the forward phone primary and
  continuation migrations; existing email/username histories stay unchanged.

- Independently compose verified-phone replacement and its opt-in cookie HTTP
  send/update/original-recovery routes using real proof, OTP, risk, session,
  delivery and retained email recovery owners. Apply forward native phone-change
  histories before serving; existing migration bytes remain unchanged. Enrollment
  HTTP and replacement HTTP select different profiles of the same sending route
  and cannot both be enabled on one server.

- Independently compose native authenticated phone self-removal using the
  graph's real proof, risk, encrypted delivery and retained signin/reset
  owners. Include required lockout, proof and cascade migration successors;
  enrollment and HTTP remain separate selections.

- Include atomic rate-admission storage when HTTP phone removal is the only
  selected protected HTTP workflow, preserving independent opt-in composition.

- Independently compose existing verified-phone SMS-code signin through the
  native OTP, risk, encrypted delivery and session owners. Select native and
  HTTP send/signin/code-free recovery separately, with target-bound original
  initiation, mandatory known-empty factor authority and explicit SMS workers.
  Apply the final native session-purpose suffix before serving; existing
  enrollment, phone/password, username and email OTP profiles remain separate.

- Independently select native verified-phone/password signin and its opt-in
  HTTP route plus target-bound initiation method. Compose current native phone,
  password, MFA and session authority; preserve forward migration histories,
  browser/persistent session reading/logout and credential-free recovery.
  Phone enrollment and its HTTP routes are not implicit login dependencies.

- Compose optional existing-account phone enrollment and SMS verification through
  the native password/proof, OTP, delivery and transactional identity owners.
  Select cookie HTTP send/verify/original recovery separately; require the chosen
  SMS worker and install forward native histories before serving. Verification
  invalidates previous session authority; no replacement session or phone login
  is implicit. Existing migration bytes and unrelated selections are preserved.

- Fence HTTP email OTP signin against actual known-empty MFA authority through
  counted attempts and protected consumption. Select its MFA-authority history;
  missing/enrolled/changed state denies instead of relying on permissive policy.
  Existing accounts need owner-provisioned state, never inferred-empty backfill.
  Add the PostgreSQL browser/persistent signin and recovery consumer journey.

- Provide the PostgreSQL-only magic-link consumer journey and adoption guide
  for existing-account signin, optional signup and existing-account signup intent.
  Reuse native capability, delivery, risk and session owners with explicit HTTP
  selection, scanner-safe consumption, supersession and credential-free recovery.

- Compose explicit username/password TOTP through the existing native primary,
  factor, risk and session owners. `Username.TOTP` selects native composition;
  `HTTPMFA.UsernameTOTPVerify` independently selects its exact transport arm.
  Username-only TOTP selection includes native session reading and signout
  without enabling email-password MFA login.
  Install the graph's forward primary/continuation histories before serving.
  Retain current authority, original remember/browser intent, atomic completion
  and metadata-only recovery; no recovery/OTP/trusted-device fallback is enabled.

- Compose explicitly selected username registration, signin, advisory availability
  and protected rename through their actual native owners and opt-in HTTP routes.
  Email and username registration retain distinct original custody on the shared
  confirmation route. Install the selected forward migrations before serving;
  existing histories are not rewritten. Username MFA continuation and automatic
  confirmation-signin are not selected and never fall back to a weaker method.

- Adopt the current native password/session dependency contracts, including
  action-bound reauthentication admission. Existing feature selections and
  routes remain unchanged; username rename and organization transfer still
  require their owning workflows and explicit composition.

- Compose independently configured hooks for managed change links and email OTP
  verification/change, including existing TOTP and first-primary profiles.
  Preserve commit/recovery and suppress address disclosure on observer failure;
  callbacks select no additional HTTP features or authentication authority.

- Compose explicitly selected signup and managed-link verification callbacks
  through native configuration, without new HTTP routes or default behavior.
  Preserve committed verification/recovery on observer failure; do not retry
  callbacks on replay, recovery or ambiguous results.

- Pin verification-first versus MFA-first session migration lineage when
  enabling verification TOTP. Existing migration bytes and populated issuance
  rows remain unchanged; verification-first gains a separate forward suffix.

- Compose verification-origin pending TOTP and actual session completion,
  preserving original signup/browser/remember custody through native APIs and
  separately selected HTTPS confirmation and verification routes.

- Select native registration verification/signin with
  `PasswordSignup.VerificationSignin`, independently selecting its HTTPS profile
  with `HTTPRegistrationVerification.Signin`. Compose real migrations, original
  browser/remember custody, risk/MFA/authorization and primary session read/logout.
  The known-empty-MFA registration profile cannot be combined with shared managed
  confirmation; defaults do not enable login or additional HTTP capabilities.

- Select genuine-primary email change with `Email.TOTPChange` and native
  `MFAEnrollment.ActiveStepUp.EmailChange`. Compose the actual factor-proof
  owner, forward use-purpose migration and earliest original deadline; preserve
  atomic notification/session effects and metadata-only retries/recovery.
  Independently opt into HTTPS step-up and email request/confirmation.
  PostgreSQL-only composition now supplies its selected durable admission policy
  to feature owners, and recovery-counter history retains selected email-change
  capability counters through an additive migration.

- Select first-primary OTP establishment with `Email.OTPChangeInitialPrimary`
  alongside native OTP change and the explicit sole-verified change policy.
  Native and HTTPS consumers share atomic promotion/notification/session effects;
  HTTP remains independently opt-in and existing defaults stay replacement-only.

- Independently select primary-email OTP request/confirmation/recovery over
  HTTPS with `HTTPEmailOTPChange`. Preserve original committed change authority,
  strict keyed/challenge rate admission, stored-session CSRF, atomic old-address
  notification and session invalidation. Native selection alone remains unrouted.

- Independently select genuine-primary OTP change through `Email.OTPChange` and
  the existing native change/notice owner. Preserve original fresh-password
  admission, selected migrations, graph lifetime, atomic notification/session
  effects and code-free recovery. This selection exposes no HTTP route.

- Expose the selected graph-lifetime-bound original email-change source for
  native OTP composition. It discloses no HTTP capability and does not itself
  authorize replacement, issue a challenge or renew original custody.

- Independently compose native pending-email OTP verification and opt-in HTTP
  routes with selected migrations, delivery, strict rate storage and current
  session/factor authority. OTP signin is no longer an incidental password/session
  bootstrap prerequisite; installed shared consuming history remains stable.
  Conflicting OTP-signin Send HTTP selection fails instead of choosing a profile.

- Compose explicit native administrative email removal and independently opt-in
  HTTP targets. Keep actor proof/session separate from target mutation, audit,
  revocation and recovery; self-only composition remains the default.

- Compose optional administrative email list/get with the existing PostgreSQL
  audit owner. Select `Email.Addresses.AdministrativeAudit` and independently
  opt into HTTP `AdministrativeTargets`; missing audit composition denies startup.
  Audit failure withholds data, without changing self reads or issuing sessions.

- Preserve explicit versioned replacement-primary removal through native and
  opt-in HTTPS composition, including rollback, contention and original recovery.

- Independently compose native safe email removal and opt-in HTTPS/OpenAPI.
  Borrow actual selected password signin/reset/proof owners, install native
  forward cascade history and retain graph shutdown/deadline custody. Native
  selection alone exposes no route; removal never silently selects a new primary.
  Independently selected keyed email HTTP installs its atomic-rate history;
  shutdown rejection preserves the operation's closed response shape.

- Run the baseline against pinned public modules with `GOWORK=off`, without
  sibling supplier archives or historical source replacements. Existing runner
  arguments remain accepted; the collection argument no longer selects code.

- Compose supported envelope v2 custody and matching public native participants.
  Callers supplying envelope/keyring services must use `/v2` types; stored
  ciphertext, original authority lifetimes and transaction ownership stay intact.

- Compose public current-major primitives and workflow adapters, including
  HTTP-client v2 for the isolated HIBP transport. Configuration and consumers
  must use matching opaque credential/proof/identifier types.

- Adopt identifier v2 input and normalization types through public source
  dependencies. Callers sharing these typed values must use `go-identifier/v2`;
  stored profile/version bindings and selected workflow behavior are unchanged.

- Adopt capability v2 public proof/grant types and explicit trusted issuer
  policy. Update capability imports and issuer-owned keys/configuration; token
  framing and native transaction/recovery ownership remain unchanged.

- Independently select keyed email add/resend and primary-change request HTTPS,
  plus change confirmation, over the native reference graph. Original signed
  password proof, cookie and CSRF custody survive exact retries without renewing
  authority. Share existing strict rate owners and graph shutdown/drain; disabled
  operations expose neither handlers nor OpenAPI metadata.

- Select keyed email management independently with `EmailManagementConfiguration.Keyed`.
  Graph-lifetime-bound calls preserve original request correlation, current
  transactional admission, cooldown and change/session/notification effects.
  Unselected or wrong-profile keyed calls deny without unkeyed fallback.

- Independently opt into native email address get/list HTTPS routes, retaining
  original session validity, current self authorization and native value/version
  disclosure. Reuse existing safe-route rate ownership or explicitly select its
  standalone profile without enabling HTTP session routes. Omitted routes remain
  absent from dispatch and OpenAPI; reads never issue or refresh credentials.

- Opt into shared signup/managed-address HTTPS confirmation with
  `HTTPRegistrationVerificationConfiguration.ManagedAddresses`. Require matching
  native issuer/replay custody, authenticate the original signed profile and
  retain one canonical route with no failed-source fallback or auto-login.

- Explicitly select native email add/resend/verification, primary-address change
  with old-address notice and session effects, and authorized address list/get.
  Reference composition supplies real proof, risk, delivery and primary owners;
  retained handles preserve initialization, tenant and shutdown admission.
  Selected native migrations extend installed histories without rewriting their
  prefixes. This selects no management HTTP routes, removal or automatic login.

- Opt into fresh password verification and keyed password change in the
  runnable PostgreSQL backend, with required HIBP/audit delivery and atomic
  revoke-all session effects. New signing/intent keys and migration requests
  are additive; original baseline/reset custody is preserved.
  Keep the bounded tenant-resolution context local to admission rather than
  truncating the configured router/workflow deadline after successful resolution.
  The combined reset/change walkthrough continues with the successfully reset
  credential and checks the next credential version.

- Add explicitly selected emailed-capability password reset to the runnable
  PostgreSQL backend: captured delivery, repeatable non-consuming inspection,
  explicit completion, required all-session revocation and replacement-password
  signin. HIBP screening and security auditing remain fail closed.
  Baseline-to-reset migration retains separate original operator requests;
  default B1 routes and private credential custody remain unchanged.
  Retain original HIBP audit records before primary append; uncertain delivery
  denies screening and survives restart for explicit native idempotent recovery
  with `reconcile-audits --password-reset` in the private local-only host.

- Explicitly select PostgreSQL-only admission without changing the existing
  Valkey recovery lane. Native bootstrap and password registration/verification/
  signin/session/logout work on a fresh primary without fabricated history.
- Add an explicitly local-only HTTPS baseline command with separate init,
  operator migration, serving and consumer-exercise operations; private stable
  keys, default Argon2id, required HIBP and captured mail remain on the path.
  The development runner uses committed supplier sources, not public-release
  installation. See BASELINE.md for the selected profile and remaining scope.

- Exercise native email secondary-OTP enrollment/confirmation through actual
  encrypted delivery and selected HTTP login with public session admission,
  credential-free replay and factor-authority invalidation. This supersedes
  selected workflow caveats below, not full reference/MFA release qualification.

- Independently select password-origin OTP sending HTTP through
  `HTTPMFAConfiguration.PasswordOTPSend` with the native read-only source and
  shared delivery quotas. Send-only selection requires no verification limiter
  and exposes no verification or enrollment operation.
- Place cross-owner password/OTP acceptance tests in reference composition,
  avoiding a reverse password-adapter dependency on its downstream consumer.

- Select password-origin secondary OTP verification transport independently.
  Native quota metadata preserves the original signed subject/child/lifetime,
  authenticates exact retained attempts before mutable factor reads and rejects
  historical input conflicts without new comparisons or consumption. Selected
  graph handles retain startup/tenant/shutdown admission. Complete selected
  enrollment-to-HTTP-login acceptance remains in development.

- Explicitly select native password-origin secondary OTP through
  `PasswordSigninConfiguration.OTP` and `FeatureSet.PasswordOTP`. Composition
  supplies the existing primary, child, session, OTP and delivery owners and
  validates shared browser-key bindings. Startup registers the native OTP
  issuer before admission; independent forward suffixes preserve optional
  TOTP/recovery/management migration allocations. This selects no HTTP route.

- Add concrete native password/secondary-OTP login sending with original signed
  child/browser custody, confirmed-factor and recipient fences, shared protected
  counters and encrypted durable delivery. Exact retry/recovery cannot generate
  another code or renew the original child. Enrollment and login share OTP's
  existing account/destination resend limits. Sending grants no session; OTP
  completion and graph/HTTP selection are still being connected.

- Compose explicitly selected pending TOTP replacement through the native
  factor-update, URI and confirmation owners, with actual session custody and
  whole-subject revocation. Append optional MFA v12/session-disposition v4 only
  when selected; preserve prior migration prefixes. Opt-in HTTP derives its
  recovery-code count from native policy. Original factor/codes stay usable
  until confirmation; confirmed successor TOTP and recovery codes support login.
  This supersedes the selected TOTP replacement caveats below, not general MFA.

- Native and HTTP one-target disable preserve and report untargeted pending
  factors; all-target disable still erases and retires their custody.

- Compose independent native disable and opt-in HTTPMFADisable with real session,
  proof, risk and complete email-reset recovery owners. Selected MFA v11 and
  session-disposition v3 migrations preserve populated prefixes. One/all native
  and HTTP consumers need no private authority-version queries. This supersedes
  the selected sole-TOTP/email-recovery disable caveat below, not general MFA.

- Compose sole-TOTP removal with the actual native emailed-reset request and
  completion owner. Explicit email recovery selection requires its HIBP and
  delivery dependencies; the graph supplies the recovery checker and optional
  forward-only MFA v10 history. Independently select removal HTTP actions and
  reset routes. Native and HTTP workflows recover password login after removal.
  This supersedes the removal caveat below, not unsupported replacement or disable.

- Independently select native TOTP label management and
  `HTTPMFAFactorUpdate` with actual session, original proof and shared limiter
  owners. Selected migrations include only the required forward-only MFA and
  session disposition suffixes. HTTP step-up can explicitly issue the selected
  management purpose without selecting regeneration routes. Unsupported native
  remove/replace actions deny rather than falling back to rename.

- Add independently selected `HTTPMFAList`, sharing the exact HTTP-session safe
  limiter or using an explicit standalone policy without selecting session
  routes. Real metadata/count journeys preserve no-store, credential-free
  responses and selected graph lifetime. Unconfigured selected listing now
  fails rather than silently disappearing in a recovery-only graph.

- Independently select native safe MFA metadata with
  `MFAEnrollmentConfiguration.Listing` and `MFAListing`. Reuse the existing real
  session and authorization owners; list confirmed TOTP metadata and remaining
  recovery counts without granting factor authority or disclosing credentials.
  This selection exposes no HTTP route or trusted-device/security-key profile.

- Connect separately selected `HTTPMFARecoveryRegeneration` to the native original
  factor-proof source and whole-set/session replacement. This supersedes the
  native-only HTTP caveat below; selection enables neither step-up nor login.
  Real HTTP rollback, contention and lost-ack recovery preserve no-redelivery.

- Independently select authenticated TOTP proof HTTP through
  `HTTPMFAActiveStepUp`, using the actual native session/factor source and shared
  verification limits. It enables neither enrollment nor login; unselected
  graphs expose no step-up variant. Recovery-regeneration HTTP remains separate.

- Compose separately selected native recovery-code replacement through
  `MFAEnrollmentConfiguration.Regeneration` and `MFARecoveryRegeneration`, with
  genuine fresh-factor proof admission, complete set replacement and session
  revocation. Selecting it appends the native session-disposition history but
  does not expose an HTTP route. Consumers must sign in again after replacement.

- Allow independently selected authenticated TOTP proof issuance through
  `MFAEnrollmentConfiguration.ActiveStepUp` and `MFAActiveStepUp`. Compose the
  real native current-session owner and append factor-verification storage only
  for selected graphs, preserving existing MFA/password migration allocations.
  This exposes a native public API, not an HTTP route or regeneration endpoint.

- Reject authenticated step-up requests in unselected login TOTP owners before
  entering login composition or disclosing rate-source metadata. Step-up cannot
  silently fall back to an anonymous continuation profile.

- Add explicit password-primary recovery-code completion and opt-in HTTP
  composition. Preserve original primary/browser scope, shared attempts,
  digest-only code burn, session provenance and credential-free replay/recovery.
  Existing preparation rate quotas remain charged after a final mutation abort;
  code, child consumption, session and lifecycle effects roll back together.

- Preserve code-free TOTP completion recovery for both selected primary profiles;
  recovery does not require verification input or regenerate credentials.

- Compose password-origin TOTP completion and opt-in HTTP challenge delivery
  without requiring magic-link login. Preserve original password/factor
  provenance through session reading and logout; replay never redelivers
  authentication credentials.

- Compose selected password-first TOTP owners with forward MFA/session migration
  histories and matching session read/signout profiles. Preserve previously
  installed prefixes and reuse native counting, encrypted output and recovery.
  Full public password-MFA journey acceptance and HTTP wiring remain outstanding.

- Add explicit password-primary TOTP completion selection, reusing the native
  counted completion pipeline without magic-link primary substitution. Preserve
  original signed credential/identifier authority and primary times. Graph
  migration selection, session read/signout and HTTP login wiring remain unfinished.

- Complete explicit enrollment-confirmation HTTP selection with native original
  custody, verification quotas and graph drain. Real registration proves HTTP
  enrollment, URI disclosure, activation and metadata-only retries without
  silently promoting the primary session. Closed-graph responses preserve the
  selected operation's wire shape. Password-first MFA login remains unfinished.

- Forward original confirmation quota custody through the native MFA graph's
  tenant/startup/shutdown admission. Confirmation HTTP selection remains
  unfinished; this read-only source neither verifies a code nor activates.

- Add explicit provisioning URI selection to MFA enrollment HTTP, preserving
  the native original-source quota/deadline and graph lifetime. The real
  registration journey now proves HTTP reveal and secret-free committed replay;
  confirmation HTTP and password-first MFA login remain unfinished.

- Add independent HTTPMFAEnrollment selection over native session,
  reauthentication, enrollment and shared-rate owners. Preserve pipeline hooks
  and graph shutdown/drain ownership. The real registration journey now proves
  cookie/CSRF enrollment, reveal-once recovery codes and metadata-only retry;
  URI/confirmation HTTP and MFA-required password login remain unfinished.

- Compose native MFA enable with retained synchronizer keys so selected cookie
  requests are fenced atomically with enrollment. The live registration-to-
  enrollment journey now uses that native cookie binding; HTTP enrollment
  handlers and MFA-required login remain separate unfinished work.

- Add explicit native MFAEnrollment composition for pending TOTP enable,
  reveal-once URI and code-confirmed activation over the graph's real password,
  primary-session and counted-risk owners. Retained handles enforce startup,
  tenant and shutdown admission. Extend the existing MFA history and reuse
  counted-preparation ownership without rewriting installed shared histories.
  Selection does not expose enrollment HTTP routes; live graph enrollment
  acceptance and that transport remain unfinished.

- Keep the selected magic-link/TOTP login owner closed to the new enrollment
  confirmation variant; do not interpret it as a login child or expose an
  unimplemented activation route. Existing login composition is unchanged.

- Compose explicitly selected signup-by-magic-link with its owned registration
  and factor-provenance histories, preserving installed prefixes and optional
  password/TOTP selection. Carry native proof limits into HTTP consumption.
  New and existing-account HTTP journeys cover delivery, supersession,
  consumption, credential-free retries and normal session logout.

- Add explicit HTTPMFA selection for native magic-link/TOTP completion with
  strict shared verification rates, original browser/device policy and concrete
  wire schemas. Unselected features expose no route or advertised operation;
  real HTTP integration remains to be verified.

- Expose an owned TOTP verification rate-source method on the selected handle.
  Authenticate original issuance and live or exact retained intent before
  returning immutable subject/challenge quota bindings; never decrypt a factor,
  charge native counters, generate a session or renew validity during this read.

- Route authenticated missing-factor TOTP attempts through the same atomic
  shared-budget, risk-counter, denial-audit and original-command history as
  wrong codes. Exact retries do not recharge; the final valid attempt completes.

- Compose selected magic-link/TOTP sessions into normal primary reads and
  cookie logout, retaining current factor fences and protected rollback/recovery.
  The public PostgreSQL journey exercises MFA login through session revocation.

- Select native magic-link TOTP completion through `MagicLink.TOTP` and
  `FeatureSet.MagicLinkTOTP`, with graph-owned issuer/browser/provider authority,
  original code/proof-free recovery and atomic shared budget, replay, child-use
  and session effects. Keep risk policy versions distinct from authorization
  revisions and preserve the original login policy identity.
- Install selected continuation/TOTP, protected preparation, counter and MFA
  session histories without rewriting existing prefixes; readiness checks the
  actual successor constraints. TOTP HTTP and mixed-session graph integration
  remain unfinished; no complete MFA enrollment or platform release is claimed.

- Bind selected magic-link HTTP continuation delivery to the native MFA
  configuration; unselected transport advertises no challenge credential arm.
  Full public TOTP completion and all-feature qualification remain unfinished.

- Compose native magic-link TOTP completion with protected provider custody,
  original-intent counter preparation and command-owned denial charging. Retain
  provider facts in encrypted output and recheck them at primary time. Graph/
  HTTP selection and positive public-path integration remain unfinished.

- Develop native TOTP completion orchestration with original-input history,
  counted denial, protected factor/session effects and reveal-once delivery.
  The feature remains unselected: anonymous protected-risk adapter charging,
  graph/HTTP selection and positive public-path integration are unfinished.

- Connect native magic-link resend and its supersession migration. The selected
  reference flow rejects an obsolete link without session credentials and logs
  in with its replacement; signup-by-link and MFA continuation remain unfinished.

- Require selected magic-link successor constraints in live readiness instead
  of their removed password/session predecessors. Keep original migration
  collision guards and checksums unchanged. Real PostgreSQL/Valkey reference
  integration now exercises public account creation and verification, encrypted
  magic-link delivery, explicit login, session reading and atomic logout/recovery.
  Scanner requests and foreign browsers cannot consume; replay cannot redeliver
  credentials. Resend and signup/MFA continuation remain unfinished.

- Use the same explicit password/OTP/selected magic-link method set for native
  session reading and transactional self-signout. Reject consuming issuers with
  incompatible deployment, namespace, audience, store, cookie or unreadable key
  material. Request-only magic-link selection grants no session authority.
  Complete reference magic-link runtime qualification remains outstanding.

- Add opt-in native magic-link request/consumption and original browser-flow
  selection to the reference graph, with guarded handles and selected HTTP
  routes. Reuse native factor, capability and session migration histories without
  rewriting existing prefixes. Selecting HTTP without its native graph now
  rejects construction rather than silently omitting the requested feature.
  Runtime reference-session and self-signout composition remain in development.

- Add explicit native password verification and keyed password-change selection
  to the reference graph. Bearer and CSRF-protected cookie ports remain distinct;
  all calls retain initialization, tenant and shutdown guards. Composition reuses
  native signing, protected counters, proof consumption, replacement and session
  disposition. New change migration suffixes retain existing installed histories
  and share the existing credential-replacement allocation with reset. Select
  verification/change HTTP independently with strict transport, origins, CSRF
  and shared native rate admission. Real durable reference composition exercises
  rollback, authorized recovery, session revocation and old/new-password login.
  Revoked cookies cannot authenticate same-key HTTP retries. Provider network
  responses remain fixtures; full release qualification remains outstanding.

- Add explicitly selected primary session reads and self-signout to the native
  reference graph. Cookie logout uses the original transaction's synchronizer
  state; bearer selection never falls back to cookies. Selected HTTP shares
  one bounded safe-rate owner, retains named browser-flow initiation, and joins
  graph shutdown cancellation/drain. Password session selection rejects lookup
  or CSRF keys that cannot verify the current issuer's exact key material.
  Selected signout appends the native single-session revocation migration;
  existing applied migration allocations and checksums remain unchanged.
  Correct the migration dependency's pseudo-version spelling without changing
  its source revision. Full session lifecycle and release qualification remain
  outstanding.

- Compose explicitly selected required-email-verification registration and
  confirmation through native signup, capability issuance, protected counters
  and encrypted delivery. Named signup initiation uses the existing secure
  browser-flow route. New accounts acquire the authorization epoch consumed by
  login atomically; unverified accounts cannot sign in. Selected native migration
  histories preserve existing reset/signin installations. HTTP remains opt-in;
  confirmation and retries do not issue sessions or reveal credentials again.
  The current profile still requires the OTP/device storage graph.

- Add explicitly selected original password-flow issuance and browser signin
  over the existing native session/password owners. Password initiation uses
  the named shared-route method without changing default OTP intent. Reset and
  signin compose as one password feature; wrong-method flows and replay cannot
  issue credentials. Native HTTP integration proves reset revocation and login
  with the replacement password without manually inserting original flows.
  The reference profile still requires the selected OTP/device storage graph.

- Compose observed HIBP screening from native reset's original command and
  authenticated issuer challenge with the durable PostgreSQL audit adapter.
  Native consumer integration checks required query/match/rejection records,
  protected attribution and unchanged-id reconciliation after a synthetic lost
  acknowledgement. Failed audit acknowledgement denies password mutation even
  when reconciliation confirms delivery. This does not qualify live provider
  interoperability or a durable audit-outage backlog.

- Exercise native reset password screening through the owned padded HIBP range
  client. Breached candidates, malformed responses, provider outages and
  redirects deny before password replacement, proof consumption or session
  revocation. Provider network responses remain synthetic test fixtures;
  observed audit integration and live interoperability remain unqualified.

- Add opt-in native password signin and recovery to the sealed graph with its
  counted risk evaluator, matching authorization and selected session storage.
  Retained handles enforce initialization, tenant isolation and closure without
  implicitly enabling HTTP. Selected native password/session migrations share
  password material with reset and preserve existing migration history. Native
  integration proves usable login before reset, revocation afterward and login
  with the replacement password. Migration discovery and readiness identify the
  signin constraint extension, not its already-owned shared session table.

- Deny readiness when a selected session store loses its credential-digest
  column, even if its native ledger and table names still match. Readiness
  observation does not repair schema or renew existing validity.

- Add selected native password-reset request, completion and recovery to the
  sealed graph and opt-in HTTP server, borrowing its counted risk, encrypted
  delivery and configured session owner. Startup, tenant and shutdown guards
  apply to every call. Selected migration discovery includes password material,
  factor authority, capability provenance, protected kernel/session reset
  effects and atomic completion rate admission without rewriting existing
  histories. Native integration exercises request, captured delivery, completion,
  revoked predecessor sessions and login with the replacement password.

- Enable bounded fresh readiness for the selected native graph after explicit
  migration deployment, initialization and covered velocity activation. Every
  observation checks selected migration compatibility and all tenants' original
  current custody. Recovery, schema loss, expiry and closure deny without
  debiting counters, renewing leases or repairing state. This does not complete
  the remaining reference-server profiles or platform journeys.

- Add opt-in email OTP Send, signin and historical recovery routes to the sole
  server graph. Selected transport requires native consuming owners, dedicated
  browser-device custody, shared strong rate admission and matching trusted
  authorization policy. Recovery returns the original outcome without issuing
  credentials again. JSON field and depth limits below the native recovery
  envelope are rejected during construction. Positive readiness and the
  remaining complete reference-server journeys are still pending.

- Add the side-effect-free sole server constructor over the sealed composition
  graph, exact complete policy callbacks, immutable transport selection and
  process probes. Opt-in original-flow HTTP initiation uses graph-owned native
  PostgreSQL rate and issuer custody. Bounded tenant resolution must match the
  trusted host before workflow admission; conflicts, cancellation and callback
  failure deny safely. Server and device configuration diagnostics are redacted.
  Complete login transport, positive native readiness and remaining deployment
  profiles are still pending; this checkpoint must not advertise ready traffic.

- Add opt-in graph-owned PostgreSQL strong HTTP rate admission and its native
  independently namespaced migration contribution. Explicit budgets and a
  public-only pool search path are required; construction performs no IO and
  graph shutdown permanently closes admission without closing the caller pool.
  Full server construction and browser integration remain pending.

- Align selected original-flow composition dependencies with the opt-in session
  HTTP feature and strict PostgreSQL rate authority. The reference server and
  production rate-migration contributor remain pending.

- Expose optional original OTP sign-in source discovery through the same selected
  native owner and sealed graph lifetime. Trusted transport obtains the original
  identifier for rate admission without an application reader or attempt debit;
  startup, tenant isolation and shutdown guards remain enforced.

- Add opt-in native original-flow initiation and outcome-only recovery to the
  OTP composition, with fixed deployment origin/action/policy, retained cookie
  key selection and graph lifetime/tenant admission. Initiation migrations use
  a selected independent native history so enabling initiation and consuming
  sign-in in either order preserves applied shared history. Multi-history owner
  checks retain every compatibility failure and plan steps bind their physical
  source rather than borrowing another history's version.

- Add opt-in single-factor OTP sign-in and code-free recovery through the sealed
  native composition. Startup, tenant selection and shutdown guard retained
  handles; new commitment reveals session/CSRF credentials once, while recovery
  preserves original history without credential redelivery. Selected consuming
  migrations retain existing Send-only allocations. MFA continuation and the
  complete reference HTTP server remain pending.

- Add opt-in operator migration Apply with complete-plan revalidation before
  writes, keyed operator-scoped retry binding and native atomic attribution.
  Original command requests resume across reconstructed owners and independent
  histories without replaying completed steps or adopting external progress.
  Dirty, incompatible, locked and unknown outcomes remain distinct; ambiguous
  commits retain their command identity for authoritative reconciliation.
  Check/Plan remain read-only. Automatic startup/server integration is pending.

- Add deterministic read-only selected-module migration planning, binding the
  complete participating native sources, ownership guards and ledger metadata.
  Pending prerequisites require explicit selection; completed prerequisites
  remain discoverable without adding unrelated work. Plans are detached
  caller-owned snapshots, not execution authority. Apply and durable command
  recovery remain pending.

- Add bounded read-only selected-module migration checks through native ledger
  discovery, retaining dirty/incompatible states and rejecting unmanaged schema
  adoption. Independent audit/outbox histories keep their original identities.
  The native migration backend pin now supports independent owner namespaces
  and atomic audit-role installation. Operational Plan/Apply and command-resume
  remain pending; this is not a complete migration service.

- Extend the selected OTP/delivery migration source with its public owners'
  kernel, OTP, session, delivery and authorization prerequisites. New permanent
  allocations follow the unchanged kernel/velocity prefix, allowing populated
  native histories to plan upgrades without renumbering applied migrations.
  Directory bootstrap tenants are explicit copied configuration, never inferred
  from users or risk scopes. Selected delivery cancellation, receipt tracking,
  authenticated receipts and reconciliation include their owned prerequisites.
  Cross-owner schema collisions are rejected before exporting history.
  Audit/outbox installation and complete operational
  Check/Plan/Apply remain pending; this is not deployment readiness.

- Add opt-in sealed OTP Send and delivery composition using the existing native
  adapters, shared risk policy and counter activation. Startup and processing
  are explicit and bounded; retained handles deny after shutdown. Selected
  delivery profiles require production policy and active-provider worker coverage.
  All selected workers share one conservative sender-capacity bound before claim.
  This partial profile still lacks selected-feature migration ownership and
  complete failure-recovery acceptance; it is not deployable reference composition.

- Retain successful native counter activation under the reference store owner.
  Internal deferred routing rejects unrecovered, foreign-policy, foreign-tenant,
  recovering and closed owners, and drains active mutations during shutdown.
  It preserves original counter outcomes without retry or freshness renewal.

- Add sealed, resource-only composition of the concrete PostgreSQL velocity
  journal and TLS Valkey recovery owner. Explicit bounded recovery restores
  original terminal history and enables counters only after covered primary
  closure and native-confirmed activation. Fresh journal coverage remains
  unavailable for a genuine full hour. Cancellation and shutdown deny admission
  without closing the caller's PostgreSQL pool.
- Export upstream-owned kernel and velocity migration contributions through
  the existing migrations source contract. The development reference allocation
  reserves versions 1000–1011 for velocity; differently allocated existing
  deployments are not automatically adopted.

This is a partial development profile, not a complete reference server or
release-ready identity platform.
