# Changelog

## Unreleased

- Add a source scan test that fails on any httpsnoop hook set that hooks
  `Flush` or `WriteHeader` without `FlushError`.

- Every time range check bounds the year in UTC. A time inside year 9999
  only in its own zone, which is year 10000 in UTC, is now refused like its
  UTC instant. Behaviour is unchanged for UTC inputs.

- Add a source scan test that fails on any `Year()` range check not taken
  on a UTC value, so a local-zone year bound cannot return.

- **Breaking:** 30 key holders that redacted only through a pointer now
  redact by value too. Format, LogValue and the JSON and text refusals
  move to value receivers, so a copied value no longer prints or encodes
  its keys. The values of these 27 exported types now refuse JSON and
  text: apikey/postgres `DeletionContributor` and `UserAnonymization`;
  email/postgres `DeletionCheckpointContributor` and
  `LifecycleCheckpointContributor`; oauth/postgres `LogoutService`,
  `ProxyForwardService`, `ReauthenticationService` and `SigninService`;
  oauth/providers `AppleClientSecretSigner`; otp/postgres
  `SigninService`; password/postgres `AdminPasswordSetService`,
  `EmailOTPResetService`, `PasswordChangeService`,
  `PasswordCompromiseService`, `ReauthenticationService` and
  `SigninService`; postgres `EmailAnonymizationRetirementDomain`,
  `EmailDeletionRetirementDomain`, `PhoneLifecycleContributor` and
  `UserAnonymizeAuthorization`; session `StatelessSessionCodec`; and
  session/postgres `AdminMFARecoveryIssueApprovalCapture`,
  `AdminMFAResetApprovalCapture`, `AuditLegalHoldAdministrator`,
  `AuditRetentionPolicyAdministrator`, `PrivacyArchiveHoldAdministrator`
  and `PrivacyExportCanceller`. To migrate, stop JSON- or text-encoding
  them: they have no supported serialized form. Holders that keep a lock, and otp/postgres
  `Contributor`, `AttemptCodec` and `EmailChangeService`, whose nil
  pointers redact, stay pointer-only.

- `LifecycleAcknowledgementSpecV1` and `LifecycleAcknowledgementRecordV1`
  gain a LogValue that logs their redacted Format. slog's JSON handler
  encoded their fields, the limitation code included, despite the
  redaction their Format claims. An internal password/postgres signin
  holder that wrote its signature bytes the same way is fixed too.

- **Breaking:** key holders log only their redacted form and refuse JSON
  where they did not. 469 types that hold key material and redact Format
  gain a LogValue that logs that redacted form, 78 gain a text refusal
  that answers as their JSON one does, and 22 gain a JSON refusal. Five
  exported types no longer encode to JSON: `PrivacyExportEvidenceKey`,
  identitytest `CapturedVerification`, and session/postgres
  `AccountSetExecutor`, `BearerAuthorizer` and `TransferGenerator`. To
  migrate, stop JSON- or text-encoding them: they have no supported
  serialized form. The new text refusals also fail every encoder that
  uses `encoding.TextMarshaler`, such as yaml, xml and toml encoders,
  for exported types that gain one. oauth/providers
  `AppleSigningKeyEnvelope`, the encrypted form of a signing key, keeps
  its JSON and gains LogValue.

- **Breaking:** redact every holder of a bearer token, one-time code or
  recovery code. Sessions, cookies, flow bearers, OTP outputs and
  recovery codes held in strings printed raw through the states,
  phases and inputs that carried them. Each such holder now redacts
  Format and LogValue and refuses JSON and text. Three exported types
  no longer encode to JSON: delivery `ReceiptRecordRequest` and
  `ReconcileRequest` (their `IdempotencyKey`) and password/postgres
  `SecurityKeyActivationPrimaryRequest` (its session). To migrate, stop
  JSON- or text-encoding them: they have no supported serialized form.

- **Breaking:** redact three more exported configs that wrote key
  material. magiclink/postgres `RequestDeliveryConfig` printed and
  encoded its `ScopeKey`; mfa/postgres `SecurityKeyAssertionConfig` and
  otp/postgres `OTPAnonymizationCompletionConfiguration` encoded their
  `IntentKey` and `LockoutKey` to JSON. Each now redacts Format and
  LogValue and refuses JSON and text. To migrate, stop JSON- or
  text-encoding them: they have no supported serialized form.

- **Breaking:** redact every holder of key material or of a redacted
  value. fmt prints a struct's unexported fields raw, without calling
  their own Format, so a service, phase or config that kept a key, a
  redacted config or an evidence key in an unexported field printed the
  key bytes. Each such type now redacts Format and LogValue and refuses
  JSON and text, so json.Marshal of these exported types now returns an
  error. Five of them encoded their keys: `UserListConfig`, reference
  `HTTPAdminAuthorizationConfiguration` and
  `UserStatusAdministrationConfiguration`, and password/postgres
  `SecurityKeyContinuationLane` and `SecurityKeyContinuationsConfig`.
  The others encoded `{}`: `UserQueryService`; apikey
  `AuthenticatorAdapter` and `PositiveProjectionCodec`; apikey/postgres
  `OrganizationDeletionAPIKeyConsumer`; delivery/postgres
  `OrganizationDeletionDeliveryConsumer` and
  `UserAnonymizeDeliveryCompletion`; i18n/postgres
  `DeletionPreferenceContributor` and
  `UserAnonymizePreferenceContributor`; impersonation/postgres
  `UserAnonymizeReasonContributor`; magiclink `Inspector`;
  magiclink/postgres `ConsumeService`; mfa/postgres
  `UserAnonymizeMFACompletion`; oauth/postgres
  `OneTapCompletionService`, `OneTapLinkCompletionService` and
  `OneTapStartService`; otp/postgres
  `AnonymizedOTPCompletion`; password `CredentialVerifier`;
  password/postgres `AnonymizedPasswordCompletion` and
  `SecurityKeyContinuations`; postgres `AdminRoleService`,
  `AdminUserDeleteService`, `PlatformCatalogService`,
  `PlatformCatalogSetup` and `PrivacyExportWorkerStore`; risk/captcha
  `Client`; risk/postgres `UserAnonymizeContributor`; session/postgres
  `AdminMFARecoveryIssueExecutor`, `AnonymizedSessionCacheCompletion`,
  `AnonymizedSessionCompletion`, `OrganizationDeletionSessionConsumer`,
  `PrivacyDownloader` and `PrivacyDownloadIssuer`; and session/valkey
  `OrganizationDeletionCacheConsumer`.
  To migrate, stop JSON- or text-encoding these types: none of them has
  a supported serialized form.

- Add `SSODirectoryGenerationCloseOrganizationDeletionOperation`, the exact
  record operation a deployment's organization deletion service actor runs
  to close a deleted organization's open directory sync generation, one
  version per transition. Only this descriptor is native.

- Add `SSOSCIMDeletionOrganizationDeletionOperation`, the exact record
  operation a deployment's organization deletion service actor runs for
  SSO's acknowledgement of a deleted organization's SCIM connection
  deletion: it targets the connection with no user at its unchanged
  version. Only this descriptor is native; a variant is refused.

- Add `LifecycleAcknowledgementEvidenceKey.SameMaterial`, a constant-time
  comparison of two keys' material that ignores their versions, so a
  composition can refuse the same secret registered for two owners under
  different versions. A zero key never matches.

- Add `SCIMConnectionOrganizationDeletionOperations`, the exact record
  operations a service actor runs to delete a deleted organization's SCIM
  connection through the connection deletion cascade: admission, each
  step and settlement, each targeting the connection with no user. They
  are native record operations by exact descriptor; any other SCIM record
  operation is refused.

- Add `FeatureVersionUnchanged`, a record version policy that admits only a
  positive unchanged version. The SCIM organization deletion steps between
  admission and settlement select it, so they can never advance the
  connection.

- Add `UserAnonymizeSettleOperation` and `UserAnonymizedEvent`
  (`identity.anonymized.v1`), the record feature that terminalizes one
  pending user anonymization generation.

- Add `UncommittedCause(ctx, outcome)`: nil for a committed outcome, otherwise
  `CallerCause(ctx)`. A committed result is final; a cancellation or deadline
  that arrives after the commit never replaces or clears it.

- Add `CallerCause(ctx)`: ctx.Err when it is set, otherwise
  context.DeadlineExceeded once the wall clock reaches ctx's deadline,
  otherwise nil. A driver can cancel at the deadline before the context's
  timer fires; such a failure is the caller's deadline, not an outage.
  Root context errors now report it that way.
- Document the clock policy in the package documentation: not-before checks
  judge a record at `DeadlineInstant(now, stamps...)`, a stamp may lead the
  judging clock by at most `MaximumStampLead`, deadlines are judged on the
  clock the check reads and never before now, ceilings admit the same lead,
  and an exact comparison is reserved for a check on the clock that stamped
  every time it compares. `MaximumStampLead` is the single, fixed bound for
  ordering stamps across clocks.

- Judge account link, account unlink and identifier proofs at
  `DeadlineInstant(now, IssuedAt, NotBefore)`, so a proof the database
  stamped up to `MaximumStampLead` ahead of the service clock is admitted;
  expiry and maximum age are still judged no earlier than now.
  `BuildAccountUnlinkProofPayload` admits a parent password proof issued up
  to `MaximumStampLead` after the database-stamped child.

- Add `PasswordCompromiseCascade` (`lifecycle.cascade.password_compromise`),
  `PasswordCompromiseOperationID` and `PasswordCompromiseConsumers`, the v1
  manifest. A committed `identity.password.mark-compromised` result must carry
  exactly its pending cascade admission, validated against that manifest.

- Add `OrganizationDeletionCloseOperation` and
  `OrganizationDeletionClosedEvent`: the organization owner's session-less
  record-subject closure of an admitted deletion. `FeatureOperation.Validate`
  admits its operation ID and schema only as that exact descriptor, so a
  user-subject, anonymous-flow or foreign-owner alias is invalid.
- Add `OrganizationOwnershipUnboundedError`, the definite refusal of
  self-service account deletion when the user's organization ownership
  exceeds what the sole-owner check reads in one bound.

- Add `SoleOrganizationOwnerError`, the definite refusal of self-service
  account deletion for the only owner of an organization in any state.

- Add `AdminUserDeleteOwnershipUnbounded`, the admin user deletion refusal
  for a target owning more organizations than the sole-owner check reads.

- Add the `identity.admin.user-delete` contract: `AdminUserDeleteRequest`
  (target, reason and the expected user, authority, privacy and legal-hold
  versions with the retention policy version), `AdminUserDeleteResult`, the
  pending cascade admission, and the closed `AdminUserDeleteError` kinds,
  including `self-target`, `sole-owner` and `last-administrator`.

- Apply creation schema defaults outside the caller's field write
  authorization, for both user creation and resource creation
  (`ResourceAttributeProcessor`). Only caller-supplied fields are checked
  against their write class and the per-field authorization decisions, and
  only they appear in `identity.fields.first`/`second`. Defaults are still
  value-validated. A self-only field with a default no longer forbids
  administrative user creation; a caller who writes that field is still
  denied.

- Add DeadlineInstant and MaximumStampLead for checks that read database
  time but judge records the application clock stamped. They judge only the
  deadlines on database time, at the latest stamp when the database clock
  trails it, and refuse a stamp more than five seconds ahead with
  ErrStampAhead.

- Add `OperationContext.CommandID` as the hook dedupe key,
  `HookObservation.Replayed` for exact keyed replays (act on the first
  terminal outcome per command), and `HookRejectedError` for before-hook
  rejections. `HookRunner.Before` now accepts input with no fields.

- Add `BuildRiskValkeyRetirement`, the protected
  `identity.risk_valkey.retire_epoch` security event for a recovery
  acquisition that ends a published velocity epoch. Its command ID is the
  cause of the matching `risk_valkey.epoch_unavailable.v1` withdrawal.

- Add the `risk_valkey.replay_completed.v1` lifecycle arm on the new
  `risk_velocity_replay` aggregate. Its ID is the boot epoch and its version
  the recovery lease generation; the payload carries only a true completion
  marker, and every other arm rejects the marker. See
  `risk-replay-lifecycle.md` for consumer ordering and deduplication.

- Export `TenantDisabledEvent` and `TenantRestoredEvent`, the lifecycle event
  types a committed tenant disable or restore publishes.

- Add `ProofDeniedError`, a distinct redacted denial for a presented proof
  that owners return only for genuine mismatches, so durable preparation can
  pass it through while every other error stays unavailable.

- Add closed record-scoped tenant disable/restore command descriptors for the
  native directory owner. Preserve service-only targeting, sequential epochs
  and rejection of user/anonymous relabeling; descriptors grant no authority.

- Add the closed risk-policy change operation and typed `risk.policy_changed.v1`
  lifecycle contract; native selection, evidence guards and key rotation are not
  activated by these structural contracts.

- Add the closed canonical session-family-revoked envelope with exact native
  predecessor/successor versions and a separate typed payload. Existing
  single-session and other lifecycle encodings remain unchanged.

- Add exact typed email-OTP password-reset command custody and descriptors.
  Preserve the disjoint input/generated variants and existing forced-change,
  phone, first-password and confirmation guards without enabling a workflow.

- Add the canonical session-revoked lifecycle envelope with exact predecessor
  and successor versions, preserving existing lifecycle encodings.

- Add explicit non-user resource typed-field preparation and output projection
  using the existing schema, normalization and field-policy semantics; user
  target/self-write behavior remains unchanged.

- Define canonical redacted CAPTCHA replay-denial audit metadata without
  adding provider operations, decision authority or durable emission.

- Add user-wide forced-password eligibility anchored to the creating password
  successor, exact change-only structural admission and dedicated original
  password/capability/browser custody. Ordinary credential eligibility remains
  closed while the requirement is present; these contracts issue no authority.

- Add the canonical risk epoch-unavailable audit metadata contract while
  preserving existing lifecycle envelope profiles and retained bytes.

- Add exact native HIBP configuration-change intent and the closed canonical
  `hibp.configuration_changed.v1` envelope. Keep settings, candidates and
  provider data out of events and reject reciprocal payload markers at every minor.

- Add the opt-in record-scoped CAPTCHA provider-secret-rotation operation and
  canonical `captcha.secret_rotated.v1` envelope, with exact causal revision and
  closed payload exclusivity. Existing lifecycle wire profiles are unchanged.

- Add exact native HIBP cache-reset intent and its typed canonical lifecycle
  arm. Preserve original causal versions and reject known reciprocal payload
  markers at every minor, without provider or credential data.

- Add the exact opt-in native CAPTCHA configuration-change descriptor and
  causal canonical lifecycle arm, preserving existing creation/site/epoch bytes
  and rejecting known reciprocal markers at every minor version.

- Add typed canonical risk epoch publication with original causal revision and
  reject known foreign payload markers while retaining genuinely unknown minor
  fields and original wire bytes.

- Name a dedicated OAuth continuation schema for actual committed browser
  account selection without changing ordinary same-human continuation rules.

- Add the exact record-scoped native CAPTCHA site-disable descriptor and typed
  canonical site-disabled lifecycle arm. Creation payloads and wire bytes remain
  unchanged; the site arm carries only opaque scope and causal revisions.

- Add the typed risk-Valkey exhausted-window declaration security audit with
  original native attempt/command attribution and no native diagnostics.

- Add distinct opaque verifier custody for non-forced administrative password
  set. Existing self-change/reset accessors cannot admit that operation.

- Add the typed risk-Valkey per-record replay security audit profile without
  exposing journal/native diagnostics or asserting recovery completion.

- Add the typed risk-Valkey publish-epoch security audit profile without
  admitting native diagnostics or asserting healthy/lifecycle publication.

- Extend the canonical security event with the risk-Valkey unavailable profile,
  retaining original epoch and command attribution without diagnostics.

- Add the immutable canonical creation lifecycle envelope and a distinct random
  event ID retained by the original creation command. Default creation IDs,
  command bytes and lifecycle payloads are unchanged.

- Define generation-bound identity deletion request and confirmation commands,
  an exact pending consumer manifest and pending-only receipts.

- Extend `IdentitySecurityEventV1` with closed canonical CAPTCHA rejection and
  binding-mismatch profiles; provider success and durable replay retain their
  existing owners. No raw CAPTCHA values or diagnostics enter these events.

- Run CI with this repository's own `scripts/check.sh` and standard tools
  pinned in `tools/go.mod`: `go vet`, tests, glippy, govulncheck, gosec,
  gitleaks and a fuzz smoke, sharded across jobs, with PostgreSQL as a
  service container and the TLS Valkey fixture started by `tools/testenv`.
  The repository no longer depends on go-library-tools; `.golib.yaml`,
  `modules.json`, `packages.json`, the Makefile and the cspell setup are
  removed.

- Represent a committed administrative MFA reset with its original pending
  factor-reset cascade. Downstream consumers remain pending.

- Define a separate directory source-pass advance command for an existing SSO
  generation. Bind the native service-account actor to the exact generation
  without representing traversal as a child effect or generation finish.

- Define the original SSO source-pass finish command for an existing generation.
  Bind the service-account actor separately from the generation target without
  relying on the initiating user's identity or authorizing completion.

- Add separate opaque OAuth proof custody for the first-password command.
  The original cookie, verifier and action proof remain bound together;
  construction grants no execution or proof-consumption authority.

- Add typed OAuth reauthentication callback custody for an existing user.
  Keep the original callback, bearer and one-use grant together without
  exposing them through normal feature metadata. Construction grants no
  provider, capability or session authority.

- Add typed first-password command custody for an existing user. Keep the
  verifier, submitted OTP, and original bearer out of normal feature metadata
  and serialization. Constructing the command grants no authority.

- Define the administrative anonymization command and exact pending-cascade
  receipt. Neither structural validation nor a pending receipt enables
  anonymization or reports completed cleanup.

- Add a typed audit investigation identifier that preserves opaque identity
  and conveys no authorization.

- Add opaque, case-preserving Audit record identifiers for tenant-scoped
  investigation inputs. Structural validity does not grant record access.

- Define the native archive erasure consumer and exact original operation
  custody. Distinguish an unsealed staging reservation from a verified seal;
  a pending or unknown result does not attest physical erasure.

- Render portable privacy JSON directly from the original contributor readers.
  Merge bounded rows in section order and deny archive evidence if any retained
  source is missing, reordered or different.

- Define the privacy-export cancellation request and redacted result,
  separately representing download denial and retained archive cleanup.

- Define the redacted privacy-export status projection with a retained job
  version and separate object and erasure outcomes. A cancelled job no longer
  implies its archive was erased.

- Bind one-use privacy download capability metadata to the exact sealed
  artifact, publication generation, origin, audience and session. The
  metadata helpers do not issue or consume a capability or authorize download.

- Render the fixed eight-section portable privacy JSON with closed field
  profiles, exact source-fragment digests and a bounded plaintext result.

- Authenticate complete privacy export artifact metadata against the original
  queued receipt and all ordered fragments. The sealed record does not grant
  publication or download rights.

- Add a closed deployment authority command and typed pending-cleanup receipt.
  The command does not use a user or anonymous flow as its target.

- Add the closed directory-user import command and receipt. They bind the
  configured source and authority expectations, preserve the canonical user
  ID, and keep source ordering separate from local lifecycle versions.

- Define the canonical directory-user mapping transition. It preserves the
  supplied user ID, detects conflicting or stale source snapshots, and never
  reactivates a terminal mapping. Its result is not user or credential authority.

- Use Authentication v3 for Identity command codes and reauthentication
  proofs, without changing the Authentication v2 bearer inputs or any
  retained command encoding.

- Add the closed canonical lifecycle acknowledgement V1 codec and dedicated
  HMAC evidence key, including distinct canonical and retained kernel event IDs.

- Retain distinct browser and form inputs for an exact pending, user-targeted
  unsolicited SAML confirmation. Generic feature, SP pre-auth and session
  accessors cannot substitute for the paired custody. This contract does not
  verify a confirmation, reserve replay state, or expose an endpoint.

- Build the canonical one-use unlink capability payload from the original
  prepared action, bounded by its password proof interval. Native issuers
  still authenticate the original authority and own signing and reservation.

- Add explicit prepared-owner unlink admission for an authenticated retained
  grant without exposing or re-signing its original bearer. The native producer
  must validate exact cryptographic custody; core policy, configured proof
  bounds, last-access checks and scoped recovery remain shared with raw-proof
  unlink. Neither admission mode silently replaces the other. Complete native
  password, token-cleanup and session composition remains separate work.

- Retain original password-proof metadata and session custody in a closed
  typed unlink preparation input. Ordinary executors reject it until the
  native owner authenticates current authority and attaches the original
  issuer checkpoint. Construction issues no grant and consumes no proof;
  protected mutation still owns atomic password-proof and capability use.

- Retain immutable protected counter context beside an unlink's original signed
  intent without changing the public unlink-command struct or one-use proof.
  Bare accessors reject decorated commands, preventing older native executors
  from silently omitting attribution or counter checks. Durable unlink still
  requires its explicit current-authority and atomic native owner.

- Add an explicit record-targeted sequential-or-unchanged feature version policy
  for owner-fenced no-ops. Positive unchanged versions, including maximum width,
  are preserved without fabricating a mutation. Existing sequential/import
  policies and default declaration bytes retain their semantics and encoding.

- Permit the exact native SCIM replace and PATCH actions through the existing
  typed attribute processor with unchanged schema, field-policy, normalization
  and bounds checks. These update actions do not apply creation defaults or
  substitute an administrative or human actor.

- Expose storage-neutral immutable final-link intent, explicit preserve-access
  policy and injected participant selection. Provisional application and durable
  observation are distinct results; these contracts grant no execution authority.

- Add closed original OAuth callback custody and explicit-self account-link
  preparation intent. Exact code/state/session inputs remain separate from a
  generated provider subject or signed link proof; legacy command accessors
  deny preparation rather than dropping its custody. Callback aliases share
  destruction and bounded borrows are cleared on return. This does not enable
  an OAuth endpoint or bypass native state reservation and current authority.

- Retain explicit account-link counter preparation beside the original canonical
  link intent/proof in opaque command custody. Legacy link/feature accessors
  reject this variant so executors cannot silently omit attribution or counter
  checks. The existing exported link-command struct and signed payload are
  unchanged; native fingerprinting, current checks and atomic effects remain
  required before execution.

- Add explicit snapshot-import record version policy to trusted feature
  declarations and committed receipts. Absent-local imports can preserve a
  positive source version without fabricating prior local history. Existing
  sequential transitions and zero-default declaration bytes remain unchanged;
  this structural policy grants no import or execution authority.

- Reserve a distinct anonymous-placeholder identifier namespace for anonymous
  lifecycle ownership. It cannot become a verified/primary contact or enter
  generic attachment, verification, replacement or removal workflows. Existing
  email/phone discovery does not match this non-deliverable namespace.

- Retain the original browser-flow cookie in exact joint phone-reset command
  custody without exposing it through legacy accessors or changing any factor.
  Binding validates syntax only; native flow admission remains required.

- Add explicit joint phone-password-reset input and generated command custody.
  Password/verifier, canonical capability, phone OTP and independent TOTP remain
  one closed variant; legacy email-reset and single-code accessors reject it.
  This enables no recovery endpoint or native consuming workflow by itself.

- Add a feature-only verified-phone replacement transition with exact one-step
  versions, original-value retirement and preserved primary selection. Existing
  generic replacement still clears verification. Phone-update receipts require
  their own pending identifier-change cascade, not a removal receipt.

- Recognize exact self-user phone-removal command receipts only with their
  matching pending identifier-removal cascade. Existing email administration
  and status admission retain their separate authority rules.

- Preserve the distinct phone/password-signin operation in opaque paired
  password/pre-auth custody. Phone OTP, signup and reset profiles cannot use
  this variant. Native phone discovery, identifier-bound original flow, risk,
  factor and session admission remain required; no endpoint is enabled here.

- Add the native-only comparison-bound username rename transition. Display-only
  edits preserve verification; canonical changes retire the exact predecessor
  and reset possession. Generic identifier commands do not expose this workflow.

- Preserve distinct username signup/signin operations in the existing opaque
  password/pre-auth command custody. Native profile admission, original flow,
  risk, persistence and session effects remain required; construction alone
  neither authenticates nor enables a username endpoint.

- Preserve an optional exact normalization profile and revision with identifiers
  and signed mutation intent. Existing unbound identities keep their original
  comparison bytes; bound replacements cannot silently discard their policy.

- Add ordered bounded before/after hook contracts with registered scalar
  metadata, read-only field policy, cancellation and callback-context reentry
  denial. Hook errors cannot reclassify an already committed domain result;
  concrete workflow selection remains explicit and is not enabled by default.

- Preserve distinct human actors in target-scoped pending email-removal cascade
  receipts. Structural receipt validation grants no administrative authority.

- Add an exact versioned removal-with-primary proposal that advances aggregate
  authority once and preserves the surviving address's verification age.

- Retain exact pending identifier-removal cascade admission in committed native
  self-removal receipts. Preserve prior JSON shapes when no cascade is present;
  unrelated or noncommitted outcomes cannot claim cleanup admission/completion.

- Adopt the current authentication v2, authorization v3 and password v2
  identity contracts. Experimental consumers must update their primitive imports
  to those majors when supplying proof, policy or secret values. Root dependency
  pins now resolve public committed source rather than unavailable revisions;
  existing credential validation, password and policy engines remain upstream.

- Adopt capability v2 public proof/grant types and explicit trusted issuer
  policy. Update capability imports and issuer-owned keys/configuration; token
  framing and native transaction/recovery ownership remain unchanged.

- Add native atomic pending-email verification and primary selection. Advance
  candidate verification, demote an old primary without renewing its verification,
  and advance directory authority once. Generic identifier operations stay closed.

- Add a native-only pending verification restart transition. Advance exact
  identifier/verification and directory predecessors without changing mailbox,
  primary state or granting possession. Verified/primary identities deny;
  generic identifier commands retain their existing closed operation set.

- Add distinct opaque recovery-code/browser command custody for native MFA
  adapters. Recovery input cannot become an OTP submission or expose plaintext
  through scalar metadata; construction alone grants no authentication or use.

- Clarify that the existing authentication-attempt security subject may carry
  a genuine issuer challenge in the shared canonical ID profile, not only a
  pre-authentication transaction. Provenance remains the workflow owner's duty;
  identifier digests and manufactured attempts remain forbidden.

- Bind original password-reset Secret and proof before verifier generation,
  using disjoint preparation-only custody. Preserve shared terminal lifetimes
  and exact raw password bytes; generated execution remains separately selected.

- Add exact enabled/disabled password predecessor checks for recovery without
  admitting disabled credentials for authentication. Recovery still requires
  independently verified factors, risk and atomic protected mutation.

- Add distinct password-reset command custody for the replacement verifier and
  original upstream capability proof. Preserve shared proof lifetime and keep
  legacy change/signin/signup paths closed. Native atomic reset composition is
  still required; structural construction does not grant mutation authority.

- Register optional email confirmation HTTP composition without adding it to
  base imports. Original-signup confirmation selects a real protected endpoint;
  omitted features expose neither routes nor metadata. Full email HTTP lifecycle
  and native composed qualification remain in development.

- Add opaque identifier snapshots with exact tenant/user/record selection,
  complete-partition validation, independent versions and explicit address
  disclosure. Omitted values are not retained; diagnostics and implicit export
  stay closed. Snapshot construction never grants current authority or ownership.

- Add opaque original anonymous signup input carrying the shared password Secret
  and pre-auth cookie before hash generation. Keep it distinct from generated
  verifier custody; native journal admission and atomic execution remain required.

- Add disjoint native password-signup custody for the prepared verifier and
  original pre-auth cookie. Preserve exact bytes and scope; older accessors
  cannot silently omit either input. Native policy and composition are required.

- Add opaque password-signin command custody using the existing primitive
  Secret owner and original pre-auth cookie. Native signin must explicitly
  select the new metadata/custody pair; legacy feature execution stays closed.
  Password bytes are not copied, normalized or persisted by this transport.

- Add disjoint authenticated password-change command custody for the original
  session bearer, upstream proof and encoded hash. Preserve complete versions
  and timestamps; older feature/hash-only execution paths fail closed rather
  than dropping authentication evidence. Native atomic admission remains
  required and is not granted by command construction.

- Add bounded opaque encoded-hash custody for existing-password change commands.
  Preserve exact verifier bytes outside metadata and diagnostics; legacy
  feature admission rejects this variant instead of discarding its material.
  Native owners must explicitly select the new accessors and bind material to
  the coordinator fingerprint. Hash policy, proof and complete password-change
  workflow composition remain with their owners and under development.

- Add private immutable recovery custody for owned journal/projection adapters.
  Preserve authenticated original history and reject unresolved acknowledgements,
  foreign ownership and superseded leases. This does not expose application
  constructors, grant counter authority or publish a healthy projection.

- Freeze bounded typed request intent before generated command values, retaining
  exact versions, explicit options and private scalar custody. This does not
  grant command execution or implement durable request-key admission by itself.

- Add opaque, bounded HTTP-token retry keys with exact-byte keyed digests and
  redacted diagnostics. Reject ambiguous transport bytes without normalization;
  durable correlation and HTTP source enforcement remain adapter-owned.

- Add opaque pre-auth-cookie and session-token feature commands without a
  submitted OTP. Keep custody disjoint and out of projections/recovery;
  native owners still prove possession and current primary authority.
  Existing code-bearing commands retain their behavior and command intent.

- Retain separately submitted session tokens in opaque OTP command custody,
  disjoint from pre-auth cookies. Keep tokens out of scalar/recovery projections
  and preserve code-only commands. Construction grants no authentication or
  current validity; native session owners remain responsible for admission.

- Retain separately submitted pre-auth cookies in opaque OTP command custody.
  Keep bearer bytes out of scalar projections and preserve existing code-only
  commands. Construction validates syntax, not cookie possession or admission.

- Add opaque one-time-code custody to structural feature commands without
  placing secrets in scalar metadata or projections. Preserve ordinary command
  construction; verification, atomic consumption and durable admission remain
  native adapter responsibilities.

- Add explicitly anonymous-flow-targeted feature commands and recovery scope.
  Keep flows separate from user identities and actual actors; preserve the
  default user-only contract and legacy receipt JSON shape. Kernel commands
  continue to require a user target.

- Construct protected risk-decision audit records with closed allow/deny/
  throttle/step-up classification, genuine attempt or user subjects and
  preserved impersonation attribution, without fabricating provider evidence.
  Construction remains distinct from required durable audit delivery.

- Add configured human-only privacy-export request/recovery admission, original
  opaque proof custody and retained-key receipt verification. Preserve known
  command outcomes on transport, cancellation and denied disclosure; durable
  PostgreSQL admission and export publication remain separate prerequisites.

- Add exclusive queued privacy-export command receipts with full snapshot
  replay, retained-key verification and exact request-intent matching. Preserve
  existing receipt JSON and known command outcomes; ready publication still
  requires its worker and durable lifecycle checks.

- Add signed, immutable full-subject privacy-export request commands with exact
  contributor profiles and bounded artifact policy. Construction does not
  enable durable export execution; admission and dedicated receipts remain pending.

- Add immutable version-1 privacy snapshot integrity and exact contributor/
  fragment binding. Reject missing contributors, changed cuts and cross-scope
  metadata without confusing authenticated metadata with durable admission.

- Add the pure identifier final-access decision: conserve exact credential-to-
  identifier dependencies across removal, replacement and primary switching,
  preserving independent human methods without counting API keys as login.

- Preserve original opaque identifier proof custody through admitted command
  execution for native configured reverification, without persisting bearer
  material or transferring or consuming the proof during admission.

- Keep additive authorization contracts selected when consumers also depend on
  the released v1.1.0 API, using the unchanged source with a compatible higher
  pseudo-version and canonical module checksums.

- Adopt the additive scoped authorization authority owner while retaining the
  existing policy engine and Go 1.27 support.

- Build protected delivery worker events through the shared typed security
  profile, preserving original-command causation and authoritative status
  versions without confusing local bookkeeping with provider confirmation.

- Register an explicit unpadded HIBP security profile while preserving the
  existing padded profile and rejecting unknown privacy-profile identifiers.

- Preserve canonical prior audit event IDs as security-event causation, allowing
  correctly linked query and match/rejection records without fabricated IDs.

- Add the shared typed security-profile builder for HIBP actions, producing
  canonical redacted audit records with protected retention and closed provider
  fields. Reject unsafe attribution and identifier digests masquerading as
  pre-auth attempts. Construction does not prove delivery or authorization.

- Add exact credential eligibility checks and a narrow consistent-primary read
  contract. Keep per-credential versions separate from the user-wide credential
  epoch and aggregate CAS; blocked, disabled, expired or mismatched references
  deny without resetting authority. Checking metadata is not proof validation
  or session issuance.

- Add an explicit safe structural feature receipt branch to CommandResult,
  retaining exact operation/schema policy and outcome-specific primary-record
  versions without credential-bearing payloads. Preserve historical kernel
  receipt JSON bytes and reject mixed variants. Feature execution remains
  disabled pending owned adapter admission and lifecycle phases.

- Add an explicit immutable structural feature command branch with exact
  operation binding and bounded named scalar input, preserving unsigned
  authority versions, UTC instants and copied binary metadata. Kernel command
  variants remain distinct; feature fingerprint, receipt and execution mapping
  require their owned adapter phases and are not activated by construction.

- Add storage-neutral feature operation descriptors and exact common command
  binding validation, with explicit schema and record-target requirements.
  Preserve the closed kernel command/receipt union; descriptor validation does
  not activate feature execution or confer authorization.

- Register the experimental session child module with shared remember/lifetime
  and secure host-cookie policy. Durable session workflows remain in development.

- Expose adapter-neutral command receipt validation, preserving the existing
  closed outcome, scope, version and operation-specific payload invariants.

- Align the module inventory with the Go 1.27 minimum and register the optional
  PostgreSQL adapter as an independently releasable experimental module.

- Add identity-owned identifier commands with exact signed one-use intent,
  current-human session scope, bounded primary admission and record/action-
  specific recovery. Separate all five transitions; conserve known commitment
  after output/cancellation failures and unknown outcomes after lost replies.
  Feature normalization/challenge ceremonies, durable uniqueness/reuse/final
  access, atomic proof/risk/cascades, SQL and public composition remain pending.
  Retain exact record and link-mode scope across every command receipt outcome;
  recovery now binds operation/record/mode, including failed and pending results.
  Trusted record command/proof builders require the matching binding metadata;
  historical receipts without original scope fail closed rather than borrowing
  the caller's requested record.

- Add identity-owned account linking with explicit, opt-in verified implicit
  and opt-in administrative paths. Bind signed one-use evidence to exact actor,
  provider subject, command, continuation and authority/record choices; preserve
  collisions, tombstones, independent access and known/unknown commit outcomes.
  Add canonical proof-payload construction without treating it as authority.
  Authorize exact account IDs before link/unlink recovery receipt reads,
  overriding caller metadata and preserving account-specific policy denial.
  Provider ceremonies, durable proof/risk/token-vault atomicity, SQL and public
  feature/transport composition remain required integration work.
- Add bounded identity-owned identifier and verification records, and copied
  attach/verify/primary/replace/remove transitions with explicit authority and
  record fences. Replacement clears verification and primary selection; removal
  retains versioned retirement data for scoped reuse tombstones. Canonical
  normalization, fresh proof consumption, tenant-wide uniqueness, final access,
  durable commands and feature/transport composition remain pending.
- Add current-subject account unlink command admission and scoped recovery.
  Verify exact issuer/audience/session/command/version/provider-choice bindings
  using signed one-use capabilities; preserve unknown or known committed
  outcomes without claiming provider revocation success. Durable proof/risk
  consumption, SQL and full public transport composition remain pending.
- Add the identity-owned unlink state transition with aggregate, account,
  social-link and credential fences. Recheck final usable access against locked
  primary eligibility; produce copied next state and a tombstone version without
  claiming a durable commit or provider cleanup. Data-only unlink preserves the
  credential authority dimension.
- Target Go 1.27, matching the current Golib module baseline.
- Add tenant-bound account and non-secret credential metadata, current-subject
  account reads with per-row policy/redaction and a shared final-access decision.
  Preserve imported canonical IDs and federation URNs. Refuse removal when no
  independent usable human login method remains; API keys and expired/disabled
  methods do not qualify. Transactional link/unlink, pagination, fresh proofs
  and provider cleanup remain unfinished integration work.

- Add explicit versioned suspend/ban and restore/unban commands with registered
  reasons, bounded absolute expiry, scoped recovery and distinct user authority
  versions. Preserve historical replay and known commitment after output failure;
  reject future versions and purpose substitution. Owner admission reports every
  required consumer pending, never asynchronous revocation completion. Durable
  SQL, consumer acknowledgements, audited expiry and keyed transport are pending.

- Add self-service profile reads, versioned explicit-command updates and scoped
  recovery with a distinct email/status/role-excluding projection. Require the
  current human subject, current operation/field policy, bounded allowlisted
  HTTPS images, privately copied output and replay-before-active/version CAS.
  Preserve known commits after disclosure failure. Session/keyed transport,
  durable adapters and full catalog/composition integration remain pending.

- Add explicit-ID administrative typed-field updates and scoped recovery.
  Preserve same-command replay before stale-version checks, retain original
  known outcomes after output failure, and bind new writes to field policy and
  a single aggregate-version advance. Creation/update recovery reject wrong
  purposes. Reject future expected versions before mutation so authorization
  cannot cross into a newer account state. Durable adapters, keyed admission
  and self-service profile remain
  unfinished integration work.

- Add the five-member PolicySet and bounded typed risk, claims, retention and
  redaction evaluation. Copy policy inputs/results, enforce current versions and
  registered reasons, reject destructive legal-hold allows and incomplete field
  partitions, and omit every failed decision. Existing upstream authorization
  and read/create APIs remain unchanged; full workflow integration is pending.

- Add authorized explicit-ID user creation and scoped command recovery through
  storage-neutral UnitOfWork execute/recover contracts. Freeze typed command
  payloads, reuse field enforcement and sample trusted time once. Preserve
  committed/conflict/in-progress/unknown outcomes; withhold output after current
  redaction failure or cancellation without inventing rollback. Durable adapters,
  keyed transport admission and remaining lifecycle operations are still pending.

- Add versioned typed additional-field schemas and bounded command preparation.
  Preserve false, zero, empty strings/lists and full int64 values; normalize
  through explicit versioned composition, enforce field permissions through the
  existing authorization service and reject the whole request on invalid or
  denied fields. Creation defaults and returned lists are privately copied.
  This prepares values only; durable create/update commands remain in development.

- Add tenant-scoped bounded user listing with stable-snapshot continuations,
  confidential signed cursors and fresh collection/row authorization. Bind each
  continuation to its viewer, filters, limit and policy; retain its original
  expiry and withhold all partial output on cancellation or malformed pages.
  The existing get-only constructor remains valid; directory composition adds
  listing explicitly and requires an owned snapshot repository.

- Add bounded user lookup through the upstream revision-fenced authorization
  service, injected canonical-ID validation and typed redaction. Reject scope
  mismatches before storage and never disclose users after cancellation,
  policy failure or malformed repository output. A read-only constructor does
  not require mutation/capability dependencies. Redaction decisions must carry
  an explicitly registered reason; missing or unknown reasons deny disclosure.

- Add tenant-bound user projections and closed lifecycle statuses, preserving
  canonical directory IDs unchanged. Add bounded explicit status-policy
  validation that denies terminal resurrection, unlisted edges and invalid
  restriction durations without performing or authorizing a mutation.

### Added

- Distinct subject and pre-authentication transaction ID contracts with
  cryptographic 128-bit generation, strict canonical reconstruction, decoded
  byte ordering and stable redacted invalid-input/entropy errors.
