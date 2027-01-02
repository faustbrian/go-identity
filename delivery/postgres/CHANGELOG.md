# Changelog

## Unreleased

- Every time range check bounds the year in UTC. A time inside year 9999
  only in its own zone, which is year 10000 in UTC, is now refused like its
  UTC instant. Behaviour is unchanged for UTC inputs.

- The email history export includes OTP emails for the user: signed-in sends
  by subject and pre-auth sends through the OTP store's delivery origins. OTP
  sends read their channel from the template catalog. The pre-auth MFA login
  OTP (`identity.mfa.otp-send` without a user) binds through its origin too,
  once the OTP store's `UserAnonymizeDeliveryOriginsMFALoginMigrationSource`
  has run.

- The email history export includes the current-address old-address
  challenge and admin MFA recovery emails for the target user, never for
  the administrator who issued them. Admin recovery's channel comes from the
  template catalog, like generic enqueues. OTP sends do too, so the catalog
  must now also hold every admin recovery and OTP template version ever used:
  a version missing from it makes the export unavailable.

- Add `EmailExportSubjectIndexMigrationSource`, a CONCURRENTLY step creating
  `identity_delivery_export_subject` on every retained non-no-op intent by
  deployment, tenant, subject and effect, whatever its purpose. The email
  history export requires it. The older partial
  `identity_delivery_email_metadata_scope` stays until a later contract step.

- The email history export includes password reset and magic-link emails
  requested pre-auth for the user, bound through the one-use capability their
  own request issued to that user, whatever the capability's later state.
  The export holds those capability rows FOR SHARE, so the user's own use of
  such a link waits for a running export, at most its coordinator's
  MaximumDuration, or fails at its own shorter deadline.

- Breaking: `NewEmailDeliveryMetadataSource` takes the deployment's delivery
  template catalog. The email history export now includes generic enqueue
  emails enqueued for the user: a generic intent retains only its template ID
  and version, so its channel comes from the catalog. Email templates are
  exported, SMS templates are excluded (but still count toward the intent
  bound), and an intent whose template version is missing from the catalog
  makes the export unavailable instead of being omitted. Migration: pass every template version ever enqueued, and keep
  each one in the catalog for as long as its intent metadata is retained.

- Add `UserAnonymizeDeliveryCompletion`, the `identity/delivery` account
  anonymization acknowledgement. `Complete` locks the pending admission and
  hold and records one signed applied acknowledgement only when no delivery
  intent attributable to the user (account binding, native signup
  registration, Capability reset and magic-link origins, each where its
  owner table exists) still holds ciphertext in any state: queued payloads
  are erased first, and submitted or unknown ones keep the consumer pending
  until they are due for the expired erasers. `Status` and the trusted
  same-primary `ReadUserAnonymizeDeliveryCompletion` authenticate it for
  the kernel owner application. Install
  `UserAnonymizeDeliveryCompletionMigrationSource` after the delivery and
  payload eraser storage. The go-identity/postgres pin is raised to
  c5b0b855, which moves its dependencies forward.

- Add `OrganizationDeletionDeliveryConsumer`, the `identity/delivery`
  organization deletion consumer. `Apply` runs in the caller's transaction
  and retires, Limit (1..16) per pass, the payloads of the deleted
  organization's invitation deliveries (every intent of its invitation send
  and resend commands, so a send a resend replaced is included):
  a queued payload is cancelled or expired with its payload erased and retry
  scheduling cleared, and one already with the provider is erased once its
  expiry has passed, each with its protected delivery audit transition. A
  payload with the provider before its expiry leaves the consumer Waiting.
  Once none is left it seals the acknowledgement at the organization's
  credential epoch: applied when the organization ever had an invitation
  delivery, not-applicable otherwise. It refuses an organization that is not
  archived or deleted as forbidden, and missing delivery or organization
  invitation storage, including go-organization's
  `organization_command_effects_invitation_delivery` index, at construction
  or in `Apply`, as unavailable. No provider is contacted.

- An attempt, account admission read (query, rows or scan) or authorization
  check that fails at the caller's deadline is reported as a deadline even
  when the driver cancels before the context's timer fires, through
  `identity.CallerCause`; it was reported as unavailable.

- Add `ErrCommitUnknown` (`identity/delivery/postgres:commit-unknown`) for a
  worker claim, renewal or completion whose commit acknowledgement was lost,
  and `ErrLeaseLost` (`identity/delivery/postgres:lease-lost`) for a worker
  whose generation, lease or attempt is no longer its own. They still match
  `delivery.ErrOutcomeUnknown` and `delivery.ErrConflict`, so `errors.Is` is
  unchanged, but the text at those sites changes from `delivery: outcome
  unknown` and `delivery: conflict` to the new identities.

- Record provider receipts and reconcile outcomes for flow-bound deliveries
  (anonymous sign-in, verification and reset flows), with `ReceiptFlowOperation`
  and `ReconcileFlowOperation` and resource `identity.anonymous-flow`. Matching
  is by the retained binding's subject kind; status-get and cancel stay
  user-only.

- Process selected reconciled ordinary notifications through the existing
  native resubmission transaction and composed worker. Unknown effects remain
  excluded; ordinary claims and manual resubmission behavior are unchanged.

- Opt into authenticated no-success reconciliation for static ordinary
  notifications with the original provider idempotency contract and retained
  policy. Add an immutable generation-scoped retry schedule; only explicit
  pinned resubmission consumes it. Ordinary claims and unsupported provider
  evidence remain unchanged.

- Expose detached local delivery policy versions and limits, including the
  normalized optional callback body budget, via `ConfigurationMetadata` without
  IO, credentials, or an implied readiness claim.

- Add an explicit bounded redacted email delivery metadata source over original
  retained intents/attempts and a separate concurrent subject-prefix index.
  Reuse the privacy owner's closed borrowed Work; no send or store is added.

- Project the authenticated message purpose when claiming native delivery work.

- Add explicit native `Worker.Resubmit` and `Queue.Resubmit` for unknown effects
  under a provider idempotency contract pinned before the first attempt. Reuse
  the original key, message, expiry and bounded attempt history with current
  policy and generation fencing. Ordinary claims do not resubmit uncertainty.

- Erase expired in-flight native magic-link delivery for admitted, unheld
  existing accounts while retaining the original request and provider custody.

- Erase expired in-flight native email/password signup delivery using the
  original registration binding. Preserve provider uncertainty, original
  signup recovery, and unrelated or unexpired messages.

- Erase expired in-flight native email/password-reset delivery using the
  original Capability origin. Preserve uncertain provider outcomes, original
  reset recovery, and unexpired messages.

- Erase queued native magic-link delivery for admitted, unheld existing
  accounts after installing the separate Capability magic-link origin index.
  Preserve prospective and ambiguous historical messages, and report the
  latter separately instead of claiming delivery cleanup has completed.

- Erase queued native email/password-reset delivery in bounded pages for an
  admitted, unheld account. Install the separate Capability reset-origin index;
  original reset outcomes, grants and provider evidence remain intact.

- Erase the original queued verification message for an admitted, unheld
  account created by native email/password signup. Stop retries and preserve
  the original registration, replay, and provider history.

- Erase expired in-flight message ciphertext for a genuinely admitted,
  unheld account anonymization after installing the separate expiry index.
  Preserve submitted or unknown provider outcomes, attempt generations,
  reconciliation cursors and original receipts.

- Erase bounded queued user-profile payloads for a genuinely admitted,
  unheld account anonymization. Use the original authenticated account
  binding, retain uncertain provider outcomes and receipts, and record
  protected audit in the same transaction. Install both opt-in migrations
  before using the cleaner.

- Serialize new user-bound payload admission with the owning account's
  privacy transition. Preserve anonymous and no-op custody, and keep
  historical recovery independent of new admission.

- Use supported secret-envelope v2 services for encrypted delivery custody.
  Service constructors now accept `/v2` types; encrypted record/key formats
  remain unchanged and arbitrary provider diagnostics stay contained.

- Adopt current authorization-v3, capability-v2 and outbox-v2 contracts with
  authenticated public dependency pins. Callers must use authorization-v3
  types; the optional lifecycle adapter has its own repository-relative module
  path, independent of the root outbox engine's major version. Existing
  delivery custody, transaction behavior and migration bytes are unchanged.

- `NewUninitializedEnqueueService` supports side-effect-free deployment
  composition followed by explicit bounded `Initialize`. Retained policy and
  namespace registration remain immutable; failed or uncertain startup enables
  no admission, observation, mutation or worker operation. Pre-start Worker/Queue
  handles share the same readiness owner. The existing constructor still returns
  an initialized service, and borrowed resources remain caller-owned.

- Owned workflows can checkpoint and restore original encrypted delivery
  preparation across process restart. Authenticated original-generation custody
  preserves effect identity, expiry, retained keys and recipient fences without
  regenerating secrets or renewing authority. Automatic serialization remains
  forbidden; checkpoints grant no queue or execution authority.

- Native workflow delivery can bind an explicit anonymous flow without a
  fabricated user. A separate authenticated custody profile preserves the
  original flow through restart and worker execution; existing user custody
  bytes remain unchanged. User-only management rejects anonymous effects even
  when the flow and user IDs have identical text.

- Public `Worker` and full `Queue` now expose scoped `RenewLease` and
  `ReleaseLease` for explicitly scheduled workers. Renewal retains the original
  attempt lifetime and enforces provider identity even when profiles share retry
  policy. Release atomically records audited outcome-unknown, preserves custody
  for reconciliation and denies blind resubmission; exact replay is unchanged.
  Existing core interfaces and synchronous processing remain unchanged.

- `EnqueueService.NewQueue` composes every public delivery Queue operation with
  the existing command, policy, custody and worker owners. Full composition
  explicitly selects status tracking, cancellation, signed receipts and provider
  reconciliation; legacy admission and worker profiles remain available. Core
  service configuration must match the retained worker profile. Normalized
  receipts cannot substitute authenticated callback fields; mutation replay
  retains original command and fences without requerying or resending.

- Public workers require status tracking and atomically stage protected audit
  for claims, completion, no-invocation release, lease-loss uncertainty and
  expiry/erasure. Audit failure rolls back state, custody and history; exact
  completion replay retains its event. Cleanup respects the selected provider.
  Worker actor, tenant, correlation and policy attribution now require 1–64
  ASCII letters, digits, underscores or hyphens and fail at construction rather
  than after leasing. Local exhaustion does not assert provider unavailability.

- Owned public worker composition from an existing admission service, with
  current service-account policy before leasing, after custody opening and
  before completion. Exact retained provider and policy versions govern sends,
  retries and completion replay, including providers sharing a retry policy.
  Sender runs after committed lease acquisition, outside SQL ownership; unknown
  sends remain unretryable. Full Queue facade and release verification remain
  in development.

- Enable opt-in public original-key reconciliation with current service-actor
  policy, bounded lookup outside transactions/reservations, encrypted scoped
  restartable cursors and atomic original-command progress/status/audit/lifecycle.
  Historical replay never queries or resubmits. Terminal observations and other
  settlement paths erase cursor custody. Add a forward optional query migration
  without changing installed checksums; transient query failure grants no retry.
  Recover pending query commands through the original coordinator's current
  policy and unanimous retained evidence without provider lookup or replay.

- Add optional original-command reconciliation results and a protected local
  participant under the identity coordinator. Commit keyed progress, provider
  evidence, erasure, audit and lifecycle together; preserve historical replay
  and recover abandoned commands without a second journal. Existing migration
  checksums are unchanged. Public query admission and cursor custody remain
  unfinished.

- Add optional forward reconciliation checkpoint storage and private borrowed
  effect application. Fence original generation and keyed cursor progress,
  commit provider evidence and terminal erasure together, and preserve original
  query results on replay. Public query/cursor custody and retry admission remain
  unfinished; installed migration histories remain unchanged. Cursor exhaustion
  permits later polling of unresolved effects only at the latest checkpoint step.

- Project authenticated acceptance and bounce evidence in public status,
  subsequent receipt settlement and cancellation without rewriting original
  worker results. Add opt-in metadata-only receipt tracking after callback
  credentials are retired; legacy compositions remain unchanged.

- Enable opt-in authenticated provider receipts through owned key configuration
  and the original kernel coordinator. Enforce current provider actor/tenant/
  version policy before reservation and disclosure; commit event, erasure, audit
  and lifecycle atomically. Exact retries recover immutable original results
  without renewed fences. Requires both receipt migrations and state tracking;
  disabled configuration preserves installed enqueue plans. Complete Queue and
  provider-specific interoperability remain unfinished.

- Add the private owned signed-receipt authentication foundation: bounded
  deployment/tenant/provider/version-scoped HMAC-SHA256 envelopes, explicit key
  validity/rotation, fresh signatures for delayed observations and strict closed
  JSON decoding. This does not yet enable public callbacks or claim vendor
  signature interoperability; protected admission remains unfinished.

- Add forward receipt-command results and a private native receipt participant
  under the original kernel coordinator. Bind redacted keyed evidence and exact
  version/generation fences; commit event result, custody erasure, protected
  audit and lifecycle together. Exact replay preserves the original result;
  downstream failure restores all effects. Public callback authentication and
  current-policy admission remain unfinished.

- Forward optional provider-receipt schema and borrowed receipt effect phase:
  scoped keyed event dedupe, immutable evidence/results, generation fencing,
  monotonic provider observations and atomic terminal ciphertext erasure.
  Unknown observations preserve the original live worker's completion fence;
  definitive provider evidence fences late competing completion. Public callback
  authentication/coordinator composition and reconciliation remain unfinished.

- Add opt-in authenticated local cancellation through the original kernel
  command authority. Freeze version/generation, retain keyed confidential reason
  identity, and atomically persist protected audit, lifecycle and exact replay
  outcomes. Target-retained policy fences survive configuration rotation;
  submitted sends remain unknown and keep attributable worker completion.
  Requires status and cancellation migrations; full Queue remains unfinished.

- Expose current-policy-authorized versioned delivery snapshots in the selected
  status-tracking profile. Read intent version and attempt metadata together
  without consumer-written SQL, payload access or mutation; legacy profiles
  reject versioned reads rather than fabricate a fence. Public authenticated
  cancellation remains unfinished.

- Add a forward original-command cancellation result migration and private
  native coordinator phase. Atomically retain redacted stop outcomes with
  status/generation fences, protected audit and lifecycle; downstream failure
  restores custody, and original replay does not renew status. Public
  authenticated cancellation and complete Queue composition remain unfinished.

- Stage cancellation through borrowed transaction access so the owning command
  can roll back custody, scheduling and status together. Private standalone
  cancellation retains its existing commit and unknown-outcome semantics;
  authenticated public cancellation remains unfinished.

- Add an opt-in forward status-tracking profile without rewriting installed
  migration history or queued custody. Preserve old-writer monotonic versions
  and immutable no-op local-stop metadata across expiry; legacy status remains
  supported, and selecting absent tracking schema fails closed.

- Preserve live, attributable worker completion across local cancellation
  fences while preventing lease renewal and retry. Add the private atomic
  cancellation foundation; authenticated public cancellation remains unfinished.

- Add current-policy-authorized primary delivery status with exact tenant and
  target-user isolation. Preserve attempting, accepted and unknown distinctions
  without exposing payloads or provider references. No-op intents retain the
  same queued/expired status shape; reads never mutate or retry delivery.

- Add owned public message admission with authorization before primary recipient
  discovery and versioned rendering. Compose atomic custody, audit and lifecycle
  persistence without consumer-written stores; preserve scoped duplicate intent
  identities and classify changed-input conflicts and ambiguous outcomes.
  Exact retries after expiry preserve authoritative historical outcomes without
  renewing expiry or admitting new delivery effects.
  This admission service does not yet implement the complete Queue lifecycle.

- Select delivery recipients from the owned primary identifier directory after
  exact-scope authorization. Freeze and transactionally fence record versions
  so an intervening address or owner change cannot commit stale delivery custody.
  Pending addresses are restricted to address-verification purposes.

- Add scoped request-key allocation to the original enqueue command. Matching
  requests with different candidate command IDs retain one intent and receipt;
  changed confidential input conflicts. Allocation grants no execution outcome.
  Install the additive keyed migration after retained policy history.
  Preserve the original custody fingerprint key across rotation and fail closed
  when its retained key is unavailable, without duplicating committed effects.

- Require current delivery-scope authorization before enqueue encryption and
  again before reservation. Bind original recipient scopes, template versions
  and retained provider policies; reject caller overrides and unavailable
  history without claiming a command. Public Queue composition remains pending.

- Add immutable retained delivery-policy registration and version-isolated
  worker selection. Restart configuration changes cannot reinterpret an
  installed policy; rotation retains original retry and lease settings.
  Select the new forward policy migration after the worker extension.
  Complete authenticated Queue admission remains under development.

- Add owned prepared-enqueue orchestration through the original coordinator.
  Current exact-scope policy applies before reservation and on committed replay;
  denied callers create no command claim or delivery effect. Policy failures
  are redacted and fail closed. Complete public Queue admission, including
  pre-encryption authorization and scoped keyed dedupe, remains unfinished.

- Add native enqueue command preparation and an exact enlisted execution phase.
  Commands freeze every prepared effect under the original coordinator; absent
  or failed ciphertext persistence rolls back delivery and lifecycle effects,
  retaining only classified failure evidence. Authenticated Queue admission
  and complete public worker orchestration remain unfinished.

- Add private database-time worker heartbeat and conservative release.
  Renewal preserves the original credential expiry and attempt lifetime,
  rejects lost/foreign ownership and stops on cancellation. Release retains
  unknown provider effects for reconciliation without blind retry. Public
  Queue composition and authenticated lifecycle APIs remain unfinished.

- Add opt-in forward worker schema and private durable delivery processing.
  Claims record a tenant-bound generation before plaintext handoff; completion
  rejects stale workers and replays exact evidence. Lost leases reconcile rather
  than resubmit, bounded retries preserve original payload/identity, and expiry
  erases custody without inventing provider failure. Public Queue integration,
  heartbeat, receipts and authenticated cancellation remain unfinished.

- Recover the exact original encrypted-intent binding after process restart
  using the installed canonical profile and retained keys. Malformed or changed
  scope fails closed before decryption; recovery cannot renew credential expiry.
  Durable Queue leasing and provider processing remain unfinished.

- Expose immutable encrypted preparation and original-command staging through
  the public enlisted contributor, plus a migration source that extends kernel
  history without rewriting installed SQL. Foreign owners and original bindings
  cannot stage preparations; no-op admission retains no sendable custody.
  Complete Queue processing and authenticated feature workflows remain unfinished.

- Add original-command encrypted intent and safe-handle outbox admission under
  the enlisted kernel transaction. Concurrent matching inputs retain one effect;
  randomized encryption cannot duplicate admission, and terminal effects cannot
  regain custody. Expired ambiguous effects erase payloads without fabricating
  provider outcomes. Public Queue processing and migration installation remain
  unfinished.

- Freeze encrypted message custody under the original command and complete
  effect scope. Confidential logical identity survives randomized encryption;
  local attestation validation requires no key-provider call under transaction
  locks. Preparation and decryption cannot extend the original expiry.
  The production PostgreSQL Queue and processing lifecycle remain unfinished.
