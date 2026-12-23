# Identity delivery PostgreSQL

**Under development; release verification is pending.** This module exposes
owned durable admission and an all-method public Queue; neither queue admission
nor local composition tests claim provider delivery or interoperability.

`Worker.ProcessNotification` explicitly processes one selected reconciled
ordinary notification through the same retained worker's Sender and completion
owner. It requires the already selected `NotificationRetryProfile`, original
provider idempotency contract, exact retry-wait generation and due checkpoint;
unknown effects are rejected. See the [core contract](../NOTIFICATION_PROCESSING.md).

## Original workflow preparation recovery

Owned workflows may call `Contributor.CheckpointPreparation(ctx, prepared,
originalGeneration)` before recording encrypted output in the existing command
journal. The first successful checkpoint fixes the generation across copies.
After restart, `RestorePreparation(ctx, originalBinding, originalGeneration,
checkpoint)` authenticates that output against the complete original command
and retained deployment, provider and digest-key profiles. Supply provenance
read from the authoritative journal, not a request or a takeover generation.

Restoration does not decrypt, rerender, regenerate, enqueue or authorize. It
preserves the original ciphertext, effect IDs, recipient fences and expiry;
expired custody cannot be staged. The owned workflow still performs current
authorization and commits all effects through the original coordinator Work.

For a real user-bound send, the original account must exist on that primary
when Work commits. The delivery owner checks the account's privacy state
under its original transaction lock. Pending anonymization, pending deletion,
and terminal accounts cannot acquire new payload custody. This does not
rediscover recipients: notices can still use the original previous-address
selection. Anonymous-flow sends, no-op effects without payload, and
historical recovery do not acquire a new user-delivery admission.
Checkpoint records are bounded to 1 MiB including metadata, so a preparation
that fits the staging ciphertext limit can still exceed the checkpoint limit.
Retain their original signing keys and immutable provider profiles until the
owning journal's retention boundary. Automatic JSON/text serialization remains
forbidden. This seam does not yet provide public OTP Send composition.

## Full public Queue composition

For side-effect-free deployment assembly, use
`NewUninitializedEnqueueService(pool, config, envelope, authorization, templates)`.
It copies configuration and composes the real owners without querying schemas,
registering policies, starting workers or taking ownership of the borrowed pool.
Compose `NewWorker` or `NewQueue` before startup if needed. Install the selected
migrations explicitly, then call `service.Initialize(ctx)` before any operation.
Admission, observation, mutation and worker handles fail closed until that exact
service is initialized successfully; even durable historical replay is unavailable.

Initialization checks selected schema columns before independently registering
retained policy and namespace identities. The whole attempt uses the configured
timeout or earlier caller deadline. Cancellation, conflict or uncertain commit
does not enable the service. Retry the same construction-time configuration;
policy registration can survive a later namespace failure. Concurrent startup
attempts return unavailable without waiting. Successful repeat calls do no IO;
they are not ongoing health checks. The existing `NewEnqueueService(ctx, ...)`
continues to initialize before returning a usable service.

`service.ConfigurationMetadata()` reports the locally retained deployment
configuration, including before `Initialize`. It returns each retained delivery
policy in ascending numeric policy-version order with its exact attempt limit,
sender timeout and concurrency, backoff ceilings and dedupe TTL. Sender
concurrency is a per-sender-instance policy limit, not a graph-wide ceiling.
`ProviderReceiptBytes` reports the normalized callback body limit, or zero when
signed receipts are not selected (receipt-history tracking alone does not enable
callbacks). The projection is detached and contains no credentials, provider or
deployment names, or runtime dependency handles. An absent service returns false.
This is not evidence that policy registration has succeeded, a provider is
selected, or the database or workers are ready.

Select `StateTracking`, `Cancellation`, `Receipts` and `Reconciliation` on
`EnqueueConfig`, with all corresponding forward migrations installed. Construct
the existing `NewEnqueueService` with the owned PostgreSQL primary pool, envelope,
authorization service and templates. Then call `service.NewQueue(workerConfig)`
and `delivery.New(retainedConfig, queue, nil, sender)`. `NewQueue` does no IO and
requires this complete selected profile; it creates no second transaction owner
or sender processor. `delivery.New` rejects policy drift before any worker IO.

Admission carries `delivery.EnqueueScope` and omits the recipient. Status carries
`delivery.StatusScope`; its atomic positive status-version and attempt generation
are retained unchanged in subsequent `MutationScope` requests. All authority
comes from current exact policy and original kernel bindings, never IDs alone.
Receipt requests additionally carry the exact signed envelope and a matching
normalized projection, including SHA-256 hex of the provider event ID as the
receipt idempotency key. Reconciliation uses `ReconcileScope`, freezes step and
opaque checkpoint, and binds its request key to the original query command ID.
Provider lookup still uses the original intent's provider idempotency key.

Every method delegates to the same existing admission, cancellation, callback,
query or worker owner. Sender and provider lookup run outside SQL ownership;
historical mutation replay does not requery or resend. Partial deployments retain
`NewEnqueueService` and `NewWorker` rather than silently enabling absent features.
Explicit scopes are trusted platform composition, not transport authentication.
Do not mutate them or callback bytes during calls. The borrowed primary pool and
provider callbacks remain caller-owned; Queue owns no goroutine or shutdown.

## Public admission

The optional `MigrationSource.ReconciliationVersion` extends receipt storage
with immutable, generation-scoped query checkpoints. It requires `ReceiptVersion`
and a version above it and any selected `ReceiptCommandVersion`; cancellation
and receipt-command profiles are not prerequisites. Earlier migration checksums
remain unchanged. The private borrowed effect phase serializes checkpoint CAS
with receipt state/erasure, preserves original results on replay, denies active
worker leases and stale progress. Cursor exhaustion ends a query sequence, not
an unresolved effect: a fresh poll can restart only at the exact latest step.
Original earlier polling requests cannot reopen it. Only keyed cursor
digests persist in this projection. Public reconciliation, recoverable cursor
custody and provider querying are supplied by the separately selected feature
below. Safe retry
admission remains distinct from provider observation.

### Opt-in provider reconciliation

Install `ReconciliationCommandVersion` above `ReconciliationVersion`, then
`ReconciliationQueryVersion` above the command extension. The latter adds
immutable original-query commitments and separately erasable encrypted cursors;
all earlier migration bytes remain unchanged. Set `StateTracking` and
`Reconciliation` in `EnqueueConfig`; nil keeps this feature disabled and does
not require its migrations. Configure one bounded `OutcomeQuerier` for each
selected tenant/provider-version/service-account actor. The callback must
authenticate provider evidence, support original-key lookup and honor cancellation.
This is a provider seam, not permission to implement a domain store or workflow.

Create a trusted binding from `ReconcileOperation()` and current actor policy.
`ReconcileCommandRequest` binds the original intent, generation, observed status
version and checkpoint step. The initial step is zero with an empty checkpoint.
Subsequent requests use the previous opaque result checkpoint and next step;
status versions advance once per committed observation. Never refresh fences or
replace a command ID to retry an unknown/pending command. A new poll is a distinct
authorized operation, not retry recovery of a previous command.

`EnqueueService.Reconcile` queries exactly once outside SQL ownership and before
kernel reservation, using the original persisted provider key rather than its
new command ID. A restart decrypts retained cursor custody in exact scope.
Historical exact replay returns its original result without lookup even after
terminal erasure; current authorization is always required. Query failure,
panic and timeout produce no observation/progress and grant no resend permission.
`TransientFailure` remains unsupported without the separately selected ordinary
notification profile below; it is never inferred from transport uncertainty.
UTC observation time is normalized to PostgreSQL microsecond precision.

For a static, user-bound plain-text notification admitted through `Enqueue`,
install the forward `NotificationRetryVersion` above `ReconciliationQueryVersion`.
Set `ReconciliationProvider.NotificationRetry` to the exact ordinary notification
template ID/version and the same provider idempotency contract already selected by
`WorkerConfig.ProviderIdempotencyContract` before the original attempt. The
message purpose must be `notification`; the selected template may not contain
variables or allowed URL origins. Do not select credential delivery templates.

An authenticated, complete no-success observation (no continuation cursor)
can settle the original unknown generation to `StateRetryWait` with `Retryable`
true only if its frozen policy digest matches, the original ciphertext is retained,
the generation has no lease or pending cancellation, the observation is newer
than stored evidence, and the retained retry policy permits a due instant before
original expiry. The hint and full-jitter delay are applied once; the due instant
belongs to the existing immutable reconciliation checkpoint. This is historical
outcome evidence, never authority to send. Ordinary Claim cannot select it, even
after the due instant. Only the existing explicit Resubmit operation with current
policy and the matching retained provider contract can acquire the next claim.
Later same-generation unknown receipt evidence does not erase the settled wait;
definitive receipt evidence still settles its original effect normally.
Cancellation or expiry can still stop the original payload without losing evidence.
Keep the selected profile and its retained template/policy identity available
while these intents can be retried or cancelled. Upgrade the reconciliation,
receipt and explicit-resubmission owners before enabling this profile; older
ordinary workers cannot dispatch its retry-wait rows. Older reconciliation code
does not project the original retryable result, and older receipt/explicit-retry
code does not enforce the selected same-generation observation and due fences.
Do not roll these owners back while selected intents or original results remain
in use.

`RecoverReconciliation` uses the original command ID and exact authenticated
scope, never a provider poll. Live pending remains pending; an expired reservation
is marked not-committed only after the original coordinator's unanimous retained
participant proof and failure audit. The selected query composition defaults
its recovery `QueryPolicy` to the same current authorization service; an explicit
configured policy remains authoritative. A known terminal failure record may
accompany a classified error. Recovery never issues replacement commands or
implicitly resets the generation/step; use exact replay to obtain a committed
query's original domain result.

Unknown observations retain uncertainty and encrypted payload/cursor custody;
cursor exhaustion permits later polling only at the latest step. Definitive
settlement erases cursor custody atomically, including settlement through other
receipt/cancel paths. Retain envelope and digest keys while referenced. The
deployment namespace key fixes opaque progress identity and cannot be rotated
as a way to reset history. Expired message bearers do not prevent lookup of an
unresolved provider effect. This public operation is not complete Queue worker
composition, safe automatic retry admission or vendor interoperability evidence.

`NewEnqueueService` composes the owned primary directory, renderer, native enqueue
phase, audit, lifecycle, custody and original kernel coordinator from one borrowed
PostgreSQL pool. Supply retained configuration, templates, the envelope service
and bounded authorization; no consumer-written domain store or transaction
orchestration is needed. Install the public kernel, audit, outbox and delivery
migrations through `MigrationSource.KeyedVersion` before construction.

`EnqueueCommandRequest` is trusted typed workflow input, not HTTP JSON or proof
of authentication. Supply the authenticated binding/scope, exact identifier ID,
message with **no recipient**, retained provider version, original expiry and
bounded idempotency key. Admission authorizes before discovering the canonical
recipient and rendering, then rechecks policy before atomic persistence. Keep
all logical inputs unchanged across retries; candidate command IDs may differ.
Changed input conflicts; matching scoped keys preserve the original intent.
Retain referenced provider/template/policy versions and custody keys.

Exact retries after the original expiry observe the historical kernel outcome
under current authorization, without allocating, encrypting or reserving a new
send. Expired new keys are rejected. An allocation without authoritative command
history remains unknown, not proof of noncommit. Historical observation defaults
to the supplied authorization service, system clock and current policy version;
an explicit `Coordinator.AdmissionPolicy` remains authoritative when supplied.

Committed `Queued` means durable admission, never provider delivery. Unknown or
in-progress outcomes require exact-request recovery, not a new key or send.
`AdmissionUnknownError` carries only an actually known original command; allocation
uncertainty returns `ErrOutcomeUnknown` without inventing a command identity.
Constructor policy/namespace registration is bounded and independently committed;
an exact retry safely resumes a partial constructor without creating an intent.

Trusted enumeration-safe workflows may use `NoOpEquivalent` with no identifier.
It preserves the queued result shape without sendable ciphertext. Never expose
that internal bit to clients. The service starts no goroutines or sender work;
the caller retains ownership of the pool and dependencies. The public operations
below are available individually; their full all-method `delivery.Queue`
composition remains under development.

## Public processing

Call `EnqueueService.NewWorker(WorkerConfig, Sender)` once per configured
tenant/worker/provider profile. Supply a trusted authenticated service-account
`Scope`, action `identity.delivery.process`, resource type
`identity.delivery-worker` with the exact worker name as its ID, a correlation
ID and the service's current policy revision. This is deployment composition,
not HTTP input or permission to authenticate by an ID. Current authorization
must explicitly permit the worker; the adapter adds reserved `delivery.provider`
and `delivery.provider-config-version` attributes. Caller overrides are rejected.

Public workers require the enqueue service's `StateTracking` selection and the
installed audit PostgreSQL schema. Every claim, completion, lost-lease and expiry
cleanup transition stages a protected `identity.security.v1` record in its
existing database transaction. Audit failure rolls back state and history;
completion replay returns the original result without another record. Records
retain the original command causation, authenticated service-account actor,
provider/policy versions and adjacent status versions, without recipient,
message or provider-reference contents. Cleanup is restricted to the worker's
selected provider version. Payload erasure does not invent a provider outcome.
Worker actor, tenant, correlation and policy IDs must be 1–64 ASCII letters,
digits, underscores or hyphens; unauditable attribution is rejected at worker
construction, before database processing. This narrows the generic admission
ID grammar for the protected worker profile. Canonical UUIDs and ULIDs fit this
grammar. Exhaustion records local policy termination, not provider availability.

The worker uses the selected provider's **retained** retry policy, callback
timeout and concurrency limit, not the latest policy. Multiple provider versions
may share a retry policy but cannot claim or complete one another's effects.
`Worker.ProcessOne(ctx)` runs at most one committed lease/send/complete cycle.
Capacity is acquired before leasing; the Sender receives the immutable original
rendering, expiry and effect idempotency key outside SQL transactions/locks.
Acceptance is not delivery. Transient no-success evidence schedules a bounded
retry; ambiguous invocation remains unknown and is never blindly resubmitted.

`Worker.Claim` and `Worker.Complete` expose the same authorized direct-worker
boundary. A direct caller owns bounded provider invocation and must retain the
exact worker/intent/generation/evidence for completion replay. Prefer ProcessOne
unless that explicit scheduling boundary is necessary. Missing current policy
or uncertain completion acknowledgement is not proof of provider failure.

For manually scheduled work, `Worker.RenewLease(ctx, intentID, generation)` and
`Worker.ReleaseLease(ctx, intentID, generation)` are also available on the concrete
full `Queue`. Both use the configured tenant, worker, service actor and retained
provider version; IDs alone grant no ownership. Current policy is reevaluated on
every call, including release replay. There is no automatic heartbeat loop.
Heartbeat changes only operational lease deadlines and their history, not the
intent status/version, generation, original attempt start, credential validity
or provider outcome. It emits no new attempt event. The last acknowledged
database deadline remains the provider-call limit, capped by original start plus
one minute and original message expiry. Failure returns no renewed deadline;
an unknown commit is not permission to keep sending.

Release conservatively treats a possibly invoked effect as outcome-unknown and
atomically clears ownership with protected completion audit. Exact replay returns
the retained outcome without another audit or provider call. It preserves
reconciliation custody and never permits blind retry, nor proves remote
cancellation. If no provider invocation is positively known, use the distinct
`Complete` path with `Invoked=false` instead. Late, foreign, cancelled or replaced
claims cannot heartbeat; release cannot overwrite a definitive completion.

For providers with a versioned contract guaranteeing that the original
idempotency key prevents duplicate effects for the **entire message lifetime**,
set `WorkerConfig.ProviderIdempotencyContract` before the first claim. Empty
disables resubmission. Its identity is retained in the existing attempt-policy
digest; adding or changing the contract after an unknown invocation conflicts.
It is a deployment assertion about the selected provider version, not a way to
make an arbitrary provider idempotent. Retain the same contract across restarts.

After lookup cannot settle an unknown effect, or settles an eligible ordinary
notification to explicitly scheduled retry-wait, call
`worker.Resubmit(ctx, intentID, originalGeneration)` (also on concrete `Queue`).
For unknown effects its first call retains the existing full-jitter retry delay
and returns no claim. For reconciled retry-wait, the existing checkpoint already
holds the due instant. Calls return no claim until due and never redraw a retained delay or
invoke Sender. Only a due call returns a new committed claim. Send only the returned
attempt, preserving its original `IdempotencyKey`, rendered message, expiry and
new generation; complete it under that generation and acknowledged deadline.
Current policy, tenant/provider identity, cancellation, terminal state, expiry,
attempt ceiling and concurrent ownership still fence admission. Ordinary Claim
and ProcessOne never resubmit unknown effects. A failed or uncertain claim is
not permission to send; query the original intent instead. If the replacement
was not invoked, `Complete(Invoked=false)` preserves the prior unknown outcome
rather than manufacturing no-success evidence for the original invocation.

Authorization is reevaluated before leasing, after opening committed custody
and before completion. Denial after leasing prevents Sender and records bounded
owned no-invocation cleanup when possible; cleanup uncertainty leaves the lease
recoverable, not sendable. No background retry loop is created. Keep pool,
authorization, envelope keys, retained profiles and Sender alive while using the
worker. Production policy rejects a missing or capture Sender.

This public processing composition completes an owned worker path, not the
remaining all-method `delivery.Queue` facade or package release gates.

## Authorized status

`EnqueueService.StatusGet` accepts the core status request, an exact target user
and trusted authenticated authorization context. Use action
`identity.delivery.status-get`, the configured current policy revision and
`identity.user` resource targeting that user. The service binds the requested
intent as a reserved `delivery.intent` resource attribute before policy, then
reads exact deployment/tenant/intent/owner metadata from the primary database.
Caller-supplied `delivery.*` attributes are rejected; IDs are not authority.

Results contain only state, generation, terminal classification and whether the
latest attempt has a provider reference. No recipient, message, reference bytes
or receipt body is loaded or returned. A live lease is attempting; provider
acceptance is not delivery; a lost lease is unknown, not retry authorization.
Queued expiry is effective expiration, without mutating/erasing custody in a
read. Missing and foreign targets share `ErrNotFound`; no-op intents expose the
same queued/expired shape rather than their private custody-free cancellation.
This method does not start workers, decrypt payloads or call a provider.

With `StateTracking=true`, `VersionedStatusGet` returns `StatusSnapshot` containing
that same metadata and its database-owned `StatusVersion` from a single primary
statement. It uses identical current authorization and isolation; legacy profiles
return `ErrInvalidInput`, and failures disclose no snapshot. Retain the version
and attempt generation unchanged when forming or retrying a protected mutation.
Do not reread and silently replace a previously frozen command's fences. The
version is not authority or a freshness guarantee: effective expiry and lease
classification can change without an intent update. This query is the owned
precondition seam for cancellation, not a cancellation endpoint.

## Queued payload erasure for account anonymization

Install the native pending account-cascade, delivery state/attempt and
protected audit migrations, then append both
`UserAnonymizePayloadMigrationSource` versions after installed history. Apply
the second, concurrent phase outside a transaction. Operator recovery must
distinguish a valid index from an interrupted build before retrying.

Construct `NewUserAnonymizePayloadCleaner` with the same primary, the delivery
contributor with all retained digest keys, the frozen `identity/delivery`
contract and retention revision, and trusted worker audit attribution.
Trusted dispatch calls `EraseQueued` with the originally admitted account
cascade and a batch of at most 16. A legal hold preserves all included payloads.
Otherwise each queued effect loses its encrypted payload and retry schedule
in the same transaction that records the protected local cancellation or
expiry. The original command and binding stay immutable; on an unknown
commit, retry the same admitted scope rather than creating another command.

This method does not contact a provider or change already submitted or
uncertain outcomes. It does not erase anonymous-origin preparation custody
or issue a delivery-consumer acknowledgement. An empty queue tranche is
not proof that account anonymization is finished.

After installing native password registration storage, trusted dispatch may
also call `EraseQueuedSignup` for the same admitted account. This retires only
the original queued email verification message of a committed native
email/password signup. It identifies that message through the original
registration and command, not the mailbox or anonymous flow label. No separate
index migration is required. Holds preserve the payload; erasure stops retries
without invalidating original signup retry or recovery. It does not touch
in-flight delivery, other signup origins, or the signup preparation itself.

To retire queued native email/password-reset delivery, install Capability's
`PasswordResetDeliveryIndexMigrations` in its separate namespace after the
normal Capability history. Call `EraseQueuedEmailReset` with the admitted scope,
an empty cursor and a limit of 1–16 origins. Continue from `NextAfter` while
`More` is true, even when a page retires no payloads. A hold or error does not
advance the cursor. The original Capability recipient binding identifies the
reset command independently of the mailbox or anonymous flow label. Cleanup
preserves the original request, issued grant and replay evidence. It does not
contact a provider, retire in-flight delivery, or acknowledge the consumer.

To erase expired ciphertext still held by submitted or unknown deliveries,
append `UserAnonymizeExpiredPayloadMigrationSource` with the native runner
after installing the original-account projection. Trusted dispatch can then call
`EraseExpiredUncertain` with the same admitted scope and a batch of 1–16.
A hold or unexpired message is left unchanged. This method removes only due
message ciphertext and key custody; the provider outcome, attempt generation
and encrypted reconciliation cursor remain available for ordinary settlement.
`DueRemaining` reports more work due when the batch was selected, not that
the delivery consumer or account is closed.

For native email/password-reset deliveries, use
`EraseExpiredUncertainEmailReset` with the admitted scope and the same
Capability reset-origin history as `EraseQueuedEmailReset`. The original
reset grant binds the recipient to the account even though the delivery uses
an anonymous-flow profile. Start with an empty cursor and process 1–16 origins
per call. Advance `NextAfter` after a successful page; start a new traversal
later for origins that were not yet due. The method erases only expired
message ciphertext and its envelope key. It leaves the original reset
receipt, provider outcome and reconciliation custody unchanged. A live hold
leaves the page unchanged. Neither `More=false` nor an empty page acknowledges
the delivery consumer or closes the account.

For native email/password signup, call `EraseExpiredUncertainSignup` with the
admitted account scope. The original registration binding identifies the
committed signup and its single verification message; no cursor or additional
expiry index is required. The cleaner matches only an expired submitted or
outcome-unknown effect and preserves original signup replay, provider
uncertainty and reconciliation. Held and still-live messages remain unchanged.
No delivery acknowledgement is produced.

For native magic-link deliveries, call `EraseExpiredUncertainMagicLink` with
the admitted scope and the existing Capability magic-link origin index. Start
with an empty cursor and process 1–16 origins per page. Continue from `NextAfter`
when `More` is true, even if the page erased nothing; a hold or error does not
advance the cursor. Only expired submitted or outcome-unknown messages for a
provable existing account qualify. Prospective messages are excluded;
`Unclassified` counts historical messages the retained request cannot classify.
The original request result, attempt and reconciliation custody are unchanged.
Begin a new traversal later for messages not yet due. This does not acknowledge
the delivery consumer or finish account anonymization.

## Custody and security

Select `EnqueueConfig.Cancellation=true` with `StateTracking=true` and install
`MigrationSource.CancellationVersion` after `StateVersion` to enable
`EnqueueService.Cancel`. The constructor checks selected schema before policy or
namespace registration. Default false preserves existing admission/status use.
This is trusted workflow composition, not client-decoded authentication input.

Build a `CancelCommandRequest` with a fresh kernel command ID, exact cancel
operation/schema binding and current authenticated actor policy targeting the
owner. Use `Request.TenantID`/`IntentID` matching the binding, and freeze both
generation and `ExpectedStatusVersion` from `VersionedStatusGet`. Keep all input,
including command ID and bounded non-PII reason, unchanged on every retry. IDs
and snapshots grant no authority. Caller `delivery.*` attributes are forbidden;
the service supplies the target attribute to policy. Reasons are never persisted
or serialized, only domain-separated HMACed under the retained namespace key.

Cancellation stages through the existing kernel coordinator, with protected
audit/lifecycle and immutable original-command result in the same transaction.
It selects the target's retained policy under its intent lock. Separate operation
registries keep installed enqueue plan identities unchanged when enabled; both
handles share the same kernel journal and authority, not independent workflows.
Unsent/retry custody is erased; no-op stops preserve the same public result.
Submitted sends remain outcome-unknown, with local cancellation preventing resend
but preserving live attributable completion. No provider is called or remote
cancellation claimed. Exact committed replay returns the original cancellation
result even after later delivery evidence changes current status.

`ErrOutcomeUnknown` (including live pending) requires retrying the exact command,
never generating a replacement to bypass uncertainty. A changed input conflicts;
a stale snapshot needs a deliberate new command only after the previous command's
terminal outcome is established. Current authorization precedes reservation and
result disclosure. Errors return no fabricated stop result; a post-commit denial
or failed read does not roll back a durable cancellation. Full Queue delegates
to this owner; provider-side cancellation is unsupported, not approximated.

Select `MigrationSource.StateVersion` strictly after `KeyedVersion` and set
`EnqueueConfig.StateTracking=true` to read immutable no-op local-stop checkpoints.
The constructor rejects an absent selected schema before policy/key registration;
it does not install migrations. False preserves legacy admission/status behavior.
The forward migration leaves all installed checksums and queued custody intact.
Every intent UPDATE, including old-worker writes and metadata-only updates,
advances its database-owned uint64 status version atomically; clients cannot
assign a different version. Version exhaustion fails closed. A no-op local-stop
checkpoint is write-once with database occurrence time, preserving cancelled or
expired status across retries and later expiry without exposing recipient state.
Application roles must not own tables/triggers or DDL; this invariant does not
protect against a privileged operator disabling enforcement. The migration takes
a bounded table lock and validates new nullable metadata under its transaction;
lock/statement timeout rolls it back for an exact retry, never partial success.
State tracking alone does not enable cancellation or a full Queue.

`MigrationSource.CancellationVersion`, selected strictly after `StateVersion`,
adds immutable, redacted cancellation results tied by foreign key to the
original kernel command and delivery intent. Zero preserves installed history.
The private native cancellation participant stages the stop, version CAS and
result in that same coordinator Work; protected audit and lifecycle must commit
with them. A lifecycle failure restores custody and status. Original replay
returns its retained receipt without another stop or version increment.
These cancellation records contain no raw operator reason or provider evidence.
Application roles must not own DDL or trigger controls. Public local cancellation
is explicitly selected through `EnqueueConfig.Cancellation`; provider cancellation
remains unsupported; full Queue composition delegates to these local owners.

### Provider-receipt persistence foundation

The opt-in receipt operation implements an explicit Golib callback
profile, not a vendor-signature compatibility layer. Immutable configuration
binds each 32-byte nonzero HMAC key and key ID to deployment, tenant, provider,
positive provider configuration version and provider actor, with mandatory
UTC validity intervals. Both signing time and current verification time must
fall in that half-open interval. Envelopes expire after five minutes and allow
at most thirty seconds of future signing skew; a fresh signature can report a
delayed observation without extending a retired credential's validity.

The v1 signature is HMAC-SHA256 over the literal domain
`identity-delivery-receipt-hmac-sha256-v1`, an eight-byte big-endian length and
UTF-8 string array encoded by Go's `encoding/json.Marshal` (including HTML
escaping), `[deployment,tenant,provider,decimalVersion,keyID,signedAtRFC3339Nano]`,
then an eight-byte big-endian body length and exact raw
body bytes. Authentication precedes parsing. Body limits are 256..65536 bytes
of configured maximum; exact closed scalar fields are `tenant_id`, `provider`,
`event_id`, `intent_id`, `generation`, `status`, and `observed_at`. Duplicate,
unknown, missing or case-aliased fields and trailing JSON are rejected; status
uses the core receipt classifications and observation time is canonical UTC
RFC3339Nano. No callback idempotency field owns kernel command identity.
Select `EnqueueConfig.Receipts` with `ReceiptAuthenticationConfig` and enable
`StateTracking`; install `ReceiptVersion` and `ReceiptCommandVersion` first.
Nil leaves callbacks disabled and preserves installed enqueue plan identity.
Selected missing schema or a key profile absent from the retained custody
provider versions fails closed before deployment registration. Configuration
copies credentials, supports overlapping keys, and needs no consumer verifier.

Callbacks automatically select receipt-aware status. To retire callback keys
while continuing to read retained acceptance/bounce evidence, set `Receipts`
to nil and `ReceiptTracking` to true. This metadata-only selection requires
`StateTracking` and `ReceiptVersion`, grants no callback authority, and fails
closed before registration when the schema is absent. Status and its version
come from one database snapshot; generation-scoped evidence does not rewrite
original worker completion results or override later durable terminal states.
Nil callbacks with tracking disabled retain legacy schema requirements.

Receipts and reconciliation apply to both delivery subjects. For a user-bound
effect bind `UserID` with `ReceiptOperation` / `ReconcileOperation` and
authorize resource `identity.user/<user>`; for a flow-bound effect (anonymous
sign-in, verification or reset flows) bind `AnonymousFlowID` with no `UserID`,
use `ReceiptFlowOperation` / `ReconcileFlowOperation` and authorize resource
`identity.anonymous-flow/<flow>`, decided for the provider service account.
The retained binding's own subject kind must match: a flow and a user spelled
alike never cross. Status-get and cancel stay user-only, and ordinary
notification retry stays user-bound: with a retry profile selected, a
transient-failure observation for a flow-bound effect is refused with
`ErrConflict` and writes nothing.

`EnqueueService.RecordReceipt` accepts `ReceiptCommandRequest`: trusted binding
and current actor policy plus untrusted `SignedReceiptCallback` and the original
status-version fence. The signature selects the configured provider service
account, not arbitrary human authority. Tenant/effect/user, retained provider
version and current policy must match before kernel reservation. Caller
`delivery.*` attributes are rejected; owned provider/version/generation/intent
attributes reach policy. Receipt effects, protected audit and lifecycle commit
atomically under the existing kernel coordinator. No Sender or provider query
runs in this operation.

Retain command identity, body and fences on retry. A freshly signed identical
body can recover the same original result; signing time/key rotation is not
another domain event. Raw callback/signature/event IDs never persist in the
command journal. Changed evidence conflicts. Exact committed replay returns
the immutable original result, not a later provider state, after current key
and policy checks. Unknown/in-progress returns `ErrOutcomeUnknown`, never
permission to fabricate another command. A post-commit authentication/policy
denial returns no result; retry the same command after authority is restored.
The 1..5-second service timeout covers the whole operation; the caller's earlier
deadline wins. Public configuration/callback/request diagnostics are redacted
and JSON serialization is rejected. Full Queue delegates authenticated callbacks
to this owner; provider-specific callback interoperability is not claimed.

`MigrationSource.ReceiptVersion` optionally appends immutable redacted provider
event checkpoints after `StateVersion` and any selected `CancellationVersion`.
Cancellation is not a prerequisite; zero preserves all installed migration
bytes. The migration creates a provider-bound unique index on populated intents
and a bounded evidence table with attempt/effect foreign keys. It takes schema
locks and scans the existing intent index under 5s lock/30s statement timeouts;
plan an appropriate migration window. It performs no custody backfill and has
no destructive down migration. Application roles must not own DDL or disable
its immutability triggers.

The private borrowed effect phase uses the deployment's existing immutable
namespace key, HMAC event/evidence identities, and intent-before-processing
locks. It applies the core receipt policy atomically with erasure and an
immutable event result. Identical events under another kernel command replay
their original redacted state, not the later current delivery state. Changed
evidence conflicts. No raw event ID, callback body, recipient or provider
reference is retained. Evidence fingerprints preserve exact authenticated
timestamps; comparisons normalize to PostgreSQL microseconds. Conflicting
states within one microsecond fail closed rather than invent an event order.

Definitive acceptance/terminal observations fence competing workers; unknown
observations retain the unchanged live owner so its attributable completion
can still settle the effect. Neither path renews leases or resubmits work.
Recorded worker completion replay remains unchanged after later receipts.

`MigrationSource.ReceiptCommandVersion` adds original-command result projections
after a selected `ReceiptVersion`; cancellation remains optional. It does not
rewrite earlier migration bytes or queued custody, and has no destructive down
migration. The private native participant binds event/evidence HMACs, provider,
generation, normalized observation and status version in a closed kernel command.
Raw callback IDs never enter that command. Its result, event checkpoint,
protected audit, lifecycle, worker fencing and custody erasure commit together.
Earlier or duplicate observations still record one protected version transition;
exact kernel-command replay never reruns that transition. Recovery inspects the
immutable original-command binding, not current delivery state. Result records
have neither a lease nor independent execution/replay authority.

The native participant is not itself a public endpoint; `RecordReceipt` owns
authentication, current policy and original-result disclosure. Receipt-aware
public status projection, reconciliation and retention/role/release proofs
remain unfinished. Checkpoints cannot presently be deleted;
retention/lifecycle completion must be resolved before production adoption.

`PrepareEnqueue` derives the native command's primary effect ID; its
`EnqueueCommand` freezes every safe effect field and confidential logical digest,
without exporting ciphertext or rendered content. `NewEnqueueContributor`
supplies the native execution phase. Enlist it before audit and lifecycle,
and enlist its exact borrowed ciphertext `Contributor` separately and last.
Both phases use the same kernel coordinator Work. Stage the original preparation
through the exact registered ciphertext contributor before commit: missing
custody rolls back all delivery and lifecycle effects. The native phase validates
its borrowed descriptor/profile, not cross-phase pointer identity; a distinct
configuration-compatible custody instance is accepted by this trusted seam.
The eventual Queue must construct both phases with the same custody instance.
The kernel retains a classified failure audit after proven rollback, never a
successful enqueue audit. This trusted composition seam does not authenticate
callers or implement Queue admission; the eventual owned Queue must supply that
orchestration rather than require consumer-written workflows.

The private owned enqueue executor now builds that protected declaration,
reserves the original command, invokes the native phase, stages custody and
commits through the same coordinator. It requires current authorization for
the exact actor, tenant, user resource, action and configured policy revision
before any reservation, including committed replay. Policy failures and panics
fail closed without leaking diagnostics or reserving a command. It starts no
provider work or automatic retries. This component accepts already-prepared
custody; recipient discovery, authorization before encryption, scoped keyed
admission and retained versioned policy still belong to the unfinished Queue.

Its private `Admit` path now validates and snapshots explicit owning-workflow
inputs, requires every referenced retained provider/policy, and derives bounded
recipient-scope, purpose, exact template-version and provider-policy attributes.
Caller attributes cannot shadow the reserved `delivery.` namespace. Current
exact-scope authorization is required before encryption and rechecked before
reservation, including replay. A policy change during preparation leaves no
command claim. These explicit inputs are trusted workflow output, not client
JSON or proof that an address belongs to a subject. Recipient discovery, scoped
keyed deduplication and complete Queue composition belong to the owned public
service described above, not this low-level preparation seam.

The owned workflow will authorize and prepare rendering before opening the
original identity transaction. Recipient, locale, subject, body and content
type are encrypted through `go-secret-envelope/v2`; this module does not implement
an encryption algorithm. Canonical non-secret AAD binds deployment, original
command, tenant, human/service actor, user/resource, command schema/policy,
effect/index/purpose, template version, provider configuration, delivery policy,
original expiry, no-op classification and retained fingerprint-key version.

Native feature composition may instead select `CommandBinding.AnonymousFlowID`
with an empty `UserID`, no account-link mode and the same flow as the intent's
subject. This selects the separate 29-field
`identity-delivery-payload-anonymous-v1` profile, authenticating both the namespace
and exact flow. An anonymous flow is a target, not actor or authentication
authority. Existing user-profile bytes and logical fingerprints remain unchanged.
Public enqueue, status, cancellation, receipt and reconciliation management
remain user-only: equal user/flow ID text cannot select anonymous effects. The
service-account worker can process the original retained anonymous payload.
Upgrade all custody readers and workers before enabling anonymous writes. Older
versions reject the anonymous profile; rolling back readers requires first
draining or disabling anonymous delivery, not rewriting retained custody.

A domain-separated HMAC binds the confidential logical payload independently
of randomized ciphertext. A separate HMAC domain attests the exact envelope
and frozen scope, allowing the enlisted persistence phase to validate prepared
custody locally without invoking KMS or a provider under transaction locks.
Neither attestation nor shape validation authorizes a workflow or a recipient.
Decryption is performed outside the lease transaction, under a bounded context
whose deadline cannot exceed the original expiry. Key-provider cancellation
and prompt entropy completion are required by the upstream service contract.

Inputs are bounded before encoding/cryptography: plaintext encoding is at most
262144 bytes and persisted custody at most 524288 bytes. The private versioned
DTO is explicit sensitive persistence input, not diagnostic serialization.
Temporary plaintext byte buffers are cleared after use; immutable Go strings
and caller-owned copies are not claimed to be securely erased from memory.

Envelope and fingerprint keys are versioned independently. Retain every referenced
key while ciphertext or replay evidence needs it. Missing retained keys fail
closed; they do not authorize regeneration, altered plaintext or a new command.
Rotation cannot change the retained template/locale snapshot or expiry.

Worker recovery reconstructs the original scope from the installed 28-field
user or 29-field anonymous AAD profile, rather than introducing a second
command authority. The reader is bounded to 16KiB and requires the exact
canonical field set, numeric spelling, digest and expiry. Its framing is pinned
to `go-secret-envelope/v2` v2.0.1, `context.go`; a canonical rebuild
through that module's public `NewContext` must match byte-for-byte. Changes to
that upstream encoding require an explicitly versioned persistence migration,
not reinterpretation of installed rows. Restored scope is authenticated locally
against retained custody before decryption; parsing alone grants no authority.
Restart and key rotation cannot renew original expiry. This recovery foundation
does not acquire a worker lease or permit provider work.

## Public composition

Construct `NewContributor(ContributorConfig, *secretenvelope.Service)` with
retained nonzero fingerprint keys, the active envelope key, a bounded preparation
timeout and retained provider/policy profiles. The contributor borrows the
secret-envelope service; callers own its lifetime. Configuration is copied,
concurrent preparation is supported, and each original Work remains serial-use.

Install `MigrationSource{Base: identitypostgres.MigrationSource{}, Version: 10}`
through the public go-migrations Runner/PostgreSQL backend in the kernel's same
migration ledger. If other owned migrations already extend that history, supply
the complete base and an unused higher version instead. Existing kernel SQL and
checksums are preserved. Install audit/lifecycle/outbox dependencies through
their owned migration sources; this module supplies no destructive down SQL.

Select `WorkerVersion: 11` (or an unused version above `Version`) to append the
delivery-domain attempt extension. Zero preserves the previous admission-only
history and its checksums. The extension creates bounded lease/generation and
confidential outcome checkpoints; it does not activate a complete public Queue.
Migration lock/statement budgets are 5s/30s and failure rolls back atomically.

An owned authenticated workflow calls `Contributor.Prepare` before opening the
original transaction. `PreparedDelivery.Plan` returns independent safe metadata
for `CommandPlan.Delivery`; enlist the exact contributor pointer last. After the
coordinator begins the original Work, `Contributor.Stage` copies frozen ciphertext
into it. Commit invokes this participant and persists intents and safe outbox
handles atomically with the original domain mutation, audit and lifecycle effect.
On any staging failure, the workflow must abort rather than commit a prefix.

Preparation accepts 1..16 strictly increasing effect indices, validates the whole
batch before key-provider work and enforces a 1MiB aggregate budget. The earlier
caller deadline, configured timeout or original expiry wins. Preparation does
not authorize a caller/recipient, discover an address, render a template or issue
a token. These remain owned feature-workflow responsibilities, not consumer-written
stores. Foreign preparation owners or original bindings are rejected; a successful
Stage is provisional, not an enqueue receipt or provider outcome. Public config,
input and preparation diagnostics are redacted and serialization is forbidden.

## Persistence and remaining implementation

The private owned identifier-admission path authorizes before reading the owned
primary directory, selects an exact canonical email or phone record, and derives
its recipient scope digest. Caller addresses cannot replace that record.
Pending identifiers are eligible only for address-verification purposes; revoked
identifiers and inactive owners deny. The native command freezes identifier and
authority versions, then checks them under share locks in the original kernel
transaction before encrypted custody commits. Rename, removal and blocking
between discovery and application cannot enqueue a stale recipient. Existing
explicit trusted-workflow preparations retain their original encoding.
This directory foundation is not an authentication endpoint. The public Queue
uses its current authorization and primary fencing rather than caller addresses.

Select `KeyedVersion` strictly above `PolicyVersion` to append scoped request-key
to original-command mappings. The private owned admission path authorizes before
allocation, then encrypts/stages under the selected original coordinator command.
Concurrent matching candidates and restarts retain one command; changed content,
scope metadata, expiry or correlation conflicts instead of creating a second
delivery. Mapping allocation is not an enqueue receipt or execution evidence.
Only digests and safe random command IDs are stored; no raw key, recipient or
body is indexed. Lost allocation acknowledgement is unknown and resolves using
the same key. The immutable deployment lookup-key identity rejects settings
that would split the namespace. Online namespace-key rotation and retention
retirement remain pending; envelope and existing confidential custody keys keep
their separate rotation contract. Allocation MAC-binds the original custody
fingerprint-key version: restart with a new current version uses the retained
original key for coordinator replay; a missing original key fails closed rather
than changing the command fingerprint. Recipient discovery and full public Queue
composition are still unfinished, not application-written store responsibilities.

Select `PolicyVersion` strictly above a selected `WorkerVersion` to append the
immutable deployment/version policy fingerprint registry. Zero preserves the
old admission/worker history byte-for-byte. The private owned composition
registers a copied, bounded set of retained runtime settings atomically;
same-version reinterpretation conflicts, including changes to operation or
lease budgets. Rotation adds versions without changing old retry decisions.
Workers selected by retained version cannot claim, complete or renew another
version's effect, even when the settings happen to match. Missing versions
fail closed. Database guards reject ordinary update, delete and truncate of
policy identities; privileged DDL/bypass is not covered by those guards.
The complete Queue must still select and require that original registry entry
before encrypted admission and recover its exact version during processing.
This registry does not enable a public Queue or provider integration.

The owned intent table references the original kernel command and retains its
complete canonical non-secret AAD and confidential logical digest. Prepared
ciphertext is authenticated locally before any SQL. Effect IDs are deterministic
under deployment, tenant, original command and class/index. The outbox writer
is consumed through its public immutable `PrepareInsert`/`Statement` API and
the original Work; this adapter never opens or closes a second transaction.
Outbox messages carry only safe handles, not another copy of ciphertext.

Concurrent matching admissions converge on one retained intent/outbox entry;
new encryption randomness does not change logical identity. Changed frozen
inputs conflict. Terminal states require ciphertext/key-reference erasure in
the same update and cannot become sendable again. An expired submitted or
outcome-unknown effect may erase custody without fabricating a terminal provider
outcome. The database records an immutable erasure checkpoint, keeps replay
evidence and denies restoring ciphertext. No-op intents are terminal
cancelled rows without custody, with the same safe-handle admission path;
workers must recognize these as non-sendable. Retained intent bindings, not
prunable outbox payloads, supply contributor recovery evidence. The schema
currently prohibits deleting/truncating replay bindings; final retention and
legal-hold retirement remain unfinished. Recovery does not reconstruct a
kernel success receipt or perform provider work.

Private processing now claims one tenant-bound effect with database-time
skip-locked fencing, commits its attempt before decryption and invokes no Sender
under a transaction. Lost leases become outcome-unknown, never blind retries.
Completion reuses the public bounded retry policy, generation-CASes scheduling
and erasure together, and fingerprints private evidence for exact replay.
The first attempt pins the runtime retry/lease configuration digest; later
claims/completions reject changed settings rather than reinterpret its policy.
Admission-time retained policy registration still belongs to the unfinished
authenticated Queue composition, not this private worker seam.
Private heartbeat uses database time and the same intent-before-processing lock
order as completion. It renews only the exact live worker/generation with the
retained policy; credential expiry and the original attempt's 60-second maximum
remain absolute bounds. It never creates another attempt or resets its start.
Cancellation requests stop renewal. A lost renewal acknowledgement is unknown,
not permission to keep invoking a provider. Explicit worker release records an
uncertain invocation for reconciliation and replays its original result; it
never schedules a retry. Proven no-invocation uses the existing completion path.
Neither method creates a background heartbeat goroutine or replaces the generic
workflow/outbox lease APIs. Public worker composition is still unfinished.
Acceptance is retained as acceptance, not delivered; original expiry erases
custody without fabricating provider failure. The private store is not an
application-provided adapter or a usable public Queue. The generic workflow and
outbox remain their public owners; this extension owns only delivery effects.

The complete owned Queue, authenticated workflow admission,
workflow-level idempotency scope, public worker lifecycle, receipt-aware status,
reconciliation, complete Queue cancellation and final retention are unfinished.
Real PostgreSQL owner-level tests cover transactional rollback, concurrent
duplicate admission, randomized-custody replay, original-command FK isolation,
outbox failure rollback and terminal erasure. They do not yet prove full public
Queue processing, recovery invocation or provider interoperability. Real public
coordinator tests additionally cover installed-history replay, atomic commit,
no-op custody erasure, foreign binding denial and delivery-failure rollback with
the actual owned audit/lifecycle adapters. Quick-start/API examples will accompany the usable
public adapter, not ask consumers to implement its missing stores or workflow.

Exact coverage/mutation, complete PostgreSQL composition, provider interoperability,
clean-consumer and remaining release checks are pending.

`MigrationSource.ReconciliationCommandVersion` optionally extends
`ReconciliationVersion` with immutable original-command results. It must be
strictly greater; zero retains every installed checksum. The private protected
participant applies already-authenticated evidence under the sole identity
coordinator, with generation/step/status fencing and atomic receipt, progress,
erasure, audit and `delivery.reconciled.v1` lifecycle effects. Exact kernel replay
returns its historical result; abandoned command recovery consults primary
participant evidence. This is not a public reconciliation endpoint or an
independent journal. Provider querying, recoverable raw-cursor custody and
authenticated public Queue composition remain unfinished.
