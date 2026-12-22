# PostgreSQL impersonation requests and approvals

This optional adapter persists one pending impersonation request and one
approval by a different administrator. A separate opt-in activates that
exact approved grant and validates a distinct derived credential online.
Separate selections add administrator revocation, impersonated self-stop
and terminal denial of a pending request.
The adapter does not expose HTTP routes or ordinary session issuance.

## Audited grant inventory

Use `NewGrantInventoryService` with the fixed or configurable Denial profile
or explicit direct activation, a dedicated cursor key, and a primary
`audit.Sink`. The caller supplies the original ordinary password/TOTP
credential and a page size of 1–100. The current policy must allow
`identity.impersonation.list` on `identity.impersonation.inventory:grants`
for that administrator and tenant. Keep the same page size, actor, tenant
and policy when continuing. A cursor cannot authorize another page.

Each page records a durable access audit before disclosure and rechecks
current authorization and the original credential afterward. It contains no
reasons, proofs or credential material. Linked child times describe the
stored lifecycle, not current access; validate actual use through the online
credential API. Pages do not promise a stable snapshot across requests.

Set `Search` to permit either an exact `ActorID` or an exact `TargetID` in
`GrantInventoryInput`. Supplying both is invalid. The index selects matching
grants before applying the page size; a continuation must keep the same
filter kind and ID. A valid search returning no matches is also audited.

Install `GrantInventorySearchMigrationSource` in a separate history after the
existing impersonation tables, before enabling search. Its two forward-only
steps build indexes concurrently on populated stores. Check index validity
after interruption and repair an invalid build explicitly before retrying; a
matching name alone is not proof. `LoadOffline` has different checksums and
is only for an offline/fresh database. Existing writers and unfiltered
listing need neither index and continue to work during rollout or rollback.

## Configurable approval quorum

Use `NewServiceWithConfigurableQuorum` with a policy from
`impersonation.NewPolicyWithQuorum` requiring 2–32 distinct reviewers.
Apply `ConfigurableQuorumLifecycleMigrationSource` first. Its v10 and v11
steps preserve the earlier history and require an explicit maintenance
window on populated stores.

Each approval compares the current pending grant version and appends one
decision. A request with a threshold of two remains pending at version 2,
becomes approved at version 3, and activates at version 4. Partial denial,
revocation, and self-stop record their own exact next version.
The policy receives the exact `impersonation.grant-id` and scope for each
review; no reviewer may be the requester or target. Start and online Use
recheck all original reviewers, the actor and the original parent authority.
Approval counts are not authentication proof, and recovery does not reissue
derived credentials or extend freshness.

## Explicit no-approval Start

Select `impersonation.NewPolicyWithoutApproval` and `NewServiceWithDirectStart`
only when the named authorization policy permits an administrator to start
without a reviewer for the exact target and scope. An invalid zero policy and
positive-approval policies cannot select this path. Install
`DirectStartMigrationSource` and the existing kernel prepared-request-key
history first. Version 12 preserves v1–v11 but requires a bounded maintenance
window to validate checks on populated grant and activation tables.

Compose `NewKeyedStartService` and submit the original ordinary password/TOTP
session, its CSRF token, target, reason, duration, scope and idempotency key to
`StartWithoutApproval`. A first acknowledged commit creates active version 1,
returns its child credential and separate stop synchronizer once, and retains
no approval. An exact retry returns only the original receipt; an interrupted
invocation never issues a replacement. `ValidateUse` still checks the exact
ordinary parent, current actor and target permissions, and live grant.
`PrepareStop` or an independently authorized `PrepareRevoke` can terminally
advance that version to 2. `Quorum` reports zero approvals and current status.

## Compose

Install `MigrationSource{}` through the application's migration runner
before enabling the feature. It creates a separate, empty
`identity_impersonation` schema. It does not rewrite existing identity
tables or run automatically. The normal primary identity, password session,
TOTP, authorization epoch, risk, audit and lifecycle stores must already be
installed. The application owns the borrowed pool and other dependencies.

Pass `NewService` the same primary and the native MFA/password session
configuration, session CSRF key, privileged risk counter repository, protected
audit, lifecycle outbox and secret-envelope service. Select a policy that
explicitly authorizes the exact tenant, administrator, target and
`impersonation.scope` string set for each request or approval. Treat changes
to administrator permissions or target eligibility as authority changes:
advance the appropriate durable epochs or account version together with
the change. The configured policy revision must match the authorization
decision. Recovery is a separate policy decision on the original action
and target, distinguished by the `identity.command.recovery` resource attribute.

## Direct-Go use

1. The requesting administrator supplies their ordinary password-plus-TOTP
   session, its original CSRF token, a stable command ID, and the intended
   target, scope, reason and duration to `PrepareRequest`. Call `Execute`
   with that prepared command. A committed receipt records version 1 and its
   `Binding.RecordID` is the grant ID.
2. A different administrator supplies their own password-plus-TOTP session
   and CSRF token, a different command ID, the grant ID, expected version 1
   and a reason to `PrepareApproval`. A committed `Execute` receipt records
   version 2. Both administrators must be distinct from the target. The
   service rechecks the original requester's account and authorization before
   approval. A pending grant expires fifteen minutes after creation.
3. Retain `PreparedCommand.Binding()` as non-bearer correlation. Replaying
   the same prepared command requires current authentication and policy.
   If the caller loses the prepared value or the result is uncertain, call
   `Recover` with the original binding and the same administrator's current
   authentication, not a new command ID. Recovery does not repeat mutation.
   It authorizes at the current revision even after an approved policy change;
   the original binding and historical policy revision must remain unchanged.
   Check the receipt's `Outcome` even if `Execute` returns no error: a replay
   can return a retained `NotCommitted` receipt without a fresh error.

A receipt is historical metadata, not access authority. The retained
request and approval reasons are encrypted and are not projected into the
receipt, audit or lifecycle event. Authorization is not delegated to the
approver's target session or to a caller-selected identity. This profile
does not treat a committed counter charge or denial audit as grant approval.

## Opt in to keyed Request

Apply the existing kernel request-key and preparation migrations; no new
impersonation schema is required. Construct `NewKeyedRequestService` with the
ordinary grant owner, request-key configuration, and separate retained
encryption keys for the original binding. Keep its configuration ID stable.
Call `Request` with the original administrator's session and CSRF proof,
exact target, reason, scope, duration, configured approval count, and key.

The committed result is version 1 of one pending grant; the command ID is
also the grant ID. Retry the same key and input for the original receipt.
A changed policy revision conflicts on key-only retry; a trusted native
caller can use `Recover` with the original binding under current authority.
Recovering a mapped command whose execution never began returns unknown,
not permission to execute it again. No result issues a child credential.
Use `RequestWithAdmission` to apply the caller's shared quota once before
looking up the key, with the current ordinary actor and exact target policy.

## Opt in to keyed Approval

Construct `NewKeyedApprovalService` with the same kernel preparation history
as keyed Request and the selected native positive-approval profile. Set a
stable approval custody configuration and retain its encryption keys while
existing mappings may be recovered. `Approve` takes the original reviewer's
ordinary session and CSRF proof, the exact grant and expected predecessor,
the private reason, and the retry key. Authorization names the exact grant,
original scope and target for both fixed-one and configurable quorum.

Only the original acknowledged invocation can apply that decision. An exact
retry returns its original receipt, even if another reviewer has advanced the
grant. Changed intent conflicts; a stale attempt with a new key cannot append
another decision. `ApproveWithAdmission` adds one current reviewer quota
check before looking up the key. No outcome issues a child credential.

## Opt in to pending denial

Apply `DenialMigrationSource{}` through version 9 before enabling
`NewServiceWithDenial`. The new migrations retain versions 1–6, create empty
denial custody, replace the existing approval guard's function and install
a revocation-insert guard with a five-second local lock timeout. Nothing
rewrites or backfills history. Roll back code without removing these guards
or the retained markers.

An independently authorized administrator calls `PrepareDenial` with their
ordinary password/TOTP session, its CSRF proof, a distinct command ID, the
exact pending grant ID and version 1, and a private reason. Authorize the
named `identity.impersonation.deny` decision for the approval permission,
bound to the original tenant, target, grant ID and scope. The requester and
target cannot deny the grant. Use the separately authorized revocation
operation for approved or active grants.

`Execute` commits the terminal denial at version 2 with its protected
audit, lifecycle and result. It creates no session or credential. Retain the
original binding for `Recover`; exact replay returns only the original
metadata. The private reason is encrypted, and old approval or revocation
writers cannot make another transition after denial.

### Read the current quorum

The Denial profile also exposes `Service.Quorum`. Pass the exact tenant,
grant ID, and an ordinary password/TOTP session credential. The authorizer
must allow `identity.impersonation.quorum` on the exact
`identity.impersonation.grant` resource at the current policy revision.
No CSRF proof or command is needed for this read.

The result is one primary snapshot: the selected policy's required approval
count (one for this profile), distinct approver ID and decision time where
present, and the observed status. Denied, revoked, and stopped are terminal;
otherwise the applicable exclusive deadline determines expiry. The read does
not create authority, expose reasons or approval credentials, or change stored
state. It does not configure multiple approvers or select an HTTP route.

## Opt in to activation and online use

Apply version 2 from `ActivationMigrationSource{}` before selecting activation.
The activation history retains version 1 byte-for-byte. Version 2 creates an
empty table, its indexes and a lineage guard; it does not rewrite, backfill or lock the
existing grant/approval tables. An older binary can keep serving the
unchanged request/approval flow. Revert the application without removing
the new table or its retained evidence.

Use `NewServiceWithActivation` with an independently generated lookup key.
Rotation to a different key denies old derived credentials; their lifetime is
at most fifteen minutes. Only approved requests with retained approval
authority versions can start. Historic approval envelopes remain valid as
historical approval receipts, but cannot start a session with authority
versions they did not record.

The original administrator calls `PrepareStart` with the exact approved
version, their current ordinary TOTP session and the original CSRF proof,
then calls `ExecuteStart`. A committed receipt may transfer one derived
credential to the caller; invoke its `Reveal` only for the authorized
response. Exact retries and recovery return the original receipt without
minting a second credential. No raw bearer, parent credential, approval
reason or synchronizer is stored in the active grant.

Use `NewPrivateStartResultService` only for a Go consumer that needs the full
historical Grant. Pass the committed Start receipt's binding and the original
ordinary requester's current authentication to `Recover`. Configure a separate
`identity.impersonation.start-result-private` policy for the exact target,
grant, command and retained participants. Ordinary Start or recovery permission
does not disclose reviewers' private reasons. `StartResult.Session` is
historical child metadata, not ordinary session issuance or access authority.
Keep the original `ExecuteStart` or keyed Start result for its one-time bearer
and optional stop synchronizer. A denied or failed private result does not
consume that delivery; private history recovery never restores it.

Call `ValidateUse` for **each** requested application permission. The service
checks the exact live grant, approved scope, current actor and target
permissions, original parent, and approver versions. It rereads the grant
after policy callbacks; a revoked or expired grant cannot be served from
a cache. The result is marked with separate actor, target and grant IDs.
It authorizes only that use, not future requests or an ordinary session.
Reserved identity and organization administration actions are excluded.

## Opt in to administrator revocation

Apply all five versions from `RevocationMigrationSource{}` before calling
`NewServiceWithRevocation` with the existing activation configuration. It
preserves both installed migrations. Version 3 adds empty terminal storage;
versions 4 and 5 each add one metadata-only guard with a five-second local lock
timeout, without rewriting or scanning existing rows. If either guard cannot
be installed, keep revocation disabled. An older request/approval/activation
binary can keep handling other grants. If migrations and application use
different database roles, permit the legacy writer roles to read the terminal
table's tenant and grant key columns for the guards. Code rollback retains the
storage and both guards; never remove them to re-enable a revoked grant.

A fresh ordinary administrator distinct from the target supplies their
password-plus-TOTP session, original CSRF proof, a new command ID, grant ID,
expected version (1 pending, 2 approved, 3 active), and private reason to
`PrepareRevoke`. The policy must allow `identity.impersonation.revoke` on the
original target with the `impersonation.grant-id` attribute. Execution checks
the administrator again and takes the exact grant lock. A committed receipt
means that the terminal version, protected audit, lifecycle event, and command
journal committed together. It does not require the target or original grant
requester to remain active.

Use the same prepared command for an exact retry or recover its original
binding after restart. Neither returns a credential or the private reason.
After commit, an existing derived bearer fails its next authoritative check.
The old request and approval are historical records, not authority; the
database guards prevent older binaries from approving or activating that
grant again.

## Opt in to revocation on user status

`NewServiceWithStatusRevocation` and `NewStatusRevocationContributor` end
every fixed-one grant and live derived session of a user inside the original
Kernel suspend or ban Work. Register the contributor and select it in
`StatusUnitOfWorkConfig` with `kernel.StatusImpersonationContract()`. Only
authority still live when the status change occurs is revoked; naturally
expired grants keep their Expired state. An affected live grant of another
approval profile aborts the status change.

Install the Kernel status and checkpoint histories, then
`StatusRevocationMigrationSource`. Status revocation needs a database whose
grants all use the fixed-one profile. A status-revoked grant has no ordinary
revocation row, so only the status-aware service decodes it: run reason
erasure, the grant inventory and `CurrentQuorum` from a service built with
`NewServiceWithStatusRevocation`. Configurable-quorum and direct-start
services cannot decode a status-revoked grant and fail closed with
`Unavailable`.

The status Work locks the user before the grants, while approve, start and
deny lock a grant before its users. A concurrent pair can deadlock;
PostgreSQL aborts one side and the status change returns
`identity.UnavailableError`. That error does not prove the change was not
committed, so resolve it with `RecoverUserStatus` for the same command
instead of retrying blindly.

## Opt in to impersonated self-stop

Install `SelfStopMigrationSource{}` before selecting `NewServiceWithSelfStop`.
Its version 6 adds two empty immutable tables (child synchronizer digests and
stop receipts), without modifying or locking earlier application tables.
Existing deployments can keep using the prior constructors and starts.
Code rollback retains the tables and the already terminal grant versions.

Use the same `PrepareStart` but call `ExecuteStoppableStart` to receive the
one-time derived credential and its separately revealed `StopCSRF` proof.
This profile rejects `ExecuteStart` because it cannot deliver that proof.
Reveal each only for the authorized response, and present them together to
`PrepareStop`. This path cannot retrofit a proof for an earlier activation.
Ordinary session CSRF and synchronizers from other grants are not accepted.
The action policy must allow `identity.impersonation.stop` for the original
actor on the target with the exact `impersonation.grant-id` attribute.

`ExecuteStop` makes one irreversible terminal update. It can also validate
the existing original actor session if the caller presents that original
ordinary bearer separately. A zero `Parent` means it could not be resumed,
without undoing a committed stop. Use the original credential you already
hold; the result never issues, rotates or discloses a bearer. An independently
revoked or expired grant cannot be stopped by a new command. Retain the
original binding and derived proof for `RecoverStop`, which runs current
recovery policy and returns only the command receipt.

Go consumers that need the full stopped Grant may opt into
`NewPrivateStopResultService` and separately authorize
`identity.impersonation.stop-result-private`. Its `Execute` still commits the
ordinary child Stop first. A zero typed result or disclosure error does not
undo a committed Stop or change the checked `Parent` in its native result.
Full history requires the original actor's fresh ordinary authentication
and synchronizer as well as the child proof. `Recover` checks both forms of
authentication and never resumes a parent or returns a bearer. The parent
in an execution result is an observation of the original session, not a new
issuance. HTTP continues to use the existing safe Stop response.

## Opt in to keyed Start

Install the existing kernel request-key and request-key preparation
migrations alongside the selected self-stop migration. Wrap the configured
self-stop service with `NewKeyedStartService`, a stable request-key namespace
and lookup configuration, and `KeyedStartCustody` with an independent local
encryption keyring. Keep the configuration ID stable for the same deployment
and execution profile. Retain old ciphertext keys for retained requests.

Call `Start` with the same actor, approved grant/version and
`identity.IdempotencyKey` for a retry. The kernel scopes admission to the
current original actor and tenant, the canonical Start operation and POST.
The native Start and recovery policies are also required. Only the original
acknowledged mapping winner can execute and receive the original bearer and
stop synchronizer. A replay may return the original receipt but cannot
recover a bearer or synchronizer. Reusing a key for a different grant
conflicts; a retained mapping without an execution claim returns Unknown
with the original command ID and never starts the grant again.

Transports with a shared administrator quota use `StartWithAdmission` instead.
Its required callback receives the authenticated original actor and a bounded
context once per attempt, including retained-key replay. It runs only after
the stored grant's requester, version, selected policy and exact target/scope
authorization match, before any retained key or receipt lookup. A denied quota
returns no receipt or secrets and retains no new mapping or native effects.
The original `Start` method remains available for direct-Go callers.

## Opt in to terminal reason retention

Install `ReasonRetentionMigrationSource{}` (unchanged v1–v12 plus v13) and
the native identity `StatusMigrationSource` before enabling cleanup. Version
13 replaces payload checks under exclusive locks and validates existing
tables; use a bounded migration transaction in a maintenance window. It does
not erase data. Reverting code retains the schema and cannot restore reasons.

Set both `Config.ReasonRetentionPeriod` and
`Config.ReasonRetentionPolicyVersion` before constructing the native service.
Zero values leave cleanup disabled. Positive periods must be an exact number
of microseconds, matching PostgreSQL timestamp precision. The service freezes
these values; changing the caller's config cannot shorten an existing call.

Call `EraseExpiredReasons(ctx, tenant, after, limit)` only through a trusted
operator, never as an unauthenticated administrator endpoint. `limit` is
1–100 examined grant IDs, not matching or erased rows. Follow `Next` within
one sweep, then start the next sweep with an empty cursor so released holds
are reconsidered. The existing coordinator deadline bounds the complete page.
Each grant commits independently. On error, retain the returned acknowledged
progress and retry from `Next`; an uncertain commit is reconciled by its
immutable marker, not another command or result journal.

Only effectively denied, revoked, stopped or expired grants qualify. The
retention period starts conservatively at the latest original grant expiry,
child expiry or terminal decision. Cleanup locks all named native identities
in canonical order, then the original grant, rechecks retained lineage and
uses fresh database time. Any participant's `identity.users` legal hold
protects the entire grant. Missing or malformed native hold evidence fails
closed. Cleanup does not wait for contended native identity or grant locks:
it returns a redacted unavailable error with no erasure of that grant, and
the operator can retry from the acknowledged cursor. This avoids reversing
an in-flight lifecycle writer's lock order. No second hold store is introduced.

One transaction empties request, approval, denial and revocation encrypted
payloads, preserving every original row, digest, command mapping, version,
timestamp, child lineage and safe receipt. Its immutable erasure record retains
the original safe scope/policy/threshold, retention-policy revision and cutoff.
Safe inventory, quorum, historical approval-quorum and receipt-only recovery
remain available. Full reason-bearing Grant projections instead fail with
`identity.UnavailableError` and their original committed receipt; no substitute
reason or stronger authority is fabricated. Older reason-bearing binaries
likewise fail closed. Backup retention is a separate backup-owner concern.
