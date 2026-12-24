# Native PostgreSQL API keys

## Explicit bounded modern revision migration

Select one current active revision and one compatible retained verify-only or
deprecated revision through the existing configuration owner. Install the
additive schema before activation and preserve the original absolute cutoff.
See [bounded revision migration](revision.md) for deployment CAS, original
attempt recovery, fail-closed behavior and the measured point-query profile.
Default and imported legacy configuration selection remain unchanged.

## Explicit administrator metadata

The existing genuine native `Service` also implements
`apikey.AdministrativeMetadataService`. Call `GetForUser` or `ListForUser` with
the real human bearer and exact active same-tenant target. Authorize the real
human for `identity.apikey.get` / `identity.apikey.list` on resource type
`api-key-user` with that target's exact user ID, independently of the existing
`api-key` configuration permission. A self/configuration permission alone grants
no administrative target access. Missing, inactive and unauthorized targets deny;
dependency failures remain unavailable rather than becoming an empty page.

These are safe reads only. The original owner-constrained indexed SQL and paging
migration are reused. Pagination binds actual administrator, target and selected
configuration revisions; each page repeats all current checks. No target owner,
credential, grant, quota, audit journal or lifecycle state changes. Existing
self/organization and OTP reads retain their selected behavior and cursor bytes.

`github.com/faustbrian/go-identity/apikey/postgres` implements the selected
human-owned and explicitly selected organization-owned modern and legacy
API-key workflows. Modern quotas are unlimited by default or explicitly finite;
legacy quotas remain unlimited. It uses the actual
identity coordinator, PostgreSQL authority, password bearer sessions,
authorization, risk counters, audit and transactional outbox owners. It does
not issue browser sessions or treat the creator as the API key's human actor.

## Secret-free current source authority

The standalone positive-metadata organization consumer additionally uses
`NewOrganizationPermissionReductionStore(primary, config)` with a fixed tenant,
organization, independent service actor and actor-policy namespace. The primary
must be a genuine `NewOrganizationService`; no human owner is substituted. The
actor's real scoped authority and current application policy are checked on every
operation. Mutation independently re-observes/fences organization, configuration,
key and actor through the existing protected Work, with required audit/outbox.
The public organization source fence remains API-key-actor-only; the closed
Store owns its separate service-actor guard. No new schema/journal is introduced.

Decisions are compare-only, not mutation authority. Exact original retries and
typed original-handle reconciliation retain the chosen intent, epochs and native
outcome; missing pre-Apply effects remain Unknown. Historical results are not fresh
credential authority. The existing USER Store constructor/encoding is unchanged.
Use this Store and native verifier with Valkey's explicit `NewOrganization`;
neither Valkey nor its ciphertext performs verification, quota debit or owner policy.

First authenticate a user-owned key with the existing `VerifyAndConsume`
owner and retain its exact successful result. Construct
`apikey.NewSourceAuthorityBinding(result, configuration, now)` while that original
result is fresh. Keep Secret/wire custody within that verification invocation;
return/store only explicit nonsecret lineage. This API makes no Go-string
zeroization guarantee and introduces no replacement verifier or journal.

`Service.ObserveSourceAuthority(ctx, binding)` reads the real primary directory,
user, scoped policy, exact configuration and key. It returns copied current facts
and the intersection with the inherited effective grant. It performs no secret
comparison, quota debit, key mutation or principal issuance. Missing/disabled/
foreign/revoked/expired/changed-root state fails closed without stale fallback.
Current user-policy callbacks run only outside protected transactions. USER
ownership is required by these existing USER methods. The binding's exact
configuration ID/revision must select the configured current modern profile,
explicit bounded retained modern revision, or verify-only `LegacyConfiguration`;
secret text never selects it. Legacy
initialization/import still use their existing owners. New issuance remains
modern. An explicitly permitted absent historical expiry stays absent, while
current evidence retains its finite read-start deadline of at most twenty seconds.

`Service.RequireSourceAuthority(ctx, work, participant, observation)` belongs in
both Apply and the final commit check of the consumer's actual existing native
participant. Propagate every error. It binds the Work tenant/user owner and
`SubjectAPIKey`/key actor separately, then retains directory/user/authorization,
configuration and exact key locks in the existing key-mutation order. No callback
or new transaction runs under those locks. Database time is checked after waits;
the original observation deadline cannot be renewed by retries or final checks.

Each current observation expires from its own primary read beginning within
twenty seconds minus the configured uncertainty/race budgets, rounded down to
PostgreSQL microseconds and capped by credential expiry. Preserve historical
issuance/verification timestamps separately. A genuinely later primary read may
observe a still-valid original root, but cannot rewrite those historical times,
change the root generation, expand its ceiling or revive a revoked key.
Name-only metadata changes do not become credential rotation. A changed aggregate
configuration epoch fences an old invocation; a later genuine read can still
admit another unchanged key. Ordinary source observation requires no additional
schema/migration or existing fingerprint change. These are source-authority
primitives, not a completed OAuth or
HTTP delegation consumer.

For a modern organization source, explicitly compose `NewOrganizationService`
with the actual `organization/postgres.Repository` and install both owners'
organization-credential histories before use. Authenticate through the existing
atomic verifier, retain `NewOrganizationSourceAuthorityBinding` and use the
distinct `ObserveOrganizationSourceAuthority` /
`RequireOrganizationSourceAuthority` methods. They read/fence active organization
ownership without a creator/member query. Aggregate changes (including creator
removal) fence an in-flight observation, while a fresh read preserves the key
when its independent credential epoch is unchanged. Human management/delegation
still requires actual current membership and permission; these facts grant none.

The Work must carry the exact key actor and tenant, no USER, and its composing
owner's genuine anonymous-flow binding. The composing owner additionally binds
that flow, authenticated caller and full lineage. Locks follow directory,
organization, configuration, key; current organization permission callbacks run
before Work. Organization application-clock read/verified/expiry values remain
exactly as observed, separately from outer primary-database times. The fence
never retimes the owner or assumes exact interval nesting across clocks; the
earliest original deadline wins. The final post-wait primary-clock check retains original freshness
and the earliest organization/key expiry. Missing org composition, owner block,
credential-epoch change or key revoke denies without stale fallback. No new
schema, journal, authority namespace or human principal is introduced here.
Legacy organization source exchange is not selected by these methods.

## Optional authoritative modern quota

Before selecting `QuotaTokenBucket`, apply `QuotaMigrationSource{Version: ...}`
with a deployment-owned unused version through the migrations runner, after the
base key migration. The optional step creates only a new quota table/primary
index: no existing-key rewrite, backfill, FK or historical checksum change.
Install schema first, then enable the finite configuration; an absent schema
fails closed for finite verification. Unlimited and legacy workflows never query
the table and remain usable before installation. Rolling back finite selection
leaves unused quota state intact; there is no destructive down step. Consumers
own migration deadlines and must verify application before enabling the profile.

Set `ConfigurationSpec.Quota = apikey.QuotaTokenBucket` and, for example,
`TokenBucket = apikey.TokenBucketPolicy{Capacity: 1000, RefillAmount: 1000,
RefillInterval: time.Hour}`. Supply `DebitAmount: 1` on each original authenticated
request. Values must be positive, capacity is at most 1,000,000, and the interval
must be exactly representable in microseconds. Policy/revision and debit are
part of the existing canonical attempt intent; immutable configuration checks
reject changed settings rather than reusing old debits.

A new key starts full. The sole verifier participant uses its existing protected
Work and key/configuration locks to initialize/refill/debit the exact
tenant/configuration/key bucket with PostgreSQL UTC time. One token is an integer
numerator of interval microseconds; each elapsed microsecond accrues RefillAmount
numerator units. `numeric(39,0)` covers the maximum uint64 refill times any finite
PostgreSQL timestamp difference and capacity times the largest microsecond-exact
Go duration. No float or overflowing Go multiplication is used. Fractional credit
is retained continuously and capped; backward time/incompatible state fails
closed. Supported observations are UTC years 1..9999 at microsecond precision.
Quota updates never advance credential/root/configuration authority versions or
extend the original positive-validity deadline.

Wrong credentials, expired/revoked keys, inactive owners and missing permissions
do not debit. Exhaustion commits a known non-debit and no principal; legitimate
grant narrowing retains its existing independent atomic semantics. A required
effect failure rolls quota back with the rest of Work. No second attempt journal
or transaction coordinator is introduced.

Successful debits/exhaustion retain safe `QuotaMetadata` in the existing command
effect. Exact retries and secret-free reconciliation return that historical
observation without another comparison/refill/debit; they do not turn its time
into current authority. A known debit stays attributable after principal expiry,
but carries no usable principal then. A lost commit acknowledgement returns
`ErrDebitOutcomeUnknown`, the same attempt/fingerprint/original scope, possible
debit and no principal/metadata. Reconcile the original, not a replacement ID.
Organization buckets belong to the organization credential, not its creator.
Current native tenant/configuration/key-owner denial gates can prevent original
history disclosure. Such a finite result remains explicit possible debit, not
an assertion that the original never charged. A zero fingerprint/scope means no
commitment was disclosed; a caller-supplied reconciliation scope is not a new
observation. The response is uniform for absent and retained attempts, so it does
not enumerate history. Preserve earlier original receipt fields, or retry only
the same request once authority allows observation. The gates reuse existing
primary owners solely to deny disclosure, never rebuild the original authority
or extend its deadline. Only authoritative coordinator rollback/non-submission
can establish known non-debit.

The selected issued-key consumers are `TestNativeQuota*`; exact fractional/max
arithmetic and bounded composite-key query plans are `TestQuotaSQL*`. These
native checks do not provide HTTP/Reference composition or a production workload
throughput claim. Quota rows are private state, never a cache authority.

## Command evidence retention

Every create, rotate, update, delete and verification attempt keeps one
evidence row that lets an exact retry return its original result. Install
`CommandEvidenceMigrationSource` to age those rows. Its `Version` step adds
the commit time under a 2s lock timeout without a table rewrite (existing rows
age from the install); its `IndexVersion` step builds the age index
concurrently and must run outside a transaction, so drop an invalid build
before retrying it. `CheckCommandEvidenceSchema` accepts only a valid, ready
index. Then run `PurgeCommandEvidence(ctx, horizon, limit)` from a trusted
maintenance job. It deletes, oldest first, at most `limit` (1..1024) rows
committed more than `horizon` (`MinimumRetryHorizon`, 24h, up to
`MaximumRetryHorizon`, 100 years) ago by database time, across every tenant,
and returns the count to log or meter. It is not journaled, audited,
authorized or routed. Call it until it returns less than `limit`. Legacy
import provenance is permanent: evidence a `legacy_imports` row references is
never purged.

An exact retry of a purged command or attempt never runs again, because the
coordinator's command claim outlives the evidence: it returns
`ErrRetryHorizonExpired` instead of the original result. Pick a horizon longer
than any client retries. The coordinator's own command journal is not purged.


`DeleteExpired` requires a current strict password bearer and explicit
tenant-wide `identity.apikey.delete-expired` authorization. It is not owner
revocation or an HTTP route. Supply a stable idempotency key and a limit
from 1 to 500. Pass the original cursor when retrying, or the returned
cursor and a new key to continue the sweep at its original cutoff.

The limit counts examined result records, including unexpired keys. An
empty result may still carry a continuation. A committed page retains
deny-all tombstones and the original count, not credential material. An
unknown outcome does not reveal a count or cursor: retry the exact input.

## Keyed name, metadata and permission updates

`*Service` implements the optional public `apikey.Updater`. Use its genuine
human bearer, stable idempotency key, exact `ExpectedVersion`, required name
and explicit sorted permission ceiling. A nonnil empty slice removes every
permission; nil is invalid. Send the unchanged grant to rename only. Every
retained permission requires current policy admission and must already belong
to the key's stored grant. Configuration, credential bytes/digest, owner identity,
lineage and expiry cannot be selected or replaced. Selected legacy keys retain
their finite or absent expiry, with no modern reissuance or implicit rotation.

`UpdateRequest.Metadata` is an optional complete replacement of the immutable
`apikey.Metadata` value. Nil preserves the stored object; a nonnil pointer to
zero clears it. Construct a nonempty replacement with `apikey.NewMetadata`.
The selected flat string-object profile permits at most 16 ASCII token keys
and bounded control-free UTF-8 values, with at most 4096 canonical JSON bytes.
Metadata is not permission or credential evidence. Only current authorized
management Get/List and Update snapshots project its caller-owned `Fields()`;
never add it to logs, telemetry labels or authentication claims.

An empty `OrganizationID` selects self ownership. Organization updates require
an explicit target, `NewOrganizationService`, current native membership and
policy permission. Removing a creator denies that human's updates and original
recovery without transferring or deleting the organization's key; another
authorized current owner can manage it.

Updates use the existing sole coordinator and original request-key custody.
Its protected-preparation owner charges each admitted attempt once before
generation; that abuse charge remains if final domain application fails.
The key change, required audit and lifecycle outbox commit atomically in the
final transaction. Retrying a known failed command never applies or charges it
again. This retains the kernel's existing preparation/recovery policy rather
than creating a separate transaction or refund owner.
Name-only and metadata-only changes advance the record CAS version but not
credential/root or configuration security epochs. A strict-subset update advances those existing
security dimensions once; it does not create another credential root. Exact
retries retain the original metadata/configuration snapshot, even after a later
mutation. Unknown commitment returns the original receipt without a snapshot;
retry with the original request or use scoped `Recover`/`RecoverOrganization`.
No path generates, reveals, encrypts for recovery or reconstructs a raw key.

### Scoped lifecycle catalog addition

For the core Update contract at `ace04b00c0e70ba8de68d7959e32edb93a5bb8a8`,
this row supplements the retained `lifecycle.events.api_key` catalog's issuance,
rotation, narrowing and revocation rows:

| Owner | Transition | Required event | Authority effect |
| --- | --- | --- | --- |
| `identity/apikey` | Committed name-only Update | `api_key.updated.v1` | Record CAS only; no security epoch change |
| `identity/apikey` | Committed strict-subset Update | `api_key.permissions_changed.v1` | Existing credential/root and configuration epochs advance once |

The metadata event carries the existing bounded structural lifecycle envelope,
not the name, grant, bearer or digest. Consumer impact: audit/investigation may
correlate the change, but authentication, cache validity and revocation consumers
must not treat this metadata notification as renewed authority. The new event
does not replace a permission-reduction event or introduce another cascade,
acknowledgement or replay owner. Older stored records and command encodings
remain unchanged; only new Update command effects carry the original snapshot.

## Safe metadata reads

The additive public `apikey.MetadataService` is implemented by `*Service`.
`Get` and `List` authenticate a genuine current password bearer through the
same native session owner and require an active current human/tenant plus the
explicit `identity.apikey.get` or `identity.apikey.list` policy. No fresh
sensitive-change proof, API-key verification, protected counter, quota debit,
coordinator command or mutation is performed. A returned record is metadata,
not a principal, current effective permission or reusable authorization proof.
Its `Grant` is the stored immutable ceiling only. No raw API key or API-key
digest is selected from PostgreSQL or returned.

`NewOTPMetadataService` separately selects `Get` and `List` for an original
single-factor native OTP bearer with no stored CSRF state. It uses the same
primary repository and deployment policy as the configured API-key service,
accepts only the caller's own keys, and checks the original observation
deadline before returning. It does not convert cookie credentials, admit
organization targets, or enable any mutation or credential disclosure.

An empty request `OrganizationID` means that actual human's own user keys; no
user override is accepted. An explicit organization target requires
`NewOrganizationService`, actual current membership and organization-key policy
for the exact stored configuration. A creator's membership removal denies the
creator's next read without hiding the independent organization's keys from
another current authorized member. Self-only deployments never query the
optional organization column. Every request/page repeats actual authority;
stored revoked/expired and selected legacy no-expiry records remain metadata,
not newly usable credentials. Missing and unauthorized key IDs both deny.
Unselected, disabled, unavailable or mismatched configuration authority fails
closed; a similarly named/prefixed profile is never substituted.

`Get` uses the existing exact-key access path. Before selecting self-owned
`List`, apply `MetadataMigrationSource` through the public migration runner
after the existing key history, using a deployment-owned unused version.
Organization paging separately requires `OrganizationMetadataMigrationSource`
after `OrganizationMigrationSource`. The histories are independent and add only
partial owner/configuration/key indexes; neither rewrites historical migration
checksums or key records. Each key belongs to only one of the partial indexes.
Existing issuance/verification and exact-key reads do not require either new
index. A selected `List` with an absent/incomplete index on the actual keys
relation returns unavailable rather than ignoring the selected schema requirement.

These are ordinary transactional index builds, not concurrent builds. They scan
the existing key table, need index-build disk/WAL headroom and block key writers
until commit. Use a bounded migration window and explicit DDL/lock deadlines.
A lock timeout or later transaction failure rolls the new index back; retry
through the owning migration runner rather than ignoring an existing name.
The executable populated-state regression covers lock timeout, rollback and
subsequent additive application, including optional organization composition.
The indexed columns are immutable key ownership/identity/configuration, not
mutable record bytes; this preserves the existing conditions for HOT updates,
but available page space and actual row churn still determine whether HOT is
used. Inserts/deletes incur one additional owner index entry per key. Production
write frequency, build headroom and throughput remain deployment-specific.

Pages accept 1..200 records, up to sixteen sorted distinct configuration IDs
(the native service currently selects at most modern plus legacy), and a cursor
of at most 512 bytes. An absent filter selects all configured profiles.
Each selected profile returns at most `Limit+1` rows, followed by a merge of
at most two such subsets in bytewise ascending key-ID order. Owner-prefixed
indexes provide selective access paths, but PostgreSQL chooses the plan: normal
dense-owner execution can use the primary-key index and filter by owner.
`LIMIT` bounds returned rows, not physical rows examined; the native maximum
duration and any earlier caller deadline bound the complete call. The tested
empty tail used the owner index efficiently, not a guaranteed physical scan
bound for every data distribution. A public
scope hash binds cursor positions to the actual tenant, human, owner target
and exact profiles; it is deliberately not a signature or credential. Forging
a position grants no authority and cannot escape owner-constrained SQL.
Callers must retain cursors opaquely. This is a live keyset view, not a frozen
snapshot: inserts behind a cursor are omitted, inserts ahead may appear, and
existing IDs are not repeated. No transaction or in-memory handle spans pages;
native service reconstruction preserves the same positions and current checks.

`metadata_*_integration_test.go` exercises genuine signup/verification/password
bearers, native modern issuance and digest-only legacy import, independent
organization membership, terminal metadata, current denial and unchanged
key/configuration/attempt state. Separate planner-only volume uses the actual
migrated C-collated ID domain, sparse/dense owner classes and normal pgx
preparation; synthetic lookup digests are not credential acceptance evidence.
It records baseline/candidate plans, partial-index storage and rolled-back
insert/record-update work. These local instrumented samples do not establish
production latency, frequency or an install/rollout result on another target.
No metadata HTTP or Reference feature is selected by this module alone.

Metadata is retained inside the existing canonical record and original command
effect, so no migration is required. Empty records still omit the new field;
nil metadata requests retain the exact historical command intent digest.
Explicit clear remains a distinct version-bound intent. Reconstructed retries
return their original metadata snapshot even after a later replacement or clear.

## Composition and use

1. Apply the selected owners' migrations, including identity preparation,
   protected risk counters, audit and outbox. Apply this module's
   `MigrationSource` through the public migrations runner. Never edit an
   already applied migration or replace a native owner with application SQL.
2. Construct `ServiceConfig` with the real native session service and its exact
   storage/admission profile, bounded authorization policy, coordinator request
   and fingerprint keys, protected risk custody, pepper and envelope keyring.
   `NewService` validates composition without querying SQL or generating keys.
3. Explicitly call `InitializeConfiguration` for the tenant/configuration.
   Keep the PostgreSQL pool and all injected owners alive for the service;
   the service owns no pool, goroutine or shutdown obligation.
4. Call `Create` with a genuine current human bearer session, trusted network
   provenance and an idempotency key. Only a known committed invocation may
   reveal the raw key once. Copies and retries do not reveal it again.
5. Present that key through `VerifyAndConsume` with one stable attempt ID,
   tenant/configuration and sorted required permissions. Preserve its returned
   `Fingerprint` and `Original` even when the outcome is unknown. Use
   `ReconcileVerifyAndConsume` for secret-free original outcome inquiry.
6. Use `Rotate` or `Revoke` with fresh current self-authority and the exact
   expected key version. Rotation has zero overlap: it revokes the predecessor
   and issues an independent successor. A lost reveal requires an explicit
   later authorized rotation, never reconstruction of the original secret.

The executable consumer in `consumer_integration_test.go` composes the public
owners from fresh migrations, registers a real user, captures and confirms the
verification delivery, signs in through native bearer authentication, and
exercises issuance, verification, reduction, rotation, revocation and recovery.
It controls only external delivery/HIBP responses and explicit infrastructure
faults, not identity, sessions, credential comparison or transaction authority.
With a disposable loopback PostgreSQL cluster and task-owned Go caches:

```sh
GOWORK=off go test -mod=readonly -race -tags=integration \
  -run '^TestGenuinePasswordCreateCommitsBeforeOneTimeReveal$' -count=1 .
```

Set `GOLIB_APIKEY_TEST_POSTGRES_DSN` to that disposable cluster. The fixture
creates and removes its own database and native audit roles; do not point it
at an existing service or shared cluster.

## Security and recovery

Modern keys retain only HMAC-with-pepper digests; explicitly imported legacy
keys retain their historical SHA-256 digests. Prepared output never contains
recoverable key plaintext. Keep peppers, envelope keys and coordinator keys
private and retain versions needed by pending original commands. Do not log
request, result, key or session material.

Verification intersects the stored ceiling with current owner, tenant and
policy authority. Under Narrow it persists a strict reduction and its
required update audit/lifecycle atomically even when the requested removed
permission denies authentication. Under Revoke any strict reduction revokes the
key in the same Work with `api_key.revoked.v1` and the `identity.api_key.delete`
audit and does not authenticate, even when the request needed only a
permission that is still granted. The plan declares that pair from the configured disposition.
A Revoke service refuses a legacy configuration: imported profiles remain
Narrow-only. Restoring policy never expands that ceiling.
Ordinary successful or denied attempts retain their distinct authentication
audit without inventing an update event.

The original authority read, immutable preparation and final protected fence
bound positive evidence to at most 20 seconds from the original read beginning,
less configured clock/decision budgets. Replay and reconciliation preserve all
original timestamps; expired committed history returns no usable principal.
Failed attempts restore the same original key version from the existing
coordinator's authenticated preparation even after an independent key change.
That read grants no authentication: complete incoming intent must still match
the sole original claim before any retained result can escape.
Keep the original attempt ID and fingerprint rather than retrying ambiguity
with a new command. Recovery is not fresh authentication.

Current API-key configuration and exact key locks serialize mutation and
verification; directory/user authority is fenced first. Required audit/outbox
failure rolls back the protected mutation. Missing or unavailable authority
never permits a fallback store or weaker authentication profile.

Create, import, rotate and revoke also require the original primary authentication
to remain within its 15-minute sensitive-operation window. A new session read
or refresh does not restart that window; protected work cannot cross its
original deadline. Status-only recovery does not perform a new mutation.

## Retained scope

Cache projection, API-key sessions, broader administrator management, and HTTP/Reference composition are
remaining platform work, not selected fallback behavior. This experimental
module's native profile is not whole M21 or final release qualification.

## Explicit organization ownership

Optional bounded `CreateRequest.Metadata` belongs to the original organization
create intent, record and atomic Work. Matching retries recover that original
snapshot without another reveal; changed metadata conflicts. Absent metadata
retains old request/record bytes. No schema or later Update is required.
Self-owned creation also accepts these fields without selecting organization
ownership. See the
[Reference walkthrough](../../reference/apikey_organization_create_metadata.md).

Apply the organization's unchanged base migrations and its optional
`CredentialAuthorityMigrationSource`, followed by this module's
`OrganizationMigrationSource` at a permanently allocated new migration version.
Keep the original key migration history: the extension preserves populated
user-key rows and checksums. It makes `user_id` nullable and enforces exactly
one user or organization owner, with a tenant-scoped organization foreign key.
The runner must bound DDL lock waits; removing the extension after organization
issuance is not a safe downgrade.

Select `NewOrganizationService(pool, config, authority)` using the actual
`postgres/credentialauthority.Repository` from `go-organization`. If you already
have the full organization repository, pass `organizationRepository.CredentialAuthority()`
instead of the parent repository. Otherwise, construct the narrower repository
with `credentialauthority.NewRepository` using the current primary pool. Ordinary
`NewService` still denies organization management and authentication, including
original-attempt replay and reconciliation. Keep both owners and their pool
alive; no worker or application domain store is introduced.

Call `CreateOrganization` with an `OrganizationCreateRequest`, a genuine fresh
human bearer and the exact organization ID. Policy receives the real human and
organization target; grants must be authorized independently. The resulting
record belongs to the organization and has no creator `UserID`. `Import`,
`Rotate` and `Revoke` select the record's actual owner. Digest-only organization
imports retain the same explicit legacy configuration and canonical-ID policy
described below. `RecoverOrganization` additionally takes the original target
organization; retain that target with the recovery query, including when an
unknown creation has no readable key row. Recovery is status-only, never reveal.

Management checks current membership and policy, then fences those observations
in the existing protected transaction. Verification uses the actual API-key
actor and owner-only organization authority, never the creator's user status.
Member removal denies that human's next management/recovery but preserves the
key. Organization archive/deletion advances a separate credential epoch;
restoring the organization cannot revive earlier keys. Current organization
policy and non-expanding permissions remain authoritative, with the original
20-second evidence ceiling preserved by retry and reconciliation.

Run the real populated-state consumer with the same disposable fixture setup:

```sh
GOWORK=off go test -mod=readonly -race -tags=integration \
  -run '^TestGenuineOrganizationKeySurvivesCreatorRemoval$' -count=1 .
```

This is the uncached, unlimited, Narrow native profile. Organization HTTP and
Reference wiring are separate integration work, not implied by this constructor.
## Explicit deployment configuration checks

`CheckConfiguration` reads the exact selected native configuration without
provisioning, resetting its lifecycle epoch or issuing authority. It rejects
absent, different and disabled configurations. This is a bounded trusted
deployment check, not authentication or a reusable validity proof.

`InitializeConfiguration` remains first-install provisioning and still conflicts
on an existing row. A reconstructing graph can observe that conflict, then call
`CheckConfiguration`; it must not treat conflict alone as compatible startup or
overwrite disabled authority. Runtime operations independently read/fence their
current configuration and never inherit a startup authorization cache.

## Explicit digest-only legacy profile

Keep `Configuration` as the current modern HMAC issuance profile. Opt in to one
distinct `LegacyConfiguration` selecting `AlgorithmLegacySHA256V1`,
`ConfigurationVerifyOnly`, unlimited quota, no cache and Narrow permission
reduction. Both profiles must share issuer, environment and audience. Supply a
bounded, concurrency-safe `ValidateCanonicalKeyID` policy that accepts existing
canonical IDs unchanged, including supplied replacement lineage; it is required
only when selecting legacy support and never supplies missing owner authority.

Apply `LegacyMigrationSource` with the unchanged original `MigrationSource` as
its `Base` and a permanently allocated later version. This additive migration
retains old records and migration checksums. It refuses ambiguous existing
tenant/key IDs rather than selecting a profile or rewriting data. Zero in the
internal pepper-version column denotes the explicitly selected legacy
algorithm, not a usable modern pepper or a token-selected fallback. Explicitly
provision with `InitializeLegacyConfiguration`; use `CheckLegacyConfiguration`
to observe exact existing authority without resetting or enabling it.

`Import` takes a digest-only `ImportRequest`: the exact typed metadata record,
source ID/version and `LegacyDigest`, never plaintext. It authenticates a real
fresh self-owner session and separately authorizes the source and each grant.
Record version and source version remain distinct; snapshot import records a
truthful absent-local `0 -> imported record version`, including full-width
terminal metadata. It does not generate a key, emit a created-key event or
reveal material. Imported original creation/expiry times, status, ownership,
restrictions and predecessor remain unchanged. Legacy profiles require explicit
absolute expiry by default. Set `AllowLegacyNoExpiry` only in the selected
verify-only legacy configuration to retain absent expiry as zero `ExpiresAt`.
This does not invent a deadline, enable unbounded modern issuance or relax the
original 20-second authority ceiling. Historical lifetime is not constrained by
modern issuance-age limits. Existing finite configuration bytes remain unchanged;
select a new immutable configuration rather than changing an installed profile.

Identical original client-key retries recover that exact command, including a
failed original after a later explicit import of the same source. For an unused
client key, an already committed identical source is a status-only read of its
original command; that read creates no new mapping, command, counter or effect.
Different-key contenders may conflict. Older source versions have a typed stale
outcome. Changed snapshots, including newer tombstones, explicitly conflict:
they are unsupported source updates, never silently reported as applied or
upserted. A revoked or rotated key cannot be resurrected by reimport. Required
audit/outbox failure rolls back key/source/effects together; lost commit
acknowledgements retain the original unknown outcome for status recovery.

For verification, supply `LegacySecret` and the exact server-selected legacy
configuration to `VerifyAndConsume`. Bare bytes are SHA-256 hashed unchanged,
then looked up through the bounded exact tenant/configuration/digest index.
No prefix is invented, no configuration is inferred from token text, and no
profile scan or fallback occurs. Current owner/tenant/policy, original grant,
present absolute expiry and terminal status remain authoritative. Original attempt
replay/reconciliation preserves source timestamps and cannot refresh authority.

`Rotate` always creates a modern successor and terminates the legacy root in
the same protected transaction. Its expiry is the earlier of a present legacy
absolute expiry and the rotation instant plus current modern maximum lifetime,
conservatively floored to database precision; it never extends authority.
Ordinary modern-to-modern rotation still preserves its exact original expiry.
Both configuration fences and the exact predecessor are locked in a fixed
order. Imported source metadata/tombstones remain retained; owner restoration
cannot restore a revoked root or narrowed permission.

The real populated-state consumer is `TestGenuineLegacyDigestImportVerificationAndModernRotation`.
Run it with the same disposable loopback fixture and task-owned caches:

```sh
GOWORK=off go test -mod=readonly -race -tags=integration \
  -run '^TestGenuineLegacyDigestImportVerificationAndModernRotation$' -count=1 .
```

That command selects the finite user-owned import/verification/rotation journey.
`TestGenuineLegacyNoExpiryImportVerificationAndModernRotation` additionally proves
the selected absent-expiry variant, required-effect rollback and original unknown
recovery. `TestGenuineOrganizationNoExpiryKeySurvivesCreatorRemoval` exercises
the same metadata through current organization authority without a creator-user
dependency. Quota, cache and broader management remain separate profiles.

## Server-selected permission maintenance

`NewPermissionReductionStore(primary, PermissionReductionStoreConfig{...})`
implements the public `apikey.Store` through this same native coordinator. Fix
trusted `TenantID`, `UserID`, service `ActorID` and `ActorPolicyNamespace` at
composition. Provision the actor namespace with the public authorization owner;
it must differ from the USER policy namespace. Actual current application policy
must authorize `identity.apikey.update` for that service actor and fixed owner.
No user session, API-key actor or caller decision substitutes for this admission.

The selected profile is modern USER with the configured disposition. Narrow
writes the strict subset with `api_key.permissions_changed.v1`; Revoke writes a
deny-all revoked key with `api_key.revoked.v1` and the `identity.api_key.delete`
audit, and its post-apply fence compares the exact revoked record. Each
genuinely new command re-reads
the exact current key, owner, configuration and permission policy and compares
the entire strict reduction decision before mutation. Existing Work fences the
owner and independent actor epoch, then configuration and key, and rechecks the
original source deadline after waits/final checks. The truthful key-targeted
permission-change lifecycle, audit, key/configuration successors and existing
native command effect commit atomically. There is no new schema, journal,
verification attempt, quota charge or secret operation. Existing constructors
and uncached legacy/organization verification remain unchanged.

For an unknown or in-progress result, declare `var lost
apikey.PermissionReductionUnknownError` and use `errors.As(err, &lost)` to obtain
available original recovery custody. Retain `lost.Recovery` and the exact original decision.
`ReconcilePermissionReduction` authenticates the current fixed service scope and
compares the actual retained fingerprint before disclosing original metadata.
Wrong fingerprints/scopes disclose no result. Without a native effect row,
including a terminal-before-Apply command, it remains Unknown with no invented
decision or noncommit claim. Retry only the exact retained decision/command to
retrieve its original coordinator receipt; do not issue a replacement command
or re-decide current state. A zero captured fingerprint has no fabricated handle
and retains the existing `identity.UnknownCommitError` classification.

## Scheduled permission narrowing

Verification enforces current permission policy on every use and narrows a
key it verifies, but an unused key keeps its wider stored grant.
`NewPermissionNarrowingSweeper(users, organizations, config)` converges stored
grants without anyone calling a reduction. `users` is a `NewService` primary;
`organizations`, optional, a `NewOrganizationService` primary. The config fixes
the tenant and a maintenance service actor whose namespace differs from the
owner namespace. `NarrowStalePermissions(ctx, after, limit)` walks up to `limit`
(1..256) keys after the cursor, bounded as a whole by `MaximumDuration`. For
each active key whose grant exceeds its owner's current policy it runs the
existing fenced reduction as that key's own command, through the fixed-owner
`PermissionReductionStore`. Application policy must allow the actor
`identity.apikey.update` on each owner, exactly as for that store, and it gains
nothing more. A failing key is listed in `Failed` and never stops the page or
rolls another back; a key with nothing to narrow, or whose owner currently
cannot use it, writes nothing. Run it on a bounded schedule, passing each
`Next` back until `Done`; convergence after a policy or role change is at most
one interval times the number of pages.

## User anonymization consumer

`NewUserAnonymization(primary, config)` is the identity/apikey and
identity/apikey/valkey user anonymization consumer. Install
`UserAnonymizationMigrationSource` after the kernel's anonymization consumer
history: its `Version` step adds the acknowledgement table and its
`IndexVersion` step builds the per-key command evidence index concurrently,
outside a transaction; `CheckSchema` accepts only a valid, ready index. The
index adds one index write to every command and verification-attempt
evidence insert. With
the cascade scope from trusted dispatch, call `Scrub(ctx, scope, cursor)`
until `Done`. Each call runs two bounded transactions under the kernel
admission lock. The first revokes up to `BatchSize` of the user's own keys,
blanks their Name and Metadata and bumps the configuration authority version
(the verification and cache fence), holding the configuration rows only for
that. After it commits, the second deletes up to `EvidenceBatchSize` of those
keys' command evidence rows, without a configuration lock, so their retries
report `ErrRetryHorizonExpired`; `Done` waits for the last row. The
revocations are recorded by the kernel's anonymization cascade, with its
audit, and by these acknowledgements, not by per-key coordinator commands.
A key under a configuration this primary does not serve makes `Scrub` fail
closed. Legacy import
provenance is permanent: its record copy is blanked in place and its source
fingerprint recomputed, so no hash of the old text remains; afterwards a
re-import of the original record under a new request key conflicts, and the
exact original request replays only its committed status. Organization keys
are organization data and stay unchanged. `Complete` then records
identity/apikey as Applied, or NotApplicable when the user never owned a key;
`CompleteCache` records identity/apikey/valkey as NotApplicable, because the
positive projection holds only the opaque user ID in envelope-sealed entries
that expire at their bounded `ValidUntil`, and the key-version fence refuses a
revoked key's cached principal. A recorded acknowledgement is returned before
any hold check; a hold blocks a first erasure but never hides a committed
one. `ReadUserAnonymizeAPIKeyCompletion` and
`ReadUserAnonymizeAPIKeyCacheCompletion` are the kernel applications' trusted
completion sources. A primary with a retained revision is refused.

## Organization archive revocation

Archiving or deleting an organization advances its credential epoch, and
restore never rewinds it, so its earlier keys deny verification at once.
`NewOrganizationArchiveRevoker(primary, repository.CredentialAuthority(),
config)` writes their durable tombstones. Install
`OrganizationArchiveMigrationSource` first and provision the service actor's
authority scope; application policy must allow that actor
`identity.apikey.organization-archive-revoke` on resource `organization`.
`RevokeArchivedKeys` runs one batch of at most `BatchSize` keys (1..8): it
fences the actor epoch and the organization row at the observed credential
epoch, then the configuration rows, an installed retained revision, and the
keys, and revokes organization-owned keys whose owner epoch is below the
organization's epoch. Each batch commits `api_key.organization_archive_revoked.v1`
with its audit and returns `Pending` with the next `CheckpointVersion`, or
`Complete`. Start every credential epoch at checkpoint zero; an exact retry
replays the original batch. A stale checkpoint returns `identity.ConflictError`,
also when the credential epoch advanced between batches: re-observe the current
epoch, restart at its stored checkpoint (zero for a new epoch) under a new
command ID, and never retry the conflicting checkpoint. An unknown
commit returns `ErrOrganizationArchiveOutcomeUnknown` for a retry. Install
`OrganizationMetadataMigrationSource` too: the revoker requires its index.

Batches page only keys of a present configuration the revoker decodes; a key
of another configuration stays denied by the epoch and is never read.
`CheckSchema` also requires `OrganizationMetadataMigrationSource`'s index,
which serves both the batches and the sweep below.

`RevokeOrganization` drives one organization to `Complete` from its stored
checkpoint, re-reading it after a concurrent batch and returning
`identity.ConflictError` after four conflicts in a row. An organization whose
credential epoch never advanced, or whose row is gone, has no stale keys and
returns at once with no batch, event or audit. Each batch is bounded by
`MaximumDuration`; the drive as a whole only by the caller's context. The
revoker is also a go-organization `LifecycleObserver`: pass it in
`ServiceConfig.LifecycleObservers` and every committed archive drives it,
best-effort, after the archive returns. That drive can be lost to a crash, a
timeout or withdrawn authority, so also run `ReconcileOrganizationArchives`
after startup and periodically. It pages up to `limit` (1..256) organizations
that own keys by ID and drives each. A failing organization never stops the
page: it is listed in `Failed`, its error is joined into the returned error,
and `Next` still moves past the page, so retry the listed organizations with
`RevokeOrganization` or on a later sweep. `Next` is empty when done; if the
caller's context ends mid-page, `Next` names the last organization finished.
