# Bounded modern configuration revision migration

`ServiceConfig.Configuration` remains the sole active modern issuance profile.
Optional `RetainedRevision` selects one older modern revision with the same ID,
state `ConfigurationVerifyOnly` or `ConfigurationDeprecated`, and an exclusive
absolute `VerifyUntil`. The root `ConfigurationRevisionPolicy` checks every
other policy/digest/issuer field for exact compatibility. This is not arbitrary
history, changed-policy migration, legacy SHA import or a second authority.

## Deploy and observe

1. Apply `RevisionMigrationSource{Version: ...}` through the composition's real
   migration history after the base API-key migration. Allocate a permanent
   unused version, bound the referenced-configuration DDL lock with the runner's
   deployment deadlines, and verify completion before selecting retained use.
   This creates only the child table, PK and FK; no existing row or migration
   checksum changes and no backfill runs. There is no destructive down step.
2. Construct the current active configuration and the exact older retained
   configuration. Set `RetainedRevision: &RetainedRevisionConfig{Configuration:
   retained, VerifyUntil: cutoff}`. The cutoff must be finite UTC/microsecond
   time. The deadline must not be recomputed on retry, restart or redeployment.
3. Use trusted deployment code to read the existing primary configuration row's
   `authority_version` for the exact tenant/configuration. Call
   `MigrateConfigurationRevision(ctx, tenant, expectedVersion)`. This is explicit
   provisioning, not caller authentication. The atomic statement compares that
   epoch, enabled state and exact original active fingerprint, advances current
   authority once and installs one subordinate retained row with the original
   cutoff. A stale/foreign/missing parent or already-installed child conflicts.
   No overwrite, implicit history rollover, enable or fallback is performed.
4. Call `CheckRevisionMigration(ctx, tenant)` to observe that exact installed
   current/retained state. Cancellation may leave the CAS committed: inspect
   before deciding what happened; do not retry with a new cutoff or epoch.
   This observation remains available after cutoff but grants no authentication.

## Retire and adopt again

Each configuration holds one retained revision. To adopt the next revision,
retire the installed one after its cutoff:

1. Apply `UserAnonymizationMigrationSource`, whose concurrently built
   `(tenant_id,key_id)` command-effects index retire needs. Until it is valid,
   `RetireConfigurationRevision` returns `ErrSchemaNotReady`.
2. After the cutoff, run `DeleteExpired`. A key stored at the retained revision
   expires at the retained cutoff when its own deadline is later, so every
   retained key becomes a tombstone through the journaled, audited batch.
3. Run `PurgeCommandEvidence` until no command effect of a retained key
   remains. Effects of those keys hold records only the retained profile
   decodes; retire refuses while any remains.
4. With every instance still configured with `RetainedRevision`, call
   `RetireConfigurationRevision(ctx, tenant, expectedVersion, limit)` until it
   reports done. Each call converts up to `limit` retained tombstones to the
   current revision, changing only their stored revision, which the revision
   rule makes lossless. A live retained key, a retained key's effect, the
   cutoff not yet passed or a changed deployment refuses with `ConflictError`.
   The final call removes the retained row and advances the configuration
   epoch once from `expectedVersion`; reruns report done. Key operations
   advance that epoch too, so on a busy tenant the final call often conflicts:
   re-read the configuration row's `authority_version` and repeat only the
   final call.
5. Drop `RetainedRevision` from every instance, and `Config.RetainedConfiguration`
   from every apikey/valkey cache configured directly (Reference derives it
   from `RetainedRevision`). When the next revision is adopted, replace that
   arm with the new retained revision: a leftover arm for the retired one
   still passes construction, and keys of the new retained revision are then
   refused as invalid through the cache. Then adopt the next revision with
   `MigrateConfigurationRevision`.

A key of the retired revision then verifies as a definite refusal: a row stored
at another revision of the configuration is no credential of the requested one.

`InitializeConfiguration` remains absent-only, including after adoption. A
configuration epoch can advance through existing key operations without changing
the retained cutoff. The stored child binds exact revisions, canonical digests,
enabled state and adoption epoch beneath that current parent. Rolling back code
does not undo durable adoption or make the old active fingerprint current again.
The selected table contains authority, not a credential, principal or journal.

## Verification and original recovery

Requests select exact stored configuration ID/revision; secret text and prefixes
never select a profile. Only the current revision issues credentials. Retained
verification requires the real current tenant, owner, policy and key together
with the exact installed current/retained configuration. Final Work locks the
existing parent before its subordinate row and exact key, checks database time
after waits, and repeats the final fence. Missing/disabled/incompatible state or
the exclusive cutoff denies. Current active use does not depend on the old
cutoff and receives no shortened deadline from it.

Retirement preserves the historical active configuration frame in original
verification intent and preparation AAD. This is custody compatibility, never
issuance permission. Original snapshots, effects, timestamps, fingerprints and
debits are not rewritten; returned validity may only narrow to the migration
cutoff. Repeated original verification/reconciliation never compares or debits a
second time. Historical metadata selects its exact stored revision for decoding,
not for authentication.

Every principal return re-reads current configuration authority. After adoption,
an old unselected service can disclose an already-committed exact original
receipt/debit only through the existing authorized coordinator custody; it cannot
execute a new attempt on mismatched authority or return a principal. After the
retained cutoff, reconciliation still preserves known original receipt/debit but
returns no principal. Unlimited originals keep their `NotApplicable` state on
that denial. A withdrawn configuration or retained row leaves the original
undisclosed for unlimited profiles too, with `UnknownCommitError`. Only a superseded configuration (enabled current row with another
fingerprint) permits this observation; a disabled or missing configuration keeps
the existing undisclosed unknown-outcome denial. Other existing current
directory/owner/query denial gates continue to apply; missing evidence is not
fabricated as known non-debit.

## Terminal work on retained keys

After adoption one configuration ID holds keys of both revisions. `Revoke`,
`RevokeForUser`, `DeleteExpired` and user-deletion revocation decode and
re-encode each key under its own stored revision. They fence the current
configuration row, then the exact installed retained row, then the key. This
fence ignores the cutoff and the retained row's enabled switch: a retained key
can always be revoked or expired, and doing so never renews verification. The
writes leave the retained row, its cutoff and other keys unchanged. A tenant
provisioned directly at the current revision has no retained row; its expiry
and deletion run on current keys only, and any retained-revision row there
stays unreadable rather than being decoded historically.

A finite attempt committed before the cutoff and retried after it returns its
original receipt and debit with no principal and no second debit. A fresh
attempt after the cutoff returns `ErrDebitOutcomeUnknown`, as a disabled
configuration does. `Update` changes a retained key in place at its own revision while its
verification lease holds (enabled retained row, before the cutoff); it keeps
or narrows the grant, never widens it, and rewrites neither the retained row
nor the cutoff. `Rotate` revokes a retained key at its own revision within
the same lease and issues a current-revision successor that keeps the original
deadline but not the cutoff. `PermissionNarrowingSweeper` narrows a stale
retained key under its own stored revision while the lease is open, holding the
retained row and cutoff at database time, and skips it once the lease closes.

The existing USER and organization source observations/fences also preserve the
cutoff. They cannot reset it by copying a selected configuration or taking a
later owner read. Imported bare SHA configurations retain their separate IDs,
state and explicit import policy. Nil `RetainedRevision` performs no child I/O.

## Focused proof and limits

`TestGenuineRetainedRevisionMigrationPreservesOriginalAttempt` exercises genuine
native issuance and finite use before adoption, exact CAS, old unselected replay
denial with original custody, retained verification/recovery without another
debit, disabled/cutoff denial and active successor use after cutoff.
The `TestRetainedRevision...` consumer tests also cover tenant-wide expiry over
both revisions, administrator revocation after the cutoff, finite retry and
reconciliation across the cutoff, and undisclosed replay under a withdrawn
retained row or parent configuration.
`TestRetainedRevisionReviewRegressions` covers individual retained revocation
with its original receipt replay and unaffected siblings, and old-service replay
and reconciliation of an unlimited original after adoption. Offline tests
cover both retained states, original command/AAD bytes, incompatible selection,
historical record decoding and exact stored authority binding.

`TestRetainedRevisionNativePointQueriesOnRepresentativeConfigurations` measures
the exact owner SQL/Go argument types on the real PG18 schema: 20,001 parent and
20,000 retained rows, 19,000 retained rows in one hot tenant and 1,000 in another.
Copied planner fingerprints are synthetic context, never authenticated keys.
Plans exercise positive/absent exact parent and child seeks, final parent/child
locks, one atomic positive CAS and already-installed/stale no-write CAS. Physical
parent/child `xmin` confirms native use and replay do not rewrite adoption state.

The isolated PG18.7 run measured positive CAS statements at 0.168/0.058 ms,
retained seeks at 0.018/0.007 ms, and child shared locks at 0.021/0.013 ms. Actual
native ordinary verification observations were 12.32/10.70 ms and retained
verification observations were 10.84/10.80 ms. These are bounded local samples,
not a throughput, production distribution or statistical performance claim.
Current authority and child lookups use their tenant/configuration primary keys;
there is no history scan or unbounded per-key work. Work's direct `ExecParams`
statement counts are not captured: proof uses exact owner statements/types,
source call sites, native outcomes and physical row effects, not a wire trace.
