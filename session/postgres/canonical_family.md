# Guarded canonical family revocation

`FamilyReplayGuardConfig.CanonicalLifecycle` selects only the original
protective retired-bearer action. Its input must retain one independently
supplied `LifecycleEventID` across retries. The guard still derives the exact
user, family, original family version and absolute expiry from the primary
retired-token/rotation owners. It uses the configured service-account actor
and current service policy; no human or raw family ID replaces that admission.
The selected tenant, family, actor and correlation IDs must use the canonical
22-character opaque profile required by the root envelope. Default guards
retain the original scalar command and reject a nonzero lifecycle event ID.

The guard maps all original protected source fields plus the original event
under `session-family-revoke-canonical`. Raw `MapCommand` intentionally does
not admit that profile. Kernel requires its exact public family registration,
protected audit and family-capable existing outbox. The original family CAS
and `family_revocations` journal run in the same Work. The final native check
rechecks the original retired lineage and primary absolute expiry after audit
and outbox writes; it does not demand that the intentionally revoked family
become active again. Original session snapshots and validity are not rewritten.

## Schema first, optional capture second

Install the original rotation/family, Kernel, audit and canonical outbox
histories. Allocate unused permanent versions for
`CanonicalFamilyCacheMigrationSource`. Apply its expansion and separately
committed validation before enabling
`FamilyReplayGuardConfig.CanonicalCacheCheckpoint`, which requires
`CanonicalLifecycle`. Event-only publication works without this optional history.

Expansion adds four nullable metadata columns to the original
`family_revocations` row, a `NOT VALID` shape check and an immutability trigger.
It uses a five-second lock timeout; no default, backfill, new table or index
is introduced. Validation runs separately. Existing rows stay unselected.
Missing capture storage denies and rolls back the selected Work, never falls
back to untracked publication. Reverting callers leaves forward history and
retained evidence installed; no destructive down migration is provided.

Capture reads only the actual `Work.StagedLifecycle` envelope already persisted
by the original outbox phase. It binds the original event ID and exact wire
digest to the native transition before commit. No post-commit reconstruction
or event allocation can establish that binding.

## Existing positive-cache effect, original durable confirmation

`NewCanonicalFamilyCacheInvalidator` borrows the primary pool and existing
`SessionFamilyCacheInvalidator` (`Cache.InvalidateFamily` and its immutable
`LifecycleProjectionDigest`). Use a 1 ms to 5 second primary/effect budget;
earlier caller deadlines win. It creates no dispatcher, inbox, cache engine,
new session authority or automatic retry loop.

`Invalidate` authenticates the exact captured event and authoritative family
successor, durably binds the actual projection, releases SQL before calling
`InvalidateFamily`, then confirms in another bounded primary transaction only
after known successful discard. Cache failure leaves pending; ambiguous SQL
commit returns zero progress and `ErrCanonicalSessionCacheOutcomeUnknown`.
Retry or `Status` must retain the exact original event and projection. Changed
identity, bytes, version or projection conflict before a cache effect.

`CanonicalSessionCacheProgress.MutationVersion` is the authoritative family
successor. `CheckpointVersion` is zero while pending and one after confirmation.
Confirmed duplicate delivery/reconstruction returns retained history without
another invalidation. Confirmation covers only the projection bound at
confirmation, not the caller's current one: a deployment on a different
projection (a rolling deploy with a new epoch or namespace) keeps its
pre-revocation cached positives until their cache age runs out, at most 20s
in Reference. It survives cache eviction, restart or flush, but proves
neither present cache health nor authentication. Cache loss must still use all
original primary authorities; no event/checkpoint renews a session or its TTL.

`RecoverReplayCommand` remains the original current-policy historical recovery
owner. An expired bearer cannot reauthorize mutation; retained recovery metadata
and cache confirmation do not recreate credential or family authority.
