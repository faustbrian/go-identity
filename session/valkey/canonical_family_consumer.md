# Canonical family cache consumer

The existing concrete `Cache` implements
`session/postgres.SessionFamilyCacheInvalidator` directly. The native
`CanonicalFamilyCacheInvalidator` owns exact-event admission and durable
confirmation on the original `family_revocations` row. Valkey remains a bounded
positive projection, not a family authority, event inbox or replay journal.

## Explicit selection

Use the public native family owner from commit
`608b8eb3b06a879c0bf8e4ed1aa34388d5e05627` and normal public module floors.
Apply both phases of its additive `CanonicalFamilyCacheMigrationSource` before
selecting `FamilyReplayGuardConfig.CanonicalLifecycle` and
`CanonicalCacheCheckpoint`. The guard still derives the exact family from an
actually retired token, checks its configured service actor and current policy,
and retains the original lineage and expiry. A raw family ID or event is not
permission to revoke a family.

Construct `sessionpg.NewCanonicalFamilyCacheInvalidator(primaryPool,
sessionpg.Config{Schema: "session_store", MaximumDuration: time.Second}, selectedCache)`
with the already configured concrete positive cache. Deliver only the original
committed `session_family.revoked.v1` envelope from the existing trusted outbox
transport. This does not select default revocation behavior or create a worker.
Legacy family and single-session selection remain separate.

The native owner verifies exact event wire identity, original family transition
and immutable cache projection before calling existing `Cache.InvalidateFamily`
outside SQL. Confirmation follows only a known successful invalidation. An
unknown cache reply or confirmation commit returns no tentative progress;
status stays pending and an exact retry may safely repeat the discard.

Reconstruct with the same configured projection. A confirmed duplicate returns
the retained native checkpoint without another invalidation. Cache eviction
cannot erase that history or restore primary eligibility. Family invalidation
fences stale sibling fills; unrelated existing entries retain their original
exclusive deadline. The original conservative tenant-wide in-flight fill
barrier still applies. No confirmation extends cached evidence, absolute/idle
session expiry, or the original retired-token lifetime.

## Selected direct fixture

`TestNativeTLSCanonicalSessionConsumer/canonical_family_consumer` shares the
original uniquely owned native/audit/outbox fixture without changing its
single-session assertions. It installs the official rotation and family
checkpoint histories, rotates a real token, warms both surviving siblings and
an unrelated family, then executes the original replay guard and reads its
actual committed outbox envelope. The consumer uses real strict-TLS Valkey.

The fixture checks conflicting event/wire/tenant/family/version rejection,
actual family discard, stale fills, an unknown native confirmation after cache
success, exact retry, reconstructed confirmed replay, unrelated family
eligibility and unchanged deadlines, eviction, and unchanged original native
sibling snapshots and expiry. Fixture authorization is fixed trusted allow;
native authority, lineage, time, event binding and transaction checks stay real.

Run only against repository-owned loopback PostgreSQL and `valkey-tls` fixtures
from `tools/testenv`, with their generated CA and credentials. The selected
filter is:

```sh
go test -p=1 -mod=readonly -tags=integration -count=1 \
  -run '^TestNativeTLSCanonicalSessionConsumer$/^canonical_family_consumer$' .
```

This profile does not qualify Reference graph adoption, a cascade coordinator,
cluster/replica/failover behavior or the whole session unit.
