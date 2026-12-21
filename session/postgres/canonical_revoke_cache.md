# Selected canonical session cache checkpoint

This profile consumes only the actual committed `session.revoked.v1` event from
selected canonical revoke-one execution. It does not add a generic lifecycle
inbox, cascade, event source, session authority or Valkey persistence contract.

## Existing owner and explicit selection

The existing terminal `session_revocations` row is unique per tenant/session
and retains the original command, source version, successor and native digests.
This optional profile extends that same row. The anonymization cache owner is
not reused: it requires its own admitted cascade and frozen consumer generation.

Apply `CanonicalSessionCacheMigrationSource{Schema, Version, ValidationVersion}`
before enabling `RevokeOneExecutorConfig.CanonicalCacheCheckpoint`. The same
configuration works with the existing cookie-CSRF executor. The default is off;
legacy requests and default canonical publication do not touch the new columns.

The selected final native check reads the already staged `Work.StagedLifecycle`
envelope after the existing outbox phase and retains its exact event ID and
SHA-256 canonical-wire digest. Native mutation, audit, outbox and capture commit
in the original transaction or roll back together. No event is minted or
reconstructed from caller metadata. Missing optional storage denies selected
execution rather than silently dropping capture.

## Consumer

Construct `NewCanonicalSessionCacheInvalidator(pool, Config, selectedCache)` with
the existing graph-owned positive cache, not a request-supplied adapter. It
borrows dependencies, freezes their `LifecycleProjectionDigest` and performs no
I/O beyond that local identity read. Its duration is 1 ms–5 s; earlier caller
deadlines win. It owns no goroutine and closes neither dependency. Calls are
concurrency-safe.

Pass the original parsed `identity.LifecycleEnvelopeV1` to `Invalidate` or
`Status`. Both authenticate tenant, command, session, event ID, native
predecessor/successor and exact canonical bytes against the original retained
row. Unknown events, changed bytes/minor versions, gaps, regressions, foreign
scope, unselected history and different projections fail before cache mutation.
There is no absent-event success or implicit baseline.

`Invalidate` binds the selected projection on that row, releases its short
PostgreSQL transaction, then performs existing exact-session cache invalidation.
Only a confirmed reply permits a second transaction to persist
`cache_confirmed_at` using primary UTC time. Projection binding and confirmation
are immutable. No SQL lock spans cache I/O. Concurrent exact deliveries may
repeat invalidation but converge on one confirmation.

`CanonicalSessionCacheProgress.MutationVersion` is the actual native terminal
successor. `CheckpointVersion` is zero while pending and one when confirmed.
The unique native tenant/session row proves its predecessor and irreversible
successor: this is a bounded terminal-event profile, not a second stream
sequence. It is not a cascade acknowledgement or session validity evidence.
`Status` never invalidates or binds an unselected projection.

An unknown cache reply remains pending and is safe to repeat. An uncertain
primary binding/confirmation commit returns zero progress and
`ErrCanonicalSessionCacheOutcomeUnknown`; recover through exact-event `Status`
or retry. Confirmed duplicates return their original checkpoint without another
cache effect. Eviction/restart cannot reconstruct old positive admission:
existing epoch/run-ID guards and the original exclusive evidence deadline are
unchanged. No confirmation or retry extends that deadline or changes session
validity. Cache failure is never rollback of the original revocation.

## Migration and rollback

Expansion adds four nullable columns and a `NOT VALID` shape constraint under a
five-second metadata lock budget. It does not rewrite or scan retained rows.
The guard preserves selected event/projection/confirmation metadata and prevents
deletion of selected evidence. Separate validation scans the table under
PostgreSQL's non-write-blocking validation lock, not the expansion lock.
There is no backfill or new index: runtime operations use the existing
tenant/command primary key and touch at most one row.

Install expansion before selected configuration, then validate separately.
Older/default-off code works with both schemas. Reverting code leaves retained
evidence in place; there is no destructive down migration or implicit selection
of earlier revocations. Future projection migration requires an explicit native
owner contract, not overwriting a checkpoint.

## Proof boundary

Dedicated integration tests use genuine native admission, revocation, audit,
outbox and checkpoint transactions on disposable PostgreSQL. Their cache double
models external effect outcomes only, not Valkey interoperability. Real TLS
Valkey and Reference graph adoption remain separate downstream proof.
