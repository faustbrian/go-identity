# Canonical velocity epoch publication

`VelocityStoreConfiguration.PublicationLifecycle` explicitly selects the
existing native primary publication's canonical `risk_valkey.epoch_published.v1`
event and `identity.risk_valkey.publish_epoch` security audit. It does not
introduce another recovery worker, health cache, transaction or counter store.
Omitting it preserves legacy confirmation and migration history.

## Install before selecting runtime publication

Keep `PublicationLifecycle` nil and set
`RetainPublicationLifecycleHistory: true` during installation. The existing
Reference migration catalog then exposes the selected native histories without
turning on event emission. Install the unchanged shared Reference source first;
its permanent Kernel versions 1012–1019 are not reused or rewritten.

Provision the existing audit and generic outbox owner histories and audit-role
preflight as usual. Run
`stores.VelocityPublicationLifecycleMigrationSource()` with the existing native
go-migrations runner in `VelocityPublicationLifecycleMigrationNamespace`
(`identity_risk_epoch_publication`). This is only the native risk owner's three
expansion steps. Each runs in its own transaction: bounded metadata columns,
`NOT VALID` constraint, then separate validation. The owner retains its short
lock/statement timeouts, constant default and no backfill or destructive down.

Run the upstream
`identityoutbox.CanonicalLifecycleMigrationSource{}` with the same native runner
and **existing `identity_outbox` ledger**. Its original version 1 stays intact;
version 3 requires native no-transaction execution for the concurrent unique
index. Reference command Apply deliberately cannot execute either native-only
history. Do not copy their SQL or create another ledger for the outbox.

`ReferenceMigrationCheck` must report compatible histories for
`identity/postgres`, `identity/risk/postgres`, `audit/postgres`, `outbox/postgres`
and `outbox/postgres/identity`. The selected recovery checks these histories
and their required physical schema before acquiring an epoch. Missing,
partial, dirty, drifted or absent native capability returns no store.

## Trusted selection

After installation, select the deployment-authenticated worker and policy:

```go
config.Velocity.PublicationLifecycle = &reference.VelocityPublicationLifecycleConfiguration{
    WorkerActorID: workerActorID,
    PolicyID:      workerPolicyID,
}
config.Velocity.RetainPublicationLifecycleHistory = true
stores, err := reference.ComposeStores(config, dependencies)
```

Both attribution IDs and every selected tenant must use canonical opaque
internal IDs. They are trusted deployment configuration, never HTTP fields,
request actors or user-selected policy. The native owner derives tenant, boot
epoch and policy version from the original configured graph. The configuration
is copied, redacted and nonserializable. The fixed production outbox contributor
is not caller replaceable.

Call `RecoverVelocity` as before. Its existing primary lease, original history,
coverage and real native publication acknowledgement remain mandatory. One
original command/audit/lifecycle intent is prepared for that publication; the
native owner records the true revision, primary occurrence time, audit and
canonical outbox in its existing transaction. Failure returns no store and
cannot proceed to native confirmation or primary activation. A successfully
recorded publication is not itself healthy admission: later native confirmation,
primary activation and per-use current checks remain with their original owners.

Ambiguous commit retains the original command in the native error. Do not
prepare a replacement for that attempt. This selection adds no reconciliation
API: the existing live lease fences a subsequent fresh recovery attempt, and
cross-process adoption remains unsupported and fail-closed. A new explicit
recovery after authoritative expiry is a new epoch, not replay of the old one.

## Disable without erasing history

Set `PublicationLifecycle` back to nil and keep
`RetainPublicationLifecycleHistory: true`. This stops selected audit/event
emission while retaining the exact installed native histories. Keep revision,
audit and outbox uniqueness evidence; do not roll back schema or delete binding
tombstones. The returned native stores continue to own their original current
authority and expiry; configuration does not refresh existing custody.

The focused real PostgreSQL/TLS consumer test uses declared historical coverage
and actual short lease expiry. It does not claim natural one-hour warmup,
populated recovery, HTTP credential issuance, relay delivery or full adapter
qualification.
