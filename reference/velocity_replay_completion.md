# Select native recovery replay completion

Set `VelocityPublicationLifecycleConfiguration.ReplayCompletion` to `true` on
the existing canonical-publication selection before composing the StoreSet.
It uses the same trusted worker ID. Nil selection or false keeps the plain
covered closure.

Install, in order, the audit, outbox, `identity_outbox` and
`VelocityPublicationLifecycleMigrationNamespace` histories, then
`stores.VelocityReplayCompletionMigrationSource()` with the existing native
runner in `VelocityReplayCompletionMigrationNamespace`. It adds Reference
versions 1015 (the completion table) and 1016 (a concurrent unique index on
`velocity_epochs(tenant_id, epoch)`, which runs outside a transaction). Run the
duplicate pre-check and follow the index runbook in the risk/postgres README
before installing 1016.

Recovery readiness then also requires the lineage index to be present, unique,
valid and ready in `pg_index`. An interrupted concurrent build leaves an invalid
index, and recovery returns no store until it is dropped and rebuilt.

Call `RecoverVelocity` normally. The covered closure of the recovering lease
generation records one completion row and stages one
`risk_valkey.replay_completed.v1` event through the canonical outbox
contributor in the same transaction. Its aggregate ID is the boot epoch, its
version the lease generation, and its actor the configured worker. A retry or
renewal of the same generation records nothing new. An outbox failure rolls the
closure back and recovery returns no store. The event is history only, not
health or admission; publication and activation remain separate owners.

To stop recording completions, set `ReplayCompletion` back to false and keep
`RetainReplayCompletionHistory: true` (with the publication history retained or
selected) so the installed history stays in the catalog.
