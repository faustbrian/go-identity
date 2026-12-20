# Canonical epoch publication in the native transaction

This opt-in profile persists exactly `risk_valkey.epoch_published.v1` alongside
the existing primary publication confirmation and original security audit. It
does not activate healthy admission or prove current native Valkey continuity.

## Composition

Install the existing activation schema, the complete
`VelocityPublicationLifecycleMigrationSource` expansion, and the actual outbox
adapter's `CanonicalLifecycleMigrationSource`, including its separate native
concurrent unique-index step. Use a matching identity outbox Contributor that
implements `RiskEpochPublicationLifecycleWriter`; a legacy creation-only writer
cannot satisfy its exact schema marker.

Prepare the existing `VelocityPublicationAudit` from the original native lease,
owned lease, covered cut, exported cut, native publication and trusted original
command/worker/policy attribution. Pass that opaque original to
`PreparePublicationLifecycle` with the configured outbox owner. Retain the
returned `VelocityPublicationLifecycle` and call `ConfirmPublicationLifecycle`
with that same intent on every retry. EventID is original identity metadata,
not a committed result, native bearer or dispatch permission.

The caller supplies neither a projection, aggregate version nor occurrence
time. The locked native owner reauthenticates original custody and samples
primary time through the existing transaction. It constructs the closed
immutable envelope from the actual revision and confirmation timestamp only
there. The Kernel projection is outbox metadata, not Work/current authority;
native mutation never accepts caller projections as authority input.

## True revision and atomicity

`velocity_epochs.lifecycle_revision` starts at zero without inventing legacy
events. Each new selected publication advances it exactly once under the native
scope lock and compare-and-set. It is not lease generation or replay position.
Renewal clears obsolete confirmation but retains the revision; the same epoch
can therefore publish revisions1 then2 while its lease generation is unchanged.
Overflow denies without audit/outbox/native prefix commit. The original random
epoch is the opaque risk_velocity_epoch aggregate within its tenant scope.

The canonical payload has only fixed `published=true` and the actual predecessor
revision; the envelope carries the resulting aggregate revision and original
event, command, service actor, tenant, policy, correlation and primary time.
No native keys, tokens, counters, journal digests or provider facts are emitted.
Creation, site-disable and epoch-publication payload arms remain mutually closed;
legacy creation bytes are unchanged.

Native confirmation, original security audit, revision/head identity, and real
canonical outbox binding/message commit in the same existing transaction. New
native publication requires actual new outbox insertion. Already-confirmed
matching native state requires the original exact retained outbox duplicate.
A fresh lifecycle identity cannot retrofit an existing ordinary/audit-only
confirmation or invent another event. Existing outbox digest, unique identity,
immutable binding and pruning authority are reused, not replaced by a journal.

Audit, outbox, native update, revision, stale/foreign custody or final lease
failure rolls back that transaction. UnknownCommitError retains the original
audit command; reconcile only the same lifecycle intent. Exact replay preserves
canonical bytes and original confirmation time/revision. A retained pruned
duplicate does not resurrect its message, and the outbox's immutable binding
cannot be deleted through ordinary SQL. Relay delivery is not asserted here.

## Expand before selecting

The source reserves three consecutive migration versions after activation:
metadata-only constant/default and nullable columns; a separate NOT VALID
constraint; then separate validation. Each uses bounded metadata lock/time
budgets. There is no data backfill, historical-event bootstrap, table rewrite
default or destructive down migration. Ship/apply this complete schema first;
enable the selected caller composition only afterward. Large populated upgrade
measurements remain separate qualification, not evidence from a fresh fixture.

Old binaries/default paths ignore these optional columns. Missing expansion
fails the selected operation closed; ordinary `ConfirmPublication` and
`ConfirmPublicationAudited` keep their old schema and outcome semantics.
Rolling back the selected caller stops new canonical selection and leaves the
revision, binding and event evidence intact; do not delete or reset it.

Publication dependencies are typed root schema, matching Kernel projection,
matching outbox adapter, then native risk public pins/configuration. Use only
their real public revisions; a task-local workspace is not released-consumer
qualification. No new lifecycle registry, recovery engine, callback authority,
Valkey mutation or whole-unit W2/W3 closure is supplied by this profile.
