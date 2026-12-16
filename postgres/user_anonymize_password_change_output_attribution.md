# Optional password-change output attribution expansion

This substrate attributes **newly retained** native keyed password-change
output on its original `identity.commands` row. It does not establish a complete
inventory, observe clearance, acknowledge Password, or close anonymization.

The original replacement cursor cannot supply this attribution: output is
committed before application creates replacement custody, so pending and
unattached originals are outside that cursor. Attribution on the original
command also remains independent of separately erased keyed input.

## Explicit installation

The consuming application selects
`UserAnonymizePasswordChangeOutputAttributionMigrationSource` through its
existing migration runner. `Base` must contain the exact published
`UserAnonymizePasswordChangeOutputRetentionMigrationSource` history.

`Version` appends the expansion in one transaction. It takes an
`ACCESS EXCLUSIVE` lock on `identity.commands` with `NOWAIT`, adds nullable
`password_change_output_subject_id` without a default, and installs an additive
trigger. It performs no data scan, rewrite, backfill, or legacy enrollment. A
busy table refuses the transaction rather than queuing later traffic.

The new trigger derives the subject from the published retention barrier's
exact immutable keyed mapping, native preparation identity, live claim and
active root lookup. It retains the same `FOR SHARE ... NOWAIT` root behavior.
The existing claim/root/journal writer order and the independent retention
guard remain unchanged. Current writers supply no new field; exact retained
generation recovery still uses existing output and does not enroll old rows.
An active preservation hold is not a new output-retention denial.

`IndexVersion` must be greater than `Version`. It builds
`identity.commands_password_change_live_output_subject` concurrently in a
separate, nontransactional phase. The keys are tenant, attributed subject and
original command; the predicate selects password-change rows with nonnull
generated ciphertext, regardless of terminal state. Ordinary writes continue,
but the build consumes I/O, storage and WAL and may wait for older transactions.
The application owns the finite installation window. A failed or interrupted
build may leave both an invalid index and a dirty migration record. Inspect
the physical index and migration history; the index's name alone proves
neither readiness nor completion.

Under `go-migrations` v3.2.2, concurrently dropping a verified invalid index
does **not** clear dirty migration history. After verifying that all effects of
the original index migration are absent, construct `migrations.NewRecovery`
with that migration's exact `IndexVersion`, original checksum and
`migrations.RecoveryMarkRolledBack`, then call `Runner.Recover` before retrying
the migration. If the expected index instead exists with its exact table,
method, keys and predicate and is valid, ready and live, use the same original
version/checksum binding with `migrations.RecoveryMarkApplied` and
`Runner.Recover`; do not drop a valid completed index merely to rerun it.
Recovery records the verified outcome and does not perform index cleanup or
validate the physical effects for the caller. No checksum substitution, direct
history edit or automatic recovery is supplied by this migration source.

Deploy this opt-in schema before any application code that references the
column or index. Neither the source nor this library selects or executes a
deployment. Code rollback retains the additive column, guard and index; no
destructive down migration is provided.

## Legacy boundary remains closed

All pre-expansion retained output remains present and unattributed. Null
subjects are included in the partial index; an empty attributed subject range
therefore **does not** prove absence of that subject's legacy output.

Before a later observer may use this partition for clearance, a separate
explicit operation must attribute legacy rows in bounded, rerunnable native
transactions using exact immutable mapping/claim custody. That operation must
not guess a subject, discard output, reset disposal progress, or count missing
or ambiguous ownership as absence. Its narrowly authorized guard transition
must be supplied before attempting null-to-attributed updates, which this
expansion deliberately refuses.

A later separately committed validation must establish that every retained
password-change output has qualified attribution, including pending and
unattached originals. Only that validated completeness fence, the actual
installed attribution/retention guards, the valid live index, and the current
pending admission and hold locks can support a future no-residue result.
These legacy operation, validation and observer are not included here. The
existing migration runner remains the installation owner; no second journal,
receipt or per-original evidence store is introduced.
