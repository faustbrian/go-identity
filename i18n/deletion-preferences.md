# Native locale deletion consumer

`postgres.NewDeletionPreferenceContributor` selects the durable
`identity/i18n` consumer of the existing M37 identity-deletion admission. It
does not initiate deletion, authenticate a browser, consume its confirmation,
settle the identity, or acknowledge session/cookie/cache cleanup. Scope IDs
are correlation, not authority. Every mutation locks the actual committed
M37 confirmation, pending generation 1, exact frozen consumer contract,
retention revision and current primary legal hold.

## Schema and composition

Apply the existing native M37 deletion history, `PreferenceMigrationSource`,
all four `UserAnonymizePreferenceMigrationSource` erasure-storage phases, then
the additive `DeletionPreferenceMigrationSource` before enabling this consumer.
The erasure-storage prerequisite selects no anonymization runtime worker and
changes no existing migration bytes. The new phase creates only an initially
empty M37-bound locale checkpoint table. Its foreign-key metadata locks use a
two-second transaction-local bound; no existing data is scanned or backfilled.
Disable the consumer on rollback and retain the additive schema/checkpoints.
There is no destructive down migration or independent retry-history pruning.

The caller supplies the same primary pool as the preference store and M37,
the exact `identity/i18n` frozen consumer contract, retention revision, a
1ms..5s call bound, current independent acknowledgement key version and retained
keys. Retain original keys while their checkpoints remain readable. Trusted
dispatch supplies the original `kernel.DeletionCascadeScope`; no event payload,
HTTP cookie or claimed generation substitutes for native admission.

## Mutation, replay and absence

`Contribute(ctx, scope, limit)` closes the current preference and clears at
most 1..1024 retained locale payloads. Ordinary command identity, versions,
fingerprints, consent/notice metadata and replay custody are preserved. Each
bounded call commits only its original seek cursor and erasure. Partial work
and holds return `pending` with no usable acknowledgement. The final mutation
and sole authenticated locale checkpoint commit in the same primary
transaction. The immutable checkpoint binds original confirmation command,
cascade, manifest, generation, privacy epoch, prior preference version and
the exact exhausted preference-update cut.

If the exact admitted subject has no durable preference and no retained
history, the consumer persists `not-applicable` with positive checkpoint and
mutation version 1. It does not create a preference, invent `applied`, or treat
an unreadable/missing checkpoint as proof of absence. Existing preferences
produce `applied` only after their current and retained locales are erased.
Foreign tenant/subject/cascade, stale generation and changed consumer/retention
selection cannot mutate or acknowledge data.

`Status` authenticates the original completed checkpoint without re-erasing or
re-signing it. Exact retries preserve that checkpoint across restart/key
rotation. `ErrPreferenceDeletionCheckpointAbsent` means no completed evidence
was observed, not proved preference absence. A failed/uncertain commit returns
`outcome-unknown` and no acknowledgement; reconcile the same original scope
through `Status` before an exact retry.

## Application to the M37 owner

The contributor implements `kernel.DeletionConsumerCompletionSource` through
`ReadDeletionConsumerCompletion`. The existing
`kernel.DeletionConsumerApplication` borrows that reader in its own primary
transaction and records only the exact authenticated original `applied` or
proved `not-applicable` checkpoint for this frozen owner/event/generation.
Reading completion neither performs new erasure nor takes transaction ownership.

Even after this application, the identity cascade stays pending and every
other consumer stays unacknowledged. This profile is not a terminalizer or a
complete identity-deletion/canonical-event/checkpoint platform. Existing
export and anonymization profiles keep their original authority and histories.

The dedicated Reference PostgreSQL consumer exercises genuine signup/session,
public native password verification and M37 Request/Confirm, then locale
cleanup/application. It mounts no new deletion HTTP route.
