# Selected USER-key deletion checkpoint

`NewDeletionContributor` is an explicit native consumer for the existing M37
`identity/apikey` selection. It is not a human key-management API or an identity
terminalizer. Admission already denies a pending user's keys; this worker makes
their deny-all native tombstones durable without relying on cache eviction.

Install `DeletionMigrationSource` after the native key and M37 deletion histories,
then run `CheckSchema` before selecting the worker. The additive table stores
only this consumer's authenticated progress; it replaces no key, command-journal,
authorization or deletion authority. There is no backfill or destructive down.
Existing optional metadata owner indexes can also serve the ordered USER scan.

Configure the actual primary `*Service`, one tenant, a separate current service
actor/policy namespace, the manifest's exact consumer contract and retention
version, a batch size of 1–8 and retained acknowledgement keys. The service policy
must allow `identity.apikey.deletion-revoke` on the exact `identity.user` target.
Provision the actor through the existing authorization authority owner.

Supply the original committed confirmation command, cascade/generation and frozen
user/authority/privacy versions from the existing admission owner. These fields
are correlation, not authority. Supply a fresh batch command and the last known
checkpoint version (initially zero). One existing coordinator Work atomically:

1. Re-locks exact deletion admission and current service authority.
2. Revokes at most the configured number of actual USER-owned keys, preserving
   their history and advancing the existing key/configuration epochs.
3. Persists encrypted original progress and the original command effect together
   with the required canonical audit/outbox and coordinator journal.

Retain an uncertain batch's exact command and request. Retry it unchanged; do not
advance the checkpoint or replace the command until the original outcome is
known. Exact committed retries return the old batch result without another
mutation. A hold remains pending. Scope/version drift or an unknown stored key
configuration fails closed rather than skipping keys. A required effect failure
rolls back both tombstones and progress.

Only a fully committed scan returns `DeletionKeysApplied` and its signed consumer
acknowledgement. `DeletionConsumerApplication` must use this same-primary owner's
`ReadDeletionConsumerCompletion`; caller-supplied acknowledgements are not commit
proof. Partial, held and uncertain results expose no completion acknowledgement.
Application records this consumer only and leaves account deletion pending.

Organization keys are selected by actual organization ownership, never creator
references, and remain untouched when their creator is pending/deleted. Neighbor
users are also excluded. Configured modern and optional legacy USER records use
their existing native tombstone rules; no new legacy issuance or digest behavior
is introduced. Positive cache freshness and the existing shared cutoff remain
unchanged; no immediate cross-process cache purge is claimed.

Reference opts in through `APIKeyConfiguration.Deletion`, adds the selected
migration/readiness check and exposes the same typed API-key handle. No HTTP
route or end-user cleanup privilege is added. Close disables retained handles.
