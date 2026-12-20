# Selected pending-deletion email checkpoint

`LifecycleCheckpointDelete` uses the existing storage-neutral
`LifecycleCheckpointContributor.ContributeLifecycle` contract. Select
`email/postgres.NewDeletionCheckpointContributor`, or an initialized ready
Reference graph's `FeatureSet.EmailDeletionCheckpoints`. There is no new HTTP
route or default graph selection.

The native owner locks the original committed pending deletion generation,
subject authority, frozen contract/retention policy and current lawful hold.
The command binds the **confirmation**, not the earlier request command, plus
the exact original tenant, subject, cascade, generation, frozen user version
and privacy epoch. Anonymization commands and checkpoints cannot authorize this
operation. The two closed owners share only private exact-set directory storage
and immutable evidence decoding, never admission or a generic erasure port.

The complete current email set (at most 128 identifiers) is retired under that
one original confirmation. Native keyed value digests, identifier/verification
versions, reuse cooldown and retirement authority remain unchanged. The effect
and separate `identity_email.deletion_checkpoints` row commit together. The
checkpoint contains no raw email or bearer. Current holds return pending without
effects; uncertain commits disclose neither digest nor acknowledgement.
An identical retry authenticates its original checkpoint before interpreting an
empty directory, and returns the original digest/count/evidence after restart.

Install the existing root deletion and password deletion-consumption histories,
then the approved exact-set retirement index expansion, then
`DeletionCheckpointMigrationSource`. The new table is FK-bound to the original
`identity.deletion_cascades`, with a short local lock timeout for referenced
table locks. It scans no retained history, changes no prior table and needs no
backfill. Apply schema before opting into the worker. Reverting code retains
the immutable evidence; no destructive down migration is provided.

This worker does not apply its acknowledgement to the coordinator, settle
another consumer or complete account deletion. Export history is separate.
The selected Reference proof uses genuinely verified two-address registration,
fresh password signin and native deletion request/confirmation. It does not
establish a genuine zero-email deletion producer: phone-OTP signup lacks the
password primary required by this deletion profile. Anonymization-pending
subjects also fail the existing active/idle deletion admission; no state reset
or prior anonymization receipt is treated as deletion. Full email W2 is not
claimed by this finite profile.
