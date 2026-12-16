# Retained trusted-device subject access

`PrivacyExportTrustedDeviceSubjectMigrationSource` is an optional schema-only
prerequisite for bounded all-state subject inspection. Its Base must contain the
exact native trusted-device issuance migration; allocate Version after every
Base migration. The existing active-only and revoked-command indexes remain
unchanged. No issued device, timestamp, factor, command or event is rewritten.

The one forward migration creates a non-unique, nonpartial B-tree on
`identity_mfa.trusted_devices(tenant_id,user_id,device_id)` with
`CREATE INDEX CONCURRENTLY`. The native migrations Runner must execute its
`TransactionModeNone` stage outside a transaction. The build allows ordinary
reads/writes but consumes disk and I/O and may wait for older transactions;
the caller must bound the runner's lifetime. This source selects no reader,
cryptographic behavior, authorization, privacy frontier or deployment rollout.
The existing TOTP-only exporter remains TOTP-only.

A cancelled or failed stage can leave dirty migration history and an invalid
same-name index. Under the operator's authority, inspect the exact index's
schema, definition, and `pg_index.indisvalid`/`indisready`. If a partial index
remains, remove it concurrently and verify that no migration effects remain.
Then use `Runner.Recover` with the failed version and checksum and
`RecoveryMarkRolledBack` before retrying `Up`. If the exact index is already
complete and valid, use `RecoveryMarkApplied` with the same version and
checksum instead. Index removal alone does not clear dirty history. The source
does not adopt same-name objects with `IF NOT EXISTS`. There is no destructive
down migration: reverting code may retain the additive index.

Native tests preserve the original migration prefix, populate retained active
and revoked rows with real foreign-key parents, install the suffix through the
native runner, and compare the same indexed diagnostic projection before and
after. They establish storage/access-path evidence only, not a trusted-device
exporter, public admission, lifecycle tracking or complete privacy export.
