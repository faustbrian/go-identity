# Selected bounded last-used observation

Construct `apikey.NewUsageObserver(minimumInterval)` and supply its copied value
as `ServiceConfig.Usage`. Nil preserves the original profile: no usage-table
read, write or management projection. The observer is a pure sampling policy,
not an injected store or authentication authority.

Apply `UsageMigrationSource` after the base API-key schema before selecting this
profile. Its new table stores one timestamp and immutable interval per exact
tenant/configuration/key, with the existing key primary index as its FK target.
It does not rewrite or backfill existing keys; unknown historical use stays
unknown. The FK only removes that observation if its exact key is physically
removed. The migration runner must use bounded DDL/lock deadlines because FK
installation briefly locks the referenced key table. Reverting usage-aware code
keeps the unused table and does not destroy history. No down migration is given.

Only a final authenticated native `VerifyAndConsume` outcome can observe use.
The observation is part of that same original Work, after current key/owner/
tenant/policy and quota decisions, under the existing exact key lock. It records
the original successful verification timestamp, not a caller timestamp or a
later recovery time. Required selected-state failure prevents that Work from
committing; nil/default composition never depends on observation availability.

The first successful use records a sample. Later success advances it only when
the configured minimum interval has elapsed. The native owner reads before
writing, so uses inside that window issue no usage-tuple update or lock. The SQL
write independently repeats the interval and exact elapsed-microsecond bound.
Every writer must select the same immutable interval for that observation row;
a mismatching interval fails instead of resetting or weakening the bound.
Backward timestamps never regress it. Matching original attempt replay and
reconciliation observe original history and cannot record another use.

Denied permissions, inactive/revoked/expired keys, failed authentication and
quota exhaustion cannot advance usage. Tracking does not change canonical key
record bytes, key/configuration/owner epochs, permission ceilings, quota outcomes,
original expiry or verification/cache deadlines. Last-used is not key identity,
an audit log, a use counter or authority evidence.

Selected `Get`/`List` (including their already-authorized administrative variants)
attach `Record.LastUsedAt` only after existing current human/tenant/owner/profile
checks. A page uses one bounded key-pair query, not one query per record or a
tenant scan. An absent observation remains zero. Original cursor and credential
wire bytes are unchanged. Existing Valkey positive metadata still invokes the
real native verifier exactly once for every admitted attempt; this owner hook
does not replace that verification or renew a cached observation.

`TestGenuineUsageObservationUsesOriginalSuccessfulWork` proves genuine issuance,
verification, sampled advancement, original replay, physical no-write suppression,
current metadata ownership and unchanged credential bytes/epochs/expiry. The
separate query test measures the exact owner SQL constants with native Go binding
types for point/no-match, bounded page and conditional-write paths on isolated
representative planner data. Actual native outcomes and physical `xmin` changes
check first/coalesced writes. Kernel Work uses direct `PgConn.ExecParams`, so
these measurements are not a trace or count of its statements. Those synthetic
rows are not credential proofs.
