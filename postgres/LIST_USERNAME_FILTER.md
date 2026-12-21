# Exact canonical username directory filtering

`Repository.List` accepts the existing paired filter
`IdentifierKind: identity.IdentifierUsername` and `CanonicalIdentifier`.
Normalize ordinary input first with the selected public
`username.Policy.Canonicalize`, then pass `name.Record().Canonical`. The
repository performs exact bytewise indexed comparison; it never folds a raw
display spelling, searches free text or selects a normalization policy.
Other identifier kinds remain unsupported by this adapter's listing profile.

The existing `identity.identifiers` unique key on
`(tenant_id, kind, canonical_value)` and `identity.users` primary key on
`(tenant_id, user_id)` make this selection zero or one user. Status filters,
tenant scope, full aggregate version and structural field selection retain
their existing semantics. Missing keys or excluded statuses return an empty
terminal page, not an account-existence or authorization result.

## Snapshot and continuation ownership

The exact username query runs within the existing bounded `List` transaction,
primary-clock expiry check and cancellation owner. It returns no continuation
and allocates no durable snapshot rows. Retention is needed for a reusable
continuation; this unique terminal result exposes no snapshot handle that
could be revisited or retargeted. A nonzero cursor with a username filter is
rejected before database access, including a cursor obtained from status-only
listing. Removing a filter cannot reuse a username cursor because none exists.

Status-only listing keeps its original retained snapshots, quota, ordering,
expiry and continuation checks. Its migration history is unchanged. Username
filtering uses the already installed directory and identifier tables; it needs
no additional migration, index, authority, credential or account workflow.
The public directory service still owns collection/row authorization and
redaction. A structural repository read grants no permission.

## Bounded query evidence

`TestUserListExactUsernameNative` exercises exact, missing and unnormalized
keys, tenant/status scope, the full uint64 version range, cancellation and
expiry, terminal state, and refusal to retarget an ordinary continuation.
Existing profile-join and profile-write consumers remain separate tests.
`TestUserListStatusOnlyNativeRegression` reuses the complete existing listing
regression through its ordinary disposable fixture. The public-helper consumer
`TestIdentitytestPostgresCanonicalUsernameLookup` preserves the full stored
normalization record and runs both case spellings through the real repository;
its wrong-stored-key case must fail the helper's exact lookup contract.

The opt-in `TestUserListExactUsernameQueryEvidence` uses the ordinary
task-owned database fixture and requires
`IDENTITY_POSTGRES_USERNAME_QUERY_EVIDENCE=1`. It creates only synthetic
directory records and measures the exact native SQL and bindings. It is not a
per-PR performance threshold or a production benchmark.

The measured PostgreSQL 18.7 UTF-8/C fixture contained 100,010 users and
identifiers, including a 50,000-user tenant (90% active), a ten-user tenant,
and 50,000 users spread over 101 other tenants. After statistics collection,
all five ordinary cases used the existing unique canonical identifier index
and user primary key. A missing identifier skipped the user lookup; a status
mismatch examined one matching user and excluded it. No sequential scan,
sort, new index or durable list write was needed.

| Case | Exact SELECT median | Complete List median |
| --- | ---: | ---: |
| Dense tenant match | 98.333 microseconds | 206.375 microseconds |
| Sparse tenant match | 43.084 microseconds | 141.125 microseconds |
| Dense tenant missing | 39.166 microseconds | 157.291 microseconds |
| Sparse tenant missing | 34.125 microseconds | 128.667 microseconds |
| Dense tenant status mismatch | 37.833 microseconds | 131.417 microseconds |

Each median uses nine warmed, sequential native executions without concurrent
load. The SELECT timings include client/connection overhead; EXPLAIN ANALYZE
server execution times were 0.006–0.046 milliseconds for these inputs.
The owning operation traced exactly four statements: begin, primary-clock
sample, exact SELECT, commit. Actual argument types were
`string, string, string, []string`; prepared parameter OIDs were
`25, 25, 25, 1009` (text/text/text/text array), matching the existing indexed
column representations without a value conversion. This is a new bounded
selection, not a measured improvement over status-only listing or a claim
about production latency, cold caches or concurrent workloads.
