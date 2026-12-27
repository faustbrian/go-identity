# API-key quota capacity reduction

This finite profile reduces only a modern USER self-owned key's capacity.
Select a validated `QuotaTokenBucket` configuration with its immutable refill
amount/interval and `CacheDisabled`, then set:

```go
configuration.APIKey.QuotaReduction = true
configuration.HTTPAPIKey = &reference.HTTPAPIKeyConfiguration{
    Update: true, QuotaReduction: true,
    SecretNamespace: originalNamespace, SecretKey: originalKey,
}
```

Keep the deployment's original shared secret namespace/key. Apply the selected
Reference migration plan before initialization: this selection owns the existing
`QuotaMigrationSource` step 7101 in `identity_api_key_quotas`. It introduces no
new table definition or backfill and preserves previously installed history.
Native selection alone mounts no HTTP route. Existing ordinary finite/cache
compositions retain their original selection and migration ownership.

Use the real fresh native password-session bearer, one original Idempotency-Key,
and the key's current version, unchanged name and exact unchanged permissions:

```text
POST /v1/apikey/update
{"keyID":"KEY","expectedVersion":1,"name":"automation","permissions":["invoice.read"],"quotaCapacity":2}
```

The requested positive capacity must strictly decrease from the actual stored
per-key capacity and cannot exceed its immutable configuration ceiling. Omit
metadata and all target/actor/tenant/organization overrides. Current native
owner/configuration policy and the original exclusive authentication deadline
remain mandatory. Direct callers use the same `UpdateRequest.QuotaCapacity` on
the existing `features.APIKeys().Update` handle; no replacement owner is accepted.

The existing Update Work locks the same key/configuration as verification,
accrues only the original refill at primary time, clamps allowance, and commits
key/root/configuration epochs, required audit, lifecycle and the original command
together. An exhausted bucket stays exhausted. A genuinely absent bucket starts
with the existing full default before clamping. No credential, ownership,
permission or expiry changes; no reset, debit or quota expansion is selected.

Every new verification attempt reads the applied per-key capacity from the
native bucket. Older readers require the exact configured capacity and fail
closed after reduction; upgrade quota readers before selecting this profile.
Ordinary later name/metadata/permission updates cannot restore capacity.
Identical keyed retries return the original safe `Quota` observation without
refill or mutation; retain the original input/key after an uncertain response.
The response's quota field uses the public `QuotaMetadata` fields `Capacity`,
`RefillAmount`, `RefillInterval` (nanoseconds), `Remaining` and `ObservedAt`.
It is historical metadata, never fresh allowance or authentication authority.

This opt-in rejects legacy and organization combinations at composition instead
of silently downgrading. Modern USER positive metadata can be selected beside
the same native owner; see [cached quota reduction](apikey_quota_cache.md).
Administrator quota mutation, capacity increases and refill-policy changes
remain unsupported. Ordinary cached behavior is unchanged.

`TestReferencePostgresAPIKeyQuotaReductionHTTPS` proves genuine registration,
bearer signin, explicit HTTPS selection, exact CAS/retry and native enforcement
after the HTTP update, plus tenant/stale/owner-state, malformed cache and
unsupported organization-cache denial.

With `APIKey.RetainedRevision` selected, a key still at the retained revision
has its capacity reduced under that revision within the retained lease, and
the native debit at that revision uses the new ceiling. A retained revision
still cannot be combined with Valkey projections.
`TestReferencePostgresAPIKeyRetainedRevisionManagement` adopts a retained
revision over keys issued before it, reduces one key's quota over HTTPS and
rotates the other into a current-revision key through the same graph.
