# Modern USER quota reduction with positive metadata

Select the existing [quota reduction](apikey_quota_update.md) profile and the
ordinary `APIKey.Valkey` modern USER positive projection together. Both native
and HTTP quota selections remain explicit; no route is enabled by selecting
Valkey alone. Use the same current quota-aware native owner and trusted
configuration. Legacy and organization quota combinations remain rejected.

Every cached verification still calls the actual native atomic verifier once.
The quota update stays in its original native Work: it clamps the existing
balance, retains the original refill policy, advances key/root and aggregate
configuration authority, and recovers its original keyed receipt. Valkey never
debits, refills, configures quota or supplies an alternative validity source.

Old positive entries may remain physically warm until their original absolute
expiry. They cannot restore the old capacity: each new attempt first obtains
current native quota and authority, and the changed epochs select a different
cache address. Warm reads cannot replace current quota, extend the original
deadline or override a native denial. Matching attempt retries retain their
original debit/history; management retries return historical safe quota metadata,
not fresh allowance. No invalidation event is required for these fences.

`TestReferencePostgresAPIKeyCachedQuotaReductionHTTPS` uses genuine registration,
bearer signin, native issuance and the selected HTTPS quota update against real
PostgreSQL and standalone TLS Valkey. With the old physical entry still warm, it
checks reduced allowance, exact retry, stale ordering, rejected expansion,
exhaustion, current owner denial and closed-graph admission. The adapter's
`TestRealValkeyQuotaReductionCannotRestoreOldAllowanceOrAuthority` separately
checks the independent source contract and exact physical deadline. This is
not offline authentication, an organization/admin quota profile or a cache
performance claim.
