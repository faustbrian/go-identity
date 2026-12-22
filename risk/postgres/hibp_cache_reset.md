# Canonical HIBP cache reset

This opt-in profile owns one opaque, explicitly provisioned configuration per
tenant. Provider configuration version is immutable; positive cache revision is
a separate native counter. No provider/cache IO runs inside a mutation Work.

Install `HIBPCacheResetMigrationSource` after Kernel commands, then one
`HIBPCacheResetProvisioningSource` with new permanent migration versions.
Provisioning inserts revision one, never upserts. Identity and the complete
configuration/policy/authority tuple are immutable. Traffic cannot bootstrap a
missing profile. Retained per-command effects are domain recovery evidence,
not another command journal or runner; Kernel retains workflow authority.

Compose `NewHIBPCacheResetAuthority` and `NewHIBPCacheResetExecutor` with the
existing primary pool, Coordinator, current query/admission policy, actual
required audit contributor and canonical HIBP-capable outbox. Select an exact
service-account tenant/profile resource. `Prepare(ctx, originalID, expected)`
checks current policy, provisioned revision and service epoch before allocating
the event once. Retain the immutable command. `Execute` preserves reservation,
fingerprint and Work; CAS, native effect, audit and outbox commit or roll back
together. `Recover` returns historical outcome, never current cache authority.

`CurrentReset(ctx, originalID)` authenticates the original committed result
under current query policy, exact native effect/current revision and current
service epoch. Stale, foreign, missing or unavailable control yields no selection.
This immutable observation is not a bearer grant or a database lease.

The executor requires the deployment's kernel `GlobalAuthorityID`. Prepare
refuses a missing or disabled profile tenant and binds the observed directory
authority into the command; the original Work requires it again, so a tenant
disabled or restored after Prepare cannot reset its profile. Each
consumer request must read again; caller-constructed receipts cannot substitute.
All native IO is bounded; dependencies remain borrowed and concurrent-safe.

Canonical `hibp.cache_reset.v1` carries only `cache_reset=true` and its actual
positive predecessor, with opaque `hibp_configuration` aggregate and strict
successor. Original tenant/service actor/command/event/time and causal metadata
remain intact. No endpoint, provider body, password, hash, prefix, credential or
deployment configuration enters the event.

Reference authenticates current native admission before physical maintenance.
Local applied revision only deduplicates or denies. Client generation identity
only fences old fetch/cache publication, never authorizes a durable operation.
Reset never renews original provider observation or expiry. Existing configured
protocol privacy, required screening audit and neutral risk semantics remain.
