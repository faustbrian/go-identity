# Canonical session cache consumer

This opt-in trusted-worker port connects the existing graph-owned encrypted
positive Valkey cache to the original native session-revocation checkpoint.
It is not a dispatcher, HTTP route, session authority or alternate inbox.

Select all of:

```go
c.HTTPSession.SelfRevoke = true
c.HTTPSession.CanonicalSelfRevokeLifecycle = true
c.Session.CanonicalLifecycleHistory = true
c.Session.CanonicalCacheHistory = true
c.Session.Cache.CanonicalLifecycle = true // Cache must already be configured.
```

Install the original Reference predecessor, then the upstream canonical outbox
history in its existing `identity_outbox` namespace. Install
`stores.CanonicalSessionCacheMigrationSource()` using the native migration
runner and `reference.CanonicalSessionCacheMigrationNamespace`. Its expansion
and validation retain separate transactions; Reference command Apply does not
run them. Initialize checks retained ledger compatibility and physical catalog
guards before connecting the existing cache or publishing readiness.

Obtain `features.CanonicalSessionCache()` and explicitly call `Apply(ctx, event)`
with the exact committed `session.revoked.v1` envelope. The native owner verifies
its immutable canonical event/digest, tenant, command, target and authoritative
successor against the original `session_revocations` row, binds the existing
cache's immutable projection, invalidates outside SQL, and records confirmation
only after known success. `Status(ctx, event)` observes that same historical
progress without invalidation or new projection binding. Both calls share the
original graph's readiness, tenant admission, deadline, Close and drain guards.

`MutationVersion` is the authoritative terminal successor, not a freshness
lease; `CheckpointVersion` is zero pending and one confirmed. Errors disclose
no tentative progress. An unknown outcome requires exact-event Status or retry,
never a replacement event. A confirmed duplicate does not re-invalidate or
advance the tenant cache-fill barrier. Cache loss retains native confirmation
but cannot recreate authenticated evidence, renew original cache deadlines or
change session validity. Protected reads/mutations continue to use PostgreSQL.

Disable `Cache.CanonicalLifecycle` before disabling canonical self-revocation or
removing the cache. Retain both history flags and installed forward migrations;
history alone selects no active consumer. Canonical publication without this
opt-in remains publication-only. Outbox transport/cascade acknowledgement is
separate; this graph port neither claims nor advances another consumer.

The focused unit tests cover selection and guarded denials. The opt-in
`TestReferencePostgresCanonicalSessionCache` integration journey requires the
existing isolated Reference PostgreSQL fixture and the repository's existing
`VALKEY_TLS_ENDPOINT`, `VALKEY_TLS_CA_FILE` and `VALKEY_TLS_PASSWORD_FILE` inputs.
It also accepts the existing owned `IDENTITY_REFERENCE_SESSION_CACHE_FIXTURE`
directory format; leave that variable unset for the standard repository TLS
fixture so the certificate's original hostname is retained. It exercises
genuine two-login HTTP revocation,
unchanged warm-cache deadline, primary cutoff, actual canonical outbox delivery,
altered-event denial, native pending/confirmation, exact replay and Close denial.
