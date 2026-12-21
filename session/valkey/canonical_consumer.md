# Canonical single-session consumer

This module's existing concrete `Cache` implements
`session/postgres.SessionCacheInvalidator` directly. No Valkey wrapper,
canonical-event inbox, retry journal or session-authority API is needed.

Select the public native checkpoint owner from commit
`d8c0e3f9650820ec43de9cd6514d54245008369f`. First apply its additive
`CanonicalSessionCacheMigrationSource`, then explicitly enable
`RevokeOneExecutorConfig.CanonicalCacheCheckpoint` for canonical publication.
Ordinary cache construction and default session revocation remain unchanged.

Construct `sessionpg.NewCanonicalSessionCacheInvalidator(primaryPool,
sessionpg.Config{Schema: "session_store", MaximumDuration: time.Second}, selectedCache)`
with the actual already configured positive cache. Pass only the original
committed `identity.LifecycleEnvelopeV1` from the existing trusted transport.
Its `Invalidate` and `Status` methods retain the exact event/digest, native
terminal successor and immutable projection identity in the original native
revocation record. They are not authentication or cascade acknowledgements.

The native owner releases PostgreSQL before calling the existing exact-session
Valkey invalidation, and confirms only a known successful reply. Unknown cache
or confirmation outcomes never disclose tentative progress; exact retry may
discard stale evidence again. Reconstruction uses the same configured
`LifecycleProjectionDigest`. A confirmed duplicate returns the original
checkpoint rather than invalidating unrelated in-flight fills.

Cache eviction, restart and deadline expiry retain their existing semantics.
A durable confirmation cannot recreate a positive admission, refresh its
original exclusive deadline or change primary session validity. Missing,
conflicting or cross-scope events cannot become an invalidation success.

## Direct-consumer proof

`TestNativeTLSCanonicalSessionConsumer` installs official kernel, native session,
audit and outbox histories on a uniquely owned disposable PostgreSQL database.
It uses a genuine native session reader and revoke-one executor, captures the
actual committed canonical outbox event, and consumes it through the concrete
TLS Valkey cache. The existing legacy fixture uses noncanonical directory IDs,
so this selected fixture uses the event profile's opaque IDs separately.

The test checks rejected events leave an actual still-valid cached positive
untouched, native revocation remains denied, real invalidation fences an old
fill, a failed primary confirmation commit remains pending and retries safely,
reconstruction preserves confirmation, duplicate replay does not fence an
unrelated fill, and cache eviction cannot restore the revoked credential.
It does not add a producer, application-written SessionReader or alternate
authorization decision. Fixture authorization is a fixed trusted allow policy;
native current-authority, scope, source/deadline and transaction checks remain real.

Use only a private loopback PostgreSQL fixture via `TEST_DATABASE_URL` and an
explicitly owned TLS Valkey fixture via the existing `VALKEY_TLS_*` variables.
This is the selected standalone positive-cache profile, not replication,
cluster/failover, a Reference graph journey or whole-unit qualification.
