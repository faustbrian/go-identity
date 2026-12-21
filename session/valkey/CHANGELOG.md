# Changelog

## Unreleased

### Added

- Selected real canonical-family consumer fixture using original guarded native
  revocation, actual outbox delivery, existing TLS family invalidation and native
  durable confirmation. It adds no cache API, authority or journal.
- Direct-consumer coverage for the public canonical-session checkpoint with
  the existing concrete TLS cache; its durable owner remains session/PostgreSQL.
- Stable opaque lifecycle projection identity for binding durable cache
  invalidation retries to the exact configured TLS cache.
- Side-effect-free `Config.Validate` for rejecting malformed selected cache
  configuration during composition. It shares the constructor's validation;
  `New` still performs its original strict TLS/server probe at initialization.
- Explicit standalone TLS 1.3 session positive caching using the existing
  authenticated encrypted-cache codec. Restored hits, promotion and retries
  retain the original authoritative deadline of at most 20 seconds.
- Bounded exact-session and family invalidation generations fence stale fills.
  Marker loss, persisted-server restart, flush, capacity exhaustion and cache
  outage discard cache eligibility or use the existing primary reader. No
  cache-only authentication, session authority or cluster profile is added.

No existing APIs or stored primary records change. This is a new optional module.

### Changed

- Adopt the public guarded family checkpoint's normal module floors; legacy
  family and single-session selection remain unchanged.
- Adopt the public canonical checkpoint's normal native/module dependency
  floors and current authentication v3 proof metadata in the existing fixture.
  Cache authority, original deadlines and default behavior remain unchanged.
