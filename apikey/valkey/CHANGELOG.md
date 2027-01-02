# Changelog

## Unreleased

- Every time range check bounds the year in UTC. A time inside year 9999
  only in its own zone, which is year 10000 in UTC, is now refused like its
  UTC instant. Behaviour is unchanged for UTC inputs.

- Add `Config.RetainedConfiguration`, an optional retained modern revision
  of the projected configuration. Requests at its exact ID and revision pass
  straight through to the native verifier, which owns the retained lease and
  cutoff; they are never cached or read from the cache. It must satisfy the
  native revision compatibility rule against the projection.
  `NewOrganization` accepts it too: organization keys at the retained
  revision pass through the same way, since the native organization service
  enforces the retained lease, cutoff and archive fences.

- Add `AcknowledgeOrganizationDeletion`, the API-key cache's applied
  acknowledgement of an organization deletion. Every organization key's
  positive projection is addressed by the organization's version and
  credential version, which archive and deletion advance, so no earlier
  projection can be looked up again and nothing is swept.

- Error text changes to the v1 identity: `ErrUnavailable` from
  `apikey/valkey: unavailable` to `identity.apikey.valkey.unavailable`. Code
  that matches or snapshots the old text must update; `errors.Is` is
  unchanged.
- Add `ErrUnsupportedTopology` (`identity.apikey.valkey.unsupported_topology`)
  for a cluster node, or a non-primary endpoint at construction; it still
  matches `ErrUnavailable`. A non-primary role at runtime (failover) stays
  plain `ErrUnavailable`.

- Exercise the published test-owned namespace helper against ordinary exact
  synthetic keys on an isolated TLS Valkey fixture, preserving an independent
  fixture's data without claiming adapter-private cache cleanup.

- Verify source-owned modern USER capacity reduction through warm TLS metadata:
  old quota/authority cannot replace current native outcomes or renew deadlines.
  No new cache quota authority or invalidation mechanism is introduced.

- Allow one explicit native verify-only legacy configuration alongside modern
  USER or organization projections. Exact legacy attempts, results and errors
  pass through once without cache storage or modern-to-legacy fallback;
  original reconciliation remains native. Zero selection remains modern-only.

- Reject canceled, expired and closed-cache calls at bounded admission before
  invoking a source, including when a waiting call wins a newly available slot.
  Preserve original source outcomes for already-admitted work.

- Add explicit `NewOrganization` composition for modern organization metadata
  over standalone verified TLS. Genuine native verification/quota/recovery and
  current organization authority remain required on every attempt; separate
  organization/credential epochs and original deadlines cannot renew or bypass
  withdrawal. Existing USER selection/encoding and default profiles are unchanged.

- Add an explicit encrypted modern USER metadata-only standalone TLS Valkey
  adapter. Every admitted supplied attempt calls the real atomic source once;
  warm metadata only narrows its current grant/original deadline and never owns
  credential verification, quota, permission mutation or reconciliation.
  Preserve native outcomes through outage/publication failures, fail closed after
  original authority expiry, and reject unsupported source-free/legacy/org/cache
  authority profiles. Existing native/default configuration is unchanged.
