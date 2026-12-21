# Opt-in bounded display enrichment cache

`NewSessionEnrichmentSnapshotProfile` composes the public session snapshot
evaluator with go-cache's bounded process-local memory backend. It never
authenticates, authorizes, issues, renews or caches the validity of a session.
Only ordinary display strings are retained. The existing uncached enrichment
callback and omitted/default configuration remain unchanged.

## Selection and ownership

Supply a concurrency-safe `SessionEnrichmentSnapshotSource` and
`session.SnapshotSessionEnricher`, together with the existing
`session.EnrichmentConfig`, a positive TTL, and explicit positive `MaxEntries`
and `MaxBytes`. The existing HTTP contract limits total field-name and output
value bytes to 1 KiB each. `MaxBytes` bounds retained key+payload bytes, not all
runtime allocations; `MaxEntries` bounds retained entry count. The optional
clock is for cache expiration only and must not re-enter the profile.

Assign `profile.HTTPSelection()` to the existing
`StoreConfiguration.HTTPSession.Enrichment`. No new HTTP route, server field,
module or unit is required. The application owns `profile.Close()` after calls
finish; the graph borrows the provider. Closing releases retained display
entries; subsequent selected calls evaluate fresh uncached output. Callbacks
must remain alive until their last call returns. No detached loader or
background refresh is created.

`Capture(ctx, source, schema)` runs on every invocation, even an eventual hit,
and must return a coherent immutable snapshot of **all** external display
inputs. Its schema is owned, and context values are hidden. Snapshot evaluation
must use only the unchanged complete session, declared schema and snapshot;
no ambient mutable configuration, time, randomness, stores or request context
values may influence output. An operational failure may return an error, never
substitute cached or stale display data. Changes to callback interpretation
require a new snapshot revision or profile owner. Purity and capture coherence
remain reviewed callback contracts, not properties the cache can infer.

## Complete source identity

The transient key projection includes every scalar base session fact, resolved
remember policy, complete authority vector, non-bearer lookup digest and
non-secret historical authentication metadata, plus exact presence and contents
of CSRF, OTP, magic-link, MFA, trusted-device and credential-continuation
projections. It also includes all output-schema fields and the entire ordered
snapshot: revision, names and values. The dependency is pinned to the reviewed
public source; completeness must be re-audited when updating it.

These are structural facts, not raw credentials or authority-issued proof
custody. The adapter does not read tokens, codes, key material or live stores.
Explicit JSON framing exists only transiently; the existing go-cache KeySpace
hashing owner produces the backend key. The backend retains only this digest
key and codec-encoded detached display strings. Source facts are never backend
values, diagnostic text or log fields.

JSON cannot preserve time location identity or monotonic readings. If **any**
projected time is not already exactly UTC without a monotonic reading, the
source bypasses retention and is evaluated unchanged. Encoding failures or
otherwise unsupported identity also use uncached evaluation; the adapter never
normalizes or drops a callback-visible source distinction to force a key.

## Failures and cancellation

There is no stale window, negative cache, sliding expiry or error caching.
Capture failure never falls back to a retained projection. Changed input always
uses a different complete key. Cache read, decode, capacity and closed-backend
failures fall back to fresh evaluation; a write failure cannot change the fresh
result. Entry expiry is only display retention and creates no session-validity
lease.

The actual snapshot owner validates output and classifies malformed success;
the existing outer enrichment owner applies omission only to ordinary callback
errors and panics. Classified malformed success remains an error under either
policy, including wrapped errors, and is never retained. Cancellation/deadline
take precedence even on hits. Returned schema, snapshot and display slices are
detached from caller/callback/cache storage.

Verification is synthetic, local and display-only. It does not establish live
authentication, production session validity or a customer outcome.
