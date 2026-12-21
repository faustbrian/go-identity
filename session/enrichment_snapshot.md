# Explicit display-input snapshots

`SnapshotEnrichmentService` is an additive, **uncached** opt-in profile. The
original `SessionEnricher`, `EnrichmentService` and HTTP configuration are
unchanged. This profile does not issue, read, authenticate, renew or authorize
a session. Invoke it only after independent admission and never use its output
as authority.

Capture a coherent external display-input snapshot before evaluation:

```go
snapshot, err := session.NewEnrichmentSnapshot(1, []session.EnrichmentInputField{
    {Name: "label", Value: "Ordinary member"},
})
// Handle err, then supply snapshot to profile.Enrich(ctx, admittedSource, snapshot).
```

The positive revision identifies input interpretation. The complete ordered
names and values are also input identity: changing a label with the same
revision still changes the input. Snapshots freeze 1..32 unique visible-ASCII
names, each at most 64 bytes, and at most 16384 total UTF-8 value bytes. Empty
values are permitted. These reuse the existing enrichment schema bounds.
`Fields()` returns detached values. Diagnostic and implicit JSON/text export
are denied; select any intended display transport fields explicitly.

Implement `SnapshotSessionEnricher.EnrichSnapshot(ctx, source, schema, snapshot)`
and compose `NewSnapshotEnrichmentService(callback, config)` with the existing
`EnrichmentConfig`. The callback receives the full unchanged `Session`, an owned
copy of the exact declared output schema, and the immutable external snapshot.
Return exactly one display value per output field, in order. Existing output
bounds, defensive ownership, redacted failure/omission policy, panic handling
and cancellation semantics apply. Every invocation evaluates again; no output
is retained or shared between calls.

Malformed successful snapshot output returns `EnrichmentMalformedOutputError`.
Use `errors.As` to identify it and `errors.Is(err, session.ErrUnavailable)` for
the existing unavailable classification. Propagating this error through another
`EnrichmentService` still fails closed, even with `EnrichmentOmit`; cancellation
continues to take precedence. Ordinary callback errors remain optional under
that policy. The legacy direct service's own malformed output still returns
the exact `ErrUnavailable` sentinel.

## Explicit callback contract

The callback must derive output solely from the supplied source, output schema
and snapshot. Do not read mutable callback state, ambient configuration, stores,
wall time, randomness or request context values to determine display output.
Capture any such display inputs in the snapshot instead. Code/configuration
changes that alter interpretation require a new revision or a new profile
owner. Context exposes cancellation/deadlines only; request values are hidden.
Callbacks must honor cancellation and be concurrency-safe. A callback that
ignores these requirements cannot be made pure or interruptible by this API.

The snapshot contains ordinary display text only, not credentials or private
authority material. Neither the snapshot nor a structurally valid session
proves current admission. The constructor cannot establish that external reads
were coherent or current; that remains the capturing application's owner.

## Remaining optional cache composition

This contract supplies the missing explicit external-input boundary; it is not
a cache. A future adapter must bind the full session, including its separate
projections, the exact schema and the entire snapshot (revision, names, values,
ordering). Session IDs, the base `Bindings()` alone, revision alone and TTL
alone cannot establish complete input identity. Such an adapter must use an
existing cache owner with bounded entry/byte cardinality, preserve cancellation
and output detachment, and never cache errors/omission or return stale output
after a changed input or callback failure. Cache failure must fall back to
fresh evaluation, not authentication or authority decisions.

No cache dependency, module, HTTP/Reference selection, authentication cache or
session-validity behavior is introduced by this profile.
