# Recover an original pending velocity result

This is a trusted deployment operation on an existing `StoreSet`, not an HTTP
route or a new signal/health authority. Configure the normal PostgreSQL/TLS
Valkey graph, install its migrations and call `RecoverVelocity` to establish
genuine covered history and activation. Selecting canonical publication still
uses the existing audit/outbox configuration and migration readiness.

Prepare and retain the original `risk.CounterCommand`. If native mutation
returns a complete known commit together with a primary result-retention error,
preserve both. Ordinary mutation of that pending command continues to deny and
never resends. While the original configured native/primary connection remains
current, explicitly call:

```go
originalResult, err := stores.RecoverPendingVelocityCounter(ctx, originalCommand)
```

The graph supplies its original activated opaque journal directly to the native
owner. There is no supplied result, epoch, callback, alternate tenant argument
or replacement attempt. The native owner reads the exact complete original
receipt and the primary retains it on the same sealed intent row. Existing
native marker, server time, transport continuity, primary current authority and
immutable terminal-result checks remain mandatory.

An error denies use, even when `originalResult` preserves complete historical
commit truth. Do not prepare a fresh command, resend or issue credentials from
that result. A successful recovery is historical retention, not renewed evidence:
normal counter evaluation still consumes the original post-state and freshness.
Subsequent original mutation replay uses authenticated retained history without
another debit. Current counts, snapshot times and native replay TTL never renew.

Missing/pending native history, missing primary intent, explicit terminal
Unknown/noncommit, changed fingerprint, foreign configuration and invalidated,
expired or lost native custody fail closed. Native loss cannot be repaired by
inventing a terminal declaration or bypassing the existing recovery authority.
Unsupported/durable-only or not-yet-activated graphs deny this operation.

One existing `RecoveryTimeout` bounds the call. Same-tenant recovery is exclusive
under the graph's current busy owner; there is no unbounded queue or lock across
IO. `Close` cancels and drains it using the same StoreSet lifetime. No schema,
automatic startup action, healthy fallback or default admission change is added.

The dedicated integration test uses actual PostgreSQL and standalone TLS Valkey
with canonical publication, real terminal-retention rollback, original same-row
recovery/replay and next count2. It also checks changed-command, foreign graph,
current-authority and invalid native-profile denial. Historical empty-cut age is
fixture-seeded; no natural-hour warmup, other topology support, aggregate W2 or
release qualification follows.
