# Selected canonical session-family cache consumer

This opt-in composes the original native `FamilyReplayGuard` and
`CanonicalFamilyCacheInvalidator` with the graph's existing concrete TLS
positive cache. The original `family_revocations` row retains exact event,
projection and confirmation identity. There is no new event dispatcher, inbox,
receipt store, background worker, family authority or new HTTP endpoint.

## Installation before activation

Use the public native family owner (at least `608b8eb3`) and the direct consumer
in public Valkey `dd75c301`, with normal compatible public dependency floors.
Keep the running application's selection unchanged while preparing history.
The library does not automatically migrate a live application during startup.

On a lazy migration composition, retain `Session.RotationHistory`,
`Session.CanonicalLifecycleHistory` and `Session.CanonicalFamilyCacheHistory`.
Leave `Session.CanonicalFamilyCache` nil. First apply the normal Reference
predecessor through its existing migration owner, then the existing shared
canonical outbox suffix in `identity_outbox` through its upstream native runner.
Apply `StoreSet.CanonicalSessionFamilyCacheMigrationSource()` through the native
runner in `CanonicalSessionFamilyCacheMigrationNamespace`, preserving each
step's own transaction. Do not initialize the new selected graph until these
histories are installed and compatible.

The family source is the already published native additive expansion: four
nullable metadata columns on the original row, a `NOT VALID` check, its separate
validation and original-row immutability guard. ALTER lock acquisition has a
five-second budget; no row backfill, new table or index is introduced here.
Old/default rows remain unselected with null metadata. A failed installation
does not activate the consumer; resolve it through the original runner before
activation. Disabling runtime retains the forward-only histories and data.

Only afterward configure the existing `Session.Cache` and select
`Session.CanonicalFamilyCache = &reference.SessionFamilyCacheConfiguration{ActorID: trustedServiceActor}`.
The actor must be a configured opaque service-account identity under the same
native current authorization policy, never derived from a token owner, event
or incoming caller field. Initialize enforces compatible native histories and
the existing strict TLS cache readiness. Single-session canonical capture,
its HTTP selection and ordinary session defaults remain independent.

## Refresh-route replay detection

Also select `HTTPSession.FamilyReplayRevocation = true` to run the guard on the
existing `POST /v1/session/refresh` route. It requires `HTTPSession.Refresh`,
cookie transport and `Session.CanonicalFamilyCache`; no route is added. Before
ordinary rotation, a same-tenant HTTPS request from an exact trusted `Origin`
that presents a session cookie is checked by the native guard with a fresh
command and event ID. A rotated-away cookie revokes its whole family; active,
absent, expired or foreign cookies change nothing. The refresh owner then
answers as usual, so the replayed cookie still gets `401 unauthenticated` and
is never rotated. A repeated replay loses the native family version check and
publishes no second event. A guard outage answers `503` without rotating.

Revocation cuts primary admission at once. Cached positives for the family
stay until the published event reaches `Apply` below. To deliver it
automatically, wrap your outbox relay's publisher (see "Automatic delivery
through the outbox relay"); otherwise cached positives last until their cache
age runs out.

**Concurrent refreshes can sign a user out.** There is no grace window. If two
tabs or clients refresh with the same cookie at nearly the same time, one
rotates it and the other then presents a retired cookie. That second request
is treated as replay and revokes the whole family, so the user is signed out
everywhere. Serialize refresh per browser (for example with a shared lock or a
single refresh owner across tabs) before enabling this flag.

**A lost refresh response must end in sign-in, not a retry.** If the refresh
commits but its response never arrives (timeout, dropped connection), the
client still holds the old cookie. Retrying with it is a replay and revokes
the whole family. Treat a refresh that gets no response as requiring sign-in.

With the flag off the route only denies the retired cookie and every sibling
keeps its session.

## Original guard and exact delivery

Obtain `features.CanonicalSessionFamilyCache()` lazily. Its `CheckReplay` accepts
the original native `FamilyReplayInput`: tenant, opaque retired token, stable
command/correlation and independently supplied original lifecycle event ID.
No family or actor override is accepted. Native derives actual retired lineage,
checks original expiry and current configured service-actor policy, and commits
the original family CAS, protected audit, event and receipt in the same Work.
A neutral result is not authentication or proof that an earlier command did not
commit; retain any original binding for the native recovery owner.

Deliver only the actual committed `session_family.revoked.v1` envelope from the
existing trusted outbox transport to `Apply`. Native checks immutable wire
identity, original family transition and cache projection, releases SQL before
calling original `Cache.InvalidateFamily`, then confirms only known success.
`Status` observes the same retained history without another effect or binding.
Unknown cache/confirmation outcomes disclose no tentative progress: observe or
retry the exact event against the same immutable projection, not a new event.

A confirmed duplicate does not re-invalidate or advance the tenant fill barrier.
Stale sibling fills are fenced by the original cache. Unrelated existing entries
keep their original exclusive deadline; the conservative in-flight tenant fence
still applies to an actual invalidation. Confirmation cannot restore a session,
renew cache evidence or change original absolute/idle session expiry.

All three calls use original graph readiness, tenant, deadline/cancellation and
Close/drain admission. Retained handles deny after Close. To disable runtime,
set only `CanonicalFamilyCache` nil and retain all three history flags. Retained
history alone cannot return a guard/consumer handle or activate replay checks;
clear `HTTPSession.FamilyReplayRevocation` before `CanonicalFamilyCache`.

## Automatic delivery through the outbox relay

`features.CanonicalSessionFamilyCachePublisher(next)` wraps the broker
publisher your deployment already gives its `relay.Relay`
(`go-transactional-outbox/v2/relay`):

```go
publisher, err := features.CanonicalSessionFamilyCachePublisher(brokerPublisher)
worker, err := relay.New(outboxStore, publisher, relayConfig)
```

The relay stays the only outbox consumer; the wrapper claims nothing and starts
no goroutine. Every envelope is published to `next` first. Only after that
succeeds, and only for a `session_family.revoked.v1` event of a tenant this
graph serves, does the wrapper call `Apply`. An `Apply` error, including an
unknown confirmation, is returned to the relay, which retries: the retry
publishes the same envelope again (the relay is at-least-once, so downstream
consumers must already tolerate duplicates) and repeats `Apply`, which does
nothing once confirmed. A broker failure skips `Apply` for that attempt.
The relay cannot tell an `Apply` error from a broker error: it records the
attempt as a publish failure and leaves it out of `Result.Published`, so
operators will see publish failures for family events the broker already has.

If `Apply` still fails when the relay reaches `MaxAttempts`, the message is
dead-lettered after it was already published. Downstream consumers have the
revocation; only the cache effect is lost, and the family's cached positives
then last until their configured cache age (`MaximumAge`) runs out. Primary
admission is already cut either way.

Stop the relay before closing the graph. After `Close`, `Apply` fails and the
relay keeps retrying, republishing each family event, until `MaxAttempts`.

Run one wrapped relay per outbox. If several graphs serving different tenant
sets share one outbox, the relay's wrapper only applies events of its own
graph's tenants; the other tenants' revocations are published but their cached
positives last until their cache age runs out.

With the wrapper, cached family positives disappear about one relay poll after
the revocation.

## Selected acceptance

`TestReferencePostgresCanonicalSessionFamilyCache` uses the existing uniquely
owned Reference PostgreSQL fixture and repository loopback TLS Valkey inputs.
Its source cookie comes from real password HTTPS sign-in. It waits original
native refresh eligibility and rotates through the real HTTPS refresh route
without aging records, changing clocks or rewriting deadlines. An explicitly
test-owned second sibling record preserves the native schema/provenance,
independent lookup/CSRF scope and original lifetime; it is not claimed as a
second issuance.

The fixture replays the retired cookie twice on the HTTPS refresh route and
checks both denials, exactly one published family event, primary cutoff for
both siblings, bounded warm positives, conflicting delivery denial, both stale
sibling fills, uncertain confirmation/pending/exact retry, the successor's
HTTPS read denial, reconstructed confirmed replay, unrelated-family HTTPS and
cache eligibility with unchanged expiry, retained-off refusal and Close.
`TestReferencePostgresSessionFamilyCacheOutboxRelay` sends the same HTTPS
replay's event through a real `relay.Relay` over the PostgreSQL outbox with the
wrapped publisher and no manual `Apply`. The first cache confirmation is made to
fail: the relay publishes, schedules one retry, publishes again and confirms.
Each publication is observed while the checkpoint is still pending. Both
siblings leave the cache, stale fills are refused and an unrelated session
stays signed in.
`TestReferencePostgresSessionFamilyReplayDisabled` runs the same rotation and
replay with the flag off: both denials, no family event, both siblings still
admitted. Fixed scoped fixture authorization does not replace native current
authority, retired lineage, time, event or transaction checks.

This is selected functional evidence, not a general cascade acknowledgement,
new protocol, cluster/failover or W3/whole-unit qualification.
