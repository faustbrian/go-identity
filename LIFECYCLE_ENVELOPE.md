# Canonical creation lifecycle profile

`LifecycleEnvelopeV1` is an immutable, bounded deterministic-CBOR value. The
implemented closed arm is `identity.created.v1`, schema major 1, for an active
identity at aggregate version 1. It carries canonical event, command, tenant,
aggregate, actor and correlation IDs, the admitted policy version and primary
PostgreSQL occurrence time as signed Unix microseconds. It contains no user
attributes, credentials or arbitrary payload map. Construction and parsing
prove structure, not authorization or publication.

The parser rejects unsupported major/schema arms, duplicate or unordered keys,
non-shortest encodings, floats, indefinite values and oversized input. Future
minor optional fields are bounded, ignored semantically and retained in the
original binary representation. Unsupported interpretations require
reconciliation; parsing never applies an event.

## Native opt-in

Select `postgres.CreationUnitOfWorkConfig.CanonicalLifecycle`. Trusted admission
allocates a distinct `NewLifecycleEventID` once and retains it in the original
`UserCreateRequest` alongside its command ID. Neither ID is an HTTP input.
Retry the exact original request; changing the event ID under that command is
a conflict. The existing prepared command fingerprint and retained command
journal bind the event ID. The native owner supplies actor, policy, actual
created identity/version and primary time through its existing audited Work.

Use the matching outbox contributor implementing
`postgres.CanonicalCreationLifecycleContributor`. Legacy-only contributors are
rejected at opt-in composition instead of silently publishing legacy JSON.
Apply the outbox identity adapter's explicit `CanonicalLifecycleMigrationSource`
with its existing native migration runner and adapter ledger before selection.
The legacy transactional bootstrap is unchanged; the selected fixed history
adds bounded metadata DDL and a separate concurrent index. Missing or invalid
retained uniqueness refuses canonical persistence.
The existing retained outbox binding enforces event-ID uniqueness even after
delivery payload pruning. A collision or required outbox failure rolls back
the domain change and successful audit in the same transaction.

The transport effect ID remains the existing deterministic 64-hex identity;
the CBOR payload and selected idempotency key carry the distinct random
22-character canonical event ID. Default configuration, zero optional event
IDs, existing command/plan bytes and legacy JSON payloads remain unchanged.
Switching a retained original between profiles is not a retry or migration.

This profile adds no emitter, transaction, journal, replay engine or checkpoint
authority. Other event arms, destructive cascades, consumer checkpoints,
HIBP cache/configuration invalidation and complete catalog qualification are
not implemented by this creation profile.
