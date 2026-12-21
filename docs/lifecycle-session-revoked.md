# Canonical single-session revocation envelope

The root `LifecycleEnvelopeV1` contract supports the catalog event
`session.revoked.v1` with aggregate kind `session`. This is a structural
publication contract, not a revocation service or proof of a committed effect.
It does not change native session records, access checks or the existing scalar
journal events.

Use the existing `LifecycleEventID` to retain the original admitted canonical
event identity. It is a nonzero 128-bit ID in canonical 22-character unpadded
base64url form, distinct from `CommandID`. A retained scalar journal event's
64-hex identity is not this profile and must not be cast or truncated into it.
Retries retain the original event ID, command, actor, policy, occurrence time
and actual native transition; parsing cannot establish their provenance.

Set `Schema` to `LifecycleSessionRevokedV1`, `SchemaMajor` to 1,
`AggregateKind` to `LifecycleAggregateSessionV1`, and the session's opaque ID
in `AggregateID`. `SessionRevoked.BeforeVersion` is the positive native
revocation predecessor; `AggregateVersion` is its immediate successor.
Zero, overflow and version gaps are rejected. The successor is the journaled
revocation transition, not the unchanged version in the stored session payload.
Every other typed payload arm must be empty. Actor metadata uses the existing
supported actor kinds without creating new publication or access authority.

The payload is exactly `revoked: true` and `before_version: <uint64>` at minor
version zero. The marker is fixed by the schema; there is no caller-defined
reason, bearer, cookie, device label or session-family payload. The codec uses
the existing bounded deterministic CBOR envelope. Unknown additive minor fields
are ignored semantically and retained byte-for-byte; unknown majors, malformed
or noncanonical bytes, and known foreign payload markers are rejected for the
caller's reconciliation path. Existing arms likewise reject the `revoked`
marker at every minor version, whether its Boolean value is true or false.

Downstream native publication must first pin a published root revision that
contains this arm and preserve the original admitted event identity and
authoritative transition. This contract does not supply a native mapping,
transaction plan, outbox, checkpoint, freshness evidence or consumer effect.
