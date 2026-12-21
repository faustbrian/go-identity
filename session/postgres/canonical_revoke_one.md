# Canonical revoke-one native mapping prerequisite

`MapCommand` now recognizes the explicitly selected
`SessionCommand.CanonicalRevokeOne()` variant. It produces the existing immutable
`identity.Command` feature vocabulary, not a second serialization or fingerprint
engine. This is a mapping prerequisite only, **not an executable profile**.

## Exact selected intent

The operation/purpose remains `identity.session.revoke-one`. Selection uses the
published `session-revoke-one-canonical` schema, version 1, with the original
required session record binding.

Every existing target-record scalar is generated through the unchanged legacy
`mapRevokeSessionRecord` / `OriginalSessionFields` owner. The final binding and
operation retain the selected canonical schema. One additional field is required:

| Field | Kind | Meaning |
| --- | --- | --- |
| `lifecycle.event-id` | `FeatureText` | The original canonical nonzero `LifecycleEventID`, distinct from the original command ID |

The existing original source version remains `session.version` (`FeatureUint64`),
and the original target remains `session.id` (`FeatureText`). Mapping allocates
no event ID, reads no clock/store and neither refreshes source validity nor
infers authorization. Original record provenance, resolved policy, authority
dimensions, lookup commitment, CSRF, OTP, magic-link, MFA, trusted-device and
credential-continuation fields retain their existing framing.

The shared Kernel command codec owns canonical bytes and keyed fingerprints.
It receives the exact selected schema, binding and every mapped scalar,
including the original event ID. Exact decode/remap retains that complete input;
a changed event ID changes only its explicit field. Actual durable replay,
keyed-fingerprint and publication proof remains with the Kernel/execution owner.

## Strict decoding

The dedicated `nativeCanonicalRevokeOne` reconstructs only this target-only
profile. It requires the selected schema and exactly one canonical text event
identity. The original source is decoded through the same bounded closed
`OriginalSessionFromFields` owner, then the selected root constructor rechecks
exact target scope, event/command distinction and representable successor.

Missing, duplicate, wrong-kind, zero or noncanonical event identities deny.
Unknown/partial source fields, caller-admission extensions, foreign scope and
legacy schema cannot turn into a different mode. No source fact is dropped or
silently treated as legacy input. Public command projections remain detached.

## Execution remains closed

Legacy mapping, framing, decoders, feature registration, plan validation, Apply,
recovery and native source-validity authority are unchanged. The selected
variant cannot enter `nativeRevokeOne` / `nativeRevokeIntent`, is not added to
`Repository.FeatureOperations`, and its command plan is refused by the current
repository. No SQL, migration, event staging or outbox code changes here.

Before enabling execution, the separate native/Kernel owner must consume this
exact original event ID, actual validated receipt predecessor/successor and
original command/tenant/session binding. It must preserve existing caller and
target admission, original validity deadlines, authority locks, audit, atomic
revocation and recovery. No field or marker here supplies that authority.

Focused local tests use synthetic record/command construction only. They prove
stable mapped input, complete reconstruction, strict denial, detached projections,
unchanged legacy framing and the closed execution boundary. They do not execute
a session operation, access PostgreSQL, publish/consume an event, or establish a
live authentication, storage transition, durable replay or customer outcome.
