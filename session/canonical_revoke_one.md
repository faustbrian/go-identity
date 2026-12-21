# Canonical revoke-one command prerequisite

`NewCanonicalRevokeOneCommand(binding, originalSession, originalEventID)` selects
an immutable command intent for the future canonical `session.revoked.v1`
publication profile. The caller supplies the original
`identity.LifecycleEventID`; construction never allocates a new identity, emits
an event, reads a service, executes a command or changes a session.

Select the exact descriptor returned by `CanonicalRevokeOneOperation()`:

| Field | Selected value |
| --- | --- |
| Owner | `identity/session` |
| OperationID | `identity.session.revoke-one` (the unchanged operation/purpose) |
| SchemaID | `session-revoke-one-canonical` |
| SchemaVersion | `1` |
| Record requirement | Required; the exact original session ID |

The event ID must be the canonical nonzero 22-character identity and differ from
the command ID. All existing binding, exact target scope and representable
session-version successor checks are reused from `NewRevokeOneCommand`.
Construction retains the complete unchanged immutable source, including its
separate projections. It does not impose a new current-time, fresh-login or
source-lifetime check: an expired structural record is still only intent, not
admission or evidence that revocation should execute.

`SessionCommand.CanonicalRevokeOne()` returns an owned scalar projection with
`Binding`, `Session` and `EventID`. Passing those exact values back to the
constructor retains the original intent. Changing an event ID changes selected
intent; it is not a request to recover the earlier command under another event.
Mutation of a returned projection cannot alter the command. Command diagnostics
remain redacted and implicit JSON/text serialization remains forbidden.

## Explicitly not executable yet

This is the session-module prerequisite only. Existing native mappers and
`RevokeOneRequest` admission understand the legacy `RevokeOne()` projection,
which deliberately returns false for this selected command. A legacy binding
cannot select canonical intent, and a canonical binding cannot be downgraded
through the legacy constructor. Ordinary construction and legacy projections
remain unchanged; no legacy native encoding code is modified.

The downstream native mapper must explicitly encode the exact selected binding,
complete source and original `EventID` into the existing stable command
intent/fingerprint owner, and retain them through recovery. No competing native
fingerprint or serialization engine is added here. Its executor and outbox owner
must also support the canonical envelope before this profile can execute.
They must preserve the original source-validity/authority and atomicity rules,
deny unsupported canonical publication, and retain the original predecessor and
journaled successor rather than rewriting the stored session version.

Envelope encoding, event publication/consumption, source admission, durable
revocation, recovery, storage changes and native fingerprint compatibility are
separate downstream work, not claims made by these structural command tests.
