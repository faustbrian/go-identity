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

## Explicit caller preparation

`SessionService.PrepareCanonicalRevokeOne(originalGetResult, selectedCommand)`
retains the already-selected command, including its original event ID, in an
opaque `RevokeOneRequest`. It applies the same configured-reader provenance,
original caller lifetime/deadline, tenant/user/audience, actor and complete
same-ID session checks as legacy `PrepareRevokeOne`. A valid nonfresh caller may
still prepare ordinary logout. Preparation does not reread a source, authorize
execution, replace the target with the caller or renew admission.

For the cookie profile, `PrepareCanonicalRevokeOneWithCSRF` additionally checks
and retains the original synchronizer token against the original cookie caller
and the exact state-named trusted key. The executor must independently select
its trusted key and recheck this custody on its protected transaction. No raw
token or key belongs in canonical command fields, audit or recovery records.

Legacy preparation rejects canonical commands, and canonical preparation rejects
legacy commands. Neither API upgrades an admitted legacy request. The command
returned by the selected request still exposes only `CanonicalRevokeOne()`, not
`RevokeOne()`. Existing sign-out defaults and legacy behavior are unchanged.

## Explicitly not executable yet

This is the session-module preparation prerequisite only. Native execution must
explicitly support the selected request; legacy native request decoding rejects
it. A legacy binding cannot select canonical intent, and a canonical binding
cannot be downgraded through the legacy constructor.

The downstream native mapper must explicitly encode the exact selected binding,
complete source and original `EventID` into the existing stable command
intent/fingerprint owner, and retain them through recovery. No competing native
fingerprint or serialization engine is added here. Its executor and outbox owner
must also support the canonical envelope before this profile can execute.
They must preserve the original source-validity/authority and atomicity rules,
deny unsupported canonical publication, and retain the original predecessor and
journaled successor rather than rewriting the stored session version.

Event publication/consumption, native execution admission, durable revocation,
recovery and storage changes remain separate downstream work, not claims made
by the command and in-memory preparation tests.
