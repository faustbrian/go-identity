# Canonical family revocation intent

`NewCanonicalRevokeFamilyCommand` selects one structural family revoke command
with the exact original `LifecycleEventID`, family binding and expected version.
It keeps the existing `identity.session.revoke-family` purpose and selects the
distinct `session-family-revoke-canonical` schema. The event is supplied once by
the owning admitted flow and must be distinct from the original command ID.
The constructor allocates no identity and emits no lifecycle message.

Scope and checked successor rules match `NewRevokeFamilyCommand`: zero and
maximum expected versions deny; the last representable successor is allowed.
The command is immutable and redacted. Its scalar `CanonicalRevokeFamily`
projection cannot be obtained through the legacy `RevokeFamily` projection,
and neither schema silently selects or downgrades to the other.

This root contract does not authenticate a user, authorize a family mutation,
read primary state or admit a retired credential. The original durable owner
must retain current policy/ownership/version fences, mutate only the exact
family, and commit its original audit, lifecycle and command receipt in one
Work. Exact retries belong to that sole owner. No session is created, rotated,
refreshed or made valid by construction.

Native canonical publication and retained family cache confirmation require
their separately implemented Kernel, session/postgres and original outbox
owners. An older native mapper must reject this selected variant; it must not
convert to a legacy family command and discard the original event. This
prerequisite alone activates no native execution or cache consumer.
