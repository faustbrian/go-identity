# Canonical family revocation envelope

`LifecycleSessionFamilyRevokedV1` selects `session_family.revoked.v1` and
`LifecycleAggregateSessionFamilyV1` selects the opaque `session_family` aggregate.
`LifecycleSessionFamilyRevokedPayloadV1.BeforeVersion` is positive and less than
the maximum uint64; `AggregateVersion` is its immediate successor. The payload
contains only `revoked: true` and `before_version`. The single-session payload
and every other typed payload must be zero.

Construction and parsing are structural only: they allocate no event ID, attest
no service actor, revoke no family and establish no commit or cache checkpoint.
The original native family owner must admit the current actor, retain the exact
original command/event and expiry, perform the family transition and stage this
event through the existing Kernel Work and outbox. Cache application must match
that retained native evidence; an envelope alone cannot authorize invalidation.

The existing canonical CBOR bounds, original-byte ownership, major-version
rejection and additive-minor preservation apply. Known foreign payload markers
reject at every minor. The revocation wire shape matches the existing
single-session shape, but its schema, aggregate and typed payload are distinct.
This does not change any existing event bytes or activate native publication.
