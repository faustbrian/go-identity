# Selected canonical sibling-session revocation port

`NewCanonicalSelfRevokeOperation(config, selectedOwner)` opts into a distinct
`CanonicalSelfRevokeOwner` while retaining the existing ordinary-cookie
`POST /v1/session/revoke-one` operation. Set `config.Native` to nil: competing
legacy and selected owners are rejected. The selected owner is borrowed and
must be bounded and concurrency-safe.

The strict body remains exactly `sessionID` and positive string
`expectedVersion`. Original cookie, trusted HTTPS Origin, stored-session
`X-CSRF-Token`, rate admission, deadlines, redacted response and original command
recovery are unchanged. Neither an event ID nor a command ID is accepted from
wire input. The transport still generates the command ID once per invocation.

The selected owner first performs the same original primary caller, CSRF,
target ownership/version and current policy checks as the legacy owner. It then
calls `CanonicalSelfRevokeAdmission` once with its derived subject and bounded
context. The adapter invokes the existing subject admission callback before
allocating one distinct `identity.LifecycleEventID`. Denial, repeated admission,
allocation failure or expiry returns no new usable identity. Calling the
callback is not authentication, native permission or proof of a committed
revocation.

After successful admission, the owner must retain that exact event ID and
original command ID in `session.NewCanonicalRevokeOneCommand`, then use the
selected opaque cookie preparation and actual native executor. It must not
convert a legacy admitted command or request another identity after ambiguity.
The existing handler invokes the owner once and never retries execution. The
original recovery projection remains available on an unknown result without
claiming success or deleting the caller's cookie.

The default `NewSelfRevokeOperation` and legacy owner remain unchanged. This
additive leaf port supplies neither native session authority nor event
publication, a cache consumer checkpoint, invalidation, acknowledgement or
external delivery. Reference/native composition must supply those separately;
in particular, structural lifecycle envelopes alone cannot authorize cache
consumer completion.
