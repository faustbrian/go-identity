# Selected canonical sibling-session revocation

Set both `Session.CanonicalLifecycleHistory = true` and
`HTTPSession.CanonicalSelfRevokeLifecycle = true` to select canonical
`session.revoked.v1` publication on the existing ordinary password-cookie
`SelfRevoke` profile. The existing session, native CSRF, own-device inventory,
current policy and atomic rate dependencies remain required. This profile does
not enable another authentication method, current-session signout, set
revocation, active-account flow or cache consumer.

The route remains `POST /v1/session/revoke-one`; its strict body remains exactly
`sessionID` and string `expectedVersion`. Cookie, Origin, stored-session
`X-CSRF-Token`, rate admission, private response, cookie custody and recovery
wire are unchanged. The transport owns its original command ID. The separately
selected public HTTP admission port allocates one distinct original event ID
only after successful original subject admission. Neither identity is a client
input, and no retry requests another event ID.

The Reference owner shares the original primary caller, exact stored proof,
target ownership/version, current policy and absolute-deadline checks. Only
after that original admission does it construct
`session.NewCanonicalRevokeOneCommand` with the exact returned event ID and use
`PrepareCanonicalRevokeOneWithCSRF`. It never converts an admitted legacy
request. The existing public `CookieRevokeOneExecutor` owns current source and
target authority, locks, mutation, journal, audit and canonical-capable outbox
on one Work. A callback is rate admission, not native execution authority.

The actual native journal successor and retained command produce the canonical
envelope; the original stored session payload/version is not rewritten into the
successor. Unknown outcomes preserve original command recovery and cannot be
reported as successful revocation or trigger execution retry. An already-revoked
owned target remains a separately authenticated no-op and creates no second
durable command or event.

Canonical envelope tenant, actor, target and correlation IDs must satisfy the
published canonical22 contract. Configured noncanonical tenants are rejected
without normalization; the public native owner validates the complete selected
intent before reservation. Other explicitly selected legacy directory profiles
are unchanged.

## Migration ownership and disabling runtime

The selected catalog reuses `identityoutbox.CanonicalLifecycleMigrationSource`
and the existing `identity_outbox` ledger, including the native
nontransactional unique-index step. Install that public source with the existing
native migration runner after the Reference infrastructure prefix. Reference's
transactional migration command must not merge or skip the native steps.
Readiness requires the exact selected history and live catalog objects; native
execution additionally denies missing canonical writer/index support.

Velocity publication and session publication use one shared immutable outbox
history selector, not another installation or event authority. Selecting both
does not duplicate sources or guards. To disable runtime, clear
`HTTPSession.CanonicalSelfRevokeLifecycle` before disabling `SelfRevoke` or the
HTTP graph, while retaining `Session.CanonicalLifecycleHistory = true`. Retain
installed history even when no session route publishes canonical events.

The default flag remains false: legacy command/request schema, route behavior
and scalar publication are unchanged. No new SQL mutation, migration, module,
authority, cache invalidator, inbox, checkpoint or acknowledgement is created.
Canonical cache event consumption remains a separate public native prerequisite;
this selected publication profile does not claim cache adoption or external
event delivery/consumption.
