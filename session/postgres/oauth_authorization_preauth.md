# Selected OAuth authorization pre-auth consumption

## Display-only issued observation

`ObserveIssuedOAuthAuthorizationPreAuth` performs one primary point read for a
prelogin display without opening a coordinator Work. It restores the exact
original schema-4 scope and checks physical index agreement, issued state and
current version, and original exclusive expiry at database time. Run it on the
primary with a fresh statement snapshot, not an earlier retained transaction
snapshot or replica. It takes no row lock and does not mutate or renew anything.

This observation can become stale immediately. Its returned original record
is not an admission token, cookie-possession proof or user/client authorization.
The display owner must independently verify actual cookie custody and current
client/request policy. Protected effects must still use the locked selected
admission and reservation/finalization helpers in their original Work.

`ReadOAuthAuthorizationPreAuth` remains a structural history read: it deliberately
continues returning original reserved, consumed and expired records without
asserting current availability. No existing reader gains observation authority.

## Protected consumption

`ReserveOAuthAuthorizationPreAuth` and `FinalizeOAuthAuthorizationPreAuth`
select only `identity.oauth-server.authorize` with the
`identity.oauth-server.authorize.public-password-v1` schema at version 1.
They do not activate ordinary login, other OAuth operations or workload/API-key
profiles. Existing schema-4 storage and pre-auth migrations are unchanged.

The trusted OAuth owner must verify the actual original cookie, current client
and version, exact redirect and complete validated request before reserving.
Pass the same complete `OAuthAuthorizationPreAuthScope` to reading, admission,
reservation and finalization. A loaded record or signed context is not custody.

Derive `PreAuthUse` from the live sealed authorize Work. Its authenticated user
is also its actor; its record ID is the original authorize command ID, not the
browser flow ID. Tenant and authorization policy must match the original flow.
The original flow is independently identified by the immutable record and its
complete selected scope.

Both calls borrow that Work's sole primary transaction. Reserve before the
protected OAuth effects and finalize after them; abort or poison the entire
transaction on every error. Do not pass an autocommit pool or independently
begun production transaction. These helpers cannot establish Work ownership,
authenticate the browser or replace current authorization checks.

The existing locked-primary record, expiry, version, command, fingerprint and
generation checks remain authoritative. Finalization cannot renew a deadline,
release a reservation or reopen a consumed flow. Retry and ambiguous outcomes
remain with the original coordinator command and its historical receipt; this
selection adds no recovery journal or credential delivery.
