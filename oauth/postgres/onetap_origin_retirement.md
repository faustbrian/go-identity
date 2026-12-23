# Retiring one neutral One Tap origin

`OneTapStartService.RetireDisabledProviderOrigin` is a trusted operator path,
separate from browser Start and callback authentication. It selects only the
neutral direct-assertion service with an explicitly registered
`OneTapStartConfig.ProviderAuthority`. The default unselected service and
provider-specific profiles do not acquire this operation.

Retain the original Start command and flow IDs. Commit the real registered
connection disable with `ProviderAuthorityOperator.ApplyDisableCascade`, then
supply its original source command and cascade IDs in
`OneTapOriginRetirementRequest`. The operator must belong to the same authority
selected at startup. The configured authorization policy must allow
`identity.oauth.onetap-origin-retire` for that service actor and original
anonymous flow; existing Start/callback permissions do not implicitly allow it.

The native owner rereads the immutable disable admission before reservation
and inside the original Work. Its provider, original enabled connection epoch,
protocol version and cascade generation must match the service's original
selection. Opening sealed original custody authenticates that exact startup
profile and epoch. The sole original callback grant comes from the committed
Start journal; cleanup neither validates a browser credential nor creates a
replacement proof.

The same coordinator transaction terminalizes the existing capability,
consumes the exact issued or reserved pre-auth row against its immutable
issuance commitment, confirms capability terminality, and erases ciphertext.
It preserves the original record, cookie digest, RememberPolicy and deadlines.
Expiry does not prevent cleanup and is never extended. All errors must abort
the original Work, so no partial effects commit.

Retry the unchanged request and retirement command ID after an uncertain
result. The coordinator returns its original committed receipt even after
ciphertext erasure; another command cannot claim a second successful
retirement. Missing, foreign or erased custody fails closed. An original that a
callback or another retirement already consumed, or that was released, is not a
failure: the command journals a NotCommitted no-change outcome, which
`OneTapOriginRetirementSettled` recognises so the cascade can count it as done.
An exact retry returns that same outcome.

Only an uncertain result is retried unchanged. A Forbidden or Conflict denial
that is not settled, for example losing the race to an in-flight callback, is journaled
under its command ID and replays forever for that ID. The cascade must mint a
fresh retirement command ID for that original to reach the settled path.
Install the existing One Tap, session pre-auth/issuance, provider authority and
provider-disable cascade migrations; this operation introduces no schema.

The receipt is one local original-flow retirement checkpoint. It is not a
consumer-wide drain or acknowledgement, provider unlink, privacy deletion,
external provider outcome, or permission to issue/revoke a session.

## Draining a disabled provider

`ListDisabledProviderOrigins` authenticates the same committed disable cascade
and pages this service's unerased callback custody by flow ID, at most 32 rows
per call. It returns only originals that retirement through this service would
admit: the exact provider binding, origin, policy ID and version, start action
and lifetime. A sibling origin sharing the client, or a flow started under an
older policy, is not a target here. It makes no writes and opens no sealed
custody.

`DrainDisabledProviderOrigins` runs one such page and retires each original with
a freshly minted command. A Forbidden or Conflict denial is retried once with
another fresh command, so an original that lost a race to an in-flight callback
settles. A second such denial is reported in `Refused` for operator attention
and does not hold the cursor. The Step reports retired, settled and refused
originals and the next cursor. Any other outcome holds the cursor: an uncertain
result, or a transient failure (unavailable, cancelled, deadline) that the
kernel journals as NotCommitted, including an envelope key-provider outage or a
key the provider no longer holds. The Step then returns the request cursor
unchanged; run it again, and originals already finished settle without
new effects. A held Step returns `OneTapRetirementHeldError` naming the
original; check `errors.As` for it before any other class. It is an
`UnavailableError`, but its cause is not always transient: it can also be a
pre-reservation Forbidden or InvalidInput, or the caller's own context error.
The same `FlowID` held across retries is not an outage but a permanent
mismatch: a retired envelope key, a changed configuration or profile, a changed
`Issuance.ActorID`, a schema change, or a decrypt failure from a restricted
(FIPS) crypto mode. Before skipping it, confirm the key provider is healthy:
live callbacks or other originals still decrypt, or a fresh traversal from an
empty cursor holds on the same original. Then report it and skip it by passing
its `FlowID` as `AfterFlowID` to the next Step. A skipped original is retried by
any later traversal that starts from an empty cursor. A pre-auth
row that cannot be decoded stops discovery of its page as unavailable without
naming a target; repair it before the drain can pass it. An abandoned
uncertain command stays in progress until its coordinator lease expires; meanwhile a fresh command waits on its locks. The caller keeps the cursor; no
drain state is stored. An exhausted traversal is a local checkpoint, not a
whole-consumer acknowledgement, and does not rule out later custody writers.

## Signed-in link flows

A link start owner (`NewAssertionOneTapLinkStartService`) retires its own link
flows the same way. Install `OneTapLinkCallbackGrantMigrationSource` first:
link custody records the initiating user, discovery reports it as
`OriginUserID`, and the request must carry it. The kernel checks it against
the committed link start, so naming another user, or none, is refused.

A link owner and an anonymous owner of the same provider and client share one
selected provider binding (provider, version, client and callback mode) and
one custody table, so each owner's discovery sees the other's rows. Each owner
lists and retires only its own kind: anonymous flows carry no initiating
subject and link flows always do. A link row without a recorded user, which
only a write without the migration could leave, is counted in `Unattributed`
and skipped; it ends by expiry.
