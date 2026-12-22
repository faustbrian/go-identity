# Old-address-confirmed email change

`EmailConfiguration.CurrentAddress` selects the native current-address change
profile for the graph's `Change` slot. The old primary must confirm a link
before any new address is attached. It requires `Change` with `Keyed` custody,
`RequirePrimaryAddress`, no resend, no stored-locale link and no TOTP or OTP
change. The graph borrows Change's delivery owner, renderer and resolver;
select the old-address link with an HTTPS `Endpoint` and a graph delivery
template whose sensitive `link` URL variable carries the token. Change's
`Lifetime` applies to both links. Nil keeps the notify-only change profile.

`HTTPEmailRequests.CurrentAddressChange` is the separate opt-in for the
keyed browser stages on `POST /v1/email/change-request`. It excludes
`ChangeRequest`; select `ChangeConfirm` for the final promotion. With the flag
off, no current-address stage is mounted.

| Stage | Body | Result |
| --- | --- | --- |
| Start | `proofID`, `newAddress`, `callback` | 202, `proofRequired: current_address`, `candidateID` |
| Continue | `proofID`, `token`, `candidateID` | 202, `proofRequired: new_address` |
| Promote | existing `/v1/email/change-confirm` | 200, confirmed |

Both stages need the session cookie, exact HTTPS Origin, stored `X-CSRF-Token`
and an `Idempotency-Key`. Each takes its own fresh action-bound password proof.
Start delivers a challenge only to the verified primary and attaches nothing.
Continue consumes that challenge in the same transaction that attaches the
candidate as pending and queues the new-address link. Promotion replaces the
primary, invalidates identifier sessions and notifies the old address once.

Continue is bound to the same user, not to the browser session that started
the change. It needs that user's fresh proof, the token from the old mailbox
and the candidate, so the user may continue from another signed-in session.
Another user or tenant presenting the token and candidate is denied.

If the new address was taken by someone else after Start, Continue fails with
a conflict and so reveals that the address is in use. This is accepted: it is
reachable only after a fresh proof and possession of the old mailbox.

A matching retry of either stage returns the original result without
consuming another proof. A different candidate, another tenant, a spent or
expired challenge, a foreign Origin or a missing CSRF token is denied without
attaching anything. Responses carry no session, cookie, token or mailbox.

```go
c.Email.CurrentAddress = &reference.EmailCurrentAddressConfiguration{
    Endpoint: origin + "/email/current-address", TemplateID: "email-current-address", TemplateVersion: 1,
}
c.HTTPEmailRequests = &reference.HTTPEmailRequestsConfiguration{
    CurrentAddressChange: true, ChangeConfirm: true, Origin: origin, ActorID: actor, PolicyRevision: revision,
}
```

`FeatureSet.EmailCurrentAddressChange` returns the same stages under the graph
lifetime guard; `FeatureSet.EmailChange` keeps the promotion owner.

## Consumer verification

`TestReferencePostgresEmailCurrentAddressHTTPS` runs actual signup, signin,
cookie password proofs, both keyed stages over HTTPS, queued delivery to each
mailbox and change-confirm promotion. It checks Origin and CSRF denial, exact
retries, a wrong candidate, a foreign tenant on the graph owner, a second
same-tenant user presenting the token and candidate without consuming
anything, a spent old-address token, exactly one old-address notice after
promotion and after a confirm replay, the replaced primary, revoked sessions
and a fresh signin with the new address. `TestReferencePostgresEmailCurrentAddressExpiredHTTPS` checks that
an expired challenge attaches nothing. The starting primary flag is explicit
fixture data; every tested effect comes from the graph. Run from this module
with a task-owned PostgreSQL 18 fixture:

```sh
go test -p=1 -tags=integration -count=1 -run '^TestReferencePostgresEmailCurrentAddress(Expired)?HTTPS$' .
```

This is selected composition proof, not real-provider delivery or a UI.
