# Selected browser bearer authorization

`NewBearerAuthorizeOperation` selects only the browser AUTHORIZE leaf. Its
`Authorize` callback adapts the native `BearerAuthorizer.Authorize`: copy the
input's `Source`, `CSRF`, `Origin`, `Network` and `Intent` without changing their
custody, then return its `Receipt`, `Authorization` and `Replayed` fields. The
native owner alone proves current source authentication, synchronizer possession,
freshness, non-impersonation, permission, keyed command identity and commitment.

Configure the exact initiating browser origin and original host-cookie policy,
the separate trusted `BearerIssuanceTarget`, shared secret IP limiter and prompt
clock. Select cookie CORS with `Content-Type`, `X-CSRF-Token` and
`Idempotency-Key` allowed. Do not expose bearer headers on this operation.
Dependencies are borrowed and must outlive requests. Construction mounts nothing.

The strict JSON body has exactly these fields:

```json
{"sessionID":"original-session","sessionVersion":7,"audience":"configured-audience","origin":"https://configured-target.example","lifetimeSeconds":300,"transport":"body"}
```

`transport` is `body` or `response-header`; it must match the configured target,
as must `audience` and `origin`. The request also needs the original cookie,
exact initiating `Origin`, stored `X-CSRF-Token` and one original unmodified
16..128-byte `Idempotency-Key`. No bearer, pre-auth, alternate transport, URL,
query, form or trailer channel substitutes for them.

Only a newly acknowledged exact committed native result returns HTTP 200 with
`continuation`, `expires_at` and fixed `issue_path` `/v1/session/bearer-issue`.
This reveal-once continuation is not the bearer. All responses are no-store;
no cookies, session versions or bearer headers are issued. Replay, denial,
expiry and unknown outcomes never reveal or recover credentials. Reconcile an
unknown outcome through the native owner's original command; do not retry an
HTTP request to obtain secret output.

The leaf uses the incumbent pipeline and bearer-response protection. Its
synthetic-port tests prove transport behavior only, not native authorization,
database commitment, token issuance or genuine Reference composition.
