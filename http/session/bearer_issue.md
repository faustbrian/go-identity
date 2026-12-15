# One-time session bearer delivery

`NewBearerIssueOperation` contributes only `POST /v1/session/bearer-issue`.
It does not register a route, authorize a browser session, create a capability,
issue a credential, or implement a command store. Combine its descriptor with
the other selected `identity/session` descriptors through the existing feature
and router constructors. Do not select this operation until a real native
bearer-issuance owner is configured.

Configure one exact trusted HTTPS `Origin`, the existing host/proxy network
policy, one fixed `session.BearerTransport`, the shared secret IP limiter and a
bounded native `Issue` callback. The callback receives the same trusted
`identityhttp.NetworkFacts` as IP admission, separately from
`session.BearerIssueRequest`; the JSON caller cannot select the host-mapped
tenant, network identity or effective Origin. A different permitted browser
origin can call the API only when the root router's explicit CORS route policy
also permits it.

The native owner must verify the continuation's exact tenant, subject, source
session/family and authority versions, authorization decision/version,
audience, Origin, lifetime, transport and original command. It owns current
authority, the verified command/subject rate decision, capability reservation,
protected mutation, finalization and unknown-outcome reconciliation. Its
successful typed result must contain the original reveal-once bearer only
after a newly acknowledged durable commit. Denied, expired, replayed and unknown
outcomes must not return credential custody. The transport does not infer a
commit from a token, retry the owner, or recover an earlier secret response.

Send exactly one `application/json` object with only a `continuation` string
(32–4096 visible ASCII bytes) and one exact `Origin` header. Ambient cookies
are ignored. `Authorization`, `Proxy-Authorization`, `Idempotency-Key`, request
transport overrides, query values, forms and trailers are rejected. Parsing
uses the existing shared bounded strict decoder, and all responses are
`Cache-Control: no-store`; no response sets a cookie.

With `session.BearerTransportBody`, success is a JSON object containing exactly
`token_type: "Bearer"`, `access_token` and `expires_at`. With
`session.BearerTransportResponseHeader`, success has no body and uses exactly
`X-Identity-Session-Bearer` and `X-Identity-Session-Bearer-Expires-At`.
Expiry is the original owner-supplied UTC RFC 3339 timestamp, not a renewed
lifetime. The returned transport must match the configured profile.

For cross-origin calls, use the existing root `CORSBearerCredentials` route
policy with the exact selected Origin, POST method and `Content-Type` allowed
header. Only the response-header profile selects the two exact bearer response
header names in `ExposedHeaders`; the body profile exposes neither. The
operation itself creates no CORS grant, and preflight does not call issuance
or rate admission. No configuration may grant ambient browser credentials.

The transport tests exercise real feature/router/OpenAPI composition while
replacing only the native authority and rate boundaries. They prove transport
custody, not durable production issuance or completion of M38.
