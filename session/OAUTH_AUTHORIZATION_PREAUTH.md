# OAuth authorization pre-auth transaction

`PreAuthOAuthAuthorization` is a distinct, append-only purpose for the
`identity.oauth-server.authorize` journey. It is not a session-issuance,
password-recovery, transfer or provider-login transaction.

The trusted OAuth owner first validates its registered client, exact redirect
and complete typed authorization request. It supplies
`OAuthAuthorizationPreAuthScope`: issuer, environment, client ID and current
version, redirect URI and a nonzero commitment to that complete request. The
commitment must retain every supplied authorization field, including scopes,
resource, response type/mode, state, nonce and PKCE. Session does not interpret
or generate that commitment or infer redirect authority from its syntax.

The common `PreAuthBinding` retains the exact tenant, issuer origin, redirect,
flow ID, server nonce, policy/version and original timeline. The selected
pre-auth lifetime is exactly five minutes, as required by the identity
operation catalog's access contract. Remember policy and identifier commitment
are absent. An approved HTTP loopback redirect remains structurally supported;
its actual registration and policy remain the OAuth owner's responsibility.

Use only `OAuthAuthorizationPreAuthDigest`,
`NewOAuthAuthorizationPreAuthTransaction`, `OAuthAuthorizationBindings` and
`CheckOAuthAuthorization` for this profile. Ordinary transaction projection,
checking and cookie derivation reject it so a legacy adapter cannot silently
discard its OAuth scope. Existing purposes and cookie framing are unchanged.
All projections are private and deny automatic serialization and diagnostics.

## Explicit cookie issuance

`NewOAuthAuthorizationPreAuthIssuer(executor, config, scope)` selects the
existing `PreAuthIssuer` for exactly one already-validated OAuth scope.
Set its purpose/action, issuer/redirect and five-minute `FlowTTL` to match;
leave `Cookie` zero. `PrepareOAuthAuthorization` accepts trusted command,
tenant and correlation identities, with no Remember or identifier binding.
Retain its original preparation and recover the same command after uncertainty.
Do not prepare a replacement as a retry.

Only `Issue` can deliver the cookie after a fresh known committed result from
the compatible native executor. Its name is
`OAuthAuthorizationPreAuthCookieName` (`__Host-identity_oauth_authorization_flow`).
It is Secure, HttpOnly, host-only, root-path and SameSite=Lax for the top-level
OAuth journey. Its distinct name keeps ordinary login preparation from
overwriting the authorization transaction. Cookie expiry rounds down within the
original five minutes. Replay, error, cancellation, unknown or expired results
deliver no credential; `Recover` returns outcome metadata only.

## Activation boundary

Use the session PostgreSQL owner's explicitly selected
`NewOAuthAuthorizationPreAuthIssueExecutor` with the same exact scope and the
existing pre-auth/issuance histories. Every relevant native reader must support
its complete schema-4 projection before selecting it. Ordinary issuers,
preparation and native selectors stay closed to this purpose.

Neither the structural API nor cookie issuance signs an authorize context,
authenticates anyone, consumes a flow or establishes current client policy.
The original OAuth owner must bind its purpose-separated signed context to
this transaction, verify actual cookie possession, recheck current
client/version and complete request, and atomically fence original flow
state/version/expiry and one-use consumption at its selected continuation.
A signature, digest or reconstructed transaction alone supplies none of that
authority. Cookie issuance does not enable any OAuth or HTTP route.
