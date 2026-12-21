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

## Activation boundary

These APIs reconstruct and compare structural state only. They neither issue
a cookie nor sign an authorize context, authenticate anyone, consume a flow or
establish that a primary record is active. The ordinary `PreAuthIssuer` rejects
this purpose. No route or persistence profile is enabled.

Activation requires an explicitly compatible session issuer and native owner
that persist the complete scoped projection losslessly, deliver its original
cookie only after a new known commit, and atomically fence current flow state,
version, original expiry, cookie possession and one-use consumption. Replays,
unknown outcomes and recovery must never renew the flow or deliver credentials.
The original OAuth owner must then bind its purpose-separated signed authorize
context to this transaction and recheck current client/version and complete
request before the selected metadata read or authorization continuation. A
signature, digest or reconstructed transaction alone supplies none of that
authority.
