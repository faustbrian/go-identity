# Signed public authorization before password sign-in

`ComposeStoresWithOAuthPublicOIDCPrelogin(configuration, dependencies, selection)`
explicitly selects the existing managed public, default-subject, openid-only
issuer with original signed authorization prelogin. The selection is the native
`oauthpostgres.AuthorizationPreloginConfig`: a permitted service actor and retained
dedicated cookie lookup keys with one active version. Keep those keys and the
original issuer/envelope configuration for the original transaction and recovery
retention periods.

Configure the existing `OAuthPublicOIDC.SigningAuthority` for the required
five-minute authorization lifetime before installing and publishing keys. Startup
fails closed when the issuer or selected native owner cannot support the bound.
Apply the existing public issuer/session histories; there is no additional
Reference migration or replay store. Confidential, additional-claim, account-set,
silent and fresh-authentication profiles are not implicitly selected.

`HTTPOAuthPublicOIDC` separately enables the existing public OAuth/OIDC routes:

1. An anonymous managed-client `GET /oauth2/authorize` returns `login_required`,
   `authorize_context` and the original `expires_at`, plus the Secure, HttpOnly,
   host-only `__Host-identity_oauth_authorization_flow` cookie. The configured
   legacy client retains its ordinary bare `login_required` response.
2. `GET /v1/oauth-server/client-get-public-prelogin?clientID=...` takes that cookie
   and `X-OAuth-Authorize-Context`. It returns only `client_id`, subject to current
   registration and the original issued, unexpired transaction. Never put the
   context in a URL. The existing shared authentication IP budget applies.
3. Use ordinary password preauth/sign-in. Its distinct `__Host-identity_flow`
   cookie does not replace the OAuth flow cookie or extend its deadline.
4. `POST /oauth2/continue` with exactly `client_id` and `authorize_context`, the
   OAuth flow cookie, current ordinary session cookie, same-origin `Origin` and
   original session `X-CSRF-Token` atomically consumes the original transaction
   and creates the existing consent interaction. Its expiry cannot exceed the
   signed original expiry. Missing/revoked authority and replay deny without
   delivering or renewing custody.
5. Continue ordinary consent with `client_id`, `continuation`, and `approve`,
   then exchange the returned code with its original S256 verifier. The existing
   bearer UserInfo locator/current-authority owner is retained.

For Go consumers, `features.OAuthAuthorizationPrelogin()` obtains a no-I/O handle
with `Begin`, `ClientGetPublicPrelogin`, and `Authorize`. Each call joins graph
initialization, tenant, deadline and shutdown admission. `RecoverAuthorization`
accepts only the original authorize command and current browser custody and
delegates to the existing native coordinator. Recovery returns historical outcome
metadata only; it cannot execute, disclose a continuation/code/token, or renew
the transaction. Closing the graph closes admission through retained handles.

The opt-in integration test
`TestReferencePostgresPublicOIDCAuthorizationPreloginHTTPS` uses a fresh owned
PostgreSQL18 cluster. Set `IDENTITY_REFERENCE_POSTGRES_ROOT` to its mode0700 root
with `data` and `socket` children and `IDENTITY_REFERENCE_POSTGRES_PORT` to its
unique loopback port. The selected test checks the private socket's exact data
directory and unused audit roles before the existing fixture creates databases.
It requires the `postgres` role and empty `identity_test` bootstrap database, and
does not use Valkey or any external provider. Its finite journey includes real
password sign-in, origin/CSRF/revoked-session denial, required-audit rollback,
atomic consumption, original recovery, consent/S256 exchange, and independent
ID-token and bearer UserInfo verification.
