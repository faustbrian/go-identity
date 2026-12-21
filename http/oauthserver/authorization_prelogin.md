# Selected signed authorization before login

`NewFeatureWithPublicAuthorizationPrelogin` selects only the existing public/Basic
code/S256 browser profile plus the actual root `AuthorizationPreloginService` and
shared `AuthRateLimiter`. Construct that service from the published original
native issuer/display/consume owner and existing signing lifecycle first. No
caller-supplied OAuth engine, signer, persistence callback or replay cache is
accepted by this HTTP configuration. Other constructors remain unchanged.

For an anonymous **managed** browser request, `GET /oauth2/authorize` returns
`login_required`, `authorize_context` and `expires_at` only after original native
commitment and signing. It sets only the separate Secure/HttpOnly/Lax root-scoped
`__Host-identity_oauth_authorization_flow` cookie, never a login session. Configured
legacy clients retain the existing bare `login_required` response. Authenticated
authorization keeps its original path. No UI or provider callback is introduced.

The initial request retains the existing selected public consent syntax. Original
flow issuance additionally uses the existing anonymous auth admission before
entropy or durable work. The native action and five-minute deadline are fixed;
the signed deadline rounds down and neither transport nor login renews it.
Cookie delivery is clamped again to remaining signed lifetime after issuance.
Errors, cancellation, invalid delivery time, historical or uncertain outcomes
return no cookie, context or partial native metadata.

For prelogin client display, send the original flow cookie and exactly one
`X-OAuth-Authorize-Context` header to
`GET /v1/oauth-server/client-get-public-prelogin?clientID=<managed-client-id>`.
The signed credential is never a URL parameter or bearer access token. The
catalog's original shared `rate.auth` IP budget applies before native display.
The native owner checks actual cookie possession, current registration and
original issued state/expiry. The response is only `client_id`, without class,
owner, redirect, resource or scopes, and grants no completion authority.

After genuine password login, `POST /oauth2/continue` accepts exactly
`client_id` and `authorize_context` as its selected login-resume body. It requires
the original OAuth flow cookie, current host-session cookie, exact issuer Origin
and actual `X-CSRF-Token`. Client, request, tenant, account, nonce, redirect, scopes,
state and PKCE cannot be replaced. The root/native owners atomically consume the
original flow into the existing consent interaction; this does not approve it.

Then use the unchanged consent body (`client_id`, `continuation`, `approve`, and
optional narrowing `scopes`) on the same route. Mixed login/consent bodies are
rejected. Consent/code/S256 exchange and historical recovery remain with their
original owners. Silent, account-set and fresh-authentication variants are not
implicitly selected by this constructor.

Every response is bounded and no-store, with no-referrer behavior. Do not log
context, cookies, CSRF, codes or other credential-bearing request/response data.
The router's exact OpenAPI snapshot includes the selected discriminated bodies,
minimal display and credential channels. HTTP-unit persistence doubles prove
transport behavior only; a Reference integration consumer must supply real native
issuance, signing, login, atomic effects, denial, recovery and bearer UserInfo.
