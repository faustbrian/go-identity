# OIDC workflow HTTP

Optional Go 1.27 transport for native explicit-self linking and existing-account
signin, plus independently selected public provider discovery. Importing this
module exposes no routes. Construct `NewFeature` with the
exact selected `LinkStart`, `SigninStart` and/or `Callback` configuration and
contribute it to `identity/http` composition. Native owners supply persistence,
protocol and authentication; these handlers supply transport, not new engines.

## Generic OAuth2 UserInfo query transport

For `oauth.NewOAuth2UserInfoProvider`, copy its immutable
`provider.OAuth2Profile().Details` into `Config.OAuth2` and
`SigninStartConfig.OAuth2`, and pass the same `provider.Profile()` used by the
native owner. This explicitly selects its strict same-origin HTTPS
authorization/token/UserInfo profile: confidential `client_secret_post`,
code/query/S256, positive integer subject and positive token expiry. No OIDC
nonce, ID token, vendor token policy or endpoint exception is inferred.

The configured `<origin>/v1/oauth/callback` must be distinct from all other
configured providers' redirects. Callback `iss` is forbidden for this profile;
the exact trusted route and original native state bind the provider instead.
Link initiation still needs the current cookie, synchronizer and exact Origin.
Signin still needs the original preauth flow/device cookies and Remember
policy. Only fresh committed signin delivers session credentials; denial and
replay never do. A nil `OAuth2` field retains the existing strict OIDC profile.

The Reference [generic OAuth2 walkthrough](../../reference/OAUTH2.md) composes
these selections from one configured provider and the existing opt-in flags.

## Two-origin OAuth preview signin

On production, explicitly select `NewProxyForwardFeature` for the one exact
provider `GET /oauth2/callback/proxy`. Register that HTTPS callback with the
provider in query mode. Supply the native production callback and original
transaction rate source, the shared provider limiter, and a counted and audited
risk evaluator built with `Policy.WithOAuthProxyForward()`. Only acknowledged
fresh native forwarding can produce an empty 303 to the exact registered
preview endpoint. A POST is not a provider callback alias.

On the preview deployment, mount `NewProxyPreviewBrowserHandler` at the
separately configured HTTPS endpoint. Select the original native preview
completion service and the same cookie, device and synchronizer policies used
for ordinary signin. Use a distinct same-origin success URL. The GET landing
requires direct TLS and serves only a fixed, hash-authorized relay. The relay
removes the encrypted fragment before making a same-origin POST. Only a fresh
native result with the original browser and delivery deadline can return empty
204, set the preview authentication and CSRF cookies, and expire the used flow
cookie. No acceptance relies on cross-origin script access, referrer fallback,
or a provider token reaching the preview. For unusual server setups the same
GET and POST boundaries are separately available as `NewProxyHandoffLanding`
and `NewProxyPreviewHandler`.

The application must bind the original preview browser before navigating to
the provider. Do not log callback queries, handoff redirect headers, completion
bodies or cookie values. The transport never retries uncertain provider work
or discloses a new session from a replay.

## Google One Tap redirect-button transport

Select `NewOneTapRedirectStartFeature` and/or
`NewOneTapRedirectCallbackFeature` instead of the popup variants on the same
canonical routes. Start accepts an exact same-origin JSON button request with
its retry key and signed initiating device. On a fresh commit, it returns a
detached GIS launch projection and the original callback-path cookie.

The callback accepts the Google HTML form with the original frontchannel
cookie, canonical `state`, signed credential and matching `g_csrf_token`
cookie/value. Install the router's `CORSOneTapRedirectNavigation` for the
exact configured tenant destination; it grants no cross-origin script access.
The callback does not require the Lax device cookie or trust sender `Origin`
or `Referer`. Neither transport adds UI, retries an uncertain mutation, or
reissues cookies on replay.

## Google One Tap popup transport

`NewOneTapStartFeature` opts into the canonical keyed start POST and
`NewOneTapCallbackFeature` opts into the separate credential callback POST.
When exposing both, combine their operations under the single feature ID
`identity/oauth/onetap`. Configure the exact HTTPS origin, the matching tenant
and signed device policies, the existing provider rate owner, and native Start
and Callback adapters. The package does not load Google scripts or own UI.

Start accepts one bounded prompt or popup-button selection and the caller's
Remember choice, not a provider or redirect override. A fresh native commit
returns the approved GIS options, client ID, nonce, flow ID and expiry; only
that response sets the original flow cookie. Retry uncertain Start only with
the same key and unchanged input. A replay does not issue another cookie.
A deliberate new Start may replace a previous flow cookie; that cookie never
selects or authorizes the new request.

Callback takes the returned flow ID, the original flow and device cookies,
and Google's `credential` and matching `g_csrf_token` cookie/body value.
See [Google's server-side verification guide](https://developers.google.com/identity/gsi/web/guides/verify-google-id-token)
for the double-submit protocol. Only fresh native sign-in returns a session
cookie and a separate synchronizer cookie. No credentials are returned in
JSON or on replay; unknown outcomes require native receipt recovery. These
routes do not select redirect mode, signup, or account linking.

## Provider-neutral direct assertion callback

For callback-only generic OIDC direct assertions, retain `NewOneTapStartFeature`
and select `NewAssertionOneTapCallbackFeature(OneTapAssertionCallbackConfig{...})`
with the matching neutral native owner. The closed JSON and opaque
`g_csrf_token` cookie/body name are retained; they select no vendor semantics.
Exact configured issuer/client, original nonce/browser and current account/MFA
authority remain native. No code exchange, email identity mapping, signup,
linking, redirect or MFA bypass is selected. Existing Google constructors reject
generic providers. See [the complete selected walkthrough](../../reference/onetap_assertion.md).

### Signed-in explicit link

Set `OneTapStartConfig.StartLink` with `SessionCookie`, and
`OneTapAssertionCallbackConfig.Link` with `RecoverLink`, to serve the native
signed-in link on the same two routes. The `X-CSRF-Token` header selects link
mode and then requires the original session cookie; without a valid session
and token the request is refused and never falls back to sign-in. A session
cookie without the header is ignored, so a stale cookie cannot turn a sign-in
into a link. Start binds the flow to that session's user and the callback
links the provider identity to that user, answering
`200 {"status":"linked","commitOutcome":"committed","commandID":...}` on
commit and 202 while in progress or unknown; it never sets a session, CSRF or
flow cookie. After a 202 or a lost answer, repeat the same callback within the
flow's lifetime: a link already committed for the flow answers 200 from
`RecoverLink`, which is bound to the original flow cookie because the link
ends the session that started it; it is never shown as a refusal. The native owners authenticate the session and token.

## Public configured-provider catalog

`NewProviderListFeature(ProviderListConfig{Network: network, Catalog: catalog,
Rate: safeRate, MaximumDuration: time.Second})` selects only
`GET /v1/oauth/provider-list`. Supply the actual immutable
`providers.NewCatalog` snapshot built from the same selected native providers
and the existing shared `identityhttp.SafeRateLimiter`; no signin, link,
callback, session reader or PostgreSQL owner is required. Contribute the feature
to `identityhttp.NewDocumentedHandler` or `NewSelectedHandler`. The independent
`NewProviderListHandler` exposes the same transport without feature composition.
Omitting this feature leaves its route and advertised capability absent.

Use an allowlisted HTTPS public or tenant host and a required canonical decimal
`limit` from 1 through 100. Omit `cursor` for the first page; otherwise send the
nonempty opaque `nextCursor` unchanged with the same limit and catalog snapshot.
No implicit limit is selected. A successful response contains only:

```json
{"page":[{"id":"github","displayName":"GitHub","supportedModes":["authorization_code"]}],"nextCursor":"opaque-continuation"}
```

The exhausted page omits `nextCursor`; an empty catalog returns `{"page":[]}`.
Only configured native-supported modes are advertised, not planned providers,
signup, direct-token signin, refresh or logout. Client IDs, secrets, issuer and
other endpoints, scopes and raw profiles are never returned. Responses are
bounded, no-store/nosniff JSON and never issue cookies or redirect.

This public read requires no Origin, CSRF token or session. Ambient cookies are
ignored; Authorization, Idempotency-Key, bodies, trailers and extra query
selectors are rejected. Exact routes do not enable HEAD or aliases. Malformed
input returns 400, native denial 403, unknown host 421, exhausted rate 429 and
unavailable/canceled authority 503, without raw diagnostics. The existing shared
safe-rate owner supplies its IP100/minute policy, known-unavailable IP20/minute
emergency policy and mandatory degradation events. Only a known rate denial
emits its ceiling-seconds `Retry-After`; catalog failures invent no retry delay.
The server still owns raw IO and write deadlines, and borrowed owners must
honor the configured whole-operation deadline.

### Optional provider-list localization

Set only `ProviderListConfig.Localization` to select public translated denial
messages. Supply `ProviderListLocalizationConfig{Catalogs: catalogs,
DefaultLocale: "en"}` using `i18n.NewCatalog`. Each catalog's messages use this
module's exported `ProviderListInvalidRequestMessage`,
`ProviderListDeniedMessage`, `ProviderListRateLimitedMessage`, and
`ProviderListUnavailableMessage` IDs. All four need parameter-free default-locale
translations; other locales may omit a message and fall back to that default.
Catalogs are trusted public text and frozen at handler construction. Replace
translations by constructing a new handler; never include provider diagnostics,
credential data, cursor text or enumeration state in a template.

With this explicit opt-in, only 400, 403, 429 and 503 provider-list responses may
add a JSON `message` alongside the unchanged machine `error`. They remain
`application/json`, retain their status and existing `Retry-After`, and vary on
`Accept-Language`. A rendered message has `Content-Language` equal to its actual
catalog locale, including message fallback. Successful pages and other errors
remain unchanged. The generated operation documents only the selected profile.

The public route uses one `Accept-Language` field (at most 4096 bytes and 32
ranges), then the configured default. Regional lookup, weights and exclusions
are owned by `identity/i18n`; duplicate fields, malformed or duplicate ranges
use the default. Explicit exclusion of every supported locale, cancellation,
or an oversized serialized message retains the machine-only response without
`Content-Language`. No locale is stored, no cookie is read or written, and no
session preference or signin handler participates. Nil localization preserves
the original exact machine-only response and wire contract.

## Linked account list

Select `NewAccountListFeature` separately from OAuth signin, linking and
provider discovery. It contributes `GET /v1/account/list` and its OpenAPI
operation. Pass the original cookie policy, primary session reader, native
identity `AccountService`, and shared `rate.safe` limiter. No provider client
is needed to list existing links.

The authorized response is `{"accounts":[{"accountID":"account-1","provider":"oidc","version":1}]}`.
Accounts hidden by native policy are omitted. An empty list is `{"accounts":[]}`.
This read never returns provider subjects, issuers or credentials, issues a
cookie, or refreshes a session.

## Local linked-account unlink

Select `NewAccountUnlinkFeature` with the ordinary HTTPS cookie session, its
native synchronizer keys, the matching password-proof reader, and the keyed
secret limiter. It contributes `POST /v1/account/unlink` under the `identity`
feature owner. Send `Origin`, `X-CSRF-Token` and one `Idempotency-Key` with
`accountID`, `expectedVersion`, `proofID` from password verification for
`identity.account.unlink`, and `revokeProvider: false`. This profile rejects
requests for remote revocation.

A successful response reports `localOutcome: "unlinked"`,
`providerOutcome: "not_requested"` and the committed version. It issues no
cookie or provider credentials. Unlink invalidates the initiating session;
sign in again as the same user and repeat the original body and key to read
the retained result without executing a new unlink.

## Owned provider account info

Select `FeatureConfig.ProviderInfo` with the native provider-info reader,
matching provider ID, original cookie, primary session reader, and shared
provider quota. `GET /v1/account/provider-info?accountID=…` returns the
stored `providerID`, `providerSubject`, and `tokenVersion` for the currently
authorized owner. The route makes no provider request, returns no credentials,
and does not issue or refresh a session. The token version is a refresh
selector, not permission to refresh or evidence that the upstream grant works.

## Stored provider-token refresh

Select `FeatureConfig.Refresh` with the native stored-refresh service, its
single configured provider ID, the matching primary session reader, cookie,
and shared provider limiter. This contributes `POST /v1/account/refresh-token`
and its OpenAPI operation without enabling link, callback or signin routes.
Send the current cookie, exact `Origin` and `X-CSRF-Token` with JSON containing
only `accountID` and `expectedTokenVersion`. Do not send an `Idempotency-Key`.

An acknowledged result reports the original `commandID`, `beforeVersion`,
`afterVersion`, and `outcome`. `refreshed` includes `accessExpiresAt`;
`revoked` confirms that the provider refused and the local grant was retired.
If the outcome is `503 unknown`, retain the original session, account and
expected version to reconcile. A retry does not initiate another provider
exchange. A different current session may read a committed receipt but cannot
take ownership of an unfinished attempt.
No response contains provider credentials or issues a session cookie.

## Supported profile

- One explicitly configured HTTPS OIDC code/query/S256 provider per selected
  callback route, with a fixed client, issuer, nonce policy and redirect URL.
- `POST /v1/account/link-start`: current fresh cookie session, exact Origin,
  original `X-CSRF-Token`, required `Idempotency-Key`, configured provider/scopes
  and allowlisted success/error application callbacks. Signup is disabled.
- `POST /v1/oauth/signin-start`: original OAuth preauth flow ID, flow/device
  cookies, resolved Remember choice, exact Origin and required Idempotency-Key.
  Reuse that original flow for keyed retries. This route performs no current
  session/user lookup and does not itself issue a session.
- `GET /v1/oauth/callback`: exact issuer, original state and original browser.
  Native state reservation precedes verifier release and exchange; commitment
  redirects with 303. An exact committed retry returns the original result
  without another exchange or newly valid session epoch.

Select `Config.Signin` only with the native operation resolver, signin rate
attribution and completion owners. Stored intent selects link versus signin;
ambient cookie presence and native denial never choose another method. Keep
`Signin` nil for the original linking-only callback. Flow/device cookies must be
Lax for top-level provider navigation. The selected signin browser profile uses
same-origin application callbacks and a distinct `session.CSRFCookiePolicy`.
Only a new exact committed signin emits the HttpOnly session cookie and separate
readable synchronizer cookie. Browser code copies that CSRF value into the
existing strict logout header; it is never authentication or a URL parameter.

Configuration supplies the real native `LinkService`, common current session
reader and strong shared HTTP rate limiter, not application-built transactions
or proof factories. Native owners retain all current user, credential, factor,
policy, session, one-use, vault and rollback authority. HTTP rate attribution is
not authentication or permission to exchange a code.

## Stored provider access tokens

Select `FeatureConfig.AccessToken` for `POST /v1/account/access-token`. Use
the current password-session cookie, exact Origin, synchronizer header and
exactly one `Idempotency-Key` header. The request names `accountID`, a scope
set, and `refresh: "stored_only"`. The successful no-store response contains
only the access token, original expiry, granted scopes and completion.

The handler charges the shared provider/IP budget once, before session lookup.
The native adapter must consume that request's admission against its own
authenticated account scope. It must still authorize the current account and
grant and must not contact the provider to satisfy the read. The access-token
selection does not enable provider refresh or provider metadata routes.

## Security and adoption

The callback provider is selected by deployment, never inbound issuer or Host.
Query custody is bounded and destroyed on all return paths; provider error text
is not exposed. Responses are no-store. Shared provider/IP and original
transaction budgets deny on unavailable rate authority; there is no local
fallback. The signin-enabled shared callback returns 429 on known budget denial
with the owning limiter's bounded ceiling-seconds `Retry-After`; outages do not
invent a retry delay. This does not change the original linking-only handler.
Callback top-level navigation may omit Origin; any present Origin
must match, and native state remains bound to the original browser and origin.

Provider-error callbacks consume their original state and redirect to the
original allowlisted error callback only after committed secret erasure, without
exchanging a code or issuing a session. These handlers do not select implicit
signup, enrolled-MFA fallback, refresh, unlinking, popup, direct-token/hybrid or
form-post variants.
Native workflow integration, complete acceptance, public source pins and final
qualification are required before claiming a delivered consumer milestone.
