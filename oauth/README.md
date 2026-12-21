# OAuth relying-party protocol

The explicit shared OAuth2 [role-snapshot profile](oauth2_role_snapshot.md)
extracts neutral, subject-bound provider snapshot metadata from the existing
authenticated identity response. It selects no roles, native authority or named
provider guarantee; ordinary construction and profile bytes remain unchanged.

For a separately selected strict generic OIDC reauthentication purpose,
`OIDCProvider.ReauthenticationAuthorization` preserves the immutable original
code/query/nonce/state/S256 request and adds only `max_age=0`.
`ReauthenticationExchange` borrows the original callback/verifier/nonce plus
trusted native `startedAt` and `deadline`, exchanges once, and returns only
provider identity/evidence after destroying received tokens. Explicit signed
`auth_time` must meet the exact start and not exceed current trusted time; recent
`iat` is insufficient. Whole-second providers may need the next second for a
subsecond native start. Original deadline and signed expiry remain strict, with
no skew or renewal; evidence is capped by both. Provider refusal and Unknown
remain distinct. Ordinary methods and `Provider` are unchanged. This adds no
proof issuer, current-session/provider/subject binding, one-use owner, HTTP,
OAuth2 UserInfo, Google issuer variant or Apple hybrid profile.

`github.com/faustbrian/go-identity/oauth` implements one explicit HTTPS OIDC
authorization-code client: query response mode, S256 PKCE, a required nonce,
and configured ES256/RS256 signing keys. The explicitly selected Google provider
also verifies a borrowed Google ID-token credential without a code exchange.
`NewAppleCredentialVerifier` separately verifies direct native Apple ID tokens
without constructing or advertising a browser provider.
Go 1.27.0 or newer is required.

This is a protocol boundary, **not a complete social signin or linking workflow**.
Native authenticated transaction/state reservation, encrypted PKCE persistence,
account policy, token vault, identity mutation, session issuance, HTTP and reference
composition remain separate required owners. Calling this client does not confer
any of those authorities. It does not complete M17, M18 or unit qualification.

## Stored access-token request and custody

`AccessTokenRequest` uses the root `identity.AccountID` and
`identity.IdempotencyKey`, the existing `ScopeSet`, and the explicit
`StoredAccessTokenOnly()` policy. Zero policy or omitted scopes are invalid;
`NewScopeSet(nil)` selects an exact empty set, never default or full scopes.
`CanonicalScopes()` returns a separate sorted copy for canonical intent and
exact-set comparison. Validation makes no ownership or authorization decision.
This profile never contacts a provider or refreshes a credential.

After the native owner checks current authenticated account/grant ownership,
freshness, exact held scopes, known exclusive expiry and committed command,
`NewAccessTokenResult` copies only the decrypted access bytes. Supply its
required trusted `Clock`; no ambient clock is selected. `Use` rechecks the
original exclusive expiry immediately before invoking an access-only callback.
Call `Bytes()` only synchronously inside that callback and `Destroy()` the
result on every exit. Copies share destruction and concurrent/reentrant borrow
exclusion; callback bytes are cleared on return, including error or panic.
Expiry observation terminally retires custody. An admitted callback must obey
context and expiry; destruction does not revoke its already borrowed copy.

Formatting is redacted, including private nested diagnostics. JSON/text
serialization is refused. HTTP composition must explicitly encode `Bytes()`
as the required token **string** within `Use`, not serialize a `[]byte` as
base64. That deliberate wire conversion is disclosure, and Go cannot guarantee
erasure of immutable strings or compiler/runtime copies. Expiry, canonical
scopes and root durable completion metadata remain immutable and readable after
destruction; no refresh or ID-token material can be returned.

A keyed retry requires fresh current checks and a new owned result from the
same eligible vault generation and original durable command, scopes and expiry.
It must not return cached disclosure, select a successor, renew expiry or
persist plaintext. This portable leaf implements neither native replay, token
vault, authorization nor the HTTP operation; those composed acceptance claims
remain separate.

`NewOIDCProviderWithClaims` optionally selects exact scalar ID-token claims for
a trusted mapper. `ExchangeResult.VerifiedOIDCClaims` returns the validated
token's selected strings and booleans, preserving absent and null separately.
It returns no raw token or unselected claim map and confers no authorization.
Default providers do not project claims.

`OIDCAuthorizationWithOptions(ctx, profile, original, options)` optionally adds
only trusted configured `prompt` and `login_hint` to the static
`OIDCAuthorization` request. The native owner must bind these options to the
original provider configuration and transaction, never pass browser-selected
options. Scopes remain exactly the configured profile scopes, and the request
still uses HTTPS, the pinned redirect, original state/nonce/S256 and query
response mode. Zero `OIDCAuthorizationOptions` preserves the ordinary URL bytes.
`Prompt` accepts only `none`, `login`, `consent` and `select_account`, separated
by single spaces without duplicates; `none` cannot accompany another value.
`LoginHint` preserves exact UTF-8 bytes up to 1024 bytes with no Unicode
controls, without trimming, email validation or normalization. Empty fields are
omitted. These semantics follow [OIDC Core section 3.1.2.1](https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest);
the hint limit is local policy, and hint handling remains the provider's choice.
Options are redacted during formatting and refuse JSON/text serialization;
deliberate authorization URL access still reveals the hint to the browser.
This adds no arbitrary query parameters, caller scope override, provider
instance configuration, credential lifecycle or native SSO authority.

`NewOIDCProxyExchange(provider, revocationEndpoint)` selects the identity-only
production proxy exchange boundary. After native state admission, call its
`Exchange` with the original callback, PKCE verifier and bound nonce. Its result
is only `ProviderIdentity`, never `TokenSet`. It clears bounded response buffers
and, when a refresh token is parsed, invokes the exact configured same-issuer-origin
HTTPS RFC7009 endpoint once using the original provider's client-authentication
method. An HTTP200 acknowledgement is required before accepting identity.
Invalid OIDC proof still triggers disposal; uncertain disposal replaces proof
rejection with `Unknown` for native reconciliation. A blank endpoint is allowed,
but any refresh token then causes `Unknown`, not success. Malformed token
responses remain `Unknown`. A valid bounded refresh token in a complete,
duplicate-free HTTP200 JSON object is still disposed when unrelated token fields
are invalid; error-bearing responses and ambiguous JSON never yield custody.
The adapter borrows provider lifetime and grants no state, retry, persistence,
account or session authority. Ordinary `OIDCProvider.Exchange` is unchanged.

## Consumer sequence

1. Configure one `OIDCConfig` with explicit HTTPS authorization/token/issuer and
   exact callback URI, positive trusted configuration version, client ID,
   `PublicClient`, `ClientSecretBasic` or explicitly selected `ClientSecretPost`,
   exact scopes including `openid`,
   signing algorithms and a trusted locally available `SigningKeySet`.
2. `NewOIDCProvider` performs validation only, with no network access. Its
   immutable `Profile` is the secret-free configuration the native transaction
   owner must bind. Keep the provider open for the supported flow lifetime.
3. The native initiation owner generates and durably binds state, nonce and
   PKCE under its authenticated transaction. `Authorization` builds the fixed
   code/query/S256 redirect; only deliberate `AuthorizationRequest.URL()` access
   reveals it to the intended browser. Never log it.
4. Parse `r.URL.RawQuery` with `ParseQueryCallback(ctx, rawQuery, boundProfile)`.
   `boundProfile` is the exact immutable provider profile frozen into the native
   transaction, never a configuration/version/issuer selected by callback data.
   The native owner then validates exact provider/client/issuer/redirect,
   response transport, transaction/tenant/operation/session and other required
   bindings, **reserves one-use state before decrypting PKCE**, and supplies
   the original `identity.OAuthCallbackInput` plus `NewPKCEVerifier` custody.
   Raw inbound state is never proof of admission.
5. Call `Exchange` once using that transaction's expected nonce. A successful
   result contains `ProviderIdentity` admitted by the existing strict
   `authentication/oidc` validator, not an auth-v1 principal or a raw claims map.
   It is not local account, link, reauthentication or session authority.
6. Encrypt tokens at the native vault seam through `TokenSet.Use`. Its typed
   byte projection is borrowed synchronously and cleared on return. Explicitly
   `Destroy` token, verifier and original callback custody after bounded use,
   including later native failure. No durable secret storage is implemented here.

`ClientSecretPost` sends the original client ID and copied secret only as form
members of the HTTPS token request. It never adds Basic authentication or puts
the secret in an authorization URL. Empty, control-containing or oversized
secrets fail construction. Select the method from the immutable provider
profile; there is no automatic fallback between credential channels. Prefer
Basic unless the selected provider profile requires POST authentication, as
described by [RFC 6749 section 2.3.1](https://www.rfc-editor.org/rfc/rfc6749#section-2.3.1).
This generic capability does not itself implement the built-in Google catalog
or claim Google interoperability.

## Explicit Google Accounts selection

For a configured Google Accounts provider, call
`NewGoogleAccountsProvider(config)` instead of `NewOIDCProvider(config)`, with
`config.Issuer` exactly `https://accounts.google.com`. All other configuration,
trusted key, ownership and shutdown requirements are identical. This explicit
selection consumes `authentication/oidc/v2`'s Google-only policy; the generic
constructor continues using its released strict validator.

Only a fully verified original ID token may use either Google's canonical
`https://accounts.google.com` issuer or its documented `accounts.google.com`
form. Both return the canonical issuer and the exact unchanged subject, so the
native account lookup uses one issuer/subject namespace. Signature, audience,
authorized party, nonce, time and present access-token/code hashes remain
mandatory checks. Original signed token bytes are neither rewritten nor used
to choose the configured key source. No discovery occurs in either constructor.

Google may report the identity scopes as
`https://www.googleapis.com/auth/userinfo.email` and
`https://www.googleapis.com/auth/userinfo.profile`. The explicit Google selection
projects these to `email` and `profile` only when that short scope was requested.
Equivalent short/URI spellings collapse to one granted permission. Exact URI
configuration otherwise stays unchanged; unknown or unrequested scopes still
fail. Requested scopes and original access, refresh and signed ID-token bytes
are unchanged. The generic constructor does not apply this policy. See Google's
[response-scope contract](https://developers.google.com/identity/protocols/oauth2)
and [identity scope equivalents](https://support.google.com/cloud/answer/15549945).

`ProviderProfile.GoogleAccounts` binds the selected policy into the existing
native immutable configuration and retained transaction snapshot. Its false
value is omitted from JSON, preserving strict profile bytes. Never change the
selection for an in-flight transaction: policy mismatch must deny rather than
reinterpreting the retained callback. This flag is trusted startup metadata,
not a claim, callback option or authentication proof.

The RFC 9207 raw callback `iss` must still equal the canonical configured issuer;
the signed-token policy does not accept a legacy query issuer or aliases in
discovery metadata. This finite configured-key profile is not a built-in catalog,
Google One Tap, automatic signup/email merge or live Google interoperability
claim. The Google issuer policy is owned by the explicitly selected upstream
validator, not an application-level JWT rewrite.

### Direct Google credential verification

`OIDCProvider.VerifyGoogleCredential` accepts `GoogleCredential{IDToken: bytes}`
and `GoogleCredentialNonce{OriginalNonce: nonce}` only on an explicitly configured
`NewGoogleAccountsProvider`. The credential bytes are borrowed synchronously:
the caller owns and clears them, must not mutate them during the call, and must
not log or persist them. The nonce must be the original canonical 32-byte nonce
from the trusted initiating transaction, never a value taken from the credential
or its callback. Neither typed input grants admission or transaction authority.

The method reuses the pinned strict Google validator and returns only the same
opaque `ProviderIdentity` as code exchange. Issuer forms, signature, audience,
authorized party, subject, time and nonce remain checked. An absent `auth_time`
remains absent, not replaced by `iat`; the original signed `exp` caps evidence.
Any present `at_hash` or `c_hash`, including JSON null, fails because this input
has no original access token or authorization code against which to verify it.
The method never contacts a token endpoint, exchanges or returns access/refresh
tokens, stores credentials, selects keys from callback data, or creates a local
identity, link or session. It uses only the configured caller-owned key set.
The existing Google constructor and its full configured-provider lifecycle remain
required; this method does not add a second provider configuration path.

Nil/zero/non-Google/closed providers, invalid borrowed input and a missing or
noncanonical original nonce return `InvalidInput`. Invalid signed proof returns
`InvalidProof`; cancellation or the bounded provider deadline returns
`Unavailable`, preserving `errors.Is` for the context cause. Errors and input
diagnostics do not disclose the credential or nonce. Verification does not consume
the nonce or prevent a second verification of the same valid credential.

This is not a complete One Tap callback. Its future browser owner must first
validate cookie/body CSRF and authorized-origin bindings; the durable initiation
owner must bind and atomically consume nonce/state, provider/client, tenant and
mode/redirect policy. Generic OAuth owners retain account/link/session authority.
No browser, replay, email-policy, prompt/button/redirect or live
Google interoperability qualification is claimed here.

### Opt-in signed Google hosted-domain restriction

Create `NewGoogleHostedDomain("example.com")` from trusted startup configuration,
then call `VerifyGoogleCredentialForHostedDomain(ctx, credential, originalNonce,
domain)` instead of the unconstrained method. A zero constraint is invalid,
not a permissive default. Keep the exact constraint bound to the initiating
configuration; do not construct it from callback data or an email suffix.

This finite profile accepts an already-canonical lowercase ASCII domain with
at least two LDH labels, each 1..63 bytes, at most 253 bytes total and an ASCII
letter in the final label. It does not trim, fold case, remove a root dot, convert
Unicode/IDNA, resolve DNS, match subdomains, or accept wildcards/IP literals.
Supplied ASCII A-labels are compared as supplied; no IDNA conformance is claimed.
Invalid configuration returns redacted `InvalidInput` without credential work.

After one genuine strict Google verification, the existing bounded selected
scalar projection must find one string `hd` matching that exact domain. Missing,
null, wrong-kind, malformed and mismatching values return `InvalidProof` without
provider evidence. The strict validator rejects duplicate decoded claim names,
including escaped `hd` aliases. This constraint returns no hosted-domain, email
or raw-claims observation and does not add those values to the returned identity.

Google's [server verification guidance](https://developers.google.com/identity/gsi/web/guides/verify-google-id-token)
requires checking signed `hd` for restricted hosted-domain access; an email
suffix is insufficient. Its [OpenID Connect contract](https://developers.google.com/identity/openid-connect/openid-connect)
also distinguishes the signed claim from the browser's untrusted `hd` hint.
This constraint neither infers email verification nor grants account, tenant,
organization, link or local session authority. Existing unconstrained direct
verification, code exchange and browser behavior are unchanged.

```go
result, err := provider.Exchange(ctx, originalCallback, decryptedVerifier, boundNonce)
if err != nil {
    // Classify *oauth.Error. Never automatically re-exchange a code.
    return err
}
defer result.Tokens.Destroy()
return result.Tokens.Use(ctx, func(ctx context.Context, tokens oauth.TokenBytes) error {
    return encryptForNativeVault(ctx, tokens.AccessToken, tokens.RefreshToken, tokens.IDToken)
})
```

The names above represent native-owned inputs and encryption, not missing
pluggable domain stores consumers must invent. The composed native workflow is
not yet provided by this module.

## Direct native Apple credential verification

Construct `NewAppleCredentialVerifier(AppleCredentialConfig{...})` with the exact
trusted native `ClientID`, Apple `KeySet` and optional clock, timeout, skew and
token-size bounds. Call `Verify` with borrowed `AppleCredential{IDToken: bytes}`
and `AppleCredentialNonce{OriginalNonce: boundNonce}` from the trusted initiating
transaction. The fixed issuer is `https://appleid.apple.com` and the only accepted
signing algorithm is RS256. The opaque `AppleCredentialIdentity` exposes the
exact verified `ClientID`, stable subject and original signed proof times; it
cannot be used as authorization-code exchange evidence.

This boundary does not exchange or retain tokens, grant scopes, trust email,
link accounts, issue sessions, consume a nonce or prevent replay. It adds no
browser, catalog, HTTP or runtime selection. Apple's separate hybrid browser
profile is unchanged and is not qualified by this direct-token implementation.
See [the native credential contract](docs/apple-native-credential.md) for proof,
ownership, expiry, failure and source-authority details.

## Explicit OAuth2/UserInfo variant

`NewOAuth2UserInfoProvider` selects code/query/S256, POST client credentials and
bearer HTTPS UserInfo without inventing OIDC claims. Its optional
`OAuth2UserInfoFacts` retains immutable additional facts without changing the
public `ProviderProfile` struct shape. Use a distinct registered redirect URI
per authorization server and `ParseOAuth2QueryCallback` with the trusted actual
received route. A shared callback URI or unexpected `iss` is rejected. Existing
OIDC constructors/parser semantics remain unchanged. `EvidenceExpiresAt` is
original signed OIDC expiry or bounded original OAuth2 observation expiry;
OAuth2 supplies no ID-token/authentication times. Native state and current
authority remain separate mandatory owners. See the GitLab provider profile
for finite existing-account adoption and unsupported operations.

The additive `NewOAuth2UserInfoProviderWithPolicy` selects an explicit closed
`OAuth2TokenPolicy`; zero preserves the original strict contract. The GitHub
OAuth-app policy alone permits its fixed cross-origin UserInfo, comma response
scopes and honestly absent token expiry. Native callers bind the optional policy
alongside full UserInfo facts and use `ParseOAuth2QueryCallbackWithPolicy` at the
trusted distinct route. `TokenSet.ExpiresAt()` is zero only when that selected
provider omits expiry; identity evidence remains bounded to the original read's
twenty seconds. No public config/profile struct shape or existing default changes.

`OAuth2DiscordOAuthAppPolicy` instead keeps the positive-expiry token contract
and requires `iss=https://discord.com` on the exact distinct registered route.
It selects the fixed HTTPS Discord endpoints, `identify` scope, and the
canonical decimal string `id` from `/api/v10/users/@me`. The subject is retained
without normalization. It is not an OIDC profile and does not establish an
email, ID token, authentication time, or session by itself. See Discord's
[authorization-server metadata](https://discord.com/.well-known/oauth-authorization-server)
and [API reference](https://docs.discord.com/developers/reference#snowflakes).

### Shared-redirect OAuth2 identity resource

`NewSharedOAuth2UserInfoProvider(config, claimNames)` selects a separate
nonce-free client for a shared callback. Its static HTTPS endpoints share the
configured issuer origin and use POST client authentication. Select the exact
string subject format or the positive JSON integer format; neither coerces the
other. Explicit scalar claim selection retains absent, null, string, and
boolean without granting policy authority. The legacy social `Provider` does
not accept this profile.

Build the authorization URL from the original native state and S256 challenge.
Parse callbacks with `ParseSharedOAuth2QueryCallback` using the exact original
provider profile and received route. The native owner must authenticate and
reserve the transaction and decrypt its original verifier before calling
`Exchange`. `Exchange` rejects wrong custody, state, or challenge before I/O;
an admitted call performs one token POST and one bearer identity GET without
redirects or retries. The identity is not an OIDC assertion or authentication
timestamp. Its evidence deadline is fixed when the identity read begins and
cannot outlive the bearer token. Preserve denial/unknown outcomes through the
native owner. Move successful `TokenSet` custody directly to that owner's vault
and destroy inputs, tokens, and provider-owned credentials when finished.

## Explicit OAuth2 refresh

The explicit shared-redirect enterprise profile can select
`NewSharedOAuth2RefreshProvider` / `NewSharedOAuth2RefreshRevocationProvider` and
`NewSharedOAuth2RefreshToken(secret, originalStoredProfile, storedGrantScopes)`.
Its exact configured `ClientSecretBasic` method uses form-escaped Basic header
credentials only; `ClientSecretPost` keeps its original form behavior. No method
fallback, credential query or duplicate form/header authentication is allowed.
The native owner must authenticate the stored provider/client/method, serialize
the original grant, encrypt any successor, and recover unknown outcomes without
resending. Shared custody has the same owner/destruction as ordinary custody;
it is not storage or authorization. The ordinary `NewRefreshToken` constructor
and distinct/social profiles remain Post-only.

`NewOAuth2RefreshProvider(provider)` separately selects refresh for an existing
ordinary `OAuth2UserInfoProvider` with zero token policy or the exact closed
`OAuth2DiscordOAuthAppPolicy`. It does not add refresh to `Provider`, existing
providers, OIDC, or any catalog preset. This selection uses that provider's exact
immutable HTTPS token endpoint, POST client credentials,
bounded owned HTTP/1 transport and lifetime; keep the provider open until admitted
operations finish. Construction performs no I/O. Basic/public client methods and
the GitHub response policy are not selected by this adapter.

Only after the native owner authorizes the owned account, admits its expected
durable token generation and decrypts the stored refresh secret may it construct
`NewRefreshToken(secret, storedProviderProfile, actualStoredGrantScopes)`. Supply
the original persisted profile and actual grant scopes, not current caller input
or broader configured scopes. Construction snapshots them; refresh rejects any
profile mismatch before releasing credentials. Copies share destruction and one
concurrent borrow admission, but this is **not durable single-flight, one-use or
retry authority**. Native generation locking, envelope encryption, finalization,
unlink/version races and unknown-result recovery remain mandatory separate owners.

`Refresh(ctx, custody)` performs at most one bounded POST and never requests
UserInfo, follows a redirect, retries, issues identity evidence, changes an account,
or issues a credential or session. The form omits `scope`: under
[RFC 6749 section 6](https://www.rfc-editor.org/rfc/rfc6749#section-6), its effective
scope is the original stored grant. For the zero-policy profile, missing response
`scope` therefore preserves those scopes, never the broader provider configuration.
Explicit response scopes must be a subset; `Tokens.ScopeReported()` preserves the
distinction.
`Tokens.RequestedScopes()` records the effective original refresh-grant scopes,
whereas `Tokens.GrantedScopes()` records the new access-token scopes. A narrower
access-token scope does not redefine the refresh grant's original scope.

Success returns owned redacted `TokenSet` custody and an explicit `Rotation`:
`RotatedRefreshToken` supplies the returned replacement; `RetainOriginalRefreshToken`
supplies **no** refresh bytes and instructs the native owner to preserve the safe
predecessor. A replacement must replace the predecessor according to section 6;
its presence does not prove when the provider invalidated the old token. Encrypt
through `Tokens.Use` and destroy all temporary custody promptly on every path.
Receipt time and required positive bounded expiry describe only provider tokens,
not authentication age, native authorization or session validity.

The explicitly selected Discord profile instead requires a successful response
to report exactly `identify` and a valid refresh token different from the
submitted token. It sends the original token to the fixed
`https://discord.com/api/oauth2/token` endpoint with `client_secret_post` and the
selected Discord user agent. Missing, malformed or unchanged successor bytes,
or missing response scope, return `Unknown` after the request without exposing
tokens or authorizing predecessor retention. This applies even when using
`RefreshWithExplicitScope`. A valid result always reports `RotatedRefreshToken`;
it does not establish predecessor invalidation or a refresh-token lifetime.
This is the bounded local profile for Discord's documented
[Refresh Token Exchange](https://github.com/discord/discord-api-docs/blob/38e22fabbdb2e72ef4274f80db6ab8d6a1fdfd02/developers/topics/oauth2.mdx#refresh-token-exchange),
not live provider-interoperability evidence. Zero-policy and shared-issuer
refresh keep their existing optional-successor and omitted-scope behavior;
GitHub remains unselected.

`RefreshGrantRejected` means a coherent `invalid_grant` response: the provider
definitively rejected the submitted grant, which may be expired, invalid, revoked
or bound to another client. It is not proof of a specific revocation cause.
Other coherent refusals return `Refused` and must not erase the stored grant.
Malformed/oversize responses, transport failures, cancellation after attempt,
redirects and contradictory responses return `Unknown`, since rotation may have
occurred. Local invalid custody/configuration returns `InvalidInput`; pre-attempt
cancellation returns `Unavailable`. No error authorizes automatic retry.

## Query callback boundary

`ParseQueryCallback` accepts only the query authorization-code profile. It
requires exactly one nonempty `code` or `error`, canonical 32-byte state, and
`iss` equal to the exact expected issuer, including on provider denial. It
rejects all decoded duplicate parameter names (including percent-encoded
aliases), conflicting security members, and known token/hybrid/JARM members.
The full RFC 6749 Appendix A.11 code grammar is preserved without trimming or
truncation. Malformed input returns typed `InvalidInput`; local cancellation
returns `Unavailable`. Neither outcome performs provider or database I/O.

Success exposes the existing opaque root `identity.OAuthCallbackInput` through
`Input()`. A coherent provider error instead has `Denied() == true` and no code
custody. `UseDeniedState` synchronously lends a private bounded state copy for
native transaction lookup and auditing. It is **not authentication, admission,
or a state capability**. Provider error codes, descriptions and URIs are checked
for bounded protocol syntax and deliberately discarded, not exposed as
diagnostics or redirects. Unknown valid error codes remain typed denials.

`Callback` is an alias for the selected query-only `QueryCallback`, not another
wrapper or support for hybrid/form-post responses. For success and denial,
`Profile()` returns a defensive secret-free snapshot of the exact validated
parse-time profile, including configuration version, issuer, client, redirect,
scopes, algorithms and limits. Source and returned slice changes cannot alter
it. This metadata remains readable after `Destroy`; a zero/invalid callback
returns the zero profile. The snapshot preserves parsing provenance only. The
native consumer must independently match it against the original flow and
current or retained configuration, authenticate bindings/lifetime and reserve
actual state. The projection adds no authentication, admission or new lifetime.

```go
parsed, err := oauth.ParseQueryCallback(ctx, rawQuery, boundProfile)
if err != nil {
    return err // malformed/cancelled, never exchange
}
defer parsed.Destroy()
if parsed.Denied() {
    return parsed.UseDeniedState(ctx, lookupAndAuditNativeDenial)
}
originalCallback, _ := parsed.Input()
// Authenticate complete native bindings and reserve state before decrypt/exchange.
```

The example names native-owned values and the required native denial handler;
it is not a provided endpoint or completed native workflow. Callers must freeze
the exact trusted profile at initiation and enforce the native transaction's
authenticated expiry and one-use rules. Parsing adds no clock, expiry or new
lifetime, and a parsed result does not make expired/replayed state valid.
Destroy promptly on every exit. Aliases share destruction; an admitted
synchronous borrow may finish on its private copy, which clears on return.
Concurrent/reentrant denial borrows deny; consumers must not retain bytes,
copies or asynchronous access. The raw query belongs to the caller and cannot
be erased by the parser; do not log request URLs or retain callback data.

Before percent decoding, the parser bounds total raw input to
`3*MaxCodeBytes + 16 KiB` and 32 members. Decoded names are at most 64 bytes;
values are bounded to the configured code limit, 43-byte state, 2048-byte
issuer/error URI, 256-byte error, 1024-byte description, or 4096-byte extension.
Encoded values cannot exceed three times their decoded ceiling. Security
members use their RFC ASCII grammar; ignored extension values must be valid
UTF-8. Unknown response extensions are ignored after these checks, as required
by [RFC 6749 section 4.1.2](https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2).
Required exact decoded issuer comparison follows
[RFC 9207 section 2.4](https://www.rfc-editor.org/rfc/rfc9207#section-2.4).
These are rejection limits, never truncation or additional callback authority.

## Outcomes and recovery

| Kind | Meaning |
| --- | --- |
| `InvalidInput` | Construction/custody/preflight denied before send. |
| `Unavailable` | Local cancellation prevented an attempt. |
| `Refused` | Coherent definitive OAuth error from the configured endpoint. |
| `InvalidProof` | Completed exchange failed the configured OIDC identity proof. |
| `Unknown` | Attempted exchange lacks a trustworthy terminal outcome. |

The client performs no retries and follows no redirects. Transport errors after
attempt, cancellation during I/O, malformed/oversize/duplicate responses,
untrusted statuses and incomplete results are conservatively `Unknown`. Native
reconciliation must retain reservation and encrypted PKCE under its existing
authority; constructing another verifier or callback does not authorize retry.

`RequestedScopes`, `GrantedScopes` and `ScopeReported` preserve both configured
and returned scope semantics. When `scope` is absent, RFC 6749 section 5.1 defines
it as identical to the request; the projection explicitly marks that absence.
No reported scope may expand the configured request. `expires_in` is required,
integer, positive and at most one year; there is no invented expiry default.
Provider-token expiry does not establish ID-token, session or reauthentication
freshness. `ProviderIdentity.IDTokenIssuedAt` and `IDTokenExpiresAt` preserve
validated `iat`/`exp`, including the existing validator's exact fractional
NumericDate semantics. Native signed proof must not outlive its source proof,
original flow or local authority. `AuthenticationTime` is explicitly absent
without a validated `auth_time`; token `iat` is not substituted for a real
authentication event.

## Limits and trust

Defaults: 10-second total timeout, 60-second validation skew, 64 KiB response,
16 KiB token and 4 KiB original code. Configured bounds are documented on
`NewOIDCProvider`. JSON is limited to 16 levels, 256 members per object,
1,000 aggregate values and 16 KiB strings, including ignored extension members;
duplicate members, invalid UTF-8 and replacement-character strings are rejected.
The stricter upstream validator additionally bounds ID-token claims.

Configuration and scope/algorithm slices are snapshotted. `Clock` and key-set
collaborators are trusted, caller-owned, synchronous and concurrency-safe.
Constructors never fetch discovery or provider-controlled endpoint metadata.
The transport is an owned clone of a standard `http.Transport`, with verified
TLS 1.2/1.3, fixed HTTP/1 requests, no ambient cookies, replay, redirects or
retries. Custom TLS dialers, insecure verification, unrelated server-name
overrides and obsolete/unknown TLS versions are rejected; inherited HTTP/2
protocol/ALPN selection cannot override the selected one-send profile.
`Close` clears retained credentials; in-flight requests retain their private
bounded copies and are cancelled by their contexts.

Owned byte buffers and borrows are cleared, but Go strings, the HTTP stack,
compiler copies and garbage collection cannot provide runtime-wide secure
erasure. Callers must not retain borrowed slices or copies, use them
asynchronously, or log deliberately revealed token/URL data. Diagnostic
formatting is redacted and serialization of secret-bearing contracts is refused.

## Unsupported in this profile

Provider catalogs, discovery/JWKS retrieval, extra audiences, UserInfo overrides,
native/direct tokens, Apple/form-post/hybrid, signup/link policy, default refresh,
revocation/logout, popup, One Tap and proxy are not exposed. Optional profiles
must be separately implemented and verified; unsupported behavior is not inferred.

## Verification and status

The focused public tests use controlled TLS token endpoints and real signed ID
tokens, authenticated public dependencies and the existing strict validator.
The [constructor example](example_test.go) is executable and makes no requests.
They do not establish real-provider interoperability, complete native journeys,
mutation qualification, release integrity or publication. Run the module's
ordinary tests, vet, targeted race and bounded parser fuzz in a serialized,
task-owned disposable Go-cache session. The parent repository owns module
registration, native composition, independent final review and final acceptance.
