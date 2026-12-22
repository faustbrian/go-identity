# Opt-in human, workload, USER-key, session token, and device OAuth HTTP

Go 1.27 development profile. This optional module connects the public native
OAuth service to the existing identity HTTP router. It owns transport and
canonical HTTP rate policy, not client credentials, grant storage, authorization,
transactions, cryptography or recovery. The selected workload journey has been
exercised against actual public native PostgreSQL owners over HTTPS. Reference
integration, published HTTP consumption and full module qualification remain
unfinished.

## Selected endpoints

For an application that does not use device authorization, import
`github.com/faustbrian/go-identity/http/oauthserver/base`. That package uses the
same ordinary handlers and rate policy without importing the device
implementation. Its workload constructors do not select device routes or
advertise the grant. Applications that already use `http/oauthserver` can keep
their existing import and configuration, including device authorization.

- `Token`: `POST /oauth2/token`, confidential `client_credentials` only.
- `Introspect`: `POST /oauth2/introspect`, owning-client RFC 7662 disclosure.
- `Revoke`: `POST /oauth2/revoke`, owning-client RFC 7009 revocation.

Each endpoint is independently selected. Omit the feature entirely for empty
selection; disabled routes and OpenAPI entries are absent. No discovery,
authorization, client-management, code, refresh, token-exchange, OIDC, browser
cookie or device route is selected by this profile.

Construct `NewFeature(ctx, FeatureConfig{...})` with a real configured native
`*oauthserver.Service`, trusted `NetworkConfig`, one borrowed strong rate store,
immutable deployment namespace, trusted clock and bounded handler duration.
The service's configured discovery projection must declare the exact issuer
and selected canonical endpoint paths; it is inspected without IO, not served
as a metadata endpoint. The network policy must include that issuer host.

Pass the returned feature to `identityhttp.NewOperationDescriptors`, then
`identityhttp.NewRouter` using the same network configuration. `NewHTTPServer`
owns raw header/read/write/shutdown limits. Handlers and borrowed dependencies
must remain alive until serving is drained; this feature starts no goroutines
and does not close their stores.

## Confidential human code and refresh

Select `base.NewFeatureWithConfidentialCode` (or the matching facade
constructor) with `Token` enabled and a real native human code/S256 service.
Its configured discovery must select authorization-code, refresh and S256;
workload clients or client-credentials discovery are not required. This
constructor selects only code and refresh on the existing `POST /oauth2/token`
route, plus independently enabled introspection and revocation. Existing
constructors retain their selected grants and schemas.

Send exactly one RFC 6749 `client_secret_basic` header. The authorization-code
form requires `grant_type=authorization_code`, `code`, the exact registered
`redirect_uri` and `code_verifier`; it forbids `scope` and `refresh_token`.
The refresh form requires `grant_type=refresh_token` and `refresh_token`,
permits optional non-expanding `scope`, and forbids code, redirect and verifier
fields. Either variant permits the native selected `resource`. Body client
credentials and proprietary retry headers are not accepted.

Only a fresh known-committed native result reveals access, an optional rotated
refresh token and, when selected by the native code/OIDC owner, an ID token.
Every reveal finishes before any response is written; failure, historical
replay and unknown outcomes return no token material. Responses remain bounded
and no-store. The native owner retains client/grant authority, PKCE checks,
one-use consumption, rotation, signing and durable outcomes. This transport
neither retries nor reconstructs lost credentials.

Authorization/continuation handlers, consent UI, discovery/JWKS and bearer-only
UserInfo are separate selections, not supplied by this constructor. Focused
HTTP tests use a native storage seam; they do not prove durable issuance,
rotation, ID-token signing or Reference M30/M31 completion.

## Managed public browser clients

Select `base.NewFeatureWithPublicCode` (or its facade counterpart) on an issuer
that advertises both Basic and public `none`. For `none`, send the registered
`client_id` as a form field and omit the Authorization header. For Basic, send
the Authorization header and omit `client_id`. The two input shapes cannot be
combined. Code/S256 and refresh remain native grants; `Revoke` separately
selects the same two methods on revocation. Token is required and introspection
is not available through this constructor. Public requests use the trusted IP
budget and do not consume the authenticated Basic client's budget.

Use `NewFeatureWithPublicHumanAuthorization` for the original session/consent
routes and `NewPublicOIDCReadFeature` for discovery, JWKS and bearer-only UserInfo
on the minimal `openid` issuer. The read feature requires the actual mixed
token and revocation siblings it advertises; Basic-only siblings are not
sufficient. Compose the public-aware native store before enabling these routes.
These selectors do not enable device, workload, exchange, pairwise subjects,
additional identity claims or logout.

Use `NewFeatureWithPublicSilentAuthorization` in place of
`NewFeatureWithPublicHumanAuthorization` only when the native issuer has
bounded approval reuse enabled. An `openid` request with `prompt=none` never
starts a session or asks for new consent: it redirects with a fresh code,
`login_required`, or `consent_required` as determined by the native owner.
Unknown outcomes do not redirect. `prompt=consent` still uses the original
interaction and protected continuation.

Select `NewFeatureWithPublicAuthorization` with `FreshAuthentication: true`
to admit `prompt=login` and the selected `login consent`/`consent login` set for
`openid`. The combined set also retains protected explicit approval; no new
route or account-selection authority is added. The application signs the user in
again through its password flow, then submits the original continuation with
the new session cookie and its `X-CSRF-Token`. A still-current session that
does not satisfy the original freshness requirement gets a JSON 403
`login_required`; it does not receive another continuation. `Silent: true`
may be selected independently when the native issuer supports approval reuse.

## Human authorization and protected continuation

Select `NewFeatureWithHumanAuthorization(ctx, config,
HumanAuthorizationConfig{SessionCookie: cookie})` instead of registering a
separate confidential token feature. It returns one `oauth-server` contribution
containing the same explicitly selected code/refresh, introspection and
revocation operations, plus `GET /oauth2/authorize` and `POST /oauth2/continue`.
It does not register discovery, UserInfo, a consent UI or a provider callback.
The issuer must have a trusted tenant-host mapping; tenant and client IP come
only from that network owner. The native service must include real current
session, forced-consent/OIDC and durable authorization/continuation owners;
its native discovery must include the composed `openid` scope and only
`client_secret_basic` authentication, not a mixed public-client profile.

The first browser selection requires explicit `prompt=consent` with the native
authorization-code/S256 query. There is no default, cached-consent or silent
variant. Ordinary HTTPS top-level GET navigation may omit sender `Origin`;
the handler binds the trusted issuer destination and tenant. If `Origin` is
supplied, it must equal that issuer. Referer supplies no authority. The ordinary
host cookie is optional only for this initial request: absent or inactive
sessions produce the native `login_required` interaction, not a local session.
GET bodies, Content-Type and synchronizer headers are not accepted.

Native consent or fresh-authentication interactions return only `outcome`,
the original reveal-once `continuation`, and `expires_at`. Complete the
interaction with the current ordinary cookie, exact issuer `Origin`, original
`X-CSRF-Token` and a closed JSON decision on `/oauth2/continue`:

```json
{"client_id":"registered-client","continuation":"<original opaque continuation>","approve":true}
```

`approve:false` denies; optional `scopes` is a non-expanding array, while
omission preserves the original selected scopes. There is no body-selected
tenant, subject, redirect, alternate bearer or proprietary retry key. The
native owner authenticates the original continuation, current session and
stored synchronizer under its protected effect fences; HTTP does not invent an
independent token age. Successful approval or denial emits an empty 303 with
exactly the native guarded RP `Location`, including original issuer and state.
Unknown, historical, expired or failed outcomes disclose no continuation/code,
redirect or internal command identity. Responses are bounded and no-store.

Authorize, continue and bearer-only UserInfo share the existing protocol
IP240/minute and optional issuer-tenant600/minute budgets. A browser client ID
or opaque UserInfo bearer is not authenticated-client identity; neither
charges the authenticated-client or token buckets. Shared-store uncertainty
fails closed, with no local fallback or automatic retry.

Transport tests use explicit native session and storage seams. They do not
establish durable consent, one-use code consumption, real ID-token signing,
Reference integration or complete M30/M31 acceptance.

## Own-consent reads

Append `NewConsentReadOperations` to the issuer's `oauth-server` contribution
to select `GET /v1/oauth-server/consent-list` and `GET /v1/oauth-server/consent-get`.
Supply the real issuer read port, the same primary session authority, and
shared safe admission. The routes use only the ordinary host session cookie
at the exact HTTPS tenant destination. List requires `limit` (1–64) with an
optional opaque `cursor`; point read requires `consentID`. Responses are
no-store and contain only native own-consent approval metadata. Pagination
does not create a snapshot or confer grant authority. These routes never
change or withdraw a consent, issue tokens, or modify cookies.

Append `NewConsentDeleteOperation` separately to select the canonical
`POST /v1/oauth-server/consent-delete`. Send only `consentID` and its current
positive `version` in JSON, the original fresh password session cookie, the
exact HTTPS issuer `Origin`, and its `X-CSRF-Token`. No idempotency key is
accepted. On committed withdrawal the response contains `deleted` and native
`completion` (`outcome`, `commandID`, `replayed`). An authenticated repeat can
recover the original completion. A 503 `unknown_completion` is not a successful
withdrawal; repeat the original request to reconcile with the native owner.
The native consent generation denies all affected grants. Their IDs and token
material are never enumerated by this result, and unrelated approvals survive.

Append `NewConsentUpdateOperation` separately to select the canonical
`POST /v1/oauth-server/consent-update`. Supply `consentID`, `version`,
`clientID`, `clientVersion`, `resource`, and the strict subset `scopes`.
It requires the original fresh session, exact issuer `Origin`, stored
`X-CSRF-Token`, and exactly one `Idempotency-Key`. Client, resource, and
both versions are exact native preconditions. Success returns only `updated`
and `completion`; repeat the same key and request to obtain the original
completion. A changed intent under the same key is rejected. This profile
does not edit claims or audiences or return credentials.

## OAuth authorization-server metadata

Select `NewFeatureWithOAuthDiscovery(ctx, feature, OAuthDiscoveryConfig{...})`
to add `GET /.well-known/oauth-authorization-server` to an already constructed
`oauth-server` issuer feature. Pass the same native service the feature was
built from, with discovery enabled, plus the shared safe-read admission owner.
The route serves the native RFC 8414 projection unchanged and no-store.

Construction requires the advertised endpoints and the feature's mounted
authorization, token, revocation and introspection routes to be the same set,
each at its canonical path. Advertised public `none` authentication requires
the mounted public token and revocation wire. A missing or extra route,
disabled native discovery, an unselected issuer host or a second discovery
mount returns no feature. The route accepts only a bare HTTPS GET on the issuer
origin: no query, body, Authorization or Idempotency-Key. Advertised grant
types and client authentication methods must be exactly what the mounted token
operation accepts; the device grant belongs to the device selection.

Only issuers without a path are supported: the metadata is served at the
origin's `/.well-known/oauth-authorization-server`, and the RFC 8414 section 3.1
path insertion for path-bearing issuers is not implemented.

## Protected-resource metadata

`NewProtectedResourceMetadataOperation(ctx, ProtectedResourceMetadataConfig{...})`
returns `GET /.well-known/oauth-protected-resource` for one protected resource.
Pass the single-client `*oauthserver.ResourceVerifier` the resource uses to
admit access tokens, so the RFC 9728 document and token enforcement come from
one policy. The session-access verifier is refused. Append the operation to
the `oauth-server` feature mounted on the resource origin.

The route serves the native document unchanged and no-store, under shared
safe-read admission. It accepts only a bare HTTPS GET whose origin is the
resource itself; another selected host receives 421, and nothing is derived
from the request host. The resource origin's host must be selected in the
network policy. A router serves one protected resource: the well-known path is
fixed, so mount at most one such operation per router, for the resource whose
origin that router serves.

Use `NewProtectedResourceMetadataOperationWithChallenges` to also get a
`ResourceChallenger` for the resource's own protected routes. Mount the
returned operation; the challenger's pointers name the document it serves. Its
`Write(w, err, demanded)` answers a failed request: pass
`oauth.ErrMissingResourceToken` when no bearer token was sent, or the error
`Verify` returned, and the catalog scope the route demanded. A missing or
invalid token is 401 and insufficient scope is 403, each with a
`WWW-Authenticate` Bearer challenge whose `resource_metadata` names the mounted
document (RFC 9728 section 5). Anything else, including an out-of-catalog
demand, is 503 without a challenge. The challenger is created only with that
operation, so mount it with the challenger; otherwise clients are pointed at a
document nobody serves.
Malformed requests remain the route's own 400.

## OIDC discovery, keys and UserInfo

Select `NewOIDCReadFeature` with the native OIDC child and the same protocol
features mounted alongside it. This adds `/.well-known/openid-configuration`,
`/.well-known/jwks.json` and `/oauth2/userinfo` for the confidential Basic
authorization-code and refresh profile with `openid` and public subject IDs.
Construction rejects an advertised protocol endpoint without its canonical
mounted operation. It neither rewrites discovery nor publishes keys.

Discovery and JWKS use shared safe-read admission. An admitted JWKS read uses
the native signing service's existing publication lifecycle. UserInfo shares
the issuer protocol limit and accepts one opaque Authorization bearer, with
no caller-supplied client selector or cookie fallback. The native store owns
bearer-to-client resolution and current grant authority.

Select `NewPairwiseOIDCReadFeature` for the same confidential Basic
`openid` routes when the native child already supports both public and
pairwise subjects, and its native store is configured for pairwise bearer
UserInfo. Discovery preserves the child metadata; transport does not derive
subjects or select clients. The default and browser logout constructors
retain their public-subject profiles.

Select `NewPublicPairwiseOIDCReadFeature` for a native public browser issuer
with the same exact `openid` and public/pairwise subject selection. Both Basic
and public-none token and revocation siblings must be mounted as advertised.
Compose the native public-pairwise bearer store and original registered subject
custody first. Discovery and bearer-only UserInfo keep those native owners;
this selector does not enable introspection, logout or additional claims.
The ordinary public and confidential pairwise selectors remain unchanged.

Select `NewEmailOIDCReadFeature` for a native, default-subject managed Basic
issuer with the exact `openid email` profile and email-capable bearer UserInfo
store. It publishes the native discovery document and uses the same bearer
endpoint. UserInfo omits email on an `openid`-only grant and otherwise
preserves the native email and boolean verification status when present.
It does not select pairwise subjects, logout, or any other account claims.

Select `NewPublicEmailOIDCReadFeature` for the same native `openid email`
claims with a managed public browser issuer. Both Basic and public-none token
and revocation routes must be mounted as advertised by native discovery.
UserInfo remains bearer-only and preserves the same closed subject-only or
email response variants. This selection does not enable introspection, logout,
pairwise subjects, or other claims; the public-openid and confidential-email
constructors retain their exact profiles.

Select `NewProfileOIDCReadFeature` for a native default-subject issuer with the
exact `openid profile` scope catalog and the matching profile bearer store.
UserInfo returns the independently bound subject and the current display name
only when present and consented. A narrower `openid` grant returns the subject
alone. This selection neither modifies ID tokens nor enables other claims.

Select `NewPublicProfileOIDCReadFeature` for the same native `openid profile`
claims with a managed public browser issuer and its matching public-profile
bearer store. Both Basic and public-none token and revocation routes must be
mounted as advertised. Discovery and the closed subject-only or display-name
responses remain native-owned; this selection does not enable introspection,
logout, pairwise subjects, email or other profile fields. Existing constructors
retain their exact selections.

### Optional browser logout

Select `NewOIDCReadFeatureWithLogout` when the native issuer is configured
with the exact `/oauth2/end-session` endpoint and the original session-cookie
policy. Supply the distinct Lax synchronizer-cookie policy and the existing
envelope service. Configure the router's `CORSOIDCLogoutPostNavigation` only
for POST `/oauth2/end-session`, with the exact HTTPS issuer as its sole
destination. It admits a navigation without granting CORS script access.
An RP can send an issued `id_token_hint` by GET or form POST,
optionally with its registered `post_logout_redirect_uri` and `state`. Arrival
does not end a session. The issuer shows an explicit confirmation; its form
uses the original session and synchronizer from the same HTTPS issuer. Only a
fresh native logout clears the cookies and returns the registered RP redirect,
or a local `204` when no redirect was requested. Hintless and front-/back-channel
logout are not selected.

For a managed public browser issuer, select `NewPublicOIDCReadFeatureWithLogout`
with the mixed Basic and `none` protocol feature and native logout enabled.
Use the same issuer-local confirmation, cookie policies and form-POST
navigation configuration. Public introspection remains off. The ordinary
`NewPublicOIDCReadFeature` does not select logout.

## Workload access exchange

Select `NewFeatureWithWorkloadExchange` with `Token` enabled and a native
service configured for workload exchange. It adds RFC 8693 to the same Basic
token route, with opaque workload access as the only source and one exact
resource or audience. The native issuer owns scope, lineage and expiry. Only
exchange responses include `issued_token_type`. The default constructor does
not accept or advertise the grant. This constructor does not select human,
API-key, private exchange or device flows.

## Modern USER API-key access exchange

Select `base.NewFeatureWithModernUserAPIKeyExchange` (or the matching facade
constructor) with `Token` enabled and a native service explicitly configured
for modern `APIKeyExchange` with keyed native recovery enabled. This selection
does not require workload clients or `client_credentials` metadata. It exposes only the restricted exchange on
the Basic token route, plus independently selected introspection/revocation.
The default and workload constructors do not select USER-key exchange.

Supply exactly one original bounded `Idempotency-Key` header. The form uses
the native parser: `grant_type` is the RFC 8693 token-exchange
identifier, `subject_token_type` is the private
`urn:golib:params:oauth:token-type:api-key` for a modern key or the standard
access-token type for its opaque descendant. Supply exactly one registered
`resource` or `audience`, and optionally narrow `scope`. Responses contain
only opaque access custody and the standard `issued_token_type`; no refresh
token, ID token or browser session is created. The native owner enforces
current source authority, root/parent lineage, scope and expiry.

Legacy SHA-256 configuration cannot select this constructor. Organization,
human, workload, JWT and device exchange are not selected, including on a
mixed native issuer. An uncertain outcome returns 503 without a credential;
retry with the same key and identical intent, never a new key. An exact
committed replay returns 400 `invalid_grant` without any token. Reusing the
key with changed intent returns 400 `invalid_request`. The native owner
retains the original command; the transport neither retries automatically
nor creates another recovery owner.

## Legacy USER API-key access exchange

Select `base.NewFeatureWithLegacyUserAPIKeyExchange` or the matching facade
with `Token` enabled and the native legacy USER keyed owner. The Basic token
route then accepts the existing bare key in `subject_token` with the private
API-key subject type, or a canonical opaque access descendant with the
standard access-token type. Do not prepend a modern key prefix. The HTTP form
requires valid UTF-8 and preserves the exact decoded key (1–4096 bytes);
use the native API for historical bytes that cannot be represented in that form.
Select one registered resource or audience. To retry an uncertain 503, send
the identical request and original `Idempotency-Key`. A committed replay
returns `invalid_grant` without redisclosing the access token. This selector
does not enable modern keys, organization keys, or other token grants.

## Modern organization API-key access exchange

Select `base.NewFeatureWithModernOrganizationAPIKeyExchange` or its facade
with the actual organization-keyed native owner and `Token` enabled. The
organization is fixed by that owner, not chosen in the HTTP request. The
same Basic route, one original `Idempotency-Key`, narrowed resource/scope and
opaque access-token wire rules apply. This selector does not admit USER keys,
other grant types, or legacy keys. An exact durable replay never rediscloses
credentials; an uncertain result is retried using the original key and intent.

## First-party session access

Select `base.NewSessionTokenPrepareFeature` to expose
`POST /v1/oauth-server/session-token-prepare`. It uses the same session
cookie, exact issuer Origin, and `X-CSRF-Token` policy as exchange. Send
an `Idempotency-Key` and an empty JSON object (`{}`). The native service
selects the client, resource, audience, and scopes. Only the first
acknowledged result contains the short-lived `proof`, `proof_command_id`,
`grant_id`, and `expires_at`. An exact committed retry returns only
completion metadata; a 503 never returns a proof.

Select `base.NewSessionTokenFeature` independently to expose
`POST /v1/oauth-server/session-token`. Pass the configured session service,
keyed secret-rate limiter, trusted HTTPS network and exact origin, session
cookie, clock, and typed callback to the native first-party issuer. Configure
the route for session-state CSRF with `X-CSRF-Token`, no Referer fallback,
and no separate CSRF age override.

The browser sends its session cookie, original CSRF token, and one
`Idempotency-Key`. Its JSON body contains the prepared `proof`,
`proof_command_id`, and `grant_id`. Use the original session and those exact
values before expiry, with a separate key for the exchange command. The native
issuer derives tenant, actor, audience, and scopes from current server-owned
state. A fresh acknowledged
commit returns the signed bearer; retrying the same committed operation
returns completion metadata only. An unknown outcome returns no credential.
This private endpoint is not a grant on `/oauth2/token` and does not enable
device authorization or mount a UI.

## Device authorization

Use `NewFeaturesWithDevice` to select the native device service and normal
session cookie. Pass both returned contributions to the router. Without this
constructor, the existing workload profile exposes no device operations.
`FeatureConfig.Token` still independently controls the workload grant.

- `POST /oauth2/device_authorization` accepts native public-client or Basic
  custody. The native owner issues and retains the device and user codes.
- `GET /v1/oauth-server/device-inspect` projects only the current consent
  prompt. Approval and denial are POSTs on the corresponding
  `/v1/oauth-server/device-approve` and `/v1/oauth-server/device-deny` paths.
  They require the genuine recent session, exact Origin, and its original
  CSRF token. Approval requires the separately confirmed user code.
  Repeated denial exposes no original command identifier.
- `POST /oauth2/token` selects the exact device grant without registering a
  second token route. Device polling has a distinct transport IP budget;
  the native owner still enforces the device's own polling interval and
  issues credentials only after acknowledged commitment.

These handlers are backend routes. They neither render a consent UI nor
bootstrap a Reference server or a native device store.

## Credentials, rate and outcomes

Only one RFC 6749 `client_secret_basic` header is accepted. Form-encode the
client ID and secret separately before constructing Basic authentication;
there are no body/query credentials or ambient-cookie fallback. Only the
selected modern USER token route requires an `Idempotency-Key`; other
ordinary token, introspection and revocation routes reject it.
Forms are closed and duplicate-free, at most 16 KiB raw/decoded,
within the configured field/header/URI limits. Trusted HTTPS issuer, host,
proxy and full-IP attribution come from the existing resolver.

IP admission precedes client verification. The native current-client owner
then verifies credentials before the authenticated-client debit; incorrect
secrets cannot exhaust the authenticated client's bucket. Token limits are
120/IP/minute and 60/client/minute. Introspection/revocation share
240/IP/minute, 120/client/minute and, for a tenant-bound issuer,
600/tenant/minute. Counters are primitive-owned and shared across instances;
there is no local outage fallback or implicit refund. Native protected-risk
and final current-authority checks remain mandatory after HTTP admission.

Only fresh known-committed issuance can return the access bearer. Unknown,
replayed, canceled or failed results disclose neither tokens nor internal
command IDs. HTTP does not reconstruct lost credentials, retry mutations or
claim rollback on cancellation. Inactive introspection exposes only
`{"active":false}`. Known successful revocation returns an empty 200 response;
unknown/foreign tokens retain native non-enumerating behavior.

Responses are bounded and no-store. Native errors are mapped to closed OAuth
codes without diagnostics or credential echoes. Invalid clients receive 401
with a Basic challenge; rate exhaustion receives 429 with bounded Retry-After;
unavailable authority receives 503. Admission success is not a reusable proof
or resource-server authorization, and must never replace final native checks.

## Development checks

Use task-owned disposable Go caches and `GOWORK=off`:

```sh
go test -count=1 ./...
go test -race -count=1 ./...
go vet ./...
go mod tidy -diff
```

Transport tests use the real core authenticator and rate primitive at explicit
storage seams. Separate development integration evidence uses actual native
PostgreSQL owners and HTTPS: issuance, owning-client introspection, revocation,
inactivity after authority withdrawal, unavailable authority/rate-store denial
and rollback when the required outbox effect fails. No human user or consent is
created. That evidence does not establish Reference composition, published HTTP
consumption, complete M32 or release qualification.
