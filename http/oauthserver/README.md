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

## First-party session access

Select `base.NewSessionTokenFeature` independently to expose
`POST /v1/oauth-server/session-token`. Pass the configured session service,
keyed secret-rate limiter, trusted HTTPS network and exact origin, session
cookie, clock, and typed callback to the native first-party issuer. Configure
the route for session-state CSRF with `X-CSRF-Token`, no Referer fallback,
and no separate CSRF age override.

The browser sends its session cookie, original CSRF token, and one
`Idempotency-Key`. Its JSON body contains the prepared `proof`,
`proof_command_id`, and `grant_id`. The native issuer derives tenant, actor,
audience, and scopes from current server-owned state. A fresh acknowledged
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
