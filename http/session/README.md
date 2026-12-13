# Session HTTP integration

## Privacy archive holds

Select `NewPrivacyArchiveHoldPlaceOperation` and
`NewPrivacyArchiveHoldReleaseOperation` independently under `identity/reference`.
They expose `POST /v1/privacy-export/hold-place` and
`POST /v1/privacy-export/hold-release`. Both require the mapped tenant's exact
trusted HTTPS Origin, the original ordinary `__Host-` session cookie, its
current stored-session `X-CSRF-Token` and one opaque `Idempotency-Key`.

Send only `userID`, `expectedVersion` and `reason` as JSON. The version is an
exact positive base-10 integer with room for one increment; reason codes are
native-allowlisted. Native current authentication and administrator and subject
authority precede the shared audited administrator quota. The subject in JSON
never selects the authenticated actor, and caller credentials cannot replace
the original cookie.

Success returns only the original committed `commandID`, `holdVersion` and
`auditID`, including on a same-key retry. This is not a current hold-state
read, an erasure result or permission to revive a previously denied download.
Keep the original cookie, synchronizer, exact proposal and request key across
an uncertain outcome; the transport does not retry automatically. Neither
operation changes cookies, and neither route exists unless selected.

## Browser account enrollment

`NewAccountSetEnrollmentOperation` selects `POST /v1/session/container/enroll`
at one exact HTTPS origin. Present the sealed browser container and the
ordinary joining session cookie with its `X-CSRF-Token`, name the joining
session in `joiningSessionID`, and include an explicit `expectedSetVersion`
and `Idempotency-Key`. Start at version zero with no caller headers. To add
an account to an existing set, also send the original caller's assigned slot
cookie, `X-Account-Set-Caller-Slot`, and `X-Account-Set-Current-CSRF`.

On a fresh committed enrollment, the server sets only the native-assigned
host-only slot cookie with the original joining credential and returns
the container ID, session ID, set version, and slot. The ordinary original
cookie is not replaced or cleared. A same-key retry returns only the original
command ID and outcome; discard neither the original cookie nor synchronizer
on a timeout or unknown outcome. Enroll the current ordinary session before
another sign-in can replace that ordinary cookie.

Select `NewAccountSetRebindOperation` separately to restore a lost slot cookie.
Only the sealed marker, the still-held ordinary original cookie and its matching
`X-CSRF-Token` can recover that original's slot. Send `sessionID` to
`POST /v1/session/container/rebind`; a request key or enrollment receipt
is not accepted as authentication. The response returns only `containerID`,
`sessionID`, `setVersion`, and `cookieSlot`; any cookie uses the same original
bearer and lifetime. Rebind does not change selection or membership and cannot
recover an ordinary cookie that is no longer held.

## Pending account-set browser custody

`NewPreAuthFeatureWithAccountSet` opts the named `password` method at the
existing `/v1/session/preauth-issue` route into a pending account-set cookie.
It uses the original origin and rate guards. Only a fresh acknowledged flow
may deliver the separate `__Host-identity-account-set` cookie when absent.
Malformed, duplicate or unsealed custody denies before flow preparation;
existing valid custody is not replaced or renewed. Other methods are unchanged.

Use a stable, dedicated bootstrap key and the server-selected tenant, exact
HTTPS origin and audience. The verified seal proves original server issuance,
not an authenticated account or membership. Deliberately retain this original
cookie before enrollment, so enrollment ambiguity cannot strand the browser.
Changing the bootstrap key invalidates the cookies it sealed. This feature
does not enable enrollment, active selection or a session fallback.

## Select an enrolled browser account

Select `NewAccountSetSelectionOperation` with the native account-set reader and
selector. It contributes `POST /v1/session/select-active` under the session
feature. The same-origin request needs the sealed container cookie, its ID,
the target session ID, the expected set version and one `Idempotency-Key`.
Send the original caller slot in `X-Account-Set-Caller-Slot`, its stored
synchronizer in `X-CSRF-Token` and the target's stored synchronizer in
`X-Account-Set-Target-CSRF`. Both original cookie credentials must already be
held in their distinct `__Host-identity-account-slot-<n>` cookies, with slots
1–8 selected by the native container. The application cannot substitute the
ordinary cookie or choose the target by an unverified cookie index.

A newly acknowledged commit returns the selected session ID, set version and
original cookie slot without minting or reissuing a cookie. Keep the original
caller slot and key on retry, even after the active pointer changes; a retry
returns only the original command ID and outcome. This operation does not
enroll a browser or change ordinary session reads, refresh or signout.

To make the selected slot authoritative for `GET /v1/session/get` and
`POST /v1/session/signout`, separately set `GetConfig.AccountSet` on their
shared `SignOutConfig`. At its exact HTTPS origin a sealed container selects
one member, and only that original cookie goes to the primary session owner.
No ordinary, cached, guest or sibling fallback is used. Signout additionally
requires the selected origin and original synchronizer. Confirmed signout
revokes the original session and clears only its fixed slot cookie. Other
accounts stay independently signed in and can be explicitly selected. An
absent container marker preserves the ordinary profile; an inactive marked
slot does not. Ordinary-cookie refresh is not compatible with this selection.

## Host-only last-login method hint

Explicitly select `NewLastLoginMethodFeature` with the same notice-gated cookie
codec used by direct email/password signin. Combine its operations with other
selected `identity/session` operations as one feature. The feature adds:

- `GET /v1/session/last-method-get`: `{ "method": "password" }` or `{}`.
- `GET /v1/session/last-method-check?method=password`: `{ "matches": true }`
  or false. Both reads work before login and describe only the display cookie.
- `POST /v1/session/last-method-clear`: JSON `{}` with the current primary
  session cookie, exact Origin, and `X-CSRF-Token`. A successful repeat
  also returns `{ "cleared": true }` and deletes only the hint cookie.

All three use the shared safe rate policy and return `no-store`. Invalid or
expired hints do not authenticate and never renew. Clear does not change the
session, server-side state, or a separately copied hint. The routes and their
OpenAPI operations do not exist when the feature is not selected.

## Opt-in session display enrichment

Set `GetConfig.Enrichment` to a `GetEnrichmentConfig` containing your
`session.SessionEnricher` and its `session.EnrichmentConfig`. Only a
successfully authenticated and rate-admitted `GET /v1/session/get` invokes
the callback. With schema version 7 and a configured field named
`label`, the selected response includes:

```json
{"enrichment":{"schemaVersion":"7","values":{"label":"Member since 2024"}}}
```

Keep values safe for that session's owner; never project authentication proofs,
credential material, private policy inputs or fields the caller cannot see.
Values are untrusted display text, not markup or reusable permission. The
adapter freezes the schema at construction and caps names and values at 1 KiB
each. The callback runs synchronously under its configured budget and the
original session evidence deadline. The handler rechecks that evidence before
delivery and never caches the display values.

`session.EnrichmentOmit` leaves the field out on ordinary provider errors;
`session.EnrichmentFail` returns the existing redacted unavailable response.
Expired authority, cancellation and malformed results never return partial
enrichment. Disabled, unauthenticated and guest responses omit it, and
sign-out and refresh do not run the callback.

## Opt-in cookie refresh

`NewRefreshOperation` adds only `POST /v1/session/refresh`. Use the
authenticated `GET /v1/session/get` response's `X-Session-Version` as the
JSON `expectedVersion`. Send the original host-only session cookie, exact
HTTPS Origin and the current `X-CSRF-Token`. Do not send Authorization, a
query string or Idempotency-Key.

Configure the primary reader and its native rotation executor, the retained
synchronizer keys and the current issuance key. Do not use a positive read
cache that can continue accepting the old credential. Only a new confirmed
commit returns the replacement session and synchronizer cookies. Deferred,
stale and ambiguous requests return neither; an available original command
ID is only a locator for the native current-authorized recovery API.

## Opt-in self-device inventory

Select `NewSelfSessionListOperation` with the native `session.ListService`,
the existing shared safe-rate limiter, and the original ordinary cookie name.
`GET /v1/session/list?limit=1` accepts `limit` from 1 to 100 and optional
`cursor` and `includeInactive=true|false`. Keep the same filter when paging.
The authenticated user, not a query field, determines ownership. An empty page
can have `nextCursor` when the primary scanned only filtered records. The
response is display metadata only: it never refreshes or writes a cookie.

## Opt-in browser session-set revocation

Select `NewSelfRevokeOtherOperation` and `NewSelfRevokeAllOperation`
independently. Both require the original cookie, a trusted HTTPS `Origin`,
and the stored `X-CSRF-Token`. Revoke-other accepts `{"currentSessionID":"…"}`.
Revoke-all also requires `includeCurrent` and `expectedSubjectVersion` as a
positive decimal string for the current authenticated subject version.

Use the strict native session-set owner with the existing shared secret-rate
budgets. The surviving original cookie is not renewed. Only a confirmed
commit with `includeCurrent=true` clears the configured cookie tuple. On an
unknown outcome, recover the original command rather than retrying the mutation.

## Opt-in browser label updates

Select `NewCookieLabelUpdateOperation` with the native keyed label owner and
shared safe-rate limiter. Send the original cookie, exact HTTPS `Origin`,
current `X-CSRF-Token`, and one 16–128-byte `Idempotency-Key` to
`POST /v1/session/update`. JSON contains `sessionID`, numeric `expectedVersion`,
and optional `deviceLabel`; omission or an empty string clears the label.
A fresh committed response provides the new `X-CSRF-Token` and
`X-Session-Version` without a session cookie change or renewal. An exact keyed
retry uses the current proof for that same original cookie and the original
request fields; it returns only command metadata, never another proof.

An optional Go 1.27 module. Importing `identity/http` does not import this module
or the session implementation. This checkpoint owns session-read and self-signout
handlers, not the full session transport, feature/router/OpenAPI composition or
release-qualified backend platform.

## Opt-in browser companion cache

Set `GetConfig.CompanionCache` with the borrowed envelope service, native
codec configuration, a distinct host-only companion `CookiePolicy`, and the
maximum framed cookie size. The handler constructs the codec with its own
primary `Sessions`. The companion cookie must use the same `SameSite` policy
as the original. This profile cannot be combined with a second read cache,
bearer, guest, enrichment, transfer, account selection, or refresh.

The original HTTPS session cookie is always required to authenticate. An
absent or invalid companion falls back to primary; duplicate selected cookies
are malformed. When an authenticated GET can form a bounded companion cookie,
only that cookie is set. It cannot change the credential, renew the original
validity evidence, or return authenticated metadata after that evidence expires.

Pass the same GET selection to `SignOutConfig`. Signout ignores the companion
as an authority source. Only successful normal native signout expires the
companion alongside the original cookie and any selected synchronizer cookie.
Errors and ambiguous outcomes clear nothing.

## Quick start and ownership

`GetConfig.ReadOnly` optionally accepts a borrowed `SessionGetter` for ordinary
`GET /v1/session/get` only. For example, a composition graph can supply its
guarded session handle backed by the same primary's encrypted cache. Keep
`GetConfig.Sessions` set to the native primary: protected metadata and signout
always use it directly, even when they share this configuration. The optional
reader must preserve original credential/tenant binding and owner-produced
`GetResult` custody; HTTP checks the original exclusive validity deadline before
delivery. A selected error or inactive result never causes HTTP to try another
reader. Nil preserves existing behavior. No resource ownership transfers to
HTTP, and this selection changes neither routes nor wire responses.

Cookie signout can select `SignOutConfig.CSRFCookie` to clear the separate
browser-readable synchronizer cookie after the same confirmed native success.
Wrong CSRF, failure and uncertain commitment clear neither cookie. The cookie is
not accepted as input authority: the existing protected CSRF header/form channel
still applies. Bearer mode and colliding session/CSRF names reject this selection;
nil retains existing one-cookie behavior.

Select `NewPreAuthHandlerWithBrowserDevice(config, deviceConfig)` or
`NewPreAuthFeatureWithBrowserDevice(config, deviceConfig)` to include the
session-owned browser correlation cookie. Dedicated versioned keys, namespace,
bounded lifetime and `__Host-identity_device` policy are mandatory. Share the
same device configuration with the selected OTP Send transport. Existing
flow-only constructors do not select or inspect this cookie. A valid device is
reused across flows without renewal; invalid/duplicate/expired custody denies
before preparation. Absent custody is generated only after IP admission and
delivered alongside the flow cookie only on fresh successful commitment.
This signal is not authentication, hardware identity or MFA trust. Clearing or
copying it can evade/share correlation; IP and identifier controls remain
independent requirements. Middleware variants retain protected dual-cookie
ownership. Neither constructor alone proves a complete browser login journey.

For an original browser login flow, construct `NewPreAuthHandler(PreAuthConfig{
Network: network, Service: preAuthService, Rate: authRate, Cookie: flowCookie,
Lifetime: sessionLifetime, Origin: trustedOrigin, Action: trustedAction,
CallbackURL: trustedCallback, PolicyID: policyID, PolicyVersion: policyVersion,
Now: trustedClock, MaximumDuration: handlerBudget})`. The selected reference
`FeatureSet.PreAuth()` handle satisfies the borrowed service interface; do not
write another flow store or issuance workflow. Use the secure
`__Host-identity_flow` Lax/Strict cookie policy and the same configured issuer
action/origin/callback/policy. Empty callback explicitly disables redirects.

By default, `POST /v1/session/preauth-issue` accepts bounded JSON `{}` or an optional
boolean `remember`. Null, extra/duplicate fields, query, trailers, Authorization
and Idempotency-Key deny. The request needs the exact configured HTTPS Origin
and host-mapped tenant. Ambient cookies are not authentication for initiation.
IP-only shared `rate.auth` admission precedes command/flow entropy and persistence.
Each deliberate fresh start is independent; the handler never retries an unknown
outcome or prepares another command as recovery. Subsequent OTP Send must use
the returned original flow ID/cookie and its own keyed contract.

For separately selected phone-password recovery, set the base or named method's
`Purpose: session.PreAuthPhonePasswordRecovery`, exact action
`identity.phone.password-reset-request` and the genuine recovery issuer. A target
`IdentifierBinder` is mandatory and must use the phone reset owner's binding
domain, not signin. The request requires its bounded `identifier`; **every**
`remember` member is forbidden, including `false` and `null`. Recovery carries
zero `RememberPolicy` and never issues a session. A recovery-only handler needs
no `Lifetime`; coexisting login methods retain their existing session policy.
The client cannot select purpose/action/policy through JSON. This initiation
alone sends no SMS and grants no account or recovery authority.

To support multiple login methods on this one route, explicitly populate
`PreAuthConfig.Methods` with named `PreAuthMethod` profiles. For example, a
`password` profile supplies a password-bound original issuer and its exact
action, callback and policy. `{"method":"password","remember":true}` selects
that profile; `{}` still selects the original base profile. All profiles share
the configured origin, network, cookie, session lifetime, device protection and
IP budget. The handler checks the chosen owner's prepared intent before issuing;
it never relabels an OTP flow as password custody. Names are unique and bounded
to sixteen profiles. Unknown, empty, null or duplicate method fields deny, and
selected OpenAPI lists only configured names. With no Methods, the additional
field remains forbidden. Callers own each borrowed issuer's lifetime and must
not mutate configuration or service state concurrently with construction.

Target-bound methods additionally select `PreAuthMethod.IdentifierBinder`.
The phone/password profile requires the reference's `PhoneSigninPreAuth()`
handle as both issuer and binder. Its request is
`{"method":"phone-password","identifier":"+12025550123","remember":false}`.
The trusted owner canonicalizes and derives the original tenant/action-bound
HMAC after IP admission and before preparation, without account lookup. The
HTTP adapter verifies the prepared intent preserves that exact binding. Never
accept a client-supplied digest. Unbound methods reject `identifier`; selecting
`PreAuthConfig.IdentifierBinder` applies the same contract to the base profile.

The native issuer resolves the original five-minute flow independently of final
session persistence. Remember is resolved once through Lifetime before Prepare
and checked unchanged in the original command. Only an exact fresh committed,
error-free result delivers the cookie; replay, expiry, failure and cancellation
emit none while preserving known native outcome and safe original locators.
The response contains no nonce, digest or bearer. Native recovery requires its
current policy and never delivers or renews a cookie. For selected routing and
OpenAPI, pass `NewPreAuthFeature(config)` to `FeatureServices` alongside any
other explicitly selected features. This separate contribution does not select
session reads/logout or OTP; `NewFeature` remains unchanged. Omission exposes no
initiation route or metadata. `NewPreAuthFeatureWithMiddleware` retains the same
owned typed phases. Construction performs no issuance or network IO. The real
PostgreSQL/browser journey and complete release qualification remain pending.

To select reads/logout and initiation together, use
`NewFeatureWithPreAuth(signOutConfig, preAuthConfig)` (or its
`NewFeatureWithPreAuthAndMiddleware` variant). These operations retain one
canonical session feature owner; do not add two `identity/session`
contributions to the same selection. Duplicate owners reject atomically.

Cookie acquisition uses the base transport's shared strict decoder. Trailing
SP/HTAB in either the selected cookie value or an unrelated cookie value denies
before session lookup; values are not repaired into valid credentials. Token
format validation remains session-owned, and bearer mode still ignores cookies.

For protected opt-in `GET /openapi.json`, call `NewMetadataRouter(ctx,
identityhttp.DocumentConfig{Title: title, Version: version}, MetadataConfig{
Read: getConfig, Authorization: authorizer, PolicyRevision: revision,
Action: action, ResourceType: resourceType}, selectedServices, middleware)`.
`authorizer` is the existing authorization engine, not a new role callback.
It must explicitly allow the owner-established user and host-mapped tenant for
the configured action/resource type and fixed `identity.openapi.document`
resource ID at the configured revision. No permission is inferred from scopes,
headers, a user ID supplied by the client, or mere authentication.

This selects only protected metadata plus the supplied services, not session
routes or a public alternative. It uses `getConfig`'s bounded session cookie or
bearer profile, network, clock, whole-handler duration and shared safe-rate owner.
Missing/inactive sessions return 401, explicit authorization denial 403,
rate denial 429, and stale/expired/failed authority 503. Both authenticated and
unauthenticated well-formed attempts share the trusted-IP budget; authenticated
attempts additionally share the tenant/user budget with other safe operations.
The exact immutable OpenAPI snapshot includes protected metadata once and no
unselected routes; no credentials, cookies or runtime host details are exported.
Global middleware sees real `GetState` and cannot replace original custody.

Select `identityhttp.NewProbeFeature` in the same `FeatureServices` to add
public `/healthz` and `/readyz` alongside protected metadata, including with
nonempty shared middleware. Those hooks receive no session principal or ambient
credentials on probes; probe output remains fixed and readiness remains owned
by the supplied lifecycle/dependency checks. Probe selection never grants
metadata access or implicitly enables session routes. Omitting the probe
feature omits both probe routes and their document entries.

This profile supports tenant-host administration and disables CORS grants.
The shared transport rejects plaintext with JSON `https_required` (403).
Cross-origin rejection is fixed `text/plain` `identity.http.origin_denied`
(403, or 408 if cancellation is observed during origin admission); neither
rejection enters session or policy work. OpenAPI describes both media profiles.
Public-realm mapping and JWT/API-key administration are not inferred. Base HTTP's
existing explicit public metadata profile remains distinct and metadata stays
off in ordinary constructors. Use `NewHTTPServer` for raw IO/streaming bounds.
Reference browser, provider, full feature and release qualification remain pending.

For shared secure transport, obtain descriptors with
`identityhttp.NewOperationDescriptors` and pass them to `identityhttp.NewRouter`
with `TransportPolicy.Network` equal to the feature network configuration,
explicit handler timeout/document identity and selected route CORS policies.
Router middleware binds into the actual GET/self-signout owner phases, retaining
one credential acquisition and one rate admission. Cookie serialization, CSRF,
primary revalidation and unknown-outcome recovery remain feature-owned. This is
selected composition, not all-session/browser/release qualification.

Pass the same feature selection to `identityhttp.NewDocumentedHandler` for
concrete OpenAPI 3.1.1 and its matching handler snapshot. The feature owns the
real HTTP schemas separately from opaque direct contracts: optional cookie or
bearer credentials, no GET body/query, strict JSON/form logout, conditional
cookie CSRF, credential-free session metadata, exact clearing instructions and
original recovery outcomes. Structured logout failures and generic dispatcher
errors are both represented. `actorKind` serializes as an upstream string;
optional `linkMode` remains a numeric identity enum. No trusted origin, tenant,
host mapping, key or provider configuration enters the document. The full
security router, metadata endpoint and generated-client/browser qualification
remain required, not inferred from document export.

For both implemented routes, call `NewFeature(SignOutConfig{...})`, then pass
the contribution in `identityhttp.FeatureServices.Features` to
`identityhttp.NewSelectedHandler`. No application-written handlers or route
registration are needed. The selected snapshot contains exactly session get
and self-signout; omitting the feature exposes neither route nor their selected
metadata. Probes may be selected independently. The factory constructs both
real handlers without calling stores, clocks or policy callbacks, and rejects
nil/zero services and closed rate owners atomically. Configuration inspection
does not certify backend health; compose the same primary and policy owners and
retain their lifetime responsibility. This remains root-mounted exact dispatch,
not the full wire-OpenAPI/security-router implementation.

Call `NewGetHandler(GetConfig{...})` with a real owner-constructed
`*session.SessionService`, one shared `*identityhttp.SafeRateLimiter`, explicit
`session.CredentialCookie` or `session.CredentialBearer`, valid cookie policy,
trusted clock, whole-handler deadline and exact `identityhttp.NetworkConfig`.
The native PostgreSQL session service supplies primary authority in reference
composition. Do not supply a consumer-written domain store as authentication.

Construct dependencies before serving and retain them until handlers drain.
The handler borrows dependencies, starts no goroutines, owns no store or
transaction, and closes neither requests nor dependencies. The HTTP server owns
connection/body cleanup and bounded writes. Earlier request deadlines win.
Do not synthesize credential headers or mutate trusted request metadata in
middleware. No hidden registration, default transport or global state exists.

## API and security

`NewGetHandlerWithMiddleware(config, middleware)` adds trusted synchronous
hooks at the real before-auth, after-auth, before-handler and after-handler
boundaries. `NewGetHandler` uses the same pipeline without hooks. After-auth
and later hooks may call `identityhttp.PipelineValue[sessionhttp.GetState](r)`
and `state.Principal()` for detached credential-free metadata; neither the
value nor that metadata is a reusable authority proof. Before-auth has no
principal. Trusted hooks still receive original credential-bearing request
headers in their detached view: never log, serialize or retain those headers.
Only the typed state is credential-free. Middleware cannot replace the original
tenant/credential inputs,
read a body or repeat authentication/admission by calling next twice. Original
validity is checked after admission and again after before-handler hooks;
hooks cannot renew it. After-handler is read-only and observes an attempted
read, not a transaction commit. Short circuits suppress later stages. Borrowed
hooks must honor context, avoid retaining state and support concurrent requests.
The read handler enforces no-store/nosniff and JSON media type at response
commit, including short circuits and attempted header removal. Hooks cannot
emit a cookie; only the selected companion profile can issue its owned cookie
after authenticated success. Hooks own their bounded JSON denial bodies.

Only exact `GET /v1/session/get` is accepted. Requests have no body, query or
Idempotency-Key. Tenant comes only from an exact trusted HTTPS host binding.
Unknown/public hosts return 421 before tenant-state access. Malformed requests
return 400, wrong path 404, wrong method 405, limits 429 with Retry-After, and
unavailable/canceled authority 503. Responses use fixed safe errors, JSON,
`Cache-Control: no-store` and `X-Content-Type-Options: nosniff`.

Cookie mode rejects Authorization and ambiguous selected cookies. Cookie bounds
are 32 entries, 16KiB total value bytes and 3,800 bytes per selected name/value.
Bearer mode uses exactly one strict Authorization header and ignores ambient
session cookies; missing or invalid bearer cannot fall back. No credential is
accepted from query, body, form or redirects. Both modes forbid proxy credentials.

Successful `GetResponse` contains admitted principal, public session timestamps,
original lifetime deadlines and advisory refresh metadata, never token, lookup
digest, CSRF state, complete authority vector or historical proof. The handler
validates original owner custody after rate work; a copied result cannot renew
freshness. Unauthenticated is `{"authenticated":false,"needsRefresh":false}`.
Reading does not rotate, update activity, clear cookies or refresh authority.

## Self-signout

`NewSignOutHandlerWithMiddleware` exposes the same four real phases for logout;
`NewFeatureWithMiddleware` applies a selected list independently to both real
routes. Existing constructors use those pipelines without hooks. Authenticate
discovers the original subject once, then the signout domain service performs
its existing required primary revalidation and protected transactional CSRF.
No extra router authentication or rate debit is introduced. `SignOutState`
provides credential-free `Principal()` and detached `Attempt()` projections.
An attempted result may be unknown, denied or unavailable; it does not assert a
commit. Copies of recovery metadata cannot change the original command. Only
normally returned uncanceled Handle attempts reach after-handler observation.
The original preliminary validity is rechecked after hooks, never extended.
The shared response guard suppresses every hook-created cookie and permits only
the owned exact deletion tuple after successful selected cookie logout. Bearer,
denied, ambiguous and short-circuit responses clear no cookies. Hooks must not
log/retain credential-bearing headers, retain state or start detached work.

Both handlers support base HTTP's `WithOperationMiddleware` binding after
feature construction. It preserves the frozen network/origin policy and
borrows the same domain owners, appends rather than replaces existing hooks,
and keeps response protection outside every hook. Original handlers remain
usable; binding never reconstructs them from mutable caller configuration.

Call `NewSignOutHandler(SignOutConfig{...})` with the same `GetConfig` and
exactly the selected `CookieSignOut` or `BearerSignOut` owner. Cookie mode uses
the strict `*session.CookieSignOutService`, composed with the owned native
transactional CSRF executor, and an explicit exact HTTPS `TrustedOrigins`
allowlist. Referer fallback is denied. Bearer mode uses `*session.SignOutService`
and no trusted-origin configuration. All services must share the same primary,
policy and cookie configuration; a returned cookie tuple mismatch fails closed
without clearing transport, even when the original command committed.

Only `POST /v1/session/signout` is accepted. Use JSON `{}` with a single
`X-CSRF-Token` header, or URL-encoded form with that header or one `csrf_token`
field. Empty URL-encoded forms are valid; media type is always explicit. No
query, target/user/policy fields, Idempotency-Key or alternative credential
channels are accepted. Duplicate/equal token channels deny. Bearer mode rejects
CSRF inputs and ignores ambient cookies. Absent/inactive logout needs no CSRF
token; active cookie logout requires its exact token under the original primary
transaction, not merely syntactic parsing or an HTTP precheck. Origin remains
required for every cookie-mode request, including absent logout.

Successful logout revokes only its authenticated session and clears only its
selected transport. Cookie deletion uses the exact owned secure serializer;
bearer success returns `clearBearer:true`, never a Set-Cookie. Outage, denial,
ambiguity, conflict, in-progress and cancellation clear nothing, including a
committed receipt accompanied by a delivery error or cancellation. Unknown
outcome is never translated into rollback or automatically retried.

`SignOutResponse` includes a server-generated original `commandID`, explicit
`commitOutcome` and, when prepared, `SignOutRecovery` with the original exact
scope. `none` means no authoritative command observation. Recovery is a locator,
not permission: query the durable owner's recovery API under current policy
before retrying an unknown command. The underlying operation remains
`identity.session.revoke-one`; transport does not rename that recovery scope.
Errors are fixed redacted codes: malformed 400, denied 403, conflict/in-progress
409, rate 429 with Retry-After, and operational/ambiguous/canceled 503. Host,
path and method errors follow the read profile. All responses are no-store.

## Durable last-login preferences

`NewDurableLastLoginMethodFeature(DurableLastLoginMethodConfig{...})` explicitly
selects the separate durable self-preference profile. Its GET
`/v1/session/last-method-durable-read` returns `consented`, `observed` and an
optional `method`; one optional `method` query also returns `matches` for actual
observations only. Its three POST routes end in `last-method-durable-opt-in`,
`last-method-durable-clear` and `last-method-durable-withdraw`, accept JSON `{}`,
and require the original primary cookie, exact mapped HTTPS Origin, current
stored-session `X-CSRF-Token` and one `Idempotency-Key` (1..256 HTTP-token bytes).
Combine these Operations with other session selections under the same feature.

The borrowed `DurableLastLoginMethodOwner` authenticates and authorizes current
self access and calls the synchronous bounded quota callback once before private
state reads or keyed command mapping. Changes enforce stored CSRF in their native
transaction. The shared `SafeRateLimiter` applies IP and authenticated-subject
budgets together; this does not establish a preauthentication storage-work budget.
Read delivery retains the original native `ValidUntil`; command replies contain
only original outcome metadata, never renewed authentication or current consent.
Every response is no-store and emits no cookie or synchronizer. This feature
does not enable the separate host-local hint-cookie profile or record signins.

## Adoption, tradeoffs and FAQ

Use one rate limiter per process/deployment namespace across selected routes.
Subject admission requires owner authentication, so read authentication precedes
combined IP/subject admission. This handler does not claim a preauthentication
database-work budget. Its canonical rate counters remain owned by the primitive.

Cookie issuance/CSRF-token delivery, enrichment/extensions, feature descriptors,
rendered OpenAPI, browser/reference journeys and exact coverage/mutation/release
gates remain required subsequent work. A bare handler is not that complete
transport. Published dependency/checksum resolution is pending; local development
uses immutable owned-source archives only in disposable test modfiles, never
permanent module replacements. See `CHANGELOG.md` for release notes.
