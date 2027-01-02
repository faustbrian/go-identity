# Changelog

## Unreleased

- The session token guard also hooks `FlushError`, so a flush through
  `http.ResponseController` behind a writer with `FlushError` but no
  `http.Flusher` no longer commits planted credential headers.

- OAuth discovery serves the RFC 8414 document with `jwks_uri` for a JWT
  access issuer. The discovery operation then requires the JWKS route, so
  selection and the router refuse a composition that does not mount it in
  the issuer feature or the OIDC read feature. An opaque issuer's document
  and wire are byte-identical to before.

- Add `NewFeatureWithOAuthJWKS`: GET /.well-known/jwks.json for an OAuth-only
  issuer with RFC 9068 JWT access. It serves the root `SigningService.JWKS`
  projection with the OIDC JWKS wire, so its bytes equal the OIDC child's for
  the same keys. It requires the canonical jwks_uri in discovery and refuses
  an opaque-access issuer or a second JWKS mount.

- Add `NewProtectedResourceMetadataOperationWithChallenges` and
  `ResourceChallenger`. Protected routes answer missing or invalid tokens with
  401 and insufficient scope with 403, each carrying a Bearer challenge whose
  `resource_metadata` names the mounted RFC 9728 document.

- Opt into `GET /.well-known/oauth-protected-resource` with
  `NewProtectedResourceMetadataOperation`. It serves a single-client resource
  verifier's RFC 9728 document on the resource origin only and refuses the
  session-access verifier.

- Opt into `GET /.well-known/oauth-authorization-server` for an existing
  issuer feature with `NewFeatureWithOAuthDiscovery`. It serves the native
  RFC 8414 metadata unchanged and requires every advertised endpoint to be
  mounted at its canonical path, and every mounted one to be advertised.

- Opt into exact public/pairwise `openid` discovery and bearer-only UserInfo
  with mixed Basic and public-none protocol siblings. Preserve native subject
  and bearer authority without expanding existing read selections.

- Opt into managed public authorization before login with the original signed
  context and separate flow cookie. Preserve configured legacy login-required
  responses, real session/CSRF resume, original consent/code ownership and the
  smaller cookie-bound prelogin client display.

- Opt into the selected default-subject positive-age account-selection profile,
  preserving original consumer custody and the installed freshness deadline.

- Opt into selected default-subject `max_age=0` with original actor slot-cookie
  routing and independent genuine selected-session reauthentication custody.

- Opt into exact account choice for the existing confidential pairwise issuer,
  preserving both independent cookies/CSRF and original one-use continuation.

- Opt into standalone account selection on the existing authorization routes,
  requiring original and target cookie custody plus independent synchronizers.

- Keep both selected OIDC login/consent prompt orderings within the existing
  fresh-authentication HTTP profile and its protected native continuation.

- Opt into exact confidential `openid phone` discovery and bearer UserInfo
  with `NewPhoneOIDCReadFeature`, including native verified-phone wire variants.

- Opt into managed OAuth client-secret rotation with explicit overlap, the
  original fresh password session, stored synchronizer, and operation key.
  Keep native rotation and replay authority; reveal the successor secret
  only on fresh acknowledged commitment.

- Opt into RFC 7591 dynamic browser-client registration with native initial
  bearer admission and immutable command identity. Explicit public and
  confidential selections retain no-secret and fresh reveal-once behavior;
  no RFC 7592 management endpoints or credentials are selected.

- Opt into managed OAuth client update and deletion using the original
  password session, stored synchronizer, and operation key. Keep native
  management policy and durable replay; never disclose a client secret.

- Accept ordinary OAuth consent for configured human code sources only in
  the explicitly selected human exchange profile. Preserve managed OpenID
  consent, native continuation, and other feature selections.

- Opt into managed OAuth client creation through the original fresh password
  session and shared administrative admission. Keep native keyed recovery
  and reveal a confidential secret only on fresh committed creation.

- Opt into native OIDC discovery, JWKS and UserInfo alongside the matching
  confidential human-exchange token route. Keep default discovery unchanged.

- Opt into human access-token exchange alongside confidential code and
  refresh on the existing token endpoint, retaining native grant authority.

- Opt into authenticated public managed-client metadata without enabling
  prelogin discovery or exposing private registration details.

- Opt into authenticated private OAuth client detail and paginated list
  routes. Use the existing native owner and cursor policy and return only
  explicitly selected metadata, never credentials.

- Opt into bearer-only `openid profile` UserInfo for a native public-subject
  issuer with both Basic and public-none token and revocation routes. Preserve
  native discovery and closed subject-only or consented display-name responses
  without expanding other profiles.

- Opt into bearer-only `openid email` UserInfo for a native public-subject
  issuer with both Basic and public-none token and revocation routes. Preserve
  native discovery and closed email responses without expanding other profiles.

- Opt in to legacy USER API-key exchange on the Basic token route. Preserve
  the original bare key, native lineage, and original retry-key custody
  without enabling modern or organization exchange.

- Opt into modern organization-owned API-key exchange on the Basic token
  route, separate from USER exchange, with original retry-key custody.

- Opt into RP-initiated logout with mixed Basic and public-none browser OIDC.
  Keep the original issuer-local confirmation and leave public introspection
  and default public logout disabled.

- Opt into fresh password authentication for public OpenID browser requests
  while retaining explicit consent and independently selected silent sign-in.

- Opt into native silent OpenID browser authorization with an exact code or
  no-interaction redirect while keeping the original consent routes.

- Opt into mixed Basic and public none authentication for browser code/S256,
  refresh and revocation. Match the mounted routes to OIDC discovery and
  retain separate admission for authenticated Basic clients.

- Opt into keyed own-consent scope narrowing under the original fresh cookie
  and stored synchronizer, preserving native preconditions and replay.

- Opt into own-consent withdrawal with a fresh original cookie and stored
  synchronizer. Return only closed native withdrawal or replay completion.

- Opt into paginated own-consent list and point reads under the original
  session cookie, with canonical safe admission and native issuer ownership.

- Opt into the native default-subject `openid profile` bearer UserInfo routes
  with exact discovery and closed subject-only or display-name responses.

- Opt into bearer-only UserInfo for a native default-subject `openid email`
  issuer. Match discovery to native metadata and document the closed
  subject-only and email response variants without expanding other profiles.

- Add opt-in private browser-session proof preparation in the device-free
  base. Return the native proof and original custody IDs only on a fresh
  acknowledged commit. The preparation does not issue a JWT or enable any
  standard OAuth grant.

- Add opt-in OIDC read transport for confidential issuers with native public
  and pairwise subject support. Publish the exact subject types in discovery
  and delegate bearer-only UserInfo to the same native issuer.

- Add opt-in RP-initiated browser logout for the selected confidential issuer.
  GET and form POST arrive without changing the session; only explicit
  same-issuer confirmation with the original session and synchronizer can
  complete native logout.

- Add opt-in OIDC discovery, JWKS and bearer-only UserInfo for the default
  confidential Basic provider. Require the exact advertised sibling routes
  and existing shared admission owners without rewriting native metadata.

- Add opt-in human authorization and protected continuation alongside the
  confidential token feature. Bind ordinary GET navigation to the trusted
  HTTPS issuer/tenant and require explicit native consent; retain exact issuer
  Origin, original cookie and stored synchronizer for POST. Return only closed
  interactions or native guarded RP redirects, without command identifiers or
  nonfresh material. Reuse shared protocol IP/tenant admission for browser
  authorization and bearer-only UserInfo without inferring client identity.

- Add explicit confidential human authorization-code/S256 and refresh token
  constructors in the device-free base and facade. Preserve the canonical
  Basic/HTTPS/rate pipeline and native grant ownership, with selected closed
  request schemas and fresh-only access, rotated refresh and native ID-token
  projection. No proprietary retry header or other grant/endpoints are selected;
  existing constructors retain their profiles.

- Add explicit modern USER API-key exchange constructors in the device-free
  base and facade. Use the existing native modern-key and opaque-descendant
  keyed entry point, Basic custody and required original Idempotency-Key in
  the selected OpenAPI profile without requiring workload discovery. Retry
  uncertainty only with the same key and identical intent; committed replay
  returns invalid_grant without a token. Preserve other constructors.

- Add opt-in first-party session-token issuance over HTTPS. Require the
  original cookie-bound CSRF token and a keyed request; return the JWT only
  after a fresh acknowledged native commit.

- Add `http/oauthserver/base` for applications that need the selected workload
  routes without compiling the device implementation. The existing import and
  device constructors remain supported.

- Opt into workload-only RFC 8693 on the existing Basic token path. Only
  the selected access-token grant uses the standard issued-token-type field.

- Opt into device authorization, session-bound consent, and the device grant
  on the single shared token route. Keep device and workload IP budgets
  separate and document only the selected grant and cookie contracts.

- Add independently selected confidential-workload token, owning-client
  introspection and revocation HTTP features with strict Basic/form custody,
  canonical shared rate admission, typed router/OpenAPI composition and
  no-store protocol responses. Final current authority and durable effects
  remain with the native OAuth owner. Other grants and discovery are not
  selected. The selected native PostgreSQL/HTTPS lifecycle and required-effect
  rollback are exercised; Reference integration remains in development.
