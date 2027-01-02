# Changelog

## Unreleased

- The SSO sign-in callback guard also hooks `FlushError`, so a flush
  through `http.ResponseController` behind a writer with `FlushError` but
  no `http.Flusher` goes through its commit decision.

- Every time range check bounds the year in UTC. A time inside year 9999
  only in its own zone, which is year 10000 in UTC, is now refused like its
  UTC instant. Behaviour is unchanged for UTC inputs.

- Break-glass consume refuses, with 503 `unavailable` before anything is
  consumed, an expiry whose UTC year falls outside 1 through 9999. Such an
  expiry passed in its own zone and then set both recovery cookies with a
  five-digit-year `Expires` date.

- Enterprise sign-in callbacks (OIDC, including member linking, OAuth2,
  SAML ACS and IdP-initiated SAML) no longer create a session after an
  operation middleware has already committed the response. Before, the
  callback still completed natively and spent its one-time transaction
  behind an empty 200, leaving a session nobody received.

- `EnforcementUpdateConfig.Exclusions` selects POST
  `/v1/sso/enforcement/recovery-exclusion`, which returns only the
  authenticated administrator's own derived recovery exclusion (user, TOTP
  factor, enrollment and factor-authority versions) under the update's cookie,
  origin, CSRF and admin quota; no user selector is accepted.

- Breaking: `POST /v1/sso/enforcement/update` speaks the v1 request
  (`organizationID`, `expectedVersion`, `mode`, `verifiedDomains` 1..128,
  `recoveryExclusions` 0..32) and returns `{policyVersion, mode,
  verifiedDomains, completion}`; the native `providerID`/`domain` body is
  removed. `EnforcementUpdateRequest` carries `VerifiedDomains` and
  `RecoveryExclusions`, and `EnforcementUpdateOwner.UpdateEnforcement` returns
  `sso.EnforcementUpdateResult`. The one Idempotency-Key maps to the
  server-owned command ID; no caller command ID is accepted.

- Breaking: `POST /v1/sso/domain-challenge` and `/v1/sso/domain-verify`
  require `method`, `dns-txt` or `https-well-known`. An HTTPS challenge
  publishes the exact `https://{domain}/.well-known/golib-sso` URL and body,
  and verify projects the proof for the challenge's method.

- `POST /v1/sso/provider/register-saml` accepts `idpMetadata`, a UTF-8 IdP
  metadata document of at most 1 MiB (and within the deployment body limit),
  instead of `configuration`; exactly one of the two must be present.

- The break-glass issue body accepts an optional `expiresAt`, a whole-second
  UTC RFC 3339 instant that shortens the grant; the native owner refuses one
  past the fifteen-minute bound or not after issuance. Recipients follow the
  identity user ID profile, so UTF-8 IDs are accepted, and the reason check
  now matches the native rule exactly, refusing Cf, Zl and Zp as well as Cc.

- The enforcement-update disable profile now requires `domain`, the current
  required revision's recorded domain, which native deactivation compares
  under the policy row lock; a different domain is a conflict. Callers must
  send it; a disable without it is invalid.

- Open `ProviderCredentialsRotateConfig.EnabledCutover` to the OAuth2 and SAML
  credential routes. Each selected route accepts `enabled-immediate` for its
  own installed credential; unselected routes keep byte-identical schemas.

- Add `ProviderUpdateConfig.SAML`. When selected, the update route accepts the
  static SAML profile carrying only `redirectEndpoint` and lists it in the
  published schema; certificates and entity changes stay refused. Unselected
  routes keep the OIDC/OAuth2 schema.

- Add `ProviderCredentialsRotateConfig.EnabledCutover` for the OIDC route.
  When selected, overlap mode `enabled-immediate` maps to the enabled
  no-overlap policy and the published schema lists it; unselected routes and
  OAuth2/SAML routes keep the disabled-only `none` profile.

- Carry every native IdP LogoutRequest local-revocation outcome in the owner
  result without adding session data to SLO wire, replay replies or errors.

- Carry the native local revocation in SP logout response results while retaining
  existing SLO wire, navigation and error behavior. Implicit result diagnostics
  and serialization cannot disclose selected session custody.

- Add explicit SP SAML no-wire-RelayState transport matching the selected native
  profile. Keep original frontchannel cookies and IP/transaction admission;
  default flows still require their exact relay value.

- Add opt-in initial provider-bound DNS challenge and keyed verification routes
  with original cookie/CSRF custody. Challenge uses shared administrative
  admission; verification uses the actual configured provider/IP budget and
  returns only the native committed original proof snapshot.

- Opt into browser SSO break-glass consumption with the original grant and
  isolated preauth cookie. Charge shared admin limits for the observed native
  recipient and deliver only the bounded recovery credential pair.

- Opt in to issuing a named SSO recovery grant over HTTPS from the original
  authorized browser session. Committed retries return metadata only, never
  the original grant or a replacement credential.

- Opt in to SAML SP signing credential rotation on the same closed admin
  route. Keep current cookie and CSRF checks and bind references to the SP
  signing purpose; native recovery returns only redacted metadata.

- Explicitly select generic OAuth2 browser credential rotation on the existing
  canonical route. Keep protocol outside the closed request body and preserve
  original cookie, CSRF, administrative quota, encrypted-reference binding and
  native keyed recovery; the default static OIDC selection is unchanged.

- Opt in to browser provider deletion admission under the shared admin budget.
  Return only the original pending cascade, without a caller key, rollback
  retry selector, or terminal cleanup projection.

- Select keyed HTTPS rotation for one disabled static OIDC provider. Preserve
  original cookie, CSRF, key and authenticated encrypted reference; the
  native owner handles fresh admission and retained recovery.

- Allow the existing keyed browser enable route to select static SAML
  through trusted deployment configuration. Preserve the cookie, CSRF,
  administrative quota and exact native committed-result checks; the
  request contract and OIDC/OAuth2 profiles remain unchanged.

- Opt in to keyed browser registration for bounded explicit SAML IdP
  configuration. Preserve native disabled-provider custody and return only
  safe pending-verification metadata and deployment-bound SP entity/ACS
  locations; registration neither fetches metadata nor enables sign-in.

- Opt in to keyed static OAuth2 registration through the browser. The
  original cookie, CSRF synchronizer and shared admin budget guard one
  disabled provider and its pending domain requirements.

- Allow the existing OIDC registration route to accept discovery metadata
  when expressly selected. Deployment configuration owns the issuer and
  source; the browser supplies only domains, mapping, and the original key.
  The static-only constructor and its wire contract are unchanged.

- Add opt-in keyed browser registration for one organization's static OIDC
  providers. Return the committed disabled provider and pending verification
  count without exposing metadata, credentials, or domain proofs.

- Allow the existing keyed browser enable route to select static OAuth2
  through trusted configuration. The request contract and OIDC default
  remain unchanged.

- Add opt-in keyed browser enablement for an exact static OIDC provider
  and verified domain. Keep readiness checkpoints inside the native owner.

- Add an opt-in browser enforcement update handler for an exact OIDC
  activation and ordinary disablement. Require the original request key and
  delegate current authority and lockout safety to the native owner.

- Add an opt-in browser provider-disable route with explicit drain or revoke,
  current browser and organization custody, and safe canonical repeat results.

- Opt in to browser provider lookup and pagination. Require the current
  session and shared read quota, and return only safe provider metadata.

- Add an opt-in browser provider-update handler for non-secret static OIDC
  and OAuth2 settings. Require the original request key and the composed
  organization authorization and shared admin-rate owners.

- Validate delivered session proofs with authentication v3 while retaining
  stable v2 browser and session bearer custody. Explicit SSO route profiles,
  callback scope, original proof expiry and failure mapping remain unchanged.

- Opt into browser directory Start, Status and Cancel with primary session
  custody and the shared administrative and read budgets. Return the exact
  generation version without exposing direct batch Apply.

- Opt into SP-generated SAML logout RelayState at the start and return
  operations. Preserve the reserved signed Redirect and route a canonical
  return handle to the native one-use settlement owner. Existing no-state
  and independently selected IdP request profiles are unchanged.

- Opt into an exact opaque RelayState echo for IdP-initiated SAML logout.
  Only fresh signed replies contain it, and it never selects a destination
  or authorizes session or response-settlement behavior.

- Add cookie- and synchronizer-bound SP SAML logout start with one original
  retry key. Separate local revocation from remote delivery and expose the
  selected local outcome even when the provider continuation is unavailable.

- Let applications select IdP-initiated SAML logout without mounting inbound
  response settlement or advertising it in OpenAPI.

- Add an opt-in SAML Single Logout POST for an installed provider. The native
  owner handles signed requests and responses on separate paths through the
  handler. Cookie-free navigation can deliver a signed POST form only to the
  pinned IdP endpoint or redirect to an exact approved SP continuation.

- Add an opt-in same-browser confirmation endpoint for unsolicited SAML.
  The initial IdP POST returns a private confirmation form and scoped
  browser cookie, never a session. The confirmed native result controls
  standard credential delivery and clears the pending cookie.

- Add a separately selected, anonymous SAML SP metadata GET for the installed
  sign-in pair. Use the shared safe-read quota and publish only fresh public XML.

- Add opt-in SAML login and signed POST assertion consumer transport for an
  installed SP-initiated linked-member profile. The exact path-scoped
  correlation cookie, provider quotas and native commitment gate delivery.

- Expose explicitly selected enterprise OIDC provider logout routes. Start
  requires the original cookie, synchronizer and retry key. The one-use
  return is cookie-free and cannot disclose a redirect on refusal, timeout
  or unresolved acknowledgement.

- Add optional parsed OIDC sign-in and member-link callback owners. Pass the
  existing bounded callback custody without reparsing, retain legacy owners
  when the extension is absent, and never retry legacy completion on a typed
  owner's error.

- Add opt-in linked-member OAuth2 browser sign-in. Share the keyed start
  route with a configured OIDC provider when both are selected, and use a
  separate OAuth2 callback with original transaction quotas, native issuer
  settlement and fresh-commit session and CSRF cookie delivery.

- Add opt-in explicit enterprise member linking on the existing keyed start
  and shared OIDC callback. Require original cookie and same-origin CSRF;
  authenticate native callback mode without fallback and deliver no cookies
  on link completion. Unselected and ordinary sign-in are unchanged.

- Support case-sensitive enterprise provider IDs in callback wiring without
  substituting them for the OAuth parser's logical ID.

- Add explicit static enterprise OIDC start and query callback contributions.
  Use native original browser attribution and provider rate admission; deliver
  separate session and CSRF cookies only on a fresh acknowledged commit.
  Discovery can be selected independently or alongside start.

- Add opt-in HTTP and OpenAPI for anonymous static-OIDC provider discovery.
  Bind trusted tenant and browser facts to native admission, share the auth
  IP limit, and export only the advertised provider choice.
