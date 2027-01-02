# Changelog

## Unreleased

- The operation pipeline, router and CORS response guards also hook
  `FlushError`. Behind a writer with `FlushError` but no `http.Flusher`,
  a flush through `http.ResponseController` skipped their `Flush` hooks:
  it left the pipeline unaware of the commit and committed without the
  router's and CORS header policy.

- `HTTPServer`'s request writer now also implements `http.Flusher`.
  With `FlushError` alone, httpsnoop installed no `Flush` hook in a
  response guard, so a flush through `http.ResponseController` committed
  past every guard that hooks only `Flush`, including a planted cookie.

- Add `RequestDecoder.RequiredIdempotencyKey`: `IdempotencyKey` with
  `HeaderRequired` returning only the key and an error, so a route has one
  refusal path for a missing required key.
- Add `RequestDecoder.RequiredCookieBearer`: `CookieBearer` with
  `HeaderRequired` returning only the credential and an error, so a route
  has one refusal path for a missing required cookie.
- Add `AuthRateLimiter.AdmitSecurityKeyStepUpOptions`: the authenticated
  security-key step-up options arm's own tenant/IP and tenant/subject
  buckets (20 per 10 minutes each), separate from the login arm's pre-auth
  budget.

- The security-key assertion options and verify routes admit the stored
  session synchronizer profile (`CSRFSessionState`, or
  `CSRFVariantOriginSessionState` beside the login arm) for their
  authenticated security-key step-up arms, as the OTP routes do.

- New test-support package `deliverytest`: `EarlyWrite` middleware that
  commits a response (flush, error-returning flush or stream) before the
  operation handler, a streaming `Recorder`, `Undelivered`, which reports
  a committed response that claims a success (`signedIn`, a session ID, a
  challenge, a required password change) without the delivered cookie,
  synchronizer or token, and `Redirected`, which reports the planted
  redirect a JSON credential binding must scrub. Every credential-issuing
  binding uses it for the same regression row.

- The MFA OTP Send and Verify operations also admit the stored-session
  CSRF profiles (`X-CSRF-Token`, alone or beside the origin-only login
  arm), for their authenticated `X-MFA-Variant: step-up` arms, as TOTP
  Verify already does.

- AuthRateLimiter.AdmitSecurityKeyAssertOptionsIP admits security-key
  assertion options on rate.auth's original IP bucket.

- Register the native `identity.sso.enforcement.recovery-exclusion` row
  from `http/sso_enforcement_recovery_exclusion_contracts.json`: POST
  `/v1/sso/enforcement/recovery-exclusion`, fresh `org:sso-enforce`, CSRF,
  `rate.admin`, read. Existing catalog rows are unchanged.

- Admit the stored-session synchronizer profile for security-key
  second-factor registration options and verify, with no aged-token,
  origin-only, bearer or Referer fallback.

- Add the canonical `identity.organization.deletion-plan` row from
  `http/organization_deletion_plan_contracts.json`, which retains the cascade
  plan that `identity.organization.delete` cites. Both organization deletion
  operations admit the strict bearer-only profile.

- Add `OperationDescriptor.RequiredRoutes`: canonical operations an operation
  advertises, such as the JWKS route behind an RFC 8414 jwks_uri. Operation
  selection and the router refuse a composition that selects the operation
  without each required route at its exact method and path.

- Add `CORSOAuthFormPostNavigation`, the navigation profile for the OAuth 2.0
  Form Post Response Mode callback: a POST to `/v1/oauth/callback/form-post`
  from one exact provider origin, with no script access or preflight. The
  router requires it for `identity.oauth.callback-form-post`, whose bound
  origin CSRF profile and 303 redirect responses are now admitted.

- `identity.oauth-server.jwks` may be mounted by `oauth-server` as well as
  `oauth-server/oidc`, so an OAuth-only issuer with JWT access can serve its
  jwks_uri. It is the only row with an alternate handler owner; every other
  secondary catalog owner still cannot mount its operation.

- Select `identity.admin.mfa-reset` with the original stored session
  synchronizer (`CSRFSessionState`), as recovery issuance is, since its
  native executor checks the administrator's session CSRF token in
  protected Work.

- Select `identity.deletion.request` and `identity.deletion.confirm` with
  the original stored session synchronizer (`CSRFSessionState`), as the
  privacy request is, since both authorize their proof and confirmation
  against it in native Work.

- `identity.account.link-token` accepts the original stored session
  synchronizer profile, like link-start: its native owner checks the session's
  CSRF token in protected work, not a separately aged transport token.

- Select the stored-session synchronizer for `identity.oauth.logout-start`,
  as for the other native provider operations.

- Select the stored-session synchronizer for keyed `identity.user.create`.

- Select the stored-session synchronizer for `identity.user.update-admin`.

- Select the stored-session synchronizer for `identity.user.suspend` and
  `identity.user.restore`, as for administrator ban and unban.

- Recognize the opt-in email OTP password-reset historical recovery contract
  with exact original-browser Origin policy and no consuming-command retry.

- Expose selected OAuth prelogin client-display admission through the existing
  shared anonymous auth IP budget, without another limiter or native authority.

- Admit the selected password-change capability profile to the existing shared
  secret IP budget before its native proof-bound counter owner; no claimed user
  or retry key grants free unauthenticated admission.

- Recognize the opt-in self-profile update operation with its stored-session
  synchronizer and original request key.

- Allow explicitly selected public metadata in the router’s exact OpenAPI snapshot,
  with the existing rate and network transport policy.

- Require the exact stored-session synchronizer policy when selecting the
  administrative MFA recovery-issuance operation. Existing selections are
  unchanged.

- Allow explicit typed OAuth client-secret rotation descriptors to select the
  original stored-session synchronizer and request key, sharing the existing
  secret-rate budgets. Historical default profiles remain unchanged. This adds
  no executable rotation handler or consumer route availability.

- Let explicitly selected OAuth client update and deletion use the original
  stored session synchronizer. Require the original request key for selected
  deletion; keep the default descriptors unchanged.

- Let explicitly selected keyed OAuth client creation use the original stored
  session synchronizer. Keep the existing default and administrative quota.

- Select the original stored-session CSRF policy and protected request envelope
  for privacy-export requests. Charge the existing secret IP and authenticated
  subject budgets on every attempt without accepting a grant dimension.

- Admit selected bearer authorization through the shared secret IP budget,
  original session synchronizer policy, and protected request envelope.

- Charge the existing secret IP budget before selected session bearer issuance
  inspects a continuation, without accepting a retry key or choosing a subject.

- Require the original stored-session CSRF policy when selecting the
  keyed active-team preference route.

- Select only the stored-session CSRF profile for keyed provider access-token
  disclosure. No bearer or origin-only fallback is admitted.

- Allow the selected phone Verify recovery descriptor to distinguish
  original signup custody from stored-session enrollment recovery.

- Allow selected managed SCIM reconciliation to use the original stored
  session synchronizer and its existing request key.

- Admit the explicitly selected keyed SSO break-glass issuance route using
  the original stored browser synchronizer. The default profile is unchanged.

- Expose the existing shared authentication IP budget for explicitly
  selected public API-key verification, without collecting key or user data.

- Allow the canonical phone Send descriptor to use the same explicit
  exact-origin signup and stored-session enrollment selector as Verify.

- Allow the canonical phone Verify descriptor to select exact-origin signup
  or stored-session enrollment. The existing enrollment profile is unchanged.

- Admit phone signup verification under its original anonymous flow and SMS
  challenge using the existing verification limiter. Preserve authenticated
  enrollment and passkey accounting without treating a prospective user as
  an authenticated subject.

- Admit the explicitly selected SCIM token-revocation browser profile with
  its stored session synchronizer. Keep the existing bearer and canonical
  cookie alternatives, repeat custody and administrative rate policy.

- Admit the explicitly selected OAuth-cookie first-password profile with the
  original stored session synchronizer and no Referer fallback. The canonical
  route, original request key, and existing Email OTP option stay unchanged.

- Let the explicitly selected stored-CSRF SSO credential rotation profile
  use the original Idempotency-Key. The default catalog profile and other
  provider operations retain their existing policy.

- Use stored session CSRF and the existing shared secret-rate budgets on
  explicitly selected revoke-other and revoke-all operations.

- Let the selected session revoke-one route use the stored synchronizer
  and existing secret-rate IP and authenticated-subject admission.

- Admit exact original-command secret-rate debits for trusted-device
  revocation without enabling a request key or other repeat operations.

- Preserve strict-origin on the successful native OIDC logout confirmation
  page so browser form submissions retain the exact issuer Origin. All other
  responses keep the router's no-referrer default.

- Register opt-in saved-locale GET and PUT on the original password-session
  cookie. PUT requires the stored synchronizer, exact HTTPS Origin and the
  original canonical command ID. The catalog does not mount either route.

- Keep the exact anonymization route on the router's protected write policy
  for request trailers.

- Allow the exact native user anonymization route to use the original stored
  session synchronizer without Referer fallback or independent token age.

- Recognize the original stored synchronizer for own OAuth consent narrowing.
  Use the shared secret IP budget and original-key subject admission separately.

- Record the original-session synchronizer and separate shared secret IP and
  subject admission for the repeatable OAuth consent-withdrawal route. This
  adds no route and does not create an application idempotency key.

- Register opt-in private session-token proof preparation with the original
  stored-session synchronizer and keyed secret quota. The closed empty body
  selects no client, audience or scopes; only fresh committed delivery emits
  the native proof, never a JWT. This record does not enable a route.

- Register OIDC logout form arrival and the separate issuer-origin
  confirmation route. Existing GET may select destination-bound arrival;
  the form arrival may document its successful 303 without a fictitious
  2xx response. Explicit destination-only form navigation grants no CORS
  access and applies to arrival only. These records do not enable logout.

- Recognize the explicit issuer-bound OAuth authorization navigation and
  original-session synchronizer on continuation. No route is enabled by
  this change alone.

- Recognize explicitly selected archive hold placement and release with the
  original stored session synchronizer and shared administrative policy.

- Admit the explicitly selected bearer-only active-organization setter in
  canonical route composition without changing the existing cookie policy.

- Admit the selected native synchronizer profile for account unlink and reject
  trailers before the protected request can dispatch.

- Recognize the original stored-session CSRF policy and reject late request
  trailers for explicitly selected provider refresh. No route is enabled by
  this change alone.

- Use the original stored-session CSRF policy and reject late request trailers
  for explicitly selected keyed Audit Export. This does not enable its route.

- Require the original stored-session CSRF policy when explicitly selecting
  the keyed Audit retention policy update. This does not enable the route.

- Admit privacy-export cancellation with original-session CSRF and existing
  shared IP and subject budgets; reject late request trailers.

- Charge the existing shared IP and authenticated-subject budgets for
  selected privacy-export status reads, without allocating a grant bucket.

- Admit privacy export issuance and download through the existing shared
  secret limits, using trusted ingress and verified subject/grant scope.

- Register the opt-in durable last-login read and three keyed preference
  routes. Preference changes require the original stored synchronizer and
  reject trailers, including those populated after the router clones a request.

- Reject session-label POST trailers revealed while consuming the original
  request body, including across the router's request copy.

- Require the exact stored original-session synchronizer profile for selected
  browser label updates; the canonical keyed POST and safe rate policy remain.

- Register browser slot rebind as an unkeyed stored-CSRF operation, with
  fresh shared IP and authenticated-subject admission.

- Register the opt-in browser account enrollment route with original-session
  CSRF and a fresh shared secret IP debit. Native enrollment owns the
  authenticated participants and the command's authoritative outcome.

- Require the original stored synchronizer for browser account selection and
  charge the shared secret IP budget before any container or member read. This
  does not register or enable the route.

- Define keyed HTTP transfer redemption, with original metadata-only retries
  and no additional use of the proof. Charge the shared secret IP budget
  before either selected transfer operation reaches native authority.

- Admit the active-session stored synchronizer for browser-local last-method
  clear. This does not select the route or change the read profiles.

- Require the original stored-session synchronizer for private session JWT
  route selection. This does not register or enable that HTTP route.

- Admit the exact stored-session synchronizer for opt-in managed SCIM deletion
  without changing its administrator permission, quota, or keyless repeat policy.

- Route only selected SCIM Schema and ResourceType catalog GETs, forwarding
  exact item targets without decoding aliases or widening CORS.

- Preserve SCIM media and payload errors for opt-in mixed User and Group
  search, and reject trailers reported only at the end of its request body.

- Preserve SCIM media and payload denials for selected Group search, including
  rejection of trailers reported only at the end of its request body.

- Preserve SCIM media and bounded payload errors for the separately selected
  `POST /scim/v2/Users/.search` without widening other request envelopes.
  Reject trailers reported only when its request body reaches EOF.

- Admit the stored-session synchronizer for browser SCIM bearer rotation and
  charge each keyless attempt to the existing shared secret budgets.

- Admit the existing stored-session synchronizer for the opt-in SCIM mapping
  update without admitting an explicit bearer or weakening its keyed policy.

- Allow opt-in managed SCIM bearer revocation with an explicit administrator
  session bearer without changing the cookie, repeat, or rate policies.

- Select cookie session refresh with its original session-bound synchronizer,
  exact Origin and no credential-channel or Referer fallback.

- Admit the stored original-session synchronizer for opt-in keyed
  impersonation approval without weakening its canonical admin contract.

- Admit the original stored-session synchronizer for opt-in keyed
  impersonation request without weakening its canonical admin contract.

- Admit the original stored-session synchronizer for the selected
  impersonation revoke route without changing its repeat contract.

- Admit the original actor-session synchronizer for the opt-in administrator
  all-session revocation descriptor with exact `X-CSRF-Token`, no independent
  token age or Referer fallback, and its unchanged repeat contract.

- Admit the original actor-session synchronizer for the opt-in administrator
  single-session revocation descriptor while preserving its repeat contract.

- Admit the original stored-session synchronizer for the opt-in user ban
  and unban descriptors without changing their keyed request contract.

- Admit the canonical impersonation denial descriptor with its native
  ordinary-session synchronizer and existing repeat contract.

- Admit stored-session synchronizer metadata for opt-in impersonation Start
  and Stop routes without changing their keyed and repeat contracts.

- Keep the opt-in OAuth preview browser relay inside the router's HTTP
  deadline, streaming body cap and canceled-response guards.

- Select exact tenant One Tap redirect form navigation separately from
  popup. The original proof owner receives the POST without a sender-origin
  assumption or any cross-origin script grant.

- Dispatch an explicitly selected SCIM Group DELETE to one canonical Group
  ID. Preserve its SCIM envelope without implying other Group or User routes.

- Route the explicitly selected SCIM Group PATCH to one canonical resource
  ID with SCIM encoding and payload-size errors. Group PUT stays independent.

- Route explicitly selected SCIM Group Replace to one canonical resource ID
  and return SCIM overflow errors at the existing body cap.

- Preserve SCIM unsupported-encoding and body-overflow responses on an
  explicitly selected Group Create route without widening the request cap.

- Dispatch explicitly selected SCIM Group Get and List independently. Group
  Get binds one canonical resource ID; neither read extends the body budget
  or gives another route the SCIM representation envelope.

- Route opted-in SCIM User Replace (PUT) to the canonical bounded resource
  path; keep the ordinary stream cap and use the SCIM 413 overflow envelope.
- Route opted-in SCIM User PATCH to the canonical bounded resource path.
  Preserve independent method selection and return a SCIM 413 at the existing
  stream cap without releasing discarded feature headers or output.

- Dispatch opted-in SCIM User DELETE on the canonical bounded resource path
  independently of Get. Exact routes keep precedence and unsupported methods
  report only the methods actually selected.

- Return SCIM 413 for chunked User Create overflow at the same hard stream cap.
  Discard uncommitted feature output and leave ordinary routes unchanged.

- Let the selected canonical SCIM User Create handler return its protocol
  representation errors without extending the router's ordinary body limit.

- Let the explicitly selected, canonical SCIM User Get handler own protocol
  representation errors after the common network and framing checks.

- Let the selected SCIM User List handler return protocol representation
  errors while retaining shared network and framing checks.

- Dispatch explicitly selected canonical SCIM User GET requests with one
  unescaped resource segment and `Request.PathValue("resource_id")`.
  No general pattern routes or cross-origin grants are added.

- Permit the explicit strict-bearer variant of managed SCIM connection Create.
  It retains the original keyed admission and administrative rate requirements;
  the existing cookie variant still requires CSRF protection.

- Let selected SCIM Bulk and discovery handlers own protocol representation
  errors within bounded router custody, without widening ordinary routes.

- Bind the opt-in SAML logout start to finite provider IDs. Its native owner
  checks the original session synchronizer; the route has no origin-only
  fallback.

- Admit only the configured IdP's browser POST to the exact installed SAML
  logout endpoint and SP origin. The opt-in route grants no CORS access and
  never accepts preflight.

- Add explicit navigation-only transport for an installed SAML IdP-init
  route. Admit only its configured service-provider and IdP origins; never
  grant CORS script access or preflight. No route is enabled by default.

- Bind the SAML SP metadata GET to exact selected provider IDs. No metadata
  route is installed implicitly.

- Admit one configured IdP Origin on each selected SAML POST ACS path, with no
  Fetch CORS grants and no preflight handling.

- Bind SAML browser login and assertion consumer routes only for explicitly
  installed provider IDs while keeping canonical OpenAPI path templates. The
  exact selected routes may document 303 as their protocol success response.

- Select the original stored session synchronizer for exact device approval
  and denial, without an origin-only fallback or an invented token age.
  Base HTTP still installs no routes.

- Bind selected OIDC logout operations to a finite set of installed provider
  paths while retaining their canonical OpenAPI templates. No route is selected
  by the base HTTP package.

- Accept the selected enterprise OAuth2 callback's documented 303 response.
  This adds no route or provider dependency to the base HTTP package.

- Accept the selected enterprise OIDC query callback's documented 303 success
  response without advertising a 2xx response the handler cannot return.

- Expose anonymous SSO discovery admission against the existing shared auth IP
  budget, without an account or challenge selector. No route is enabled.

- Admit native session-bound synchronizers for explicit OAuth link initiation,
  without origin-only fallback or an independently aged token. Validate the
  selected callback's actual 303 redirect contract without inventing a 2xx
  response; other operation and document diagnostics remain rejecting.

- Add fail-closed provider admission using the shared strong rate owner:
  IP/provider30-per10-minute and original transaction5/lifetime for callbacks
  (10/lifetime for other provider operations). These methods enable no routes
  or exchange authority; native custody must authenticate transaction inputs.

- Admit opt-in strict-bearer API-key update descriptors with the original
  idempotency key and existing secret-rate policy. Cookie profiles retain
  their CSRF requirements; descriptor selection grants no domain authority.

- Admit explicit strict-bearer API-key create/rotate/delete descriptors with
  original-key idempotency and shared secret-rate admission for all three
  native mutations. Existing cookie profiles and unrelated operations retain
  their policies. Selection alone enables no handler or authority.

- Admit exact opt-in strict-bearer role create/update/delete policies while
  preserving canonical role-write, administrative-rate, keyed/natural-repeat
  and cookie-CSRF contracts. Selection enables no handler or native authority.

- Admit exact opt-in strict-bearer team create/update/delete policies without
  changing their canonical team-write, rate, original-key/natural-repeat or
  cookie-CSRF contracts. Selection alone enables no handler or authority.

- Admit exact independently selected strict-bearer team member-add/remove
  policies. Canonical team-write, administrative-rate, keyed-add/natural-remove
  and cookie-CSRF contracts remain unchanged. Selection does not grant team
  authority or enable handlers.

- Admit explicitly selected strict-bearer archive/restore policies while
  preserving canonical fresh-owner, keyed and administrative-rate contracts.
  Cookie handlers retain their CSRF protection. Selection grants no lifecycle
  authority; the feature must retain actual native action-proof admission.

- Admit the exact independently selected bearer-only invitation-expiry policy.
  Cookie handlers retain their canonical CSRF protection; unrelated operations
  and mixed bearer/cookie policies remain rejected. Construction grants neither
  manager authority nor expiry execution.

- Permit explicitly selected strict-bearer ownership transfer while retaining
  canonical fresh-owner authorization, original-key and administrative-rate
  contracts. Cookie CSRF protection is unchanged. Selection alone enables
  neither a route nor transfer authority; the feature owns real proof admission.

- Permit an explicitly selected strict-bearer self-leave policy. The canonical
  safe-rate and natural-repeat contracts remain unchanged; cookie handlers
  retain synchronizer CSRF protection. Selection alone enables no route or
  membership mutation.

- Permit an explicitly selected strict-bearer recipient-rejection policy.
  Canonical safe-rate, natural-repeat and cookie-CSRF requirements remain
  unchanged; selection alone enables no route or recipient authority.

- Permit an explicitly selected strict-bearer invitation-cancellation policy.
  Natural-repeat semantics and cookie-CSRF protection remain unchanged;
  selection alone enables no route, revocation or authority.

- Permit an explicitly selected strict-bearer invitation-resend policy. Original
  keyed semantics and cookie-CSRF protection remain unchanged; selection alone
  enables no route, proof rotation, delivery or authority.

- Permit explicitly selected strict-bearer organization metadata and member-role
  updates. Original cookie-CSRF protection remains unchanged; no other operation
  gains a bearer policy or route from this selection.

- Permit an explicitly selected strict-bearer invitation-acceptance policy.
  The original cookie protection and once-only command semantics are unchanged;
  selection alone enables no route, proof consumption or authority.

- Permit the explicitly selected strict-bearer invitation-send policy. Cookie
  synchronizer protection remains unchanged; invitation acceptance and other
  mutations gain no exemption. Selection alone enables no route or authority.

- Decode the immutable embedded operation catalog once across repeated and
  concurrent construction, reducing startup allocation without changing
  canonical validation, selected routes or detached exported metadata.

- Permit an explicitly selected strict-bearer policy for organization creation,
  member admission and member removal. Existing cookie-CSRF requirements and
  all other organization operations are unchanged. Feature handlers must still
  acquire exactly one bearer header and reject ambient-cookie fallback; this
  constructor selection alone does not authenticate or enable any route.

- Support original anonymous passkey-signup verification rate admission without
  inventing a user or identifier. Share existing IP/anonymous-flow budgets and
  retain the operation-bound original ceremony lifetime. Permit explicitly
  selected registration routes to declare disjoint origin-only signup and
  stored-session enrollment CSRF branches. Selection enables no route by itself.

- Admit explicitly selected passkey self-deletion under its native stored-session
  synchronizer, exact token header and Origin. Signin retains its separate
  pre-auth profile. Its native keyed repeat profile preserves original shared
  secret-rate debit identity without admitting unrelated repeat operations;
  no routes are enabled by this policy selection alone.

- Admit explicitly selected passkey label updates under the original stored
  session synchronizer, exact token header and Origin, without inventing a
  renewable CSRF age or enabling deletion, signin or a route by default.

- Apply the shared authentication IP and optional canonical-identifier budgets
  to passkey options. Passkey assertion verification can instead count its
  authenticated original identifier or anonymous browser-flow source, alongside
  trusted IP and the unchanged original ceremony lifetime. A flow never becomes
  an authenticated user; other verification profiles keep their subject contract.

- Admit the explicitly selected authenticated passkey enrollment profile with
  its original stored-session synchronizer, exact `X-CSRF-Token` and denied
  Referer fallback. Do not invent a separate token age or extend that policy
  to anonymous passkey signin; actual handlers remain independently selected.

- Require one header-only Idempotency-Key for anonymous upgrade, preserving
  native one-use proof consumption and metadata-only retry. Admit explicitly
  selected anonymous deletion/upgrade under the native stored synchronizer
  profile with exact Origin and no independently renewable CSRF age.

- Register code-free phone-update recovery and allow explicitly selected
  replacement/update recovery under the native stored-session synchronizer
  profile. Disabled features still expose no route or advertised capability.

- Admit explicitly selected phone self-removal under its native original-session
  synchronizer profile, with exact token header and Origin, no Referer fallback
  and no independently renewable token age. Selection enables no route by default.

- Describe separately selected phone SMS-code issuance and original signin
  recovery without changing retained operation contracts or enabling routes.

- Admit the explicitly selected native stored-session CSRF profile for phone
  enrollment, confirmation and code-free recovery. Register the direct recovery
  contract without enabling any handler, route or advertised capability by
  default. Other phone workflows and release qualification remain pending.

- Permit the explicitly selected native username-rename stored-synchronizer
  profile without inventing an independent CSRF token-age promise. Exact
  trusted Origin and the canonical token header remain required.

- Register independent primary-email OTP recovery and admit only the exact
  selected change operations under stored-session CSRF. Canonical recovery
  contracts retain metadata-only outcomes and distinct disclosure authority.

- Name the embedded operation-inventory source digest explicitly as provenance,
  avoiding classification as an API credential. Digest values and operation
  contracts are unchanged; the private generator metadata is not a secret.

- Register pending-email OTP recovery as a separate native operation and allow
  the exact OTP verification operations to select stored-session CSRF. Extend
  the catalog generator with collision-rejecting optional native definitions;
  existing canonical operation contracts remain unchanged.

- Admit explicitly selected email removal under exact stored-session CSRF
  protection. Alternate headers, token-age claims and Referer fallback remain
  rejected; base HTTP still supplies no email workflow or route automatically.

- Use authentication v2 credential/principal values and the current public
  atomic shared-rate owner. Composed callers must use matching major-version
  types; bounded emergency admission still refuses key churn at capacity.

- Adopt the current public CORS v2 engine and OpenAPI validation correction.
  Browser origin, credential and header restrictions remain explicit; consumer
  CORS policies do not acquire new grants through this dependency migration.

- Adopt identifier v2 input and normalization types through public source
  dependencies. Callers sharing these typed values must use `go-identifier/v2`;
  stored profile/version bindings and selected workflow behavior are unchanged.

- Align owned capability dependencies with the v2 issuer-scoped contracts.

- Admit selected email verification-send and change-request under the exact
  original stored-session synchronizer policy. Independently aged tokens,
  alternate headers and Referer fallback remain rejected for that profile.

- Add repeatable secret-inspection admission with IP quota before native source
  reads, then atomic subject/challenge quotas. Each inspection charges fresh
  native debit identities against the existing shared secret budgets rather
  than gaining free retry reads or independent per-route allowances.

- Admit explicitly selected disable only with exact original stored-session CSRF
  policy. Variant/login CSRF, renewable token age and administrator-reset scope
  remain distinct; selection alone supplies no mutation authority.

- Admit independently selected factor-update only under its exact original
  stored-session CSRF profile. This adds no bearer fallback, renewable token
  age or general exemption for other mutation routes.

- Support native recovery-set rotation using its original command identity for
  shared secret quotas, without a fabricated request key. Select only its exact
  stored-session CSRF profile; other rotation/CSRF ownership remains unchanged.

- Describe shared TOTP verification as explicit Origin-only login versus
  original stored-session CSRF confirmation. Keep one owned route and do not
  invent an independent CSRF token age or weaken other operations' profiles.

- Add original-command admission for one-time secret operations using the same
  strict shared budgets as keyed mutations, without inventing request keys.
  Native cookie-only provisioning URI selection retains stored-session CSRF.

- Allow native cookie-only MFA enrollment to declare the stored-session CSRF
  profile without inventing an independently renewable token age. Exact Origin
  and the original synchronizer remain required; no bearer fallback is added.

- Validate all selected wire schemas together during bounded OpenAPI
  construction, preserving document-relative and recursive references. Larger
  valid feature compositions no longer repeatedly compile the full document
  for each response. Invalid schemas and existing resource/deadline limits
  still fail closed; exported wire definitions are unchanged.

- Support anonymous delivery IP admission before native destination
  normalization, followed by destination admission without a second IP debit.
  Split callers share existing delivery budgets and cannot select a subject;
  unavailable shared storage denies rather than falling back locally.

- Add canonical shared signup IP5/hour and tenant/identifier3/day admission.
  Support split IP-before-native-normalization without double-counting, using
  the same buckets as full admission. Reject subject overrides and fail closed
  on shared-store outage or ambiguity; existing signin/delivery budgets remain
  independent and unchanged. No signup route is selected by the rate owner.

- Add issued-challenge verification admission with trusted IP20/10m, shared
  tenant/subject10/10m and original challenge10/lifetime budgets. Support IP
  admission before proof work and authenticated subject/challenge admission
  afterward without double-counting IP. Native atomic storage owns counting;
  ambiguity fails closed without retry. No route is selected by this owner.

- Permit explicit stored-session synchronizer selection for password
  verification backed by native transaction protection. Preserve its non-keyed
  rate and schema contracts and existing bearer profile; selection alone does
  not expose a route or confer authority.

- Add explicit auxiliary cookie custody alongside one strict Authorization
  bearer, sharing bounded cookie framing without changing cookie-credential
  exclusivity. Auxiliary custody grants no session or authentication authority.

- Permit explicit strict bearer selection for canonical password verification,
  preserving its non-keyed request, session authority and rate.verify contract.
  Stored-session cookie selection and unrelated password operations are unchanged.

- Add atomic non-keyed password-verification admission: trusted IP20/10m and
  current tenant/subject10/10m debit together through native strict rate storage.
  Each attempt gets fresh server correlation; unknown outcomes fail closed
  without retry or fallback. No client retry key or invented challenge is used.
  Challenge-based verification flows retain their own required budgets.

- Permit explicit bearer or stored-session synchronizer selection for the
  canonical password-change operation. Keep active-session authority required
  and preserve the original keyed/rate/schema contract. Other password and
  secret operations retain their existing protection profiles; selection
  alone exposes no handler or metadata.

- Add keyed secret-operation admission through native strict atomic rate
  storage: trusted IP, tenant/subject and optional original challenge budgets
  debit together or not at all. Replay uses the protected operation's original
  key; ambiguous outcomes deny without fallback or a replacement command.
  Non-keyed secret operations and endpoint adoption remain in development.
- Select the primitive's explicit fail-closed memory saturation profile for
  emergency safe-route budgets when adopting its current atomic-capable API.
  Key churn cannot evict live emergency counters; safe idle reclamation remains
  explicit.

- Preserve bounded owner-written 503 command outcomes after cancellation before
  response commitment, without cookie/CSRF/trailer delivery or automatic retry.
  Canceled successful or oversized responses remain denied or aborted.

- Permit explicit pre-auth-only exact-origin selection on conditional
  pre-auth/session canonical rows without claiming an unused session-token
  profile. Session-only rows and full conditional protection are unchanged.

- Recognize the explicit code-free OTP signin recovery operation and its native
  historical contract. Recognition alone exposes no handler or metadata.
- Align the canonical OTP signin descriptor with original Send/pre-auth custody,
  server-owned attempt allocation, native issuance and code-free recovery.
  The optional integration owns real signin; metadata alone exposes no route.

- Add split signin IP/identifier admission for original-custody workflows.
  Trusted IP admission precedes native source lookup; canonical identifier
  admission follows it without double-debiting IP. Both share existing signin
  buckets, and existing combined admission remains unchanged.

- Recognize the canonical original browser-flow issuance operation for typed
  opt-in composition. Catalog recognition alone selects no handler or route;
  the session integration owns its real initiation service and wire profile.

- Add fail-closed original browser-flow initiation admission with a shared
  trusted-IP 20/10m bucket, independently of signin and delivery budgets.
  It applies before a flow, identifier or challenge exists; transport origin
  admission and existing-flow conditional dimensions remain separately owned.

- Add shared strict cookie credential acquisition for selected session and
  pre-auth transport. Exact cookie names and original bytes are preserved;
  malformed/duplicate/quoted credentials, ambiguous fallback channels and
  aggregate resource-limit violations deny without partial custody. Workflow
  authentication and optional endpoint composition remain separately owned.

- Add fixed sign-in and delivery rate policies through the existing strong rate
  primitive. Budgets span operations within each profile, identifiers and
  subjects use tenant-scoped HMAC keys, and outages/ambiguous decisions deny
  without emergency fallback. Retry delays are bounded before rounding.
  OTP route adoption and remaining policy profiles are still in development.

- Allow owned health/readiness probes in selected routers with global operation
  hooks. Preserve public/no-auth custody, fixed safe output, original readiness
  bounds and final lifecycle checks; hooks receive no ambient credentials and
  cannot manufacture healthy responses or repeat readiness work.

- Add `NewRouter` with one immutable selected handler/OpenAPI snapshot, exact
  HTTPS host/proxy admission, shared input bounds and deadlines, route-bound
  opt-in CORS, real feature phase binding and response-header custody. Preserve
  feature-owned authentication, rate, cookies and transactional CSRF without
  duplicating admission. Unknown hosts return 421; disabled routes remain absent.

- Allow selected composition to append middleware to frozen operation pipelines
  through `WithOperationMiddleware`, retaining the real owner phases, existing
  hooks and independent handlers. Reject opaque handlers and combined wrapper
  conflicts instead of inventing authentication boundaries.

- Add a typed feature-owned operation pipeline with real post-authentication
  and pre-operation middleware boundaries. Decode, authentication, admission
  and protected invocation run once; middleware receives detached request
  metadata without body custody. After-operation observers cannot change the
  response. Real feature/router adoption remains in development.

- Add explicit public HTTPS `/openapi.json` selection with trusted-host and
  shared safe-rate enforcement; existing constructors remain metadata-off.
  Serve the exact self-describing immutable document and expose separate
  deterministic canonical-obligation coverage without claiming disabled
  features implemented. Protected metadata and full security routing remain
  in development.

- Export concrete selected OpenAPI 3.1.1 alongside exact dispatch, using separate
  bounded wire contributions and owned schema/document validation. Preserve
  exact integers, reject unresolved/external references and schema collisions,
  and detach document/operation exports. Probe definitions describe only safe
  public responses. Canonical dotted operation IDs remain stable; generated
  clients must map their programming names. No metadata route is auto-enabled.

- Add opt-in exact selected-feature dispatch and owned canonical descriptor
  construction. Disabled routes remain absent; no path cleaning, redirects,
  implicit HEAD, second authentication or rate debit occurs. Schema summaries
  remain direct-contract metadata, not rendered wire OpenAPI. Distinguish
  stored session CSRF lifetime from an independently age-bounded token, and
  allow explicit bearer self-signout without cookie-CSRF metadata. Reject
  nil, zero-value or closed rate owners through non-IO configuration inspection.

- Add canonical `rate.safe` admission through Golib's strict rate primitive:
  continuously refilled trusted-IP 100/minute and tenant/user 300/minute;
  known outages use a bounded local IP 20/minute budget with a required
  degradation event. Ambiguous replies deny. Saturation cannot evict active
  emergency counters; expired idle counters may be reclaimed. Endpoint wiring
  and provider/release qualification remain separate.

- Add bounded cookie-mutation CSRF input admission with exact origin policy,
  one canonical header or explicitly named form token, ambiguous-channel denial
  and opaque owner-parser composition. Preserve unread JSON and remaining form
  input without adding a mandatory session dependency. Protected transactional
  session admission, token-age policy and endpoint wiring remain separate.

- Add exact-route, explicit credential-mode CORS admission around Golib's Fetch
  engine. Preflights perform no handler/body work; response commitment retains
  approved grants, Vary dimensions and bearer no-store despite downstream
  header changes. Empty origin policies disable CORS without pretending to
  enforce authentication, token-bound CSRF or complete secure routing.

- Add immutable byte-exact HTTPS redirect allowlists with bounded, canonical
  configuration and redacted denials. Approved URL path/query bytes remain
  unchanged; admission does not replace client/tenant/flow binding, construct
  protocol responses or enable native HTTP redirect exceptions.

- Add immutable HTTPS exact-origin admission with default-deny Referer fallback,
  explicit same-effective-origin fallback and initiating-origin binding checks.
  Ambiguous or invalid Origin cannot fall back. This foundation does not replace
  session-bound CSRF tokens, protocol bindings or secure router enforcement.

- Add immutable trusted-network resolution and exact public/tenant host mapping
  using fixed Unicode 15.1 IDNA. Select client, host and scheme from one trusted
  Forwarded boundary, ignore spoofed forwarding from untrusted peers, and deny
  malformed/exhausted chains or unknown hosts without partial authority. Origin
  ports are preserved; routing and origin/CSRF/CORS enforcement remain pending.

- Add explicit required, optional-protocol and forbidden header binding into
  existing opaque idempotency-key and bearer credential contracts. Reject
  ambiguous headers and alternative key channels without reading the body or
  performing authentication; trusted routing/proxy integration remains pending.

- Add bounded ordinary JSON/form/query decoding with strict duplicate and
  Unicode rejection, separate raw/decoded budgets, framing/media checks and
  atomic typed results. Query/body inputs are never implicitly merged, and
  body ownership remains with the server or direct caller. Complete transport
  integration remains in development.

- Add explicit typed feature selection with dependency and collision rejection,
  detached metadata snapshots and canonical policy/schema bindings. Empty
  selection exposes no operations; probe selection supplies the real handlers.
  Secure routing, rate enforcement and OpenAPI rendering remain in development.

- Add separate exact-path GET liveness/readiness handlers with fixed no-store
  responses, explicit bounded composition checks and startup/drain denial.
  Provider diagnostics and readiness labels are never exposed in probe bodies.

- Add an explicit Go 1.27 HTTP server owner with validated timeouts/header
  bounds, one-shot start, deployment-supplied listeners, cooperative handler
  deadlines, graceful drain and bounded forced connection closure. Feature
  routing and complete identity transport remain in development.
