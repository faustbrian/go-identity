# Changelog

## Unreleased

- Email verification sign-in never claims a sign-in or MFA challenge it
  did not deliver. A flush by operation middleware before any status no
  longer commits a 200, so the fresh result is delivered in full. After
  a real early write the status is already sent, so a later sign-in or
  challenge is demoted in the body to `unavailable`, with no
  `signin.signedIn`, session ID, cookie, synchronizer or challenge, and
  the verification outcome kept. The owner has no revoke hook, so an
  issued session holds a token nobody received; it is unusable and
  expires on its own.

- Select the keyed old-address-confirmed change profile of
  `POST /v1/email/change-request` with
  `FeatureConfig.CurrentAddressChangeRequest`. Start returns
  `proofRequired: current_address` and `candidateID`; the continuation with a
  fresh proof, old-address token and candidate returns `new_address`. It
  excludes the notify-only `ChangeRequest` profile; unselected wire is unchanged.

- A keyed email request proof denial returns `403 denied` instead of
  `503 unavailable`; outages stay `503`.

- Select optional explicit-locale and opaque browser-cookie display hints with
  `AddressQueryConfig.GetDenialLocaleHints` for the existing localized self get
  denial. Pass original canonical effective origin and unchanged hints to the
  locale owner only; retain primary authority, no-store, final freshness and
  machine errors. Selected OpenAPI documents the query/cookie and `Vary: Cookie`;
  ordinary list and unselected grammar stay unchanged. No cookie issuance.

- Opt into a localized public message for the authenticated native self email
  get denial with `AddressQueryConfig.LocalizeGetDenial`. Preserve the original
  403/error code, safe-rate and session checks, no-store and machine-only
  fallback; withhold language/message after expiry or cancellation through final
  buffered delivery. Administrative targets are incompatible; other paths and
  unselected OpenAPI stay unchanged.

- Adopt authentication v3 signed reauthentication sources and proof values for
  selected email requests and removal. Stable v2 browser/session credentials,
  route selection, wire metadata and native authority/freshness ownership stay
  unchanged; invalid proof remains denied and source failures unavailable.

- Independently permit pending TOTP delivery after registration confirmation.
  Fresh success exposes only challenge metadata and reveal-once X-MFA-Token;
  errors, cancellation, expiry and replay cannot deliver authenticated custody.

- Explicitly select original-browser registration verification/signin on the
  canonical confirmation route. Require original signup and signed device
  cookies; return independent command outcomes and issue cookie/CSRF only after
  fresh error-free committed login. Default/managed confirmation remains
  verification-only; ambiguous/replayed calls disclose no credentials.

- Adopt exact action-bound TOTP email-change validation. Supply the explicitly
  selected native factor-proof and change-request owners; structural transport
  validation grants no authority or fallback to a weaker proof.

- Opt into administrative removal with `RemovalConfig.AdministrativeTargets`
  and a matching native owner. Accept optional `targetSubjectID` without changing
  the authenticated actor; disabled routes reject and omit the selector.

- Select administrative email list/get explicitly with `AdministrativeTargets`.
  Require native auditing and current actor/action/target authorization; the
  optional `targetSubjectID` never substitutes the authenticated actor. Default
  self routes reject overrides and do not advertise the selector.

- Accept explicit replacement-primary removal with three required versioned
  replacement fields. Keep seven-field legacy requests unchanged; mixed,
  incomplete or ambiguous profiles deny and selected OpenAPI matches them.

- Add opt-in cookie-only safe email removal with closed versioned input,
  original password-proof custody and canonical keyed secret-rate admission.
  Responses preserve original outcome/pending cascade metadata without issuing
  credentials. Missing owners and unsupported authority overrides fail closed.
  Reject wrongly scoped owner outcomes before exposing command correlation.

- Compose current session custody backed by supported envelope v2. Existing
  workflow/HTTP contracts and original credential lifetimes are unchanged.

- Preserve final address-disclosure validation through synchronous middleware
  unwind. Buffered responses cannot reveal personal data after operation timeout,
  parent cancellation, expired session authority, failure-status replacement or
  body mutation.

- Bind selected email transport to current public HTTP, authorization v3 and
  capability v2 contracts; callers must use matching major-version values.

- Adopt capability v2 public proof/grant types and explicit trusted issuer
  policy. Update capability imports and issuer-owned keys/configuration; token
  framing and native transaction/recovery ownership remain unchanged.

- Select closed cookie/Origin/CSRF-protected keyed add/resend and change-request
  routes independently. Authenticate original native custody before rate-source
  discovery; preserve pending, conflict, unknown and committed-error outcomes
  without exposing credentials, mailbox projections or a recovery endpoint.

- Independently select cookie-authenticated self address get/list with native
  authorization, safe-rate admission, bounded pagination and exact disclosure
  policy. Preserve native value/version bounds; deny target/credential overrides
  and blocked self snapshots, and withhold personal bodies after validity loss
  or changed final failure status. Reads issue no credentials or mutation.

- Select one shared confirmation route with native authenticated signup/managed
  profile dispatch. Keep single-profile selections distinct and reject competing
  selections. A native receipt-free denial returns forbidden without inventing
  rollback or recovery; malformed claimed receipts remain unavailable.

- Add opt-in primary-email change confirmation with its distinct native rate
  source, action and original recovery identity. Preserve atomic native change,
  notification/session effects and no-session HTTP custody; unknown stays unknown.
  Group verification and change operations in one email feature, rejecting
  ambiguous verification owners rather than colliding or choosing a fallback.

- Select managed-address link confirmation explicitly through its native
  provenance/rate source. Reuse closed HTTPS input, origin checks, native rate
  ordering and no-session outcome/disclosure policy without a signup fallback.
  Omission exposes no route; duplicate canonical route ownership denies.

- Supply fresh server-owned audit correlation for native confirmation commands,
  independent of the original workflow command and untrusted request headers.

- Add explicit original-signup confirmation HTTP handler and selected feature.
  Preserve original grant rate dimensions, callback/current caller policy and
  command outcome. Fresh successful commit alone discloses an address; replay
  stays metadata-only. No session, credential, redirect or route is implied by
  import or construction. Full email lifecycle and native HTTP qualification
  remain in development.
