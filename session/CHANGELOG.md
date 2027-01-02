# Changelog

## Unreleased

- Add `ParseCredential`: `ParseToken` and the transport selection in one
  step, so a transport has one refusal for an unusable credential.
- Times are valid only when their UTC year falls within 1 through 9999.
  A time inside that range only in its own zone, such as
  9999-12-31T23:00-05:00, is refused with `ErrInvalidTime` instead of
  reaching a cookie as a five-digit-year `Expires` date or JSON that
  cannot encode. Session, trusted-device and front-channel cookie
  attributes are covered.

- A password/MFA session completed with OTP or a security key, like TOTP,
  may carry a selected organization. Recovery-code completions still may
  not.

- Fix: a password, passkey or OAuth primary proof may lead a completed
  factor's VerifiedAt, and the factor's ValidUntil may lie five minutes plus
  the lead after it, by at most `identity.MaximumStampLead`. These record
  checks do not depend on which clock stamped the record: the proof order
  applies the lead after any password, passkey or OAuth primary, and the
  ValidUntil ceiling and the shape check's cross-clock authentication time
  apply it to every MFA record, including password plus OTP and
  magic-link-primary records. The record CHECK clauses that
  `postgres.MFAClockLeadMigrationSource` rewrites relax the same orders in
  every branch that carries them. Only issuance stays exact for a password
  plus OTP completion. Stored records need the clock-lead migration before
  they can be written.

- Fix: the stateless session codec orders an OTP or magic-link view's
  database-stamped SessionStart against its application-clock BoundAt and
  read time at `identity.DeadlineInstant`, admitting a stamp up to
  `identity.MaximumStampLead` ahead and judging expiry no earlier than now.

- Fix: MFA completion is judged per stamping clock. TOTP, recovery-code
  and security-key completions, stamped on database time, are judged at
  `identity.DeadlineInstant` over the factor's VerifiedAt and the session's
  stamps, so a stamp up to `identity.MaximumStampLead` ahead of the issuer's
  clock is admitted; password plus OTP completion stays exact.
- Fix: anonymous upgrade sessions, stamped on database time, are judged
  across clocks at preparation, pre-execution and delivery like the other
  database-stamped profiles.
- Fix: administrator admissions (`AdminSessionRevocation.Validate`, admin
  writes and platform administrator admissions) stay exact on the accepting
  service's clock and, when judged on another clock such as database time,
  admit an acceptance stamp up to `identity.MaximumStampLead` ahead of it.

- Add `NewMFAPasswordBearerSessionIssuer`: password/MFA completion for a
  bearer-only password sign-in, issuing neither cookie attributes nor CSRF
  state. Cookie must be zero and Authority nil.

- A password-primary session completed with TOTP may now carry a selected
  organization, so NewOrganizationSelectionCommand selects and clears one
  while keeping the completed factor and its authority. OTP, recovery-code
  and security-key completions and passkey and OAuth MFA sessions still
  refuse an organization. Native admission of such a selection is separate.

- Fix: a verified password comparison retained for MFA
  (`PasswordMFAPrimaryPurpose`) no longer reconstructs as a session without
  its completed factor. Stored sessions already required the factor; the
  in-memory constructors now refuse it too. Trusted-device sessions are
  unchanged.

- Add OAuth-primary MFA provenance: `OAuthMFAPrimaryPurpose`,
  `NewSessionWithOAuthMFA` (and `...AndCSRF`), and
  `NewMFAOAuthSessionIssuer` (and `...WithCSRF`) with `PrepareMFAOAuth`. An
  identity/oauth signin that still required a factor is non-final: it never
  reconstructs without its completed factor, keeps its original freshness,
  and is admitted only by the explicit OAuth-MFA issuer. Every supported
  factor completes it, including a security key: `BindMFASecurityKey`
  accepts the OAuth-MFA issuer as well as the password one.

- Round preauth record times down to the microsecond. `PreAuthIssuer`
  stamped `IssuedAt` and `ExpiresAt` with the nanoseconds a Linux system
  clock reads, which the microsecond-exact PostgreSQL executor refused, so
  every public flow start failed as unavailable.

- Add `SessionService.PrepareAdminUserDelete` and `AdminUserDeleteAdmission`,
  the administrator-write admission for `identity.admin.user-delete`, bound
  to the request intent. It shares the role set admission's checks; the two
  admissions are distinct types, so one cannot stand in for the other.

- Add `SessionService.PreparePlatformAdmin` and `PlatformAdminAdmission`:
  original password/TOTP cookie custody of a control-plane administrator,
  bound to one platform catalog request intent and checked against the stored
  synchronizer, under the administrator-write profile and a deployment bound
  on the TOTP confirmation age of at most 15 minutes
  (`PlatformAdminMaximumAge`). `Validate` keeps the prepared bound.

- Add `LastLoginMethodPolicy.Methods`, the configured method IDs in sorted
  order, so a composition can confirm each has a recording owner.

- Round admission deadlines down to the microsecond. `GetResult.ValidUntil`,
  cached admissions and encrypted-cache reads no longer carry the
  nanoseconds a Linux system clock reads, which microsecond-exact consumers
  such as API-key creation refused as invalid input.

- Add `SessionService.PrepareAdminRoleSet` and `AdminRoleSetAdmission`: the
  original administrator cookie session under the administrator-write
  profile (fresh password session, TOTP under fifteen minutes old) with its
  stored CSRF synchronizer checked, for `identity.admin.user-role-set`. The
  actor is the caller's own user; the admission grants no role permission.
  The admission is bound to the transport's request intent digest
  (`Intent`); `Caller` and `CSRFToken` let the native owner recheck the
  stored session and synchronizer inside its protected Work.

- Add `GetResult.Validate()`: `ValidateAt` on the clock of the service that
  accepted the result. A check whose own reading is database time validates
  custody with it and judges the session with `Session.LifetimeAcross`.
  A zero result returns `ErrUnauthenticated`; a clock panic returns
  `ErrUnavailable`. `SessionSetTransition.Validate()` does the same for both
  original admissions of a session-set preparation, and
  `BearerIssuanceSource.Validate()` and `SessionTransferSource.Validate()` for
  a prepared source and its preparation window.

- Add `Session.LifetimeAcross(now)`: `Lifetime` at `Session.DeadlineInstant(now)`.
  Checks that read one clock and judge a session another clock may have
  stamped use it; an exact `Lifetime(now)` is reserved for a check on the
  stamping clock.

- `ValidateTransferredSession` judges the source and the child each at their
  `Session.DeadlineInstant(now)`, so a pair stamped on the primary's clocks up
  to `identity.MaximumStampLead` ahead of the reading host stays valid.

- Add `Session.DeadlineInstant(now)`, the instant at which a check reading
  one clock judges a session that a sign-in may have stamped on another:
  `identity.DeadlineInstant` over its issue, last-activity and authentication
  times. `SessionService.Get` now judges stored sessions there, so a session
  stamped on the database clock or another host up to
  `identity.MaximumStampLead` ahead of the reading clock still authenticates,
  and expiry is judged no earlier than the reading.
  `GetResult.ValidateAt` judges the session with `Session.LifetimeAcross`; its
  acceptance and observation windows stay on the reading's clock.
  The consumers of an admitted result judge it the same way: `RequireFresh`,
  `SessionRotator.Prepare` and rotation delivery, `CookieCache.Put`,
  revoke-set preparation and validation, administrator revoke, bearer and
  transfer source deadlines, the stateless offline view, session lists,
  updates and selections, and `SessionCommand.ValidateIssueAt` and
  `ValidateRotationAt`. `NewIssueCommand` still checks the new record's shape
  exactly at its own `IssuedAt`.
  `ValidateRotationAt` no longer refuses a successor whose activity, stamped
  on the rotator's application clock, is ahead of the database time rotation
  apply passes; the successor's lifetime check bounds that lead.
  `ValidateIssueAt` judges a verified session's proof at the same instant as
  its lifetime, so a proof stamped on the application clock is no longer
  refused while database time trails it.

- OTP, magic-link, anonymous and OAuth code-flow issuers no longer refuse a
  session whose services stamped it on database time ahead of the issuer's
  application clock. Prepare, the check before execution and delivery judge
  those sessions at `identity.DeadlineInstant`, so a stamp up to
  `identity.MaximumStampLead` ahead is admitted and expiry still applies.
  Password, One Tap, email-verification, trusted-device and enterprise SSO
  sessions stamp on the issuer's clock and keep their exact checks. MFA
  completion and anonymous upgrade are not covered yet.

- `PreAuthIssuer.Recover` now queries a signed-in One Tap link start under its
  initiating user (`UserID`, `LinkMode`), so its outcome can be recovered.
  Every other profile's query is unchanged.

- Add the signed-in One Tap link pre-auth: `PreAuthIntent.InitiatingSubject`,
  `OneTapLinkSubjectCommitment`, `OneTapLinkStartPreAuthOperation`,
  `NewAssertionOneTapLinkStartPreAuthIssuer` and
  `PreAuthIssuer.PrepareOneTapLinkStart`. A link flow carries a commitment to
  its tenant, initiating user and flow under a separate cookie domain; every
  other profile keeps the subject zero and its framing byte-for-byte.

- Add explicit `preserve` and `revoke-other` `RevokePolicy` selections and
  canonical `ParseRevokePolicy`. Zero stays invalid; each owning workflow
  still decides which selections it admits, so administrative password set
  continues to accept complete revocation only.

- Add phone SMS-code primary plus TOTP session provenance:
  `NewSessionWithOTPMFA(AndCSRF)`, `NewMFAPhoneOTPSessionIssuerWithCSRF` and
  `PrepareMFAPhoneOTP`. The factor cannot predate or outlive the original
  code admission, and encrypted cache schemas 15/16 retain both projections.
  Single-factor OTP sessions still deny factor authority.

- Add password-primary security-key MFA session provenance and the dedicated
  `BindMFASecurityKey` cookie-only assertion binding. Preserve the original
  enrolled factor, continuation, remember choice and primary freshness;
  ordinary OTP/recovery bindings and other primary profiles remain distinct.
  Native WebAuthn/MFA execution still owns assertion verification and the sole
  atomic factor/child/session commit before credential delivery.

- Add explicit canonical family-revocation intent retaining the original event,
  family binding and checked successor in a distinct schema. Legacy family
  commands remain unchanged; this structural prerequisite enables no execution.

- Expose the explicitly selected OAuth authorization pre-auth issuer with
  a separate host-only flow cookie and the existing reveal-once committed
  issuance/recovery owner. Ordinary login and generic preparation are unchanged.

- Add an explicit OAuth authorization pre-auth transaction scope and isolated
  cookie binding without enabling legacy issuance or native persistence.

- Add an explicit sessionless email-code recovery browser purpose, with a
  dedicated cookie digest domain and exact target binding. Login, transfer,
  remember policy and existing purpose values remain unchanged.

- Prepare an explicitly selected canonical revoke-one request with its original
  event identity, caller admission and optional cookie synchronizer custody.
  Legacy preparation and native execution selection remain unchanged.

- Add a separately selected canonical revoke-one command intent retaining its
  original lifecycle event identity and exact source. Legacy construction is
  unchanged; native fingerprint/publication support remains separate work.

- Classify malformed successful snapshot enrichment output without allowing
  optional display omission to hide it through callback composition. Legacy
  direct enrichment keeps its exact unavailable sentinel and callback policies.

- Add an uncached opt-in display enrichment snapshot contract with bounded
  immutable external inputs and cancellation-only context, preserving the
  original callback, output schema, failure policies and session authority.

- Add explicit opaque revoke-all policy selection for the administrative
  password replacement profile; a zero policy grants no selection.

- Add explicit generic-provider One Tap start issuance using the original
  provider-bound nonce/browser flow and commit-gated cookie owner. Existing
  Google-only constructors and original lifetimes remain unchanged.

- Define keyed self-profile update input bound to the original session and CSRF.

- Add explicit primary-read freshness checks with a stricter operation window,
  without renewing authentication or revoking ordinary session access.

- Define portable bearer-authorization and issue inputs with redacted
  continuation custody. Prepare bounded intent from an original fresh
  browser session without authorizing or issuing a bearer.

- Bind active-team select and clear intent to the original human session
  without issuing new authentication state or granting team authority.

- Bind phone-signup session issuance to the original verification and
  remember policy. Release credentials only for the committed new account.

- Prepare the original password/TOTP administrator cookie and stored CSRF
  for the selected API-key expiry operation without renewing its deadline.

- Add explicit cookie and stored-synchronizer custody for revoke-other
  and revoke-all while retaining the existing set receipt and legacy paths.

- Offer an explicit versioned view of the current user's own sessions for
  version-checked revocation. Keep the existing display projection and access
  checks unchanged, with no second source read.

- Admit completed trusted-device sessions only under explicit method selection.
  Encrypted caching preserves original device history and the evidence deadline
  without upgrading single-factor password assurance.

- Prepare and bind a session for the distinct trusted-device completion
  command. Preserve the original single-factor password proof and release
  credentials only for the exact known native commit.

- Represent an exact command's authoritative revocation observation without
  treating pending propagation or unknown completion as final.

- Preserve original password and remembered-device provenance as a distinct
  session record. It retains ordinary expiry and never supplies fresh-factor
  assurance. Record reconstruction does not enable device sign-in.

- Add fixed, credential-free trusted-device host-cookie attributes and matching
  deletion attributes, without changing ordinary session cookie behavior.

- Add a separate, account-bound lookup digest for 32-byte trusted-device
  credentials. The lookup does not enable MFA trust or session issuance.

- Let the durable last-login reader charge a verified user's quota before
  loading private state, without extending the original session validity.

- Read durable login hints only for the current cookie session's authorized
  user. Bind consent, withdrawal and clear intents to the original browser
  admission and synchronizer without changing any session state.

- Add an explicit cookie label-update profile. Its fresh confirmed versioned
  update alone returns a new synchronizer for the same original session.
  Existing direct update and historical outcome recovery are unchanged.

- Let self-list transports charge the authenticated original's quota before
  a bounded page read and preserve its original response deadline.

- Allow a live retained browser member to explicitly select its own
  original slot without borrowing another account's admission.

- Add immutable browser account sets and preparation for original-session
  enrollment and versioned active selection. Plans require both independent
  cookie admissions and synchronizers, preserve their original deadlines,
  and do not authenticate the browser container or commit a change.

- Bind transfer target pre-authentication to its exact HTTPS action and
  original cookie without accepting a new session lifetime or login intent.

- Prepare a bounded transfer source from original browser password admission
  and bind child lookup digests to the exact target origin and audience.

- Plan and validate a response-only transfer sibling without renewing the
  source's authentication, activity, lifetime or remember policy.

- Admit a transferred response bearer through a separate exact-origin reader
  while retaining the earliest original source and child validity windows.

- Sign an optional host-only last-login method hint with bounded retention,
  an explicitly selected notice and dedicated keys. It is not authentication.

- Construct session proofs, assurance values and issuance authorities with
  `go-authentication/v3`. Existing v2 bearer credentials keep their type;
  stored proof fields and session encodings are unchanged.

- Issue an explicit SSO recovery pre-auth flow bound to one capability,
  organization, recipient and policy revision. It uses a distinct strict
  cookie and cannot be projected or consumed as an ordinary login flow.

- Represent SSO emergency recovery as a separate, non-ordinary session value
  for one organization and revision. Its original short lifetime cannot
  extend the pre-authentication or capability deadline.

- Authorize a complete administrator revocation of one user's session set.
  Report the affected count and a session-only invalidation version, even
  when no sessions were active. The original administrator custody is reused.

- Prepare a separate administrator command for one exact target session.
  The direct service requires the original fresh password/TOTP cookie and
  synchronizer and authorizes the target before calling a durable executor.
  Existing self-service requests remain self-only.

- List an exact authorized user's sessions through a separate admin API.
  Reuse the primary page reader with actor- and target-bound cursors. The
  existing self-list operation remains self-only.

- Issue a separate path-scoped One Tap redirect cookie only for the original
  admitted start and a fresh commit. Popup cookie delivery is unchanged.

- Retain the original same-origin HTTPS endpoint and exact mode for a
  separately selected One Tap redirect binding. Existing callback issuance
  and cookie framing are unchanged.

- Select commit-gated One Tap session and CSRF credential delivery, separate
  from ordinary OAuth. An exact new callback commit is required, and delivery
  retains the original proof cutoff.

- Prepare a Google One Tap cookie against the durable owner's exact admitted
  flow binding without changing the existing commit-gated disclosure path.

- Require the exact Google One Tap start commit for the selected keyed issuer.
  Generic pre-auth receipts cannot release its cookie, and recovery remains
  outcome-only. Existing generic, provider-bound and SAML issuers are unchanged.

- Add a selected five-minute One Tap callback issuer. It delivers the original
  host-only cookie only after a new commit; recovery exposes only the outcome.

- Bind an explicitly selected One Tap callback pre-auth transaction to its
  original provider, client and mode, under a separate cookie-digest domain.
  Ordinary flow projections and digests stay unchanged.

- Add a separate session issuer for an existing linked user confirming an
  unsolicited SAML response. Retain the exact pending ID and paired browser
  custody without SP pre-auth. Only a fresh acknowledged native commit
  discloses session and CSRF credentials. The session method is unchanged.

- Select an exact, host-only post-arrival correlation cookie for unsolicited
  SAML confirmation without enabling it for SP-initiated sign-in or granting
  any session authority. The original cutoff and five-minute cap are retained.

- Select enterprise SAML cookie validation independently of OIDC and OAuth2,
  preserving session-bound CSRF and the original encrypted-cache expiry.

- Select a prospective SAML session independently of OIDC and OAuth 2.0.
  Keep original callback and remember policy, and disclose only after a new
  acknowledged session commit with the required CSRF synchronizer.

- Add a dedicated SAML frontchannel issuer that binds original correlation to
  the exact HTTPS ACS and delivers its separate cookie only on a new commit.

- Add attributes for the separate host-only, five-minute SAML and Apple POST
  correlation cookie. Normal session-cookie policy is unchanged.

- Select enterprise OAuth2 cookie reads independently of OIDC. Keep both
  methods cookie-only with original CSRF state, and isolate cache profiles
  without extending the original primary authority deadline.

- Add a separately selected prospective enterprise OAuth 2.0 session issuer.
  Preserve original callback, linked credential and Remember custody; release
  credentials only for an exact new commit without accepting OIDC provenance.

- Add explicit enterprise OIDC cookie-session admission. An enterprise token
  must retain its original CSRF state and use cookie transport, including when
  an encrypted cache is warm. Other organization-selected sessions retain
  bearer-only behavior.

- Add prospective single-factor enterprise OIDC session preparation with the
  original browser command, exact `sso` provider credential, selected
  organization authority and unchanged Remember policy. Bearer and optional
  CSRF delivery require one exact new commit; replay and unknown outcomes
  disclose neither credential. The native executor still owns provider proof,
  membership, factor checks and persistence.

- Add a separate browser-readable, secure host-only synchronizer-cookie policy
  for original committed CSRF delivery after provider redirects. Authentication
  cookies remain HttpOnly; existing token/digest and protected logout validation
  are unchanged. Remember and deletion retain the original cookie scope/lifetime.

- Add an explicit prospective existing-account OAuth cookie-session issuer.
  Preserve actual provider-credential metadata, known-empty factor epoch,
  original Remember policy and one-bind/one-attempt custody. Bearer and CSRF
  delivery require the exact new timely commit; replay, unknown and expired
  outcomes disclose neither. This is not a social-login service: native provider
  proof, current account/credential/factor authority and atomic state/session
  consumption remain required before the profile may report a usable session.

- Add an explicit prospective password-bearer issuer requiring no cookie policy
  and delivering no cookie attributes or CSRF state. Existing cookie issuance,
  atomic native authentication and reveal-once commit/recovery rules are unchanged.

- Add an explicit organization-bearer reader profile without changing existing
  constructors or unselected cookie behavior. Selected cookie/CSRF records deny
  in fresh and cached admission; encrypted cache context binds the restriction.
  Current native organization/member authority and original expiry remain required.

- Add neutral exact-session active-organization set/clear command construction.
  Preserve authentication, credential continuation and original lifetime while
  advancing only session/selection authority; clear obsolete CSRF state. This
  is structural intent, not a usable selector: current organization membership,
  atomic native effects and explicit transport composition remain required.

- Add an explicitly selected passkey-primary/TOTP completion issuer and trusted
  historical session reconstruction. Preserve original UV credential, factor
  provenance, security epochs, remember choice and primary freshness; ordinary
  passkey and password profiles remain separate. This is prospective intent,
  not a native MFA workflow: original assertion, child and actual factor must
  still be authenticated and committed together before any session is usable.

- Add an explicit anonymous prospective passkey-signup issuer without changing
  existing assertion or password profiles. Share original one-bind/one-issue
  custody and commit-gated bearer/CSRF delivery; replay, unknown and late results
  disclose neither credential. Initial account/credential/policy/factor/passkey
  generations remain one. Real WebAuthn and atomic native signup effects are
  required before this profile may return a committed result.

- Add an explicit prospective identified UV-passkey issuer with original
  one-use bind/issue custody and commit-gated bearer/CSRF delivery. Other
  authentication profiles cannot admit it. Genuine WebAuthn verification,
  current native authority and atomic protocol/session persistence remain
  mandatory; structural preparation never authenticates an identity.

- Retain anonymous upgrade's original exclusive delivery deadline in fresh
  issuance results so transports cannot renew it after native commitment.
  Other profiles, historical results and failures expose no delivery lease.

- Expose a nil-safe, IO-free constructor-validity check for the explicit
  anonymous reader. It grants no possession, verified authentication or lease.

- Add a closed prospective session issuer for native anonymous upgrade. It
  preserves the permanent target's historical authentication and exact guest
  transition version, with one shared bind/issue claim and an unchanged original
  admission deadline of at most20s. Bearer/CSRF delivery requires a known new
  atomic commit; replay/unknown outcomes disclose neither. Native target
  reauthentication, guest revocation, merge and capability consumption remain
  mandatory before this profile can be enabled.

- Expose tenant-bound credential lookup digests without revealing or consuming
  bearer custody, for exact owned-operation metadata recovery after self-
  revocation. This grants no active session or mutation authority.

- Add explicit anonymous-session preparation and original-command binding with
  commit-gated bearer/CSRF delivery. Keep verified, password and OTP issuance
  separate; native anonymous lifecycle/persistence composition remains required.

- Add explicitly unprivileged anonymous-session read admission with a distinct
  result type and original bounded validity. Existing verified/mixed session
  readers remain closed to anonymous credentials; native anonymous lifecycle
  and issuance must be composed separately before enabling this profile.

- Add an explicit phone-password-recovery pre-auth purpose with no session or
  remember choice, requiring the original canonical-identifier commitment.
  Login framing remains unchanged; recovery cannot use a login issuer profile.

- Prepare and bind distinct phone OTP signin sessions only with phone
  authentication provenance, preserving original remember and reveal-once
  custody. Native consuming admission remains required before issuance.

- Prepare and bind sessions from the exact phone/password signin profile,
  preserving paired custody and original operation without admitting phone OTP.

- Retain an optional original canonical-identifier commitment in pre-auth
  issuance, equality checks and a separate cookie-digest domain. Unbound flows
  preserve their existing byte framing and APIs; selected identifier-bound
  workflows must compare the original commitment before credential work.

- Preserve exact username-signin operation and paired password custody during
  prospective session preparation and commit-gated delivery. This mapping
  does not replace native username, credential, risk or current-factor admission.

- Explicitly prepare verification-origin TOTP sessions from retained verified
  email possession and actual factor evidence, preserving original remember.

- Explicitly prepare post-registration-verification email-possession sessions,
  bound to the distinct committed confirmation parent. Preserve original grant
  expiry/remember policy and withhold credentials on replay, error or ambiguity;
  native browser, risk, authorization and MFA admission remain mandatory.

- Use the supported secret-envelope v2 implementation for encrypted cache
  custody, preserving provider/entropy diagnostic containment and stored wire
  formats. Callers constructing the cache codec must use envelope `/v2` types.

- Adopt authentication v2, authorization v3 and the matching identity kernel.
  Update caller-supplied primitive values to those major imports; session
  issuance, expiry, rotation and revocation behavior remain unchanged.

- Align owned capability dependencies with the v2 issuer-scoped contracts.

- Preserve explicit secondary-OTP provenance in original-primary MFA sessions,
  disjoint from TOTP and recovery-set metadata. Password-MFA issuance binds the
  OTP operation and retains primary time/remember policy; substituted receipts,
  replay, expiry and unknown outcomes withhold credential delivery. Native
  verification and atomic completion remain required; metadata is not proof.

- Support recovery-code command custody in explicit password and magic-link MFA
  issuers. Preserve exact method/operation binding and withhold reveal-once bearer
  and synchronizer custody on replay, ambiguity, expiry or substituted receipts.
  OTP custody cannot bind a recovery preparation or spend its bind claim.

- Preserve distinct recovery-code set identity and epoch alongside original
  factor enrollment and primary authentication in MFA session metadata. Reject
  incomplete or cross-method provenance without renewing freshness or remember
  policy; TOTP metadata retains its existing serialized shape.

- Add explicit password-primary TOTP session provenance and commit-gated
  issuance preparation. Retain the original password credential, authentication
  time, expiry and remember policy through update and encrypted-cache restart;
  reject cross-profile preparation and changed-factor receipts. Native password
  continuation verification and atomic completion remain required for issuance.
  Password primary metadata uses a distinct non-final purpose, never a completed
  signin proof that could bypass required factor completion.

- Add explicit TOTP-completed magic-link session metadata and commit-gated
  native issuance. Preserve the original primary time and resolved remember
  policy, retain factor/continuation provenance through update, rotation and
  encrypted cache, and deny changed-factor receipts or replay disclosure.
  The native durable MFA executor must verify and commit all required effects;
  this profile does not make projection-only metadata authentication authority.

- Add explicit selected-method session admission for combined password, OTP and
  magic-link owners. Freeze the selected set and bind it into encrypted-cache
  custody alongside the native owner profile. Changed method selection requires
  authoritative refresh; it cannot reuse a warm positive from another profile.
  Existing single-method and generic constructors preserve their contracts.

- Add explicit prospective magic-link session preparation and bind-once
  native-command custody. Preserve original grant, remember and CSRF state;
  reveal credentials only after a fresh known commit, never replay, recovery,
  ambiguity or expired original authority. Native proof/browser verification
  and atomic PostgreSQL consumption remain required.

- Add closed method and selected-reader-profile cache admission. Native adapters
  can bind positive encrypted entries to their exact authority configuration;
  foreign methods/profiles refresh from primary instead of borrowing validity.
  The generic reader-selected constructor preserves its historical framing.

- Retain distinct historical magic-link grant and verified-address provenance
  without inventing a persistent credential. Preserve it through session
  updates, rotation and encrypted-cache restart without renewing validity.
  Explicit reconstruction does not authorize consumption or issuance; existing
  proof and OTP profiles remain separate.

- Add distinct prospective signup-session preparation and paired-command
  binding without relabelling registration as signin. Preserve original
  remember, authority and CSRF custody; only exact fresh known commits reveal
  credentials. Native registration policy, verification/MFA admission and atomic
  persistence remain required; the full signup workflow is still in development.

- Add explicit prospective password-session preparation and bind-once custody.
  Reuse original verified-authentication metadata without fabricating a proof;
  preserve remember choice, authority and synchronizer state. Deliver only an
  exact fresh known commit, never replay/recovery/error or expired original.
  Native password comparison and atomic PostgreSQL login remain required.

- Add explicit password-session credential continuation without rewriting
  original login proof, freshness, activity, remember choice or CSRF state.
  Preserve the separate effective credential linkage through structural
  reconstruction, metadata update/rotation and versioned encrypted caches;
  cached authority deadlines cannot restart. Native atomic session-selection
  wiring is still pending; these structural values grant no authority.
  Pin compatible authentication and authorization contracts already consumed
  transitively by the identity kernel.

- Add explicit server-issued browser-device correlation cookies with dedicated
  retained HMAC keys, tenant/origin/environment binding and original expiry.
  They confer no session or MFA trust; IP/identifier abuse controls remain
  required. Reuse the existing secure host-cookie policy and pin the kernel
  contract already consumed by native OTP/pre-auth session code.

- Add explicit two-phase consuming OTP session preparation and native command
  binding, preserving original token, flow identity, remember choice and optional
  CSRF custody. Reuse exact commit-gated delivery without fabricating credential
  proofs; expiry, replay, errors and cancellation withhold credentials. Existing
  proof issuance is unchanged. Native atomic signin, authoritative admission and
  code-free outcome/session recovery remain pending integration work.

- Add explicit historical OTP session provenance without fabricating a
  persistent credential or changing existing public struct shapes. Preserve
  original authentication time through update/rotation and versioned encrypted
  cache restoration, including synchronizer state and unchanged authority
  deadlines. Reject mixed proof fields and unsupported factor/organization
  profiles; existing credential-proof issuance cannot accept OTP metadata.
  Native OTP persistence, authoritative admission and atomic signin remain
  pending; these structural values grant no authentication authority.

- Expose side-effect-free `Configured` inspection on session validation and
  direct/strict-cookie signout owners. Optional transport can reject nil or
  zero-value dependencies before advertising routes, without treating
  configuration as health, authentication or authority.

- Preserve deterministic CSRF denial when a cookie logout executor rejects its
  key before reserving a command; do not report an unknown commit or clear the
  cookie. Existing receipts still determine commit uncertainty.

- Add explicit cookie-CSRF signout composition with immutable eligible-key
  selection and opaque token custody on the original revocation request.
  Active sessions deny missing, wrong or unknown-key tokens; absent/inactive
  logout remains idempotent. Preserve existing direct APIs and struct shapes.
  Require explicit transactional CSRF executor selection rather than silently
  dispatching strict cookie requests through a legacy executor.
  Native transaction enforcement and HTTP endpoint wiring remain pending.

- Add exact session-bound synchronizer reconstruction and opt-in cookie-session
  issuance/rotation with original commit-gated CSRF delivery. Preserve existing
  public struct shapes; complete storage combines base and CSRF projections.
  Compare reconstructed state semantically, clear it on metadata-version changes
  and bearer rotation, and preserve it in versioned encrypted cache without
  renewing authority. Primary/OTP persistence and HTTP enforcement remain pending.

- Add dedicated 32-byte reveal-once CSRF tokens, versioned key custody and
  immutable tenant/session/version-bound synchronizer digest state. Structural
  comparison grants no session authority. Atomic storage, issuance delivery and
  HTTP enforcement remain pending integration work.

- Add owned original pre-auth preparation and commit-gated reveal-once flow
  cookie delivery. Generate server ID, nonce and bound digest; preserve the
  resolved remember choice and original short lifetime. Recover only safe
  outcomes without credentials or reconstructed flow payload. Exact replay,
  errors, cancellation and ambiguity never authorize delivery. Export the
  canonical storage-neutral initiation operation for native composition.

- Add explicit original-versus-historical pre-auth execution metadata for
  commit-gated cookie delivery. Preserve receipt-only executor compatibility;
  committed replay never grants delivery eligibility. Browser preparation and
  delivery remain under development.

- Add storage-neutral pre-auth issuance and outcome-only recovery contracts,
  retaining original immutable flow and command custody without exposing a
  cookie or PostgreSQL handle. Redact command formatting and implicit exports;
  complete flow generation and browser delivery remain under development.

- Add immutable canonical pre-auth binding and exclusive-expiry checks,
  preserving exact origin/action/redirect/nonce/policy and resolved remember
  choice. Domain-separate named-key flow-cookie lookup from session lookup.
  Values grant no authenticated or one-use authority; durable continuation
  reservation/finalization and HTTP issuance remain under development.

- Add bounded self-session label update orchestration with exact source CAS,
  selected policy and original opaque caller custody. Validate native receipts
  and complete successors; errors never disclose apparent metadata success.
  Preserve known commitment through cancellation and ancillary failure; recover
  original outcomes without mutation or renewed admission. Native PostgreSQL
  writer/list composition remains pending.

- Add self-session device-label CAS preparation with opaque original caller
  custody. Bound untrusted labels and preserve credential, activity, lifetime,
  remember choice, authentication and every unrelated authority. Copies and
  retries cannot extend admission; safe metadata needs no fresh login. Durable
  update orchestration and native PostgreSQL persistence remain pending.

- Add explicit encrypted companion-cookie caching with complete encoded size
  bounds, host-only scope, High priority and preserved remember-me choice.
  Require the original cookie credential; duplicate cache values deny, invalid
  entries use bounded primary validation and resealing cannot renew authority.
  Bearer paths never read or issue companion cache cookies. HTTP route, origin
  and CSRF composition, Valkey and fully stateless profiles remain pending.

- Add encrypted complete session-admission persistence using owned envelope
  encryption and explicit issuer/environment/deployment bindings. Restart,
  resealing and key rotation preserve the original authority deadline; invalid
  or stale entries and unavailable crypto require bounded primary validation.
  Browser cookie framing, Valkey and fully stateless composition remain pending.

- Add opt-in same-process positive session-admission reuse bound to the original
  authoritative deadline, exact service, tenant, token digest and transport.
  Cache promotion cannot extend authority; stale or substituted entries require
  primary validation and an outage never permits expired positive fallback.

- Add schema-bound, uncached display enrichment with defensive ownership,
  bounded callback context and explicit fail/omit policy. Preserve session
  authority and lifetime; cancellation and malformed output never become
  successful fallback, and callback diagnostics remain redacted.

- Add storage-neutral session rotation with exact original caller and transport
  custody, retained-key compatibility, immutable successor preparation and
  commit-gated reveal-once delivery. Preserve absolute and authentication lifetime,
  family and unrelated authority; replay, recovery, error and ambiguity deliver
  no credential. Native atomic rotation and reuse-family revocation remain pending.

- Preserve exact known bulk-revocation commitment when ancillary retained
  metadata cannot be read. Return a redacted error and no count/version/source
  disposition; malformed receipts or partial metadata still fail closed.

- Add fresh authenticated revoke-other/all orchestration with explicit source
  preservation, bounded whole-set commands and opaque original caller custody.
  Receipt versions and recovery bind the authenticating session; the user CAS
  remains unchanged so preserving that session does not invalidate its owner.
  Original authority and authentication freshness deadlines cannot be renewed.
  Denial, cancellation and ambiguous outcomes expose no successful count.
  Atomic PostgreSQL set mutation and recovery remain pending adapter work.

- Add bounded authenticated self-session listing with current authorization,
  safe device projections and optional inactive records. Scope-bound keyset
  cursors traverse at most 100 raw rows per call without exposing credentials,
  digests or proof linkage; expiry and cancellation deny partial disclosure.
  The owned PostgreSQL page-reader composition remains a separate pending step.

- Add bounded public self-signout through the configured primary reader and
  owned revocation executor. Absent or primary-denied credentials succeed
  without a new mutation; active callers target only their original session.
  Cookie and bearer removal remain separate. Preserve durable outcomes and
  exact recovery scope while withholding successful logout/deletion on policy
  denial, outages, cancellation or ambiguity. Ordinary logout needs no fresh
  login. Real PostgreSQL composition and complete session services remain
  separate pending integration work.

- Add one-session request preparation bound to the configured authenticated
  reader's opaque caller custody and original exclusive validity. Retain the
  independent complete target while rejecting fabricated callers, foreign
  composition, cross-owner targets and same-ID record substitution. This does
  not require fresh login, execute revocation or replace transactional policy
  and current-owner checks; public idempotent logout remains in development.

- Add an immutable exact-target one-session revocation command preserving the
  original authority snapshot and checked version successor. It cannot project
  as issuance or family revocation. Execution and idempotent logout remain
  pending; construction alone does not authenticate or authorize a caller.

- Add explicit stateful opaque credential validation with bounded retained-key
  lookup, exact active authority-vector and lifetime admission. Preserve original
  source freshness within 20 seconds, deduct clock uncertainty, reject stale
  fallback and retain cancellation/error classification. Positive result copies
  cannot renew validity or authenticate through public-field reconstruction.
  Cookie/bearer transport uses one token profile without OAuth token semantics.
  The owned primary reader and other storage profiles remain required work.

- Add owned authenticated cookie issuance orchestration with private original
  token preparation, exact durable receipt/record matching, unchanged remember
  policy and commit-gated reveal-once delivery. Replays, recovery, unknown
  outcomes and failed delivery never return a bearer. The storage-neutral
  executor's public owned PostgreSQL composition remains in development.
  Add access to the original opaque request proof for protected native adapter
  admission without admitting structural metadata as authentication.

- Add a closed exact-scope native family-revocation command with checked
  full-width versions. It remains distinct from issuance and user-wide logout;
  preparation alone grants no authorization or durable outcome.

- Preserve all resolved remember-policy limits through trusted persistence
  projections and exact reconstruction. Invalid or unresolved stored values
  fail rather than applying new defaults or silently clamping lifetime limits.

- Add immutable authenticated issue requests retaining the upstream opaque
  final proof with its exact native command. Expected-authority validation
  rejects foreign proof provenance and metadata/credential substitutions;
  copying preserves original proof expiry and resolved session lifetime.
  This admission does not issue, persist, consume or reveal a session.

- Add immutable complete session records and closed, exact-bound native issue
  commands carrying resolved remember policy, full authority vector, digest-only
  lookup and original proof/credential metadata. Anonymous records have a
  separate zero-assurance variant and cannot carry verified or factor metadata.
  These are structural preparation, not authenticated or committed issuance;
  authority-issued proof validation and durable effects remain unfinished.

- Preserve authentication completed before session issuance when calculating
  freshness, rather than requiring its timestamp to be reset to issuance.
  Pre-issuance activity and future authentication still fail closed. Existing
  in-family timestamps retain their prior behavior.

- Add complete immutable session authority vectors with exact scope/version
  comparisons and explicit organization, factor and passkey applicability.
  Missing dimensions and changed authority deny without silently renewing
  stale sessions. Primary reads, activity/freshness proof and persistence remain
  in development.

- Add opaque canonical 32..64-byte token custody, one-winner explicit delivery
  across copies, automatic formatting/serialization protection and versioned
  tenant-bound HMAC lookup digests. These are credential primitives, not durable
  session issuance or authentication.

- Add one explicit remember-policy choice shared across authentication
  continuations, with a browser-session lifetime cap, idle/absolute/freshness
  checks and secure host-cookie lifetime/deletion attributes. Session issuance,
  persistence, rotation and revocation are not yet available.
