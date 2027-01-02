# Changelog

## Unreleased

- Every time range check bounds the year in UTC. A time inside year 9999
  only in its own zone, which is year 10000 in UTC, is now refused like its
  UTC instant. Behaviour is unchanged for UTC inputs.

- The factor list refuses, as invalid owner data, a factor or device time
  whose UTC year falls outside 1 through 9999. Such a time, for example a
  device expiry of 9999-12-31T23:00-05:00, passed in its own zone and then
  made the HTTP list fail to encode.

- Security-key step-up requests accept purpose identity.mfa.disable
  (`SecurityKeyDisablePurpose`). Like factor management, it binds exactly
  one factor through FactorID and no organization.

- Security-key step-up can bind factor management. SecurityKeyStepUpOptions
  and Verify requests gain FactorID; purpose
  SecurityKeyFactorUpdatePurpose (identity.mfa.factor-update) binds exactly
  one factor and no organization, and the organization owner actions bind
  exactly one organization and no factor. Any other pairing is refused.

- Add ContinuationSpec.OAuthCredential (OAuthCredentialBinding): an OAuth
  signin origin now binds the exact provider credential and authority
  epochs its signin verified. NewPartialAuthContinuation refuses a binding
  without an OAuth origin or an incomplete one; OAuthCredentialBinding.Valid
  is what persisting and completing a new OAuth continuation require. OAuth
  continuations stored before the binding, and every other continuation,
  keep their encoding and scope digest and still decode.

- Add the security-key step-up contract for organization owner actions:
  `SecurityKeyStepUpOptionsRequest`, `SecurityKeyStepUpVerifyRequest`,
  their results and the `SecurityKeyStepUpService` port. A step-up is
  bound to the current session, one of the archive, restore, delete or
  owner-transfer purposes and one organization. The caller selects no
  factor, credential, user or user-verification level. Requests and
  results are redacted and refuse JSON and text encoding.

- OTP step-up accepts `identity.organization.delete`: an OTP-enrolled
  organization owner can step up for deletion like archive and restore.

- `OTPAuthenticatedStepUp` accepts the organization owner action purposes
  (archive, restore, delete, owner transfer) beside the MFA purposes, so an
  OTP step-up can issue their proofs where its owner selects them.

- Add SecurityKeyAssertVerifyResult and SecurityKeyCompletionService, the
  port that completes a password-MFA continuation with a verified
  security-key assertion and issues the session. Recovery takes only the
  command correlation and never redelivers a credential.

- Factor list projections admit a database-stamped `CreatedAt` or
  `LastUsedAt` up to `identity.MaximumStampLead` ahead of the judging
  clock. A factor enrolled moments earlier no longer fails the list while
  the application clock trails the database.

- Define the security-key second-factor sign-in options port:
  SecurityKeyAssertionService with SecurityKeyAssertOptionsRequest and its
  result. The request borrows the original password-MFA continuation and
  cookie, is keyed, and redacts its custody. The caller cannot select a
  factor, credential or user.

- Add `ContinuationSpec.OAuthCommandID`, an original identity/oauth signin
  command whose sealed output required an enrolled factor. It equals
  `PrimaryProofID`, excludes the passkey and verification origins, allows
  every supported factor and becomes the child's signed correlation. Zero
  keeps every existing encoding and scope digest.

- SecurityKeyVerifyRequest carries the client's own CommandID instead of an
  IdempotencyKey: a retry with the same CommandID and request recovers that
  command, and a changed request under it conflicts.

- Define the security-key second-factor enrollment port:
  SecurityKeyEnrollmentService with its options and verify requests and
  results. Requests redact their session, proof, CSRF and browser response
  custody. The port grants no authority; native composition owns the
  ceremony, risk and the original session.

- An authenticated TOTP step-up may prove the organization owner actions
  `identity.organization.archive`, `restore`, `delete` and `owner-transfer`.

- Accept the distinct recovery-regenerate purpose in authenticated OTP input.
  Native selection, original proof custody and atomic effects remain required.

- Define separate, immutable administrative recovery issuance intent and
  purpose-bound capability scope. These contracts grant no approval, issuance,
  delivery, sign-in or session authority.

- Define immutable administrative MFA reset intent, independent approval
  correlation and credential-free results. These values grant no authority.

- Define self-service trusted-device revocation with exact command custody,
  active factor proof and typed propagation. Native revocation remains a
  separate operation; request validation grants no authority.

- Add optional, non-serializable trusted-device delivery custody to TOTP
  verification results. Use keyed result literals. The core result creates
  no credential and does not enable a login profile.

- Add an explicit trusted-device timing policy and safe metadata projection.
  Preserve original expiry; report rotation due without granting device use.

- Adopt authentication v3 proof, assurance and opaque code values while
  retaining v2 bearer credentials. Existing MFA policy, original proof age,
  scope bindings, replay behavior and token formats remain unchanged.

- Bind explicit TOTP-only passkey continuations to their original primary
  command in immutable scope and signed correlation. Omitted selection retains
  existing continuation bytes; no factor or session authority is inferred.

- Allow the distinct disable purpose in authenticated OTP requests. Selected
  native owners still enforce action policy and consume one-use proof atomically;
  parsing alone neither authenticates nor enables disable.

- Add an explicit authenticated OTP step-up request arm for factor update,
  disjoint from pending enrollment and partial login. Verification binds the
  original send and session; parsing neither authenticates nor consumes proof.

- Bind verification-origin continuations to their separately committed
  confirmation without changing existing password/magic-link scope bytes.

- Allow the explicit `identity.email.change-request` active-TOTP proof purpose.
  This does not authorize email mutation or enable a native or HTTP feature.

- Compose current session custody backed by supported envelope v2. Existing
  workflow/HTTP contracts and original credential lifetimes are unchanged.

- Use authentication v2, authorization v3 and password v2 public values with
  current identity, delivery and session contracts. Composed callers must use
  matching major-version types; selected factor policies remain unchanged.

- Adopt capability v2 public proof/grant types and explicit trusted issuer
  policy. Update capability imports and issuer-owned keys/configuration; token
  framing and native transaction/recovery ownership remain unchanged.

- Let secondary OTP send's native request-key owner assign the command identity;
  return it with the historical result instead of requiring a competing
  caller-selected command. Sending still proves no factor or login authority.

- Require explicit identifier/channel selection for OTP enrollment and separate
  authenticated pending-enrollment send/confirmation from partial-login child
  inputs. Other factor methods forbid that selection; existing TOTP inputs stay
  unchanged. These core contracts do not yet provide a native OTP workflow.

- Define bounded secondary-OTP send/verify inputs and separate historical
  delivery/session results. Requests retain original MFA/browser custody and
  expose no recipient, remember-policy or authority override. These core ports
  do not yet provide a durable OTP-factor service or HTTP/reference workflow.

- Reject replacement versions without room for both initiation and retirement;
  preserve the existing one-increment rename/removal bounds.

- Add explicit pending TOTP replacement metadata and reveal-once recovery
  material to factor-update results. The native/HTTP selected profile preserves
  predecessor authentication until successor confirmation, then retires the
  predecessor/codes and revokes subject sessions atomically. Replay and recovery
  disclose no fresh material. This supersedes the selected TOTP replacement
  caveats below, not other factor methods or general multi-factor management.

- Add explicit one/all-factor disable with original disable-purpose proof and
  native optimistic authority derived from authenticated issuance. The selected
  sole-TOTP/email-recovery profile erases factors/codes and revokes sessions
  atomically. Historical recovery returns no fresh factor projections; no caller
  needs private authority-version queries. General multi-factor disable remains
  unfinished, superseding only the selected-profile disable caveat below.

- Connect explicitly selected sole-TOTP removal to native emailed-reset recovery
  and opt-in HTTP composition. Removal erases factor material, retires its code
  sets and revokes subject sessions atomically; default rename-only behavior
  remains unchanged. This supersedes the removal caveat below, not replacement,
  disable or general multi-factor management.

- Connect the bounded factor-management contract to native TOTP rename and
  independently selected HTTP/reference composition. Fresh signed TOTP proof,
  actual source session and recent primary authentication are required. Rename
  atomically consumes proof, advances factor authority and revokes subject
  sessions; replay/recovery return only original outcome metadata. This
  supersedes the native/HTTP caveat below, not the unfinished remove/replace
  and other factor-management requirements.

- Define bounded optimistic factor-management requests with exact rename,
  remove and replace selection, session custody, keyed input and fresh
  action-bound factor proof. Extend authenticated TOTP structural admission
  to factor-update and disable without accepting unrelated protected actions.
  These contracts do not yet deliver native management mutations or HTTP routes.

- Add authenticated self-listing contracts with bounded safe factor/device
  projections and remaining recovery-code counts. Empty inventory and exhausted
  codes are valid; missing authority, foreign/corrupt records and unauthenticated
  callers deny without partial metadata. Listing retains original session
  validity and rechecks current authority. Native adapter and HTTP/reference
  composition remain in development.

- Add a disjoint authenticated TOTP step-up request and immutable original
  session/action proof projection for recovery regeneration. Login and pending
  enrollment cannot supply this profile. Proof construction grants no issuance
  provenance or consumption authority; native step-up remains in development.

- Define recovery-code regeneration requests with a separate action-bound
  eligible factor proof, original session custody and exact caller scope.
  Replacement results keep reveal-once codes out of implicit diagnostics and
  serialization. Structural validation grants no proof-use authority; native
  step-up issuance and atomic replacement composition remain in development.

- Define recovery-code completion with distinct opaque code, original child and
  browser custody, stable continuation/command identities and redacted results.
  Recovery never redelivers credentials or repeats uncertain authentication;
  shared structural checks do not grant factor or session authority.

- Add explicit synchronizer custody to cookie MFA enable requests. Zero keeps
  the existing bearer profile; cookie transports must supply the original token
  and exact HTTPS-origin policy, with native CSRF fencing during enrollment.

- Add an explicit authenticated enrollment-confirmation variant of TOTP
  verification, disjoint from the existing login-child fields. Preserve legacy
  login validation and borrowed CSRF custody; activation metadata does not grant
  a session or renew pending expiry. Native activation remains unfinished.

- Preserve borrowed synchronizer custody across repeated URI-request validation;
  validation rejects zero tokens without consuming transport reveal permission.

- Define a separate TOTP URI reveal request bound to enrollment, stable command,
  original session, CSRF synchronizer and trusted origin/caller scope. Reveal
  results forbid implicit export and require no-store/no-cache transport. Native
  marker consumption and transport remain unfinished; validation grants no
  disclosure authority.

- Define keyed, subject-bound MFA enrollment input with separate original
  primary and action-specific reauthentication proofs, explicit positive
  recovery-code policy and redacted pending/recovery result contracts. Execution
  commands remain server-owned and are returned for recovery. Reveal-once code
  output uses destroyable secret owners for explicit delivery, not the opaque
  verification-input type. These contracts do not yet provide an enrollment
  service.

- Add bounded TOTP provisioning URI construction from the exact stored profile
  and borrowed secret, with escaped issuer/account labels and redacted delivery
  material. Construction grants no reveal authority; native enrollment must
  still consume its reveal marker atomically and disclose only on first commit.

- Define bounded browser TOTP-completion input and reveal-once result contracts.
  Bind the child challenge, enrolled factor, original browser cookie and trusted
  caller scope without accepting account, expiry or remember-policy overrides.
  Reject URL fragments, including empty fragments. These contracts do not yet
  provide a concrete public completion service.

- Add explicit TOTP profiles and a verifier that borrows password.Secret and
  compares opaque authentication.OneTimeCode values. Matching returns only a
  moving-factor counter; durable attempts, replay consumption and session
  permission remain owned by the protected MFA workflow.

- Add bounded TOTP skew/replay checks and comparison of opaque submitted codes
  through authentication's existing keyed-digest contract. A matching counter
  is not an authentication proof; durable replay advancement and protected
  continuation-to-session completion remain unfinished.

- Add bounded RFC 6238 computation for native TOTP verification using standard
  library HMAC-SHA1/SHA256/SHA512. Enrollment, skew policy, atomic replay
  protection and session completion remain unfinished; computation alone
  grants no authentication authority.

- Expose the immutable continuation scope digest for durable adapter binding;
  preserve the existing signed scope bytes across mutable attempt transitions.

- Add immutable browser partial-authentication continuations with exact original
  primary-proof, tenant, subject, origin, factor/policy and remember-policy
  bindings to the existing one-use capability format. Factor methods share one
  bounded attempt budget; expiry, exhaustion and version conflicts are explicit.
  These contracts do not yet provide durable issuance, factor verification or
  completed MFA session orchestration.

- Distinguish known-empty second-factor authority from unknown or enrolled state
  when admitting email-only password recovery. Full MFA workflows remain pending.
