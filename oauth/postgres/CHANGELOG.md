# Changelog

## Unreleased

- Every time range check bounds the year in UTC. A time inside year 9999
  only in its own zone, which is year 10000 in UTC, is now refused like its
  UTC instant. Behaviour is unchanged for UTC inputs.

- `LinkService` links accounts through the form_post (Apple) profile and
  implements `oauth.FormPostLink`. A redirect link-start accepts the
  form_post profile and returns a correlation bound to the link transaction
  and its state digest under its own derivation domain. The form-post step
  proves it, records the one receipt by compare-and-set and seals the raw
  form; the ordinary-callback step opens it with the signed-in session and
  completes the link through the unchanged path, proving the front-channel
  ID token before the exchange and requiring the same subject after it.
  Requires `FormPostLinkMigrationSource` and
  `FormPostLinkReceiptMigrationSource`.

- Add `FormPostLinkReceiptMigrationSource`: the nullable
  `transactions.form_post_received_at` column, which records the one
  server-side receipt of a form_post link callback, and a constraint that
  only a form_post link transaction may carry it. The add is catalog-only
  and the constraint validates in a second step. Apply it after
  `FormPostLinkMigrationSource`.

- Add `FormPostLinkMigrationSource`: a forward expansion admitting the
  form_post response mode for explicit account linking
  (`identity.account.link-start`) beside existing-account signin. It adds
  the wider constraint NOT VALID beside the signin-only one, validates it in
  a separate step, and in a third step drops the signin-only
  `transactions_response_mode_form_post_check` and renames the wider one to
  that name in one transaction, so the name readiness guards exists at
  every step. Apply it after `FormPostMigrationSource`, before serving
  form_post link starts.

- The RP logout row refuses an issue or expiry time whose UTC year falls
  after 9999 as forbidden. Such a time, inside year 9999 only in its own
  zone, passed the check and then failed to encode, answering unavailable.

- Add `SigninMFAConfig.CallbackHandoff`. With it, the redirect and
  form-post callbacks also continue an enrolled user into the OAuth MFA
  challenge, for an HTTP owner that hands the bearer to the app; without it
  they keep refusing without sealing one.

- Popup complete now also continues an enrolled user into the OAuth MFA
  challenge, since its POST response can deliver the bearer; the redirect
  and form-post callbacks still refuse without sealing one.

- An MFA-composed completion continues an enrolled user into the OAuth MFA
  challenge only from signin-token, the one presentation that delivers the
  challenge bearer. The redirect callback, form-post callback and popup
  complete now refuse that user like any other account and seal no
  challenge or continuation, where they used to commit one the browser
  could never receive. Delivery for those presentations comes later.

- An OAuth signin's MFA challenge also offers "recovery-code" when it is
  selected and completable, but only beside a primary factor: a selection
  of recovery codes alone is never completable. A replayed challenge now
  reports the methods sealed into its continuation
  (mfapostgres.ReadOAuthContinuationReplay) instead of the service's
  current selection, and propagates that read's refusal.

- Add SigninCompletionService.ReadMFAOAuthPrimary and MFAOAuthPrimary: the
  completion owner of an OAuth MFA continuation authenticates the child
  issued by this signin's own derived challenge, the committed challenge,
  the signin's retained mfa-required output (digest-bound to the
  continuation) and the unchanged original browser, and reads the exact
  original provider credential and directory epochs from the continuation's
  binding. A continuation without the binding never completes.

- Breaking: WithMFA refuses a method selection with no method an OAuth
  continuation can complete (TOTP today), instead of composing a service
  that refuses every enrolled user. An otp-, security-key- or
  otp+recovery-code-only selection now fails at startup.

- An OAuth signin of a user with enrolled factors offers only the methods
  that have an OAuth completion (TOTP today) and for which the user has a
  confirmed factor. A user with none is refused like any other account
  before anything is sealed, so no continuation is committed that nothing
  can complete. The sealed mfa-required output now carries the verified
  provider credential, and the challenge binds it with the directory
  epochs into the continuation (mfa OAuthCredential). The module pins mfa,
  mfa/postgres and otp/postgres at 1125d04b5.

- Breaking: `ProviderAuthorityOneTapProfileMigrationSource` adds the One Tap
  popup credential-profile claim to `provider_authorities` (a nullable column
  and a CHECK added NOT VALID, then validated in a second step; no backfill).
  Install it before a One Tap start that selects `ProviderAuthority` serves:
  without it the epoch fence fails closed with Unavailable. A popup Google
  start (`NewOneTapStartService`) can now select the provider epoch like a
  direct assertion or redirect start. The first popup start claims an
  unclaimed authority for its credential profile; the other popup profile is
  then refused with `OneTapProviderProfileClaimedError` (a ForbiddenError)
  before any command is reserved, since both store indistinguishable flows. A
  racing first claim that loses inside Work answers Unavailable with nothing
  committed, and its retry meets the typed refusal. In a schema that already
  holds both profiles' flows, a drain holds (`OneTapRetirementHeldError`) the
  other profile's originals, whose custody it cannot open. Select the epoch
  before or with the popup rollout: selecting it changes the start profile,
  so popup flows issued in the preceding five minutes can no longer complete
  or be retired. A claim is never released by the library: to move a provider
  client to the other popup profile, drain the old profile's originals, then
  reset `provider_authorities.onetap_popup_profile` to NULL as an operator
  step before the new profile serves.
- A redirect-mode One Tap start (`NewOneTapRedirectStartService`) can now
  select `OneTapStartConfig.ProviderAuthority`: a provider disable fences its
  starts and callbacks, and `RetireDisabledProviderOrigin`,
  `ListDisabledProviderOrigins` and `DrainDisabledProviderOrigins` retire its
  open originals and erase their sealed custody. Requires the session/postgres
  redirect retirement. The popup Google-credential profile still cannot
  select a provider epoch. Select the epoch before or with the redirect
  rollout: selecting it on a running redirect deployment changes the start
  profile, so redirect flows issued in the preceding five minutes can no
  longer complete or be opened by retirement, and a later disable reports
  them in `Refused` and keeps their sealed custody.
- One Tap provider-disable retirement, discovery and drain now admit this
  service's flows issued under an earlier version of its issuance policy
  (same policy ID), so their sealed custody is erased instead of retained.
  A later version stays refused and is counted in the new
  `OneTapRetirementDiscoveryPage.NewerPolicy` and
  `OneTapRetirementDrainProgress.NewerPolicy`; another policy ID stays
  refused. Live callbacks still require the current version. Retirement
  opens such custody under the profile of the original's own policy version;
  any other changed profile input still refuses it.
- Add `OneTapUserAnonymization` and `OneTapUserAnonymizeMigrationSource`: the
  identity/oauth/onetap anonymization consumer erases the proof custody of
  the user's One Tap link flows, removes the user from their grants, erases
  their open transaction secrets in the One Tap schema, and records one
  signed applied acknowledgement. Anonymous sign-in grants carry no user and
  end at their five-minute expiry. Install
  `OneTapUserAnonymizeUserIndexMigrationSource` after it in its own history:
  grant rows persist, so the per-user index builds concurrently outside a
  transaction.
- Add `ProxyPreviewExpiryMigrationSource` and
  `ProxyPreviewService.EraseExpiredBindings`. The source adds `expired_at` and
  the terminal expired binding version 4 to the retirement clock-lead check,
  in three rerunnable stages (expand NOT VALID, validate, cutover), keeping
  the clock-lead marker and appending `ProxyPreviewExpiryMarker`; it refuses a
  clock-lead check without retirement with SQLSTATE 55000, so install the lead
  retirement schema first. A later lead retirement or clock lead finds its
  own check and changes nothing. The sweep pages expired version-1 bindings by
  a watermark cursor and erases their sealed proof, skipping any whose
  callback claim has no terminal journal; it needs no authentication of the
  binding, so one that no longer opens never stalls later passes. Retirement
  discovery and the global-compromise preview listing treat an expired
  binding as nothing to retire. `ProxyPreviewExpiryStorageSQL` reports
  whether the expired branch is installed.
- Every caller-cause check now uses `identity.CallerCause`: a passed deadline
  whose timer has not yet set the context error is reported as the caller's
  deadline, not as an outage or a denial. The commit decision of a bind,
  proxy start, forward or preview completion, anonymization acknowledgement
  or unlink revocation claim no longer depends on a deadline that arrives
  after the commit; delivery of the one-use artifact still stops at the
  caller's deadline. A committed proxy start whose delivery is cut off by
  the deadline or the evidence expiry now answers
  `oauthproxy.InitiationUnavailable` instead of `InitiationDenied`. A later
  exact replay of that committed start still answers `InitiationDenied`
  without a URL, meaning the command will never deliver one and the caller
  starts a new command; a provider-authority epoch change after the commit
  stays `InitiationDenied`.
- A preview handoff whose verified subject has no admissible account, such as
  a disabled credential or a user whose anonymization is admitted, is now the
  same sealed definite account refusal as a direct signin. It answers
  forbidden on the call and on every same-key replay, instead of an unknown
  commit that surfaced as unavailable. The refused binding keeps its sealed
  proof until expiry; its callback command is terminal, so it is never opened
  again.

- Add `OneTapLinkCompletionService.RecoverFlowLink`: recovers a signed-in
  link callback's outcome for the browser that holds the original link flow
  cookie, within the flow's lifetime. A committed link advances the linking
  user's credential authority and so ends the session that started it;
  recovery is bound to the flow and its recorded origin user instead, reads
  only, and returns only the link outcome.
- Fix: `ProxyPreviewClockLeadMigrationSource` and
  `ProxyPreviewLeadRetirementMigrationSource` decide ownership of the
  clock-lead and temporary checks from the comment marker alone. The
  expression digest after it is still written but no longer compared, so a
  PostgreSQL major upgrade that prints expressions differently neither
  strands an interrupted stage nor blocks enabling retirement; a same-named
  check without the marker is still refused with SQLSTATE 55000.

- Add `ProxyPreviewLeadRetirementMigrationSource`, three rerunnable stages
  (expand NOT VALID, validate, cutover) that enable preview retirement on a
  preview binding table whose shape check is the clock lead or the base
  check. It adds the retirement columns and installs the retirement shape
  with `identity.MaximumStampLead` on `settled_at>=issued_at` and
  `retired_at>=issued_at`, renamed at cutover to the clock-lead check and
  bound to it, so `ProxyPreviewClockLeadMigrationSource` applied later finds
  its own check. Allocate Version..Version+2 after
  `ProxyPreviewBindingMigrationSource` and, when installed, after
  `ProxyPreviewClockLeadMigrationSource`. Consumers who installed the clock
  lead use it instead of the preview `ProxyRetirementMigrationSource`, which
  is unchanged and still fails closed with SQLSTATE 42704 after the lead. A
  table with the plain retirement shape is refused; a same-named temporary
  check it did not add is refused with SQLSTATE 55000.

- Fix: `ProxyPreviewClockLeadMigrationSource` binds its replacement check
  to the migration with a comment holding its expression digest. A same-named
  check without that binding is refused with SQLSTATE 55000 by every stage
  instead of being adopted, so the original shape check is never dropped for
  it. A genuine rerun of a stage still changes nothing.

- `UserAnonymization` reads back only an applied acknowledgement; a
  not-applicable record in its table is refused as unavailable. Only
  `ProxyPreviewAnonymization` accepts both statuses.
- Add `ProxyPreviewAnonymization`, the identity/oauth/proxy consumer of user
  anonymization in the preview deployment, and
  `ProxyPreviewAnonymizationMigrationSource`. It locks the user's preview
  account associations, fails closed as unavailable on an association over
  an unsettled preview binding (an unreachable integrity fault), and
  records one signed applied
  acknowledgement; the pseudonymous associations stay unchanged as
  retirement evidence. `ReadUserAnonymizeOAuthProxyCompletion` is the
  completion source for the kernel application, with the kernel's pending
  class while nothing is recorded.
- Add `NewProxyPreviewAnonymizationNotApplicable` and the
  `UserAnonymizationNotApplicable` state for a preview that retains no
  account association and so keeps no user-keyed proxy state. It records a
  not-applicable acknowledgement and refuses with `identity.ConflictError` a
  user that has an association. `ProxyPreviewAnonymizationMigrationSource`
  needs only the preview binding history; the applied consumer also needs
  `ProxyPreviewAssociationMigrationSource`. Either variant returns an
  acknowledgement already recorded by the other.

- RP-Initiated Logout start keeps only definite preparation denials as
  `identity.ForbiddenError` (HTTP 403): an unconfigured provider, a session
  without a current link to it, and a session that expired before
  request-key preparation. A preparation clock outside the native range or
  an internal intent mismatch now stays unavailable (HTTP 503) instead of
  being reported as a denial.

- A provider access-token whose admitted session expired or became invalid
  before request-key preparation, or whose account holds no stored provider
  grant, now reports `identity.ProofDeniedError` (HTTP 403) instead of
  unavailable (HTTP 503). A clock that moved backwards stays unavailable.

- A link start refused because its browser session is not authenticated or
  no longer valid, including a password-plus-factor session, or because the
  user has enrolled or unknown MFA, now reports `identity.ProofDeniedError`
  (HTTP 403) instead of being redacted to unavailable (HTTP 503). A session
  lookup outage still reports unavailable.

- `ReadUserAnonymizeOAuthCompletion` wraps the kernel's
  `ErrUserAnonymizeCompletionPending` while no acknowledgement is recorded,
  keeping `ErrUserAnonymizationAcknowledgementAbsent` in the chain.

- `UserAnonymization.ReadUserAnonymizeOAuthCompletion` returns
  `ErrUserAnonymizationAcknowledgementAbsent` while the consumer has not
  acknowledged the scope, instead of a raw `pgx.ErrNoRows`, and any other
  read failure as unavailable.

- Add `UserAnonymization`, the identity/oauth consumer of user
  anonymization, and `UserAnonymizeMigrationSource`. One transaction
  crypto-erases every retained provider token set of the user, keeping the
  row and its user, account and origin linkage with the erasure's reason,
  cascade source, time and the erased ciphertext's SHA-256; erases the
  secrets of the user's open link and reauthentication transactions;
  settles the user's staged unlink revocations as not sent; and records one
  signed applied acknowledgement. A repeat returns the recorded
  acknowledgement even under a later hold; otherwise a legal hold erases
  and records nothing, since LifecycleAcknowledgementV1 admits pending
  only for reconciliation limitations. An unlink revocation still invoking its provider makes the
  completion retryable. Refresh and provider-info reads no longer admit an
  erased token set. `ReadUserAnonymizeOAuthCompletion` is the completion
  source for the kernel application.

- Add `ProxyPreviewClockLeadMigrationSource`, three rerunnable stages
  (expand NOT VALID, validate, cutover) that replace the installed preview
  shape check, base or retirement, with one whose cross-database orderings
  `settled_at>=issued_at` and `retired_at>=issued_at` admit
  `identity.MaximumStampLead`. Allocate Version..Version+2 after
  `ProxyPreviewBindingMigrationSource` and after both preview
  `ProxyRetirementMigrationSource` stages when used; install it before
  deploying this release's proxy preview store. To enable preview retirement
  after the clock lead, use `ProxyPreviewLeadRetirementMigrationSource`; the
  plain preview retirement source fails loudly there and changes nothing.
  The preview store's
  not-before and settled predicates, the settled-row recheck and the retired
  preview custody read admit the same lead.

- The reauthentication phase, its restore and the first-password use and
  lookup accept a proof issued up to `identity.MaximumStampLead` before the
  database start, matching `ReauthenticationExchange`.
- The link, sign-in and reauthentication callbacks verify their state
  capability, which start stamps on database time, with a payload skew of
  `identity.MaximumStampLead`, then judge its expiry on the verifying clock at
  `identity.DeadlineInstant`, so the skew never extends it.

- Judge the sign-in and One Tap callbacks, the sign-in and One Tap starts and
  the original pre-auth browser check across clocks: the read start, the
  transaction, the pre-auth flow's `IssuedAt` and One Tap's `ObservedAt` are
  judged at `identity.DeadlineInstant` from database time or the application
  clock, and their deadlines no earlier than the reading. The One Tap
  callback grant erasure judges and records `erased_at` at
  `greatest(clock_timestamp(), DeadlineInstant(database time, issued_at))`, so
  `erased_at>=issued_at` holds while the database trails the issuance clock.

- Add `LogoutServiceConfig.OAuthMFA`. When selected, RP-Initiated Logout
  also reads and revokes completed OAuth-primary MFA sessions, fencing the
  session's recorded TOTP or OTP factor at its original generation, and still
  logs out single-factor OAuth sessions. It requires the session
  `OAuthMFAMigrationSource` and the mfa/postgres factor history;
  `LogoutService.CheckMFAReadiness` is its startup readiness check.

- Judge an original session in the link, One Tap link, provider info, token
  access, token refresh, unlink and reauthentication flows with
  `Session.LifetimeAcross` instead of an exact `Lifetime`, on database time
  and on the application clock, so a session stamped on another clock up to
  `identity.MaximumStampLead` ahead is admitted.
- Provider info revalidates the session result with `GetResult.Validate` on
  its accepting clock instead of `ValidateAt(database time)`.
- Judge application-stamped times on database time at
  `identity.DeadlineInstant`: the token access start, the One Tap link
  browser read and risk scope, the proxy preview bind read and risk scope,
  and the reauthentication proof's `IssuedAt` in the reauthentication phase,
  its consumption and first-password use. The token refresh start, stamped
  on database time, is judged the same way on the application clock, and the
  proxy preview bind judges the production-issued binding the same way.

- Add `SigninCompletionService.WithMFA` and `CheckMFAReadiness`. With MFA
  selected, an existing-account signin (callback or signin-token) whose
  verified user has enrolled factors ends with a sealed mfa-required output
  (user, factor and policy generations; no provider token) instead of an
  account refusal. The completion then runs the derived, run-once
  identity.oauth.mfa-challenge command: its ID is derived from the signin,
  its record is the signin, it re-authenticates that retained output, re-locks
  the factor and policy generations, consumes the original browser and
  persists the continuation and its child. A replay converges on the same
  challenge and returns it without the bearer.
  Its refusal audit reads `step_up_required`, and the signin plan carries no
  failure counter or risk evidence, so an MFA user never drifts toward
  lockout.

- Document replaying the original keyed request as the recovery route for a
  One Tap sign-in, redirect or link start whose outcome is unknown, and
  prove it for an abandoned start: the replay reports `InProgress` while the
  original lease is live, then resumes and commits the original command once,
  delivering the browser context only to the invocation that commits.
  `OneTapStartResult.RetryAfter` carries the wait hint of an `InProgress`
  replay.

- A One Tap callback, sign-in or link, completes only while the directory
  authority its start was admitted under is current. A global or tenant
  authority advance, such as a compromise or a global logout, ends every
  earlier flow. The start's AEAD-authenticated custody now carries those
  versions; custody sealed before this change is refused at the callback and
  simply expires.

- Add form_post signin. `FormPostMigrationSource` admits the form_post
  response mode for existing-account signin transactions in two history
  versions: the first adds the replacement constraint NOT VALID and drops
  the query-only one under a bounded lock, and the second validates
  existing rows alone, without blocking reads or writes. Signin starts for
  a form_post provider store its mode; token and popup modes, linking and
  reauthentication refuse such providers. `SigninCompletionService` and
  `SignupService` implement `oauth.FormPostSignin`: the callback is
  authenticated by the transaction's correlation, an HMAC of the tenant and
  transaction under a key derivation of its own that the start returns, with
  the live original preauth and the device bound at start. A flow bearer, or
  another transaction's correlation, is refused. Rotating `IntentKey`
  refuses form_post transactions in flight at the rotation (at most five
  minutes of them) with 403; their browsers start again. After one-use
  reservation and before exchange the front-channel
  ID token is proved; an unproven token, or an exchanged identity with
  another subject, is a definite refusal that closes the transaction.
  `SigninCallbackRateSource` now validates its request at entry and refuses
  a form_post callback, which only `FormPostCallbackRateSource` attributes.

- Add `ProviderLoginMethod` ("oidc:<provider>" or, for plain OAuth 2.0
  providers, "oauth:<provider>"), and `LastLoginMethod` on
  `SigninCompletionConfig` and `OneTapCompletionConfig`: successful signins
  through a provider the policy names record that method inside their own
  commit. One Tap and the redirect flow of a provider share its method.

- Add popup signin to `SigninCompletionService`. A start with
  `Popup` binds the opener's acknowledgement commitment into its intent and
  stored input (omitted for other modes, so their bytes are unchanged) and
  returns the transaction's channel. `PopupCallback` authenticates the
  callback like the redirect callback but reserves and exchanges nothing: it
  seals the exact callback query under associated data binding the tenant,
  channel and provider, or closes a provider denial and reports only that.
  `PopupComplete` opens the result, checks the channel and the
  acknowledgement before any reservation, and completes through the
  unchanged signin path; a closed transaction is `oauth.PopupReplayedError`.
  Popup transactions never complete through `Callback` or `SigninToken`, and
  signup refuses popup starts.

- An OAuth logout return whose provider result differs from the one already
  recorded for that state is now `identity.ConflictError`, from both
  `Complete` and `CompleteRateSource`. The same result again stays a refused
  replay, and every return after a timeout is a replay.

- signin-token binds the request's idempotency key into its command. A
  consumed transaction replays only through the journal: the same key and
  token return the original outcome (the refusal, or the committed signin
  without credentials), and another key or token returns
  `oauth.SigninTokenReplayedError`.

- A presented token whose own evidence lapses during preparation, on
  signin-token or link-token, is now a definite refusal that closes the
  transaction instead of an unknown outcome.

- Add direct-token account linking. `LinkStart` with `TokenMode` returns the
  transaction's state and nonce instead of a provider redirect, only for a
  generic OIDC provider with platform audiences. `LinkService.LinkToken`
  verifies the presented ID token after the one-use state reservation, against
  that nonce and the transaction start, and commits the same account link and
  state erasure as the callback, without storing provider tokens. A rejected
  token closes the transaction definitely, a key-set outage stays retryable,
  and later attempts return `oauth.LinkTokenReplayedError`. Redirect and token
  link transactions cannot complete each other, and redirect start intents and
  stored inputs keep their exact bytes.

- Add `LogoutService.FinalRedirectAllowlist`, a copy of the owner's exact
  final-page allowlist, so a transport can refuse a narrower one at
  construction.

- Add `LogoutService.CompleteRateSource`. It authenticates a pending OAuth
  logout return without consuming it and reports the provider, original
  transaction and lifetime, so transport can apply the provider-callback
  transaction budget before `Complete`.

- Add OAuth RP-Initiated Logout. `LogoutService.Start` revokes the exact
  OAuth cookie session (CSRF required) and returns the provider's
  end-session redirect, or `LogoutLocalOnly` when the provider has no
  end-session endpoint or `ProviderAuthority` reports it disabled; the local
  revocation commits either way. A keyed replay returns the same redirect.
  `FinalRedirect` must be in `FinalRedirectAllowlist`, byte for byte, or the
  start is refused before any write. `LogoutService.Complete` consumes the
  one-use state once, bound to the callback origin: a wrong-origin return
  consumes nothing. A provider error or a return after expiry settles the
  state and never redirects. Install `LogoutMigrationSource` after
  `MigrationSource`, and the session/postgres `OAuthLogoutMigrationSource`,
  before enabling it. Every logout-enabled provider must list `CallbackURI`
  in its `PostLogoutRedirectURIs`. No `id_token_hint` is sent. A provider
  whose profile version no longer matches the session's revokes locally
  (`LogoutLocalOnly`).
  Completed and expired logout custody rows are retained; their purge is
  deferred.
  Differences from the go-sso provider logout it is ported from: the
  completion binds the callback origin; one `CallbackURI` serves every
  provider; the final redirect is optional (`LogoutProviderComplete` without
  one); audits use `standard` retention; and the audit actions are
  `identity.oauth.start_logout` and `identity.oauth.complete_logout`.

- Existing-account signin, through both the redirect callback and
  signin-token, now refuses definitely (`identity.ForbiddenError`) when the
  verified subject has no admissible linked account, which covers first
  sign-in without signup, or when its user's MFA factors are not known-empty.
  The refusal closes the one-use transaction instead of leaving an unknown,
  pending command. Account and factor read outages stay unknown.

- A presented token that fails verification now closes its signin-token
  transaction as a definite refusal (`identity.ForbiddenError`) instead of
  an unknown outcome, and every later attempt on a consumed transaction
  returns `oauth.SigninTokenReplayedError` with no session. Verifier
  outages and cancellation stay unknown.

- Add direct-token signin. `SigninStart` with `TokenMode` returns the
  transaction's state and nonce instead of a provider redirect, and only for a
  generic OIDC provider with platform audiences that requires the nonce.
  `SigninCompletionService.SigninToken` verifies the presented ID token after
  the one-use state reservation, against that nonce and the transaction start,
  then shares the callback's account, collision, MFA, policy and session path.
  A consumed transaction is refused. Redirect and token transactions cannot
  complete each other, and redirect start intents and stored inputs keep their
  exact bytes. Signup start refuses token mode.

- Provider-disable retirement covers signed-in One Tap link flows. Install
  `OneTapLinkCallbackGrantMigrationSource` before the link start owner: link
  custody records its user, `ListDisabledProviderOrigins` reports it as
  `OriginUserID`, and `RetireDisabledProviderOrigin` and the drain retire the
  link grant and flow for that user only.

- A signed-in One Tap link start by a user without known-empty MFA is now a
  definite `identity.ProofDeniedError` instead of a redacted unavailable
  error. A user with no MFA authority row is denied the same way, since that
  state is permanent. Requires the kernel that passes that denial.

- Add `NewAssertionOneTapLinkCompletionService` and
  `OneTapLinkCompletionService.Link`, the signed-in One Tap link callback. It
  requires the original fresh password session, its CSRF token, the link flow
  cookie and a valid assertion, all for the user who started the flow, and
  known-empty MFA. It links a previously unseen provider subject to that user
  through the kernel's collision policy, consumes the flow and its grant once
  and issues no session.

- Add `NewAssertionOneTapLinkStartService` and `OneTapStartService.StartLink`,
  the signed-in One Tap link start. It authenticates a fresh single-factor
  password session and its CSRF token, refuses a user with enrolled MFA, and
  commits a callback-mode flow and a one-use link grant bound to that
  session's own user. It links nothing; a link service refuses anonymous
  `Start` and `StartRedirect`.

- Keyed sign-in start preparation returns `identity.ProofDeniedError` for an
  explicit policy Deny and `identity.UnavailableError` for an authorization
  outage. Browser custody is still checked before preparation.

- Keyed reauthentication start preparation returns `identity.ProofDeniedError`
  for a session of another user, failed bearer or CSRF possession, a provider
  account other than the session's credential or an explicit policy Deny.
  Version or authority drift on the session's own credential stays retryable.
  Authorization outages are unavailable; the output and callback paths keep
  their existing classification.

- Keyed account link start preparation returns `identity.ProofDeniedError` for
  a genuine session, CSRF or actor mismatch, a primary authentication that is
  no longer fresh or an explicit policy Deny. Authorization outages are
  unavailable; an expired session or stale policy revision stays retryable.

- Add `OneTapStartService.ListDisabledProviderOrigins` and
  `DrainDisabledProviderOrigins`. The drain pages a disabled provider's
  unerased One Tap custody and retires each original with a fresh command,
  counting already settled originals as done. Discovery applies retirement's
  intent admission, and a twice-denied original is reported in `Refused`
  without holding the cursor.

- Add `OneTapStartService.RetireDisabledProviderOrigin` for the neutral
  assertion One Tap service. After a committed provider-disable cascade it
  terminalizes the original callback capability, consumes the exact issued or
  reserved pre-auth and erases sealed custody in one coordinator transaction.
  An already consumed or released original settles as a journaled no-change
  outcome, recognised by `OneTapOriginRetirementSettled`.

- Decode selected preview association IDs through the existing closed Work
  row destinations before restoring their typed identities.

- Retire one exact associated preview artifact using the authenticated
  original unlink receipt and existing grant owner, preserving historical
  provider binding and denying a mismatched account or link generation.

- Retain an explicitly selected preview callback's exact original account
  and link generation in the original protected Work. Keep default and
  unbound production flows unchanged; lifecycle consumption remains separate.

- Fence the explicitly selected neutral One Tap start and callback on the
  original registered provider connection epoch. Disabled or superseded
  selections deny while the default profile remains unchanged.

- Opt into neutral direct-assertion One Tap first-account signup with signed
  verified mail, original browser/command custody and atomic directory, MFA,
  policy and session effects. Pending mail denies without incumbent fallback;
  signed unverified mail settles a credential-free terminal refusal.

- Explicitly select generic OIDC direct assertions for existing-linked-account
  One Tap callbacks. Reuse original start, grant, counted risk, account/MFA fences,
  session and receipt-only recovery owners; no exchange, signup or email mapping.

- Select live production-global binding and primary checks for preview handoffs.
  Retire an admitted compromise's exact production/preview custody through the
  existing bounded native drain and acknowledge only both exhausted origins.

- Opt into generic OIDC first-account signup with verified email and native
  MFA initialization. A signed unverified email settles callback custody as a
  terminal denial without creating an identity or session.

- Read an owned stored access token through fresh native account authority,
  an explicit rate owner and an original keyed audit. Do not refresh it or
  substitute a successor on retry.

- Read the original signed OAuth first-password proof for an authenticated
  tenant, user, and session scope. Keep the retained binding readable for
  exact recovery without renewing or consuming it.

- Consume an original signed OAuth reauthentication proof only inside the
  selected first-password Work. Recheck its current session, linked account,
  configured provider and known-empty factors before commit. No provider
  exchange, replacement proof or new session occurs on password set.

- Optionally retain the original completed relying-party transaction pointer
  when issuing native reauthentication proof. Apply the nullable provenance
  migration before enabling retention. Existing proofs are not backfilled;
  retaining the pointer alone does not authorize a password write.

- Select native generic OIDC reauthentication for an existing single-factor
  OAuth session. Preserve original session and MFA authority, bind one callback
  to its original state and issue only fresh action-bound signed evidence.
  A definitive provider refusal retains a proof-free outcome; an uncertain
  exchange remains unresolved. Recovery never repeats the exchange or returns
  provider credentials. Apply the RP schema expansion and its separately
  committed validation before enabling the native writer.

- Keep the prepared generic OIDC reauthentication verifier separate from
  sign-in and linking. Select only the full OIDC query/S256 profile and keep
  the legacy verifier binding unchanged.

- Select stored refresh for the exact Discord OAuth2 profile and explicit
  `identify` grant. Rotate confirmed successor custody through the existing
  versioned refresh journal without adding session or HTTP behavior.

- Optionally detach the exact encrypted grant with local unlink, then consume
  its committed lifecycle event to attempt provider refresh-token revocation
  once. Acknowledgement, refusal and uncertainty clear detached custody and
  never restore local access.

- Add keyed browser account unlink to the existing native local mutation.
  Retain original admission and versions; a freshly authenticated same user
  can recover an existing outcome but cannot execute another session's work.

- Read owned provider identity and its exact stored token version through the
  current browser session and native account policy. The read does not load
  provider ciphertext or require refresh history.

- Adopt authentication v3 proof, reauthentication and assurance values while
  retaining stable v2 bearer and transport contracts. Original provider proof
  age, OAuth callback and replay policy, stored formats and SQL remain unchanged.

- Verify the exact frozen pair before dispatching an admitted disable to its
  local custody seal or drain.

- Atomically bind an opt-in provider disable to one configured production and
  preview pair, and acknowledge only that proxy consumer after both actual
  durable drains finish. Keep the provider cascade pending.

- Resume sealed local proxy drains when a separate trusted retirement already
  covered the exact staged target. Preserve the drain command's no-change
  journal result without a second successful retirement event.

- Resume a sealed local OAuth custody drain from a durable page checkpoint.
  Reuse the original retirement commands after interruption and advance only
  once the kernel journal confirms them.

- Let the existing discovery and exact retirement consume a sealed admitted
  generation without relying on retained source audit payload. Recheck the
  gate and cutoff in the custody database before listing or mutating origins.

- Seal an activated local OAuth custody origin against the exact pending
  provider-primary admission. Reject forged or unadmitted disables and never
  lower the local cutoff on an older retry.

- Add an opt-in database gate for production Start and preview Bind. Expand
  first, switch to the selected live writers, then activate to exclude legacy
  inserts and reject writes at or below the locally denied provider epoch.

- Let provider operators opt into a durable cleanup generation in the same
  transaction as disable, audit and outbox. Bind its original source command,
  deadline and required consumers without changing the existing event payload.

- Discover authenticated OAuth proxy origins for an exact retained disable in
  bounded native PostgreSQL pages. Enumeration does not mutate custody or
  acknowledge provider-wide cleanup.

- Add opt-in exact-origin OAuth proxy retirement after a retained provider
  disable. Revoke the original unused grant and erase local bearer custody
  in the same audited transaction without changing the original callback
  outcome or affecting a later enabled epoch.

- Let native production and preview proxy owners opt into the same live
  provider authority. Bind the exact epoch to new originals and handoffs and
  recheck it before generation, session completion, and disclosure. Preserve
  the static profile's legacy format; lifecycle cleanup is not selected.

- Add an opt-in primary-backed social-provider registration authority with
  independent connection epochs and atomic audited configuration events.

- Recheck original global and tenant authority on the primary after proxy
  callback reservation and before releasing PKCE to provider generation.

- Add native existing-account preview completion. Bind the original browser
  and issue one preview-owned callback grant before redirect; consume the
  authenticated handoff and commit the preview session with proof erasure in
  the same Work. No provider exchange, production identity write or HTTP route
  is added by the preview service.

- Add optional forward-only native preview binding storage. It isolates the
  independently retained original and proof from production proxy custody.
  The migration installs no route or consumer and changes no existing data.

- Expose authenticated original provider, transaction and lifetime for OAuth
  preview callback rate accounting. Require the trusted tenant and leave
  original reservation, credential custody and callback execution untouched.

- Add opt-in native OAuth preview Start. Authenticate the configured preview
  principal and atomically commit one original transaction, one-use forward
  grant, audit and lifecycle. Only a fresh acknowledged invocation can return
  the provider authorization and original binding. HTTP admission and preview
  session composition remain separate.

- Add the opt-in native production OAuth preview callback. Match the original
  sealed transaction and one-use proof, open PKCE only after acknowledged
  reservation, and atomically settle the outcome without production identity or
  session effects. Replay and unknown settlement return no handoff. HTTP,
  native initiation and preview session composition are selected separately.

- Add the opt-in, forward-only proxy custody migration after the base OAuth
  migration. It creates an empty table, leaves existing rows unchanged, and
  does not enable a callback. Keep the expanded schema on code rollback.

- Add separately selected native Google redirect completion with an exact
  registered endpoint, original frontchannel cookie possession and Google's
  double-submit proof. Count only the authenticated sealed start device and
  trusted current network; expose no redirect device input. Reuse signed-domain,
  linked-account/MFA, atomic session/consume/erasure and tokenless recovery
  owners while preserving popup intent and effect framing. HTTP and browser
  qualification remain unselected.

- Add explicitly configured durable Google button redirect start using the
  existing keyed admission and atomic flow/grant/audit/lifecycle owners. Bind
  the exact mode and registered endpoint, retain trusted device only in the
  sealed grant, and release the path-bound frontchannel cookie with typed GIS
  launch only for a fresh commit. Replay/recovery stay tokenless; callback
  constructors and output remain separate, and popup framing is unchanged.
  Redirect completion is selected separately; HTTP delivery and browser
  qualification are not enabled.

- Add opt-in native Google One Tap completion for an existing linked account
  with known-empty MFA. Commit browser and capability consumption, sealed-proof
  erasure and one opaque cookie session together; recover uncertain results
  without returning credentials.

- Add opt-in native Google One Tap Start. Commit the original pre-auth flow
  and encrypted callback grant atomically with audit and lifecycle, release
  browser custody only for a new confirmed commit, and keep exact retries
  tokenless. Callback authentication and HTTP remain unselected.

- Add the forward-only native One Tap callback grant schema. It can hold a
  single encrypted proof per exact original tenant and flow without extending
  its expiry or mixing it into authorization-code RP storage. No flow writer
  or callback is enabled by this migration.

- Add opt-in stored-grant refresh for configured confidential OAuth2/UserInfo
  providers using POST client authentication. Keep one provider attempt per
  bound grant generation; rotate or retire encrypted custody transactionally
  and return the original non-secret outcome. No HTTP route is installed.

- Add explicitly configured self-account unlink with fresh password proof,
  one-use consumption, same-transaction encrypted token erasure, dependent
  credential invalidation, and scoped original receipt recovery. No remote
  token revocation or HTTP route is enabled.

- Authenticate explicit GitHub OAuth-app token policy in native link/signin
  state, callback admission and token restoration. Add two forward optional-
  expiry vault migration phases before enabling that profile; store absent
  expiry as paired SQL NULL without rewriting installed history or positive
  rows. Existing OIDC/GitLab expiry requirements and zero-policy bytes remain
  unchanged; no refresh, signup or implicit linking is added.

- Compose explicitly configured OAuth2/UserInfo providers through existing
  native link and existing-account signin owners. Bind full UserInfo facts and
  the distinct actual callback route to original encrypted state/configuration;
  retain original evidence deadlines without introducing a second replay owner.

- Bind explicit Google Accounts signed-issuer policy to the existing immutable
  configuration and retained callback profile. Canonical and legacy signed
  Google issuers resolve to the same canonical issuer/exact-subject account;
  changing policy cannot reinterpret pending callbacks or replay them under a
  different selection. Strict zero-selection profile bytes and RP AAD remain
  compatible. No signup, account merge or generic issuer aliases are added.

- Adopt the explicit `client_secret_post` provider profile for native linking
  and existing-account signin. The selected token credential channel remains
  bound to original state/configuration; no migration or automatic fallback
  between public, Basic and POST profiles is introduced.

- Resolve shared link/signin callback routing from the native keyed state
  commitment, including retained terminal metadata within its original lifetime.
  Routing grants no browser or exchange authority; the selected native callback
  still authenticates its original profile and browser without method fallback.

- Add native query/S256 OIDC completion for an existing linked account and
  known-empty MFA. Bind issuance to the original callback-purpose browser and
  exact Remember policy; consume state/browser and write the session, audit,
  lifecycle and exchange-secret erasure atomically. Only the original newly
  committed invocation delivers bearer/CSRF custody; committed retry is
  tokenless and an unknown exchange is never retried. Issuer-bound provider
  denial erases custody without exchange or session issuance.

- Add tokenless signin-command recovery through the existing coordinator and
  current query policy, bound to the original anonymous flow/service actor.
  Recovery returns receipt metadata only, never a session, bearer or CSRF token;
  uncertain exchange remains pending without re-exchange. Provider-denial
  commands retain their separate profile.

- Document explicit risk `OAuthProviderDiscovery` selection, mandatory trusted
  network/device attribution, the forward-only installed session-purpose
  expansion, and existing native primary-read/same-user cookie-logout owners.
  Signup, MFA completion, email matching, automatic reference/HTTP selection,
  refresh, unlinking and complete OAuth qualification remain outside this unit.

- Add native original-preauth OAuth initiation and state/browser-authenticated
  callback-rate attribution. Original state, nonce, PKCE and expiry survive
  restart retries; tenant suspension or changed directory epochs withhold
  redirect delivery. Attribution neither consumes state nor exchanges a code.
  Provider callback/session completion and HTTP/reference signin remain open.

- Retain definitive token-endpoint refusal for atomic terminal cleanup and
  replay without another exchange or final link grant. Failed denial erasure
  preserves pending custody; trusted expired-RP maintenance can settle known
  failures without browser credentials or renewed proof authority.

- Recover expired, abandoned attached callbacks through tenant-scoped bounded
  maintenance and the existing canonical coordinator. Historical metadata can
  authorize exact erasure/release, never restore a live proof or retry exchange.

- Add bounded, cursor-paged erasure of abandoned expired link-state secrets.
  Claimed or uncertain callbacks retain their custody; callers own maintenance
  scheduling and keep the original provider/key configuration until it drains.

- Record callback handling, OAuth linking and the authoritative account mutation
  atomically with shared correlation and explicit causation. Terminal refusal
  records no mutation; exact replay does not duplicate those records.

- Keep delayed callbacks bound to their initiating session's credential epoch,
  never a newer epoch observed after exchange. Known refused links erase their
  exchange secrets atomically with terminal refusal. Failed erasure retains
  uncertain custody rather than reporting completed cleanup. RP initiation and
  callback audits use the catalog actions and standard self-service retention.

- Complete issuer-bound provider-error callbacks through the existing root
  transaction: authenticate original state/browser, consume the original grant,
  erase PKCE/proof ciphertext, record denial and replay the original error
  redirect without exchange, identity changes or session issuance.

- Use the neutral link command/participant contract and prepared one-use unit
  of work for final identity linking; the actual invocation-local writer owns
  the authoritative transition inside the existing coordinator.

- Snapshot retained coordinator and replay-key maps and policy configuration at
  construction. Later caller container changes cannot rewrite selected linking
  policy or diverge per-call coordinators from the original request-key owner.
  Borrowed policy services, provider clients and clocks remain caller-owned.

- Retain verified exchange output before the identity owner's locked collision
  decision. A known refused link now returns a terminal denial instead of an
  unknown exchange, and exact retries do not exchange again. Existing account,
  password access and session authority remain unchanged on refusal.

- Preserve original initiation and callback counter aliases across retained-key
  additions using the risk owner's optional immutable charge history. Install
  its `CounterKeyVersionMigrationSource` before selecting `NewLinkService`.
  Exact retries retain the original protected network, command and expiry;
  a new request-admission timestamp does not change original intent. Missing
  historical aliases or retired original keys deny without a new allowance or
  provider exchange.

- Add native explicit-self callback execution through the existing account-link
  journal: reserve original state before exchange, retain authenticated final
  issuance and encrypted provider tokens, fence current source authority, and
  insert tokens and erase exchange secrets in the account transaction. Original
  rate attribution survives terminal erasure without renewing its lifetime.
  Full consumer/transport acceptance and publication remain pending.

- Compose native explicit-self password-session initiation with original-key
  custody, protected counters, current factor fences and actual callback-grant
  issuance. Preserve encrypted RP bindings and nonsecret grant metadata across
  exchange-secret erasure. Callback lookup authenticates original browser,
  state, configuration and proof without releasing PKCE; complete callback/link
  and transport composition remain unfinished.

- Add forward RP transaction storage with explicit original user/pre-auth
  namespaces, bounded encrypted custody and erasure that retains lookup metadata.
  Native callback workflow and transport composition remain in development.
