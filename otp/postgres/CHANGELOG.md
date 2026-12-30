# Changelog

## Unreleased

- Native Send now records a delivery origin for the pre-auth MFA login OTP
  (`identity.mfa.otp-send` without a user), bound to the MFA owner's
  resolved recipient, so anonymization and the email history export reach
  it. It needs the new `UserAnonymizeDeliveryOriginsMFALoginMigrationSource`,
  which widens the origins command purpose check in three lock-safe steps
  (add `NOT VALID`, validate, swap to `otp_delivery_origin_purpose`). Until
  it has run, MFA login sends record no origin, as before. Release it only
  with the matching `delivery/postgres` change that exports MFA login
  emails; don't tag `otp/postgres` alone.

- Anonymization now erases a user's subject-less OTP challenges that a
  delivery origin links to them, such as anonymous email sign-in. Before,
  `AnonymizedOTPCompletion` reached only challenges whose subject was the
  user, so those challenges stayed live with their sealed custody and the
  origin row kept naming the user after the acknowledgement. Completion
  now waits for and lists their pending consumers, revokes and anonymizes
  them, and deletes the user's origins; `LockUserAnonymizeOTPConsumer`
  confirms such a reservation for that user.

- Add `UserAnonymizeOriginErasureMigrationSource`, which admits those two
  transitions: anonymizing an origin-linked challenge of an erased user,
  and deleting an origin once its challenge is anonymized. Breaking: where
  the delivery origins table exists, `VerifyUserAnonymizeErasureSchema`
  refuses a schema without this step.

- The active MFA issuer accepts `identity.organization.delete`, so an
  OTP-enrolled organization owner can receive a deletion step-up challenge.

- Add `MFAActiveIssuer.StepUpPurposes`: the sorted actions the issuer sends
  challenges for (factor-update alone when none were selected), so native
  MFA can refuse a composition whose allowed actions differ.

- Add `MFAActiveIssuer.AdmitStepUpSend` and `ErrMFAStepUpActionRefused`. An
  active step-up send whose factor action the issuer does not select or allow
  is now refused before generation with an `identity.ForbiddenError` wrapping
  `ErrMFAStepUpActionRefused` (still an `ErrInvalidCommand`), from both
  `AdmitStepUpSend` and `PrepareStepUpGeneration`. Generation keeps its plain
  custody refusal as a backstop.

- `NewMFAActiveIssuerForPurposes` also selects the organization owner
  actions (archive, restore, owner transfer), so an OTP step-up can
  send their challenges. Existing selections keep their identity.

- `UserAnonymizeOTPConsumerRoute` gains `SchemaVersion`, so two versions of
  one schema are distinct routes. `ReadUserAnonymizePendingConsumers`
  reports a pending consumer whose journal claim is missing, retired,
  undecodable or disagrees with its challenge as
  `UserAnonymizeOTPConsumerClaimError` naming the command (a
  `ForbiddenError`), instead of an anonymous refusal.

- `UserAnonymizeOTPConsumerRoute` gains `Schema`, which
  `UserAnonymizeOTPConsumerRouteOf` fills and `ReadUserAnonymizePendingConsumers`
  takes from the consumer's journal claim, refusing a claim that disagrees
  with its reserved challenge. Operations that differ only by schema, such
  as the MFA OTP enrollment confirmation, step-up and replacement, are now
  distinct routes.

- `ResolveSigninSource` no longer re-resolves the recipient. A recipient
  suspended, unverified or otherwise withdrawn after the send resolves like
  an eligible one, so the HTTP signin route answers its wrong code with the
  same 403 denial, which Signin already charged, instead of a 503.

- `ResolveSigninSource` resolves a suppressed send's source to the channel
  and destination its caller submitted, after the same current-flow check,
  instead of refusing it. The HTTP signin route's rate admission no longer
  answers 503 for an unknown recipient before the decoy denial runs.

- A metered `CheckService.Check` inside an active lockout, past the separate
  check allowance or on a spent challenge is a definite not-committed denial
  with its recovery, instead of an unknown or conflict outcome. Nothing more
  is charged.

- A consuming OTP attempt against an exhausted, expired or otherwise spent
  challenge, or inside an active lockout, is a definite charged-denial
  outcome (`otp.SigninDeniedError` for signin) with a working recovery,
  instead of an unknown commit. Nothing more is charged. A suppressed send's
  decoy answers the same.

- A signin against a suppressed send is charged against the send's decoy
  challenge and returns `otp.SigninDeniedError` with its recovery, exactly
  like a wrong code, instead of `identity.ForbiddenError`. The decoy never
  verifies, reserves or issues a session.
- `RecoverSignin` replays a decoy signin's charged denial from the journal,
  exactly like a wrong code's history, instead of `identity.ForbiddenError`.

- Add `EmailChangeService.ReconcileAbandonedEmailOTPChanges`: a trusted
  worker rolls back email OTP primary change confirmations abandoned with an
  expired lease, through the recovery-only coordinator; it never commits a
  new effect.
- `EmailChangeService` is an OTP anonymization consumer recoverer for
  pending email OTP primary change confirmations, through a recovery-only
  coordinator whose empty change origin can admit nothing.
- Add `PhoneChangeIssuer.NewConfirmationRecoveryContributor`, the phone
  change counterpart of the enrollment recovery contributor.
- Add `PhoneEnrollmentIssuer.NewConfirmationRecoveryContributor`: the
  native OTP owner for kernel recovery of a phone confirmation only, without
  live source, session or code custody; it cannot admit a submission.
- Breaking: `EmailPasswordResetIssuer.Initialize` and
  `PhonePasswordResetIssuer.Initialize` now require
  `DecoyChallengeMigrationSource` in their schema and refuse to start without
  it, because their suppressed resets write decoys.
- Email and phone reset suppressions (`ChargeSuppressed`) and an occupied
  phone signup number now keep one never-delivered decoy challenge too,
  charged and limited exactly like the real send they stand in for, so
  storage and the send family no longer tell them apart.
- Breaking: every suppressed send now keeps one never-delivered decoy
  challenge, charged and limited exactly like a real send, and
  `SendService.Initialize` refuses to start until
  `DecoyChallengeMigrationSource` is installed in its schema
  (`RequireDecoyStorage` checks it). Install it with one permanently allocated
  version after `MigrationSource`. The database refuses to let a decoy
  reserve, carry consumer custody or take a metered check, and only a decoy
  past its expiry and a one-day grace can be deleted; `guard_challenge` keeps
  its body.
- Add `PurgeExpiredOTPDecoys`: a bounded purge that pages from a persisted
  watermark, so it never rereads the permanent real challenges. Run it on a
  schedule.
- `DecoyMigrationSource` is superseded and unsupported: its concurrent index
  cannot run in an automatic migration. Never install it, and never together
  with `DecoyChallengeMigrationSource`; `RequireDecoyStorage` refuses its shape.
- A suppressed send's recovery vote now reads its decoy challenge like a real
  issuance's challenge.

- A failure at the caller's deadline is reported as a deadline even when the
  driver cancels before the context's timer fires, through
  `identity.CallerCause`; it was reported as unavailable.

- Add `DecoyMigrationSource`, `RequireDecoyStorage` and
  `PurgeExpiredOTPDecoys`: never-delivered decoy challenges for suppressed
  sends. The database refuses to let a decoy reserve, carry consumer custody
  or take a metered check, and only a decoy past its expiry and a one-day
  grace can be deleted; `guard_challenge` keeps its body.
- A session OTP send from an expired flow or a stale or expired session is
  refused with `identity.ProofDeniedError` (a typed 403) instead of a
  `ForbiddenError` the kernel redacted to unavailable.
- OTP signin no longer refuses an MFA-enrolled recipient, or one whose factor
  authority is missing or changed, before the attempt. The attempt is charged
  and answered exactly like a wrong code, recovery included, so the response
  and the budgets it spends reveal nothing about the account's MFA state.
- `ReadUserAnonymizeOTPCompletion` returns an absent checkpoint as
  `postgres.ErrUserAnonymizeCompletionPending` wrapping
  `ErrOTPAnonymizationCompletionAbsent`, so the kernel retries it; every
  other error is unchanged.
- Anonymization completion answers Remaining, erasing nothing, while a
  consuming command is still pending on one of the user's reserved
  challenges; `ReadUserAnonymizePendingConsumers` lists them and
  `LockUserAnonymizeOTPConsumer` lets the kernel recover them. A recorded
  acknowledgement outranks a later hold. The erasure migration adds its
  check NOT VALID and validates it in a second step, limits each ledger row
  to one subject-lockout delete, and readiness also verifies every guard
  trigger and the validated check.
- Add the identity/otp anonymization consumer. `UserAnonymizeErasureMigrationSource`
  installs a kernel-authorized erasure ledger, the consumer's signed
  acknowledgement checkpoint, and narrow guard transitions;
  `VerifyUserAnonymizeErasureSchema` checks the replaced guards for readiness.
  `AnonymizedOTPCompletion.Complete` revokes the user's live challenges,
  crypto-erases the code, scope and send-family digests and the sealed
  attempt custody (which holds the destination) of all the user's challenges, deletes the user's subject lockout and records the
  acknowledgement; `ReadUserAnonymizeOTPCompletion` is its completion source.
  Destination lockouts and send families are retained abuse state.

- MFA login and email password reset send records, and the OTP sign-in
  session mapping, no longer order a database-stamped challenge or session
  after the application-stamped browser flow exactly; only a flow stamped
  more than `identity.MaximumStampLead` ahead is refused.

- Judge application-stamped originals on database time across clocks. A
  browser pre-auth flow, an authenticated session, and an
  email-change origin may lead database time by up to
  `identity.MaximumStampLead`; one further ahead is still refused, and every
  expiry and freshness deadline is decided no earlier than database time.
  Phone signup and phone password reset sends no longer order their
  database-stamped challenge after the application-stamped flow exactly.
  This fixes refusals of OTP sends, checks and confirmations whenever the
  database clock trailed the application clock.

- Key a phone password reset's send family on the number alone, and add
  `PhonePasswordResetIssuer.ChargeSuppressed`, which charges that family for
  a reset request whose number has no eligible account, under the kernel's
  `PhonePasswordResetSuppressedRequestOperation`, and
  `PhonePasswordResetIssuer.SendRetryAfter`.
  `PreparedPhonePasswordResetSend.Persist` and `ChargeSuppressed` both
  journal a send-limited refusal as `FeatureFailureOTPSendLimited`.
  `ChargeSuppressed` accepts only a canonical E.164 number and the request's
  own phone recovery flow. Previously only a registered number was limited,
  so the reset route answered a resend differently depending on whether the
  account existed. Deploy transition: phone reset families were keyed on the
  user, so for up to an hour after the deploy a number's earlier sends are
  not counted. A resend right after the deploy is accepted once, and the
  hourly limit restarts from the first send after it. A code sent before the
  deploy stays in the old family, so a send after it does not replace that
  code, and both stay valid until the old one expires. During a rolling
  deploy old and new instances charge different families, so the hour runs
  from when the last old instance stops. A number-keyed family (email or SMS
  reset) now also admits predecessor codes of other subjects, such as a
  reassigned number's previous owner, instead of failing the request as
  unavailable.

- Add `NewPhoneSigninServiceWithCaptcha` and
  `PhoneSigninService.SigninWithCaptcha`: the SMS-code signin verifies the
  provider response before comparing the code and consumes the one-use
  evidence atomically with the session. Plain `Signin` then fails closed. Phone
  TOTP continuation cannot yet be combined with CAPTCHA.

- A risk Deny or Throttle decision on an email or phone OTP send, issued or
  suppressed, is journaled before the generation start marker: `Send`
  returns `NotCommitted` with `otp.SendDeniedError` for a denial and
  `otp.SendLimitedError` naming the remaining wait for a throttle, on the call
  and on every same-key replay. With CAPTCHA selected this applies only after
  the response verified; CAPTCHA failures keep their own results.

- Add `MFAActiveIssuer.StepUpSendRetryAfter`.

- Journal an MFA OTP enrollment or login send refused by the factor's
  resend interval or hourly limit as a definite refusal, and add
  `MFAEnrollmentIssuer.EnrollmentSendRetryAfter` and
  `MFALoginIssuer.SendRetryAfter`. A send-limited refusal on an operation
  the kernel does not allow to journal it keeps its earlier path.

- CAPTCHA send scopes velocity to each admission attempt, so released
  same-key retries are counted, and classifies provider rejection, outage,
  cancellation and timeout through `IssueObserving` for secret verifiers too.
  Only a released refusal reports `NotCommitted`; `SendService.CaptchaRejected`
  identifies it.

- Add `NewSendServiceWithCaptcha`, `SendWithCaptcha` and
  `SendWithLocalesAndCaptcha` for the public anonymous pre-auth email OTP send.
  Admission verifies one provider response before the generation start
  marker and the send's own Work consumes its one-use evidence, for issued
  and suppressed sends alike. A provider rejection is a definite
  `ForbiddenError` (`NotCommitted`) that keeps the key usable at once; an
  outage is a retryable `UnavailableError`. Committed same-key retries restore
  the preparation without provider work. Ordinary Send fails closed on a
  selected service, which requires an explicit `Coordinator.QueryPolicy`.

- Journal a phone signup verification send refused by the number's resend
  interval or hourly limit as a definite refusal, for an available and an
  already taken number alike; `SendService` returns `otp.SendLimitedError`.

- Key an email password reset's send family on the address alone, and add
  `EmailPasswordResetIssuer.ChargeSuppressed`, which charges that family for
  a reset that found no account, and `EmailPasswordResetIssuer.SendRetryAfter`.
  `PreparedEmailPasswordResetSend.Persist` journals a send-limited refusal.
  Previously only a registered address was throttled, so the reset route
  answered a resend differently depending on whether the account existed.
  Deploy transition: reset families were keyed on the user, so for up to an
  hour after the deploy an address's earlier sends are not counted. A resend
  right after the deploy is accepted once, and the hourly limit restarts from
  the first send after it.

- Refuse an OTP send that its send family's resend interval or hourly limit
  forbids as `otp.SendLimitedError` instead of an outage. The refusal is
  journaled as `FeatureFailureOTPSendLimited` on the OTP send paths, so it is
  final for its idempotency key: a same-key retry returns it again, and a
  later send needs a new key. The wait is read again from the send family
  each time, at least one second, and one second once it has passed or the
  family is gone. Suppressed sends are limited the same way. Owners read it
  with `Contributor.SendRetryAfter`.

- `SigninConfig.LastLoginMethod` and `LastLoginMethodID` record the
  durable last-login method inside each successful signin commit.
  `NewPhoneMFASigninService` refuses them, since enrolled recipients
  complete in the MFA owner and never record.

- Add `PhoneSigninService.ReadMFAPhoneOTPPrimary`, which rebuilds the
  original SMS-code first step behind a phone MFA continuation from durable
  history: the committed signin, the finalized SMS challenge, original
  browser possession and the current matching phone recipient. It consumes
  nothing and issues no session; TOTP completion uses it as evidence.

- Add `NewPhoneMFASigninService`: SMS-code signin for a recipient with
  confirmed TOTP returns a non-final MFA continuation and its one-use child
  instead of a session. SMS consumption, pre-auth, continuation and child
  commit atomically; factor changes deny. Known-empty recipients keep the
  existing single-factor session and ordinary phone signin is unchanged.
  Completing that continuation into a session is not available yet: the
  session-side phone-OTP TOTP completion lands separately.

- Add the selected email-code recovery issuance owner and compound-attempt
  mapping. Preserve original encrypted browser/mailbox/deadline custody and
  reuse existing OTP/delivery phases without opening Kernel runtime gates or
  changing ordinary, phone and signup profiles.

- Allow explicitly selected recovery-regenerate active email-OTP challenges.
  Empty purpose selection remains factor-update only; original consuming
  challenge custody and all unrelated purpose restrictions remain unchanged.

- Explicitly compose original-flow email OTP CAPTCHA admission, consuming
  signed evidence atomically with OTP and session effects. Plain signin fails
  closed on the selected owner; recovery remains code- and provider-free.

- Let pre-authentication email sign-in Send use an explicitly negotiated
  delivery language. Empty selection preserves configured fallbacks.
  Exact retries reuse the original prepared delivery without rendering twice.

- Offer a separate online first-install history for phone-verification OTPs.
  Preserve the existing purpose predicate and legacy history while validating
  populated challenges in a later transaction.

- Offer a separate expand-and-validate history for the first installation of
  consuming OTP custody on populated tables. Keep installed legacy history
  unchanged; apply both new migrations before enabling consuming operations.

- Restore the original committed session ID during authorized phone-signup
  verification recovery from exact retained issuance evidence. Recovery never
  recreates or returns bearer or CSRF credentials.

- Opt in to native SMS Send for public phone signup using its original
  pre-auth transaction and remember choice. Retain neutral acceptance for
  unavailable numbers without creating an account or session.

- Add explicit saved-language selection for authenticated active MFA action
  email OTP. Validate original action/session and configured templates before
  lookup, freeze supported language before generation, and restore the same
  encrypted code and language without another lookup. Existing owner identity,
  consuming proof and unselected/pending/replacement/login behavior are unchanged.

- Add explicit saved-language selection for authenticated pending MFA OTP
  enrollment. Freeze the original session owner's supported email/SMS template
  selection before generation, fail closed on lookup or template errors, and
  retain the same encrypted code and language on retry without another lookup.
  Existing configuration, checkpoint bytes and unselected issuers are unchanged;
  active-action, replacement, login and dispatch policy are not selected.

- Add optional saved-language selection for native phone-change verification
  SMS through an opaque invocation prepared before generation. Reuse the
  authenticated session, fixed SMS templates and existing encrypted preparation;
  restore original code, language, predecessor and deadlines without another
  lookup. Unselected callers and old-recipient notification policy are unchanged.

- Add the native consuming attachment for first-password email OTP. Restore
  only the original committed Send under its existing session, action and
  lifetime, and preserve secret-free recovery. Generic Check stays closed.

- Opt into issuing a first-password email OTP for a verified native email
  OTP session. Retain the original session, identifier, and authorized
  password-setting action through commit and exact retry. This does not
  consume the OTP or create a password.

- Add opt-in request-bound locale selection for native phone-reset code SMS.
  Select only the frozen configured locale allowlist, bind the explicit ordered
  chain to original authenticated preparation and retain it on retry. The
  default-off configuration, code and historical metadata formats are unchanged.

- Add optional immutable native OTP delivery origins for exact admitted
  anonymization discovery, including anonymous sends to resolved existing
  accounts. Preserve original command/message subjects, delivery custody and
  replay; do not infer legacy origins or create cleanup acknowledgements.

- Prove that a genuinely issued, single-factor verified-email OTP session
  can use the published native rotation adapter. Browser and persistent
  sessions retain original OTP provenance and lifetime; stale authority and
  failed commits do not replace the original session.

- Add opt-in saved-language selection for the OTP sent to a replacement email
  address. Preserve original language on retry and keep the prior-address
  notice under its existing policy.

- Add optional saved-language selection for native pending-email OTP sends.
  Resolve the original session owner's preference after counted admission and
  before generation starts, selecting only a configured email-template locale.
  Lookup failures deny new preparation; absent or unsupported values retain the
  default. Existing sealed output preserves its language and original code on
  retry without another lookup or changes to intent, authority or lifetime.

- Adopt authentication v3 opaque code, purpose and session-proof values while
  retaining v2 bearer credentials. Digest bindings, attempt/reservation/recovery
  policy, original proof age and stored formats remain unchanged.

- Add explicit closed-purpose selection for authenticated MFA OTP challenge
  generation, including disable. Default issuance remains factor-update-only;
  selected action identity and original challenge custody survive retry without
  renewed evidence. MFA retains authentication and protected-mutation ownership.

- Select authenticated email-OTP step-up independently from enrollment/login,
  using existing generation, delivery and consuming-attempt owners. Preserve
  completed password/MFA provenance in versioned encrypted session custody;
  existing single-factor bytes remain unchanged. Current session, factor,
  recipient and action admission remains required in the owning transaction.

- Bridge authenticated original phone-reset SMS preparation into a joint
  completion attempt using the actual stored challenge version, original
  continuation and credential authority. Preserve original factor selection,
  absolute lifetime and browser possession; select a fresh invocation-local
  consuming contributor without reconstructing authority or comparing codes.
  Native current-policy, distinct completion-risk and atomic reset/session
  effects remain required.

- Reacquire the full original phone-recovery factor fence before protected OTP
  exclusions. Final checks retain only the actual MFA replay-CAS completion,
  correlated to the same live protected Work; stale, absent or expired receipt
  custody aborts without another comparison or a weaker original-state fallback.

- Add an explicitly selected invocation-local joint phone-reset OTP participant.
  Verify the original encrypted TOTP factor before counted SMS exclusions and
  debit only the existing SMS challenge budget when either code denies. Correct
  conjunctions retain no successful precheck or replay advancement. Own separate
  one-use plaintext preparations outside SQL, fence original expiry after waits,
  and keep ordinary contributors and generic one-code custody closed. Complete
  native reset authorization and protected consuming composition remain separate.

- Restore phone-replacement attempts from authenticated native request-key
  custody without allocating another attempt or renewing original validity.

- Add separately selected new-number SMS preparation for verified-phone change.
  Preserve the exact old verified recipient independently of the new OTP
  destination, recheck it in the owning Work and leave identifiers unchanged
  during send. Original generation, encrypted output and absolute deadlines
  remain fixed; existing enrollment framing stays unchanged. Full phone-change
  orchestration and HTTP selection are separate requirements.

- Add explicit existing-account phone SMS-code signin over native OTP attempts,
  encrypted delivery and atomic session effects. Bind the original canonical
  target and stored number profile, require known-empty native factors, and
  preserve code-free original recovery without redelivering credentials. Install
  the selected forward phone OTP session-purpose and OTP-record migrations before
  use. Generic email OTP APIs and legacy unprofiled custody bytes are unchanged;
  older readers reject the new profile rather than discarding its bindings.

- Expose the exact original issued lifetime on restored phone enrollment
  confirmations. Preserve shortened deadlines across retries without renewing
  validity or granting current verification admission.

- Add a separately closed session-authenticated phone-verification SMS issuance
  participant with exact kernel candidate custody and original encrypted-output
  restoration. Reuse the existing generator, challenge and delivery owners;
  a pending number is not a verified recipient. Add an opt-in forward purpose
  migration preserving existing challenge state. Retain original enrollment
  session custody for consuming confirmation while deriving only its exact
  identifier-authority successor. Keep retained native inputs opaque, including
  when nested diagnostic formatting bypasses their public formatter.
  Complete phone service orchestration and
  HTTP composition remain unavailable.

- Add explicit native known-empty-factor signin admission. Freeze the original
  MFA generation in encrypted custody and fence it through counted attempts,
  reservation and protected finalization; unknown/enrolled/changed state denies
  without comparing or charging another code. Preserve existing policy-only
  consumers, original v1 custody and code-free historical recovery.

- Add optional email OTP verification/change confirmation hooks, independently
  selected per workflow. Veto precedes durable attempt metering; observers see
  only fresh known commits, and failures preserve original metadata recovery
  without confidential projection or duplicate notification/session effects.

- Add opt-in first-primary establishment from a genuine sole-verified email
  change request. Commit OTP consumption, promotion, old-address notice and
  session invalidation atomically; retain metadata-only recovery and keep the
  default profile genuine-primary-only.

- Fence initiating-session and family revocation and original idle/absolute
  expiry during primary-change issuance, attempt admission and final commit.
  A later signin cannot extend that authority; metadata-only history remains
  available under its separate current disclosure policy.

- Compose separately issued new-address OTPs with genuine committed primary
  change provenance, current password-session/known-empty-MFA admission, atomic
  primary replacement, original-old-address notice and metadata-only recovery.
  Original source validity is not renewed. Ordinary pending verification and
  initial-primary, stronger-factor and auto-signin profiles remain distinct.

- Compose pending-nonprimary email OTP issuance, counted completion and original
  metadata recovery with genuine known-empty MFA, original password-session
  authority and atomic identifier/audit/lifecycle effects. Matching Send retries
  preserve original custody after verification. This explicit profile selects no
  primary replacement, stronger-factor fallback, pre-auth or auto-signin.

- Compose supported envelope v2 custody and matching public native participants.
  Callers supplying envelope/keyring services must use `/v2` types; stored
  ciphertext, original authority lifetimes and transaction ownership stay intact.

- Compose current public kernel, delivery, risk, MFA and session participants
  with authentication v2 and authorization v3 values; attempts stay atomic.

- Restore the actual original MFA login issuance into an opaque consuming
  completion owner. Preparation and restart retain original challenge, purpose,
  attempt/version, code binding, browser and authority without comparing,
  reserving, generating or renewing. Real comparison/finalization still belongs
  to this contributor in the native MFA service's protected transaction.

- Cap retained MFA login challenges to the shorter of the original child
  deadline and native OTP lifetime. Preserve original issuance time across
  restoration; neither callback policy nor retry can restart that lifetime.

- Retain code/bearer-free MFA login-send input using the existing native codec
  and complete issuer configuration, then restore original generation/delivery
  after restart without selecting a new recipient or renewing timestamps.
  Input belongs only inside the native owner's encrypted request preparation;
  it grants no current child/factor/risk admission. Public login send is pending.

- Add a distinct native MFA partial-login OTP issuer using the original
  consumed browser/primary, verified recipient and bounded child lifetime.
  Reuse existing code generation, send limits, encrypted delivery and original
  journal output; restore cannot change parent, browser, generation, recipient,
  policy or authority. No authenticated-session dependency, child consumption
  or session issuance is introduced. Public login sending remains under development.

- Admit the explicit MFA consuming-attempt custody arm with original browser
  possession and consumed-primary lineage. Keep it disjoint from pending
  pre-auth: OTP reservation, release and finalization never mutate that primary
  again. Authenticate its authority-wrapped record and preserve absolute expiry.
  This is not a complete OTP MFA login/session service.

- Classify a locked challenge's changed generation or reserved/terminal state
  as a definitive conflict only for native MFA enrollment confirmation. Preserve
  ordinary OTP error profiles and never release another command's reservation.

- Restore actual native MFA enrollment issuance into a narrow consuming
  confirmation port. Preserve original root, challenge, attempt/version,
  recipient and primary custody; reject changed static intent or selected keys.
  MFA keeps the preparation/activation owner and OTP retains real comparison,
  attempt budget, reservation, finalization and recovery. Install the existing
  consuming-history suffix before selecting confirmation.

- Supply an opaque native MFA enrollment issuer to the MFA-owned coordinator,
  reusing OTP generation, digest/shared-send/lockout storage and encrypted
  delivery. Keep enrollment factor and server-issued challenge identities
  distinct, preserve original generation/parent and bind retained configuration
  to actual store, keys, session profile and policy. Startup key registration
  shares ordinary Send's existing initializer; no second journal is introduced.

- Preserve explicit MFA-continuation custody in a versioned, code-free attempt
  record without treating the consumed primary browser flow as pending or as
  a session. Existing record profiles retain their encoding. This adds bounded
  serialization only; native MFA enrollment, admission and atomic completion
  are not yet connected.

- Resolve original sign-in identifiers through authenticated public Send custody
  and current pre-auth, policy and recipient authority. Code-free discovery
  makes no attempt debit, command or session and grants no login clearance;
  transport can meter the original identifier without trusting a replacement.

- Add opt-in public single-factor OTP Signin and code-free recovery over original
  public Send custody. Atomically consume OTP/pre-auth with native session,
  CSRF, audit, lifecycle and receipt; preserve original recipient, actor and
  remember policy. Require actual-user admission and independent current history
  authorization. Additional-factor policy denies rather than issuing a session.
  Unknown/replayed/recovered results never reveal credentials; historical session
  identity survives live payload cleanup. Install consuming OTP and session
  issuance, revocation, pre-auth release, CSRF and OTP migrations before enabling.

- Add public non-consuming Check and original-attempt recovery over public
  Send custody and the existing kernel journal. Correct and wrong checks are
  metered atomically with their audit and retained result, without reservation
  or session effects. Require distinct Check permission, original bearer and
  current primary authority; recovery never compares or charges again.
  Adopt the committed core Check API and kernel original-custody reader.

- Preserve the original session's CSRF digest and named key through encrypted
  attempt, issuance and pre-generation Send custody. New versioned private
  profiles retain existing tokenless bytes and never renew session authority.
  Upgrade readers before enabling CSRF-bearing continuations; old binaries
  reject their new profiles. Browser-origin and token-channel enforcement remain
  separate HTTP responsibilities.

- Apply native cooldown and maximum-send limits equally to suppressed requests;
  fresh idempotency keys cannot reveal recipient existence. Public command audits
  emit the canonical OTP request action and retention, preserving older profiles.

- Add public `NewSendService`, startup key registration and `Send` over owned
  kernel, audit, lifecycle and encrypted delivery adapters. Both flow variants
  preserve original keyed admission and counted Authentication facts through
  replay. Suppressed recipients receive a durable record-free accepted command,
  without challenge, code generation or sendable delivery. Install existing
  selected owner and preparation migrations first. Durable risk-store and
  complete login/reference composition verification remain pending.

- Add private opt-in counted Authentication admission before native Send
  generation. Retain signed original risk facts and dimensions inside the
  existing encrypted preparation journal; restoration neither repeats external
  evaluation nor renews freshness. Legacy native owners remain unchanged.
  Remapping preserves the original initiation ciphertext rather than generating
  a new command fingerprint on retry.
  Install the kernel's admission-preparation extension before opting in. The
  public Send service and complete durable risk composition remain unfinished.

- Freeze native Send initiation through the existing kernel request-key mapping.
  Preserve primary flow, authority and recipient/suppression state across
  restart without repeating preparation or allowing later recipient appearance
  to change the original choice. Bind complete request/configuration and a
  dedicated bearer commitment; separate bearer verification remains mandatory.
  Preparation causes no OTP, delivery, counter or journal effects. Public Send
  and owned authentication-risk orchestration remain under development.

- Authenticate original Send input against the kernel's retained request-key
  provenance and immutable native configuration. Preserve original risk
  dimensions, command attempt, recipient/suppression choice, flow, authority
  and expiry through restart; separately submitted bearer possession remains
  required. Suppression cannot restore an executable issuance command. Advance
  the kernel dependency to its committed retained-input contract. Public Send
  and owned authentication-risk orchestration remain under development.

- Preserve the selected recipient's exact identifier, verification and user
  security versions through native Send preparation, encrypted output and
  restart. Fence that selection before generation and again in the protected
  issuance transaction without retargeting anonymous flows. Existing retained
  request and issuance profiles remain readable. Public Send and owned risk
  composition are still under development.

- Connect private native Send generation, retained-output restoration and atomic
  issuance to one stable registered OTP owner. Bind actual selected template
  contents and original request; preserve encrypted delivery, bearer possession,
  initial expiry and output generation across restart. Existing check/consume
  composition and retained issuance/output profiles remain compatible. Public
  recipient/risk orchestration and release verification remain unfinished.

- Add private deterministic pre-generation Send input with the original flow,
  policy, authority expectations and expiry but no generated challenge digest
  or submitted bearer. Require original bearer possession without changing
  retained issuance bytes or admitting this input as a consuming attempt.
  Public Send and its stable preparation execution remain unfinished.

- Native Send preparation can seal and restore original code-free challenge
  custody together with encrypted delivery under the original command and
  journal generation. Restoration preserves both authorization variants and
  requires the separately supplied original bearer; it neither remaps a command
  nor renews its credential or delivery expiry. Public Send remains unfinished.

- Compose native issuance with original primary user/directory/flow admission,
  send-family metering, digest-only challenge storage and encrypted delivery in
  the sole coordinator transaction. Failed effects roll back together; replay
  retains the original command. Send history uses bounded scalar SQL without
  expanding the coordinator codec. Public Send risk, recipient resolution and
  same-code generation remain under development; this execution phase is private.

- Add code-free native issuance command custody for distinct original pre-auth
  and authenticated-session flows. Preserve initial digest, policy, remember
  choice and original authority/times across restart without storing a code or
  bearer. Require exact retained keys and separately submitted bearer possession;
  encrypted scope commitments reject same-version code-key byte replacement.
  Advance the root dependency to the additive code-free bearer constructors.
  mapping grants no current-state admission or issuance. Native Send transaction
  and encrypted delivery composition remain in development.

- Add forward-only immutable challenge-to-send-family storage and native
  digest-only insertion with atomic send counts and replacement/retention.
  Reserved predecessors and live unmapped legacy challenges deny replacement;
  failed inserts or duplicate command/challenge identities roll back the entire
  proposal. Install after send-family storage. Older unbound issuance writers
  fail closed; existing populated custody and consuming profiles are retained.
  Native public Send and encrypted delivery composition remain in development.
  Expired unreserved tombstones do not consume live predecessor capacity;
  unresolved reservations still deny replacement after expiry.

- Add a forward-only send-family storage extension for atomic rolling-hour
  quotas and resend cooldowns. Family identities survive challenge, flow and
  code-key changes; guarded histories cannot reset live allowance. Install
  after challenge and lockout storage. This is private issuance persistence,
  not a public Send service or a separately committed issuance transaction.

- Add native non-consuming OTP checks under original pre-auth or authenticated
  session custody. Persist bounded check/total counters, required audit and
  stable replay/recovery atomically; checks grant no authentication proof,
  reservation or protected mutation. Wrong exhaustion extends shared lockouts;
  correct checks never do. Existing consuming contributor contracts remain
  compatible; full issuance and login workflows remain under development.

- Add explicit opt-in native authenticated-session OTP denial, reservation,
  takeover and atomic consumption. Check original bearer custody and current
  primary authority without renewing freshness; preserve the session during
  rollback and restart recovery. Existing contributor configuration and
  pre-auth construction remain compatible. Complete login and metered checks
  remain under development.

- Map separately submitted session tokens beside encrypted original-session
  OTP custody, never inside it. Retain exact lookup-key selection and original
  token/timeline binding; wrong, absent or retired-key submissions fail closed.
  Mapping supplies no current primary admission or permission.

- Preserve complete original authenticated-session OTP custody through native
  encrypted command restoration without replacing session state or renewing
  authentication time. Add an opt-in v4 private record frame; retain legacy,
  bound pre-auth and authority-envelope encodings. Unknown, truncated or mixed
  profiles fail closed. This does not activate native session admission yet.

- Add native pre-auth consuming reservation, exact takeover and protected
  finalization with atomic OTP/session effects. Retain immutable encrypted
  code/cookie-free original custody through a forward migration; restart
  recovery and sealed rollback release require exact predecessor evidence,
  while ambiguity retains reservations. Install the OTP consuming and session
  pre-auth release migrations before enabling this profile. Authenticated
  session and complete login workflows remain under development.

- Add native pre-auth OTP counted-denial composition in the existing identity
  coordinator. Enforce original cookie and primary authority before comparison;
  atomically persist wrong-attempt/exhaustion charges, shared lockouts, required
  audit and stable denial receipt. Correct codes still roll back: successful
  consuming/check workflows and full login remain under development.

- Freeze original directory, effective-user authorization and applicable
  credential epochs inside authenticated OTP command custody. Preserve existing
  mapping profiles; retries cannot substitute freshly read authority. Native
  contributor activation and primary drift checks remain under development.

- Add private native cookie-possession admission using exact retained pre-auth
  keys and complete original intent, followed by locked session-owned primary
  state, expiry and reservation checks. Reject stored-digest substitution,
  retired-key fallback and changed ownership without charging attempts or
  renewing flows. Production contributor dispatch remains in development.

- Add explicit complete-flow attempt mapping with separate original cookie
  custody. Never persist the submitted bearer or treat its digest as a caller
  credential; current primary admission remains native execution work.

- Preserve complete original pre-auth binding in versioned encrypted attempt
  custody across restart, without storing a bearer or submitted code. Retain
  exact legacy v1 bytes; bound v2 records reject mixed IDs, malformed timelines,
  truncation and trailing fields. Native primary admission and sealed OTP
  participant activation remain under development.

- Add forward-only shared OTP lockout storage and private keyed subject/channel
  destination projections. Reissued challenges and purpose changes retain the
  same exclusion; deployment key mismatches fail closed, and wrong exhaustion
  can extend both scopes atomically with the owning denial transaction. Public
  issuance, flow authority and coordinator composition remain pending.
- Add private native consuming custody persistence, exact-generation takeover
  and transactional finalization/release projections. Reservations retain their
  original attempt, scope, expiry and comparison allowance; live writes recheck
  database expiry and preserve terminal version capacity. Public coordinator
  participant dispatch and current-authority/recovery proof remain pending.
- Add private primary challenge reconstruction and counted denial/check/expiry
  persistence with exact keyed scope, committed issuance, full-width version
  CAS and exclusive database expiry. Public counted workflows remain pending
  current flow/lockout authority and command result/audit composition.
- Add bounded local encrypted original-attempt mapping with retained issuer and
  code-key versions. Custody survives process restart without storing codes,
  regenerating attempt IDs or renewing authorization/remember policy. This is
  not stored-challenge verification or a complete login workflow.
- Add forward-only native OTP challenge storage with immutable scoped keyed
  digests and policy, bounded monotone counters, full-width versions, closed
  lifecycle constraints and retained issuance/consumer journal linkage. This
  experimental install does not yet provide issuance or participant workflows.
