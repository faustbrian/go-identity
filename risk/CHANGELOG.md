# Changelog

## Unreleased

- Add `SameCounterDigestKeys`, which reports whether two counter digest key
  sets hold the same versions with the same secrets, comparing secrets in
  constant time and never disclosing them. Owners that charge one counted
  operation must hold the same keys, since the counter key history keeps one
  key set per tenant and operation.

- Add `Policy.AdmitHistory`, `Admit` for authenticated journal history.
  It admits SSO discovery with its Authentication profile even while the
  policy denies SSO discovery, and `AdmitsHistoryDimensions` now admits the
  SSO discovery set the same way. Restoring that history only reinstates
  stricter counters; refusing it stalled velocity recovery for the whole
  tenant. Live SSO discovery stays denied. Every other operation is
  admitted exactly as by `Admit`.

- Add `Policy.AdmitsHistoryDimensions`: the dimension lists journal history
  may carry for an operation and phase, which are exactly those this
  policy could have prepared under any setting of its narrowing flags: the
  class's full profile, the discovery set (tenant, network, device) for a
  passkey or OAuth discovery operation, only that set for SSO discovery,
  and tenant, network and resource for OAuth proxy forwarding. Turning a
  flag on or off no longer strands earlier history at restore. History of
  SSO discovery is refused while the policy denies SSO discovery.
- Add `Policy.AdmitsCounterDimensions`: whether a dimension list is one a
  counter command this policy prepares carries for an operation and phase,
  either the admitted profile's or the identifier-free discovery set
  (tenant, network, device) for SSO, passkey and OAuth discovery. Storage
  owners checking a command or its journal history use it instead of the
  admitted profile, which discovery narrows.
- Classify exact security-key step-up options and verify
  (`identity.mfa.security-key-step-up-options`, `-verify`) as protected
  CredentialMutation with the original tenant/user/session/network counters,
  required provider signals and closed denial for aliases or missing policy.

- Add `Policy.MaximumVelocityWindow`, the policy's bound on every counter
  window (at most one hour). Valkey replay keys outlive it by
  `risk/valkey.ReplayHorizon`.

- A source or independent-factor read that fails once the evaluation's
  deadline has passed (the caller's or the evaluator's own), including a
  deadline passed by the wall clock before the context's timer fires, now
  fails the evaluation or carrier assessment with that cause through
  `identity.CallerCause`. It used to become an unavailable signal that policy
  turned into a definite denial, so a deadline could surface as a 403.
- Velocity recovery replays a journal row whose application-clock
  prepared_at leads its database recorded_at by up to
  `identity.MaximumStampLead`, the rows `VelocityAttemptClockLeadMigrationSource`
  admits, instead of refusing them after a Valkey restart. A row leading by
  more is still refused.

- A phone evidence use declaration bounds the issued record's lifetime by
  the evidence record ceiling (two minutes plus `identity.MaximumStampLead`),
  as the issued record does, so a record issued while the database trailed
  its preparation restores, rechecks and prepares its use counters. The
  preparation itself stays bounded by exactly two minutes.

- Phone and CAPTCHA evidence records may live up to two minutes, or the
  configured CAPTCHA Lifetime, plus identity.MaximumStampLead. The expiry
  derives from the application clock while IssuedAt is database time, so
  evidence at its full lifetime was refused while the database trailed.

- Judge authentication admission CheckAt, command and counter validation,
  counter mutation and CAPTCHA materialization and use across clocks with
  identity.DeadlineInstant. A check on database time no longer denies an
  admission the evaluator stamped on the application clock, or the
  reverse; deadlines are unchanged and stamps more than
  identity.MaximumStampLead ahead are refused. This also applies to
  step-up, enrollment, factor management, revoke and lockout callers.
  Phone evidence materialization, precheck and use recheck, the passkey
  signup counter and the passkey CAPTCHA bridge follow the same rule.

- Add `Policy.WithPhoneOTPSigninCaptcha` and
  `Evaluator.EvaluatePhoneOTPSigninWithCaptcha`: one-use CAPTCHA for exactly
  `identity.phone.signin`, the SMS-code signin, with its own selection and
  custody label. Email OTP signin, phone password signin and every other
  action are unchanged.

- Add `EvidenceIntent.RecoveryFlow`, the pre-auth transaction an evaluated
  request bound (empty for a natively restored intent), so a suppressed
  issuance journal can require its anonymous subject to be that flow.

- A phone reset initiation may carry an empty `PhoneRecoveryScope.Subject`
  for a suppressed request (an absent, unverified or ineligible account). The
  issuer runs the same velocity evaluation and carrier readers and commits
  same-shape evidence, so a suppressed request is throttled and denied like a
  registered one. Completion always requires a subject, so subjectless
  evidence can never complete a reset. Native restore and evidence-use
  declarations (`validPreparedUse`) accept a subjectless binding only for an
  initiation. An initiation's velocity subject may name neither a user nor a
  session, for any request, so registered and suppressed requests charge the
  same counters.

- `CaptchaDenialOutage` treats a zero or unknown outcome, and a solved
  observation refused for a deployment or adapter fault (provider, site,
  API, version, tier or configuration mismatch, a wrong flow echo or
  malformed fields), as an outage. Only refusals of what the client's
  response carries (hostname, origin, action, score, validity window) stay
  definite.

- Add `CaptchaDenialOutage`, which tells a retryable provider outage from a
  definite provider answer in an `IssueObserving` denial, including adapters
  that return their error alongside a rejected observation.

- `EvaluateMagicLinkRequestWithCaptcha` takes the consuming request command
  apart from `Context.Attempt`, so velocity counts every admission attempt.

- `EvaluateOTPSendWithCaptcha` takes the consuming send command separately
  from `Context.Attempt`, so velocity counts every admission attempt. Add
  `CaptchaEvidenceIssuer.IssueObserving`, which reports each post-verification
  denial with its provider observation and cause for callback and secret
  verifiers alike.

- Add `Policy.WithOTPSendCaptcha` and `Evaluator.EvaluateOTPSendWithCaptcha`
  for one-use CAPTCHA evidence on anonymous pre-auth `identity.otp.send`, with
  the same stricter original-flow custody as OTP signin.

- Add `VelocityGlobalObservation`, the native owner's sealed observation of
  one exact activated chain for a global-authority cascade.
  `VelocityNativeIssuer.ObserveGlobal` opens a handle dated by the chain's
  timed eligibility check, and `ReleaseGlobal`, the post-read bracket, seals
  the chain's tenant, namespace and epoch with that time only while the same
  closure is current. Only the paired `VelocityNativeVerifier.GlobalObservation`
  reads it.

- Add `VelocityJournalIssuer.AcknowledgeObservedEligibility` and
  `VelocityNativeVerifier.EligibilityObserved`: an eligibility whose current
  primary check also returns the primary's own UTC time, reported by the
  same authenticated check. Untimed eligibilities are refused by
  `EligibilityObserved`; `Eligibility` is unchanged for both.

- Classify exact security-key second-factor registration options as protected
  CredentialMutation. Retain the original tenant/user/session/network counters,
  required provider signals and closed denial for missing or mismatched policy.

- Add immutable actual-policy definition bindings and issuer policy/key-version
  metadata for native current selection. These pure projections contain no key
  bytes and confer no durable permission or renewed evidence validity.

- Add one finite immutable Authentication-limit tightening successor that
  advances the core revision once and preserves every other policy setting,
  counter dimension/window, key identity and evidence lifetime.

- Add closed required-password-change counter mapping that replaces only the
  ordinary session dimension with its authenticated original capability. Keep
  credential-mutation limits, network/user/tenant scope and default policy intact.

- Add one closed CaptchaFox Siteverify Free credential-custody profile with
  absent action/score/cdata, exact hostname/site binding and explicit bounded
  local challenge-age policy. Preserve all prior provider commitment bytes.

- Add one closed Turnstile Siteverify v0/free provider-secret custody profile,
  preserving no-score and exact hostname/action/optional-cdata bindings. Reuse
  the existing native rotation contract and unchanged reCAPTCHA commitment bytes.

- Add one closed hCaptcha Siteverify Publisher/Pro credential-custody profile,
  preserving absent action/score/cdata, exact hostname/challenge binding and
  prior provider commitment bytes. Reuse the existing native rotation owner.

- Connect owner-only recovery of an original pending velocity intent to complete
  native terminal readback and the same durable receipt. No resend, caller result
  promotion, freshness renewal or immutable Unknown replacement is permitted.

- Bind managed reCAPTCHA-v3 verification to an opaque immutable provider owner.
  Distinguish provider-secret rotation from configuration edits and replay-key
  rotation; authenticate complete selected issuer custody before provider IO.
  Unselected verifier configuration and historical digest bytes are unchanged.

- Authenticate actual opaque issuer-intent verifier and retained-key custody
  before selected managed-site provider IO; equal replay labels cannot replace it.

- Project restricted native-only keyed immutable verifier custody for managed
  site configuration changes; existing per-command configuration commitments,
  signatures and replay identities remain byte-for-byte unchanged.

- Add explicit observed CAPTCHA issuance rejection using the canonical security
  event builder and existing audit recorder, with trusted original-flow
  attribution, fail-closed loss handoff and unchanged native success/recovery.
  Durable terminal-denial receipts and site lifecycle remain unimplemented.

- Explicitly select SSO domain-challenge issuance admission with the native
  claim-bound resource dimension. Default denial for this action is retained.

- Opt in to exact original-flow one-use CAPTCHA admission for OTP sign-in,
  preserving counter/audit ownership and rejecting generic retained admissions
  for that selected action. Native OTP CAPTCHA consumption is not enabled.

- Finish required denial auditing when scoped CAPTCHA use is rejected after
  counting. Preserve its typed rejection, original counter outcome and any
  audit-delivery failure without changing malformed generic-source handling.

- Select protected command admission for exact session bearer authorization
  and issuance. Reuse the privileged actor, resource and network counters;
  other actions keep their existing classifications.

- Bind selected passkey CAPTCHA to the original anonymous flow and the
  exact verified assertion. Preserve the original deadline and require the
  currently selected policy for live use, without changing historical checks.

- Opt in to original-flow CAPTCHA for passkey sign-in verification. Keep
  other actions unchanged and reject generic retained passkey admissions
  when the selected policy requires exact CAPTCHA evidence.

- Independently select authenticated, original-pre-auth CAPTCHA admission for
  anonymous signin without changing evidence expiry, counters, MagicLink
  selection or unselected operation profiles.

- Opt in to action-bound, one-use CAPTCHA evidence for magic-link requests.
  Keep the original evidence deadline, counters and unselected policy.

- Select protected command counters for authenticated OAuth reauthentication
  start and completion. Both operations deny by default; ordinary OAuth keeps
  its existing profiles.

- Select authenticated one-use CAPTCHA for username registration without
  changing email signup, username signin or counter identity.

- Independently select authenticated, exact-pre-auth CAPTCHA admission for
  username/password signin without changing canonical username policy, phone
  or email selection, default admission, evidence expiry or counter scopes.

- Independently select authenticated, exact-pre-auth CAPTCHA admission for
  ordinary phone/password signin without changing verified-email selection,
  default signin policy, evidence expiry or existing counter scopes.

- Select fresh protected risk admission and original-continuation counters
  for the exact trusted-device use action. Existing MFA profiles are unchanged.

- Separately select authenticated, exact-pre-auth CAPTCHA admission for native
  password signin without changing existing requests or other action profiles.

- Select authenticated one-use CAPTCHA for email password reset initiation
  without changing existing signup, signin or reset-completion policies.

- Use separate protected counter scopes for browser account enrollment and
  active account selection.

- Reserve separate privileged counters for the exact target transfer
  redemption command. A counter plan does not authenticate a proof or browser.

- Use a separate privileged counter scope for proof generation from an
  authenticated transfer source. This does not select transfer consumption.

- Give native organization directory import its own privileged counter
  admission, distinct from ordinary organization creation.

- Require authenticated one-use CAPTCHA evidence for password signup only,
  without changing signin, other risk profiles, or velocity scopes.

- Evaluate selected email signup with its original signed CAPTCHA use at the
  mandatory provider slot. Keep ordinary evaluation, HIBP, velocity, audit,
  and original evidence expiry unchanged.

- Keep acknowledgement of a managed SCIM deletion in its own privileged SSO
  counter bucket, distinct from directory reconciliation and cancellation.

- Prepare opaque CAPTCHA use directly from exact committed issuance custody,
  without calling the provider again or renewing the original expiry.

- Classify reconciliation of an already committed SSO directory Group after
  managed SCIM deletion as a separate privileged counter operation.

- Select privileged command counters for the exact SSO provider delete action.
  Bind the reservation to the original attempt and require current signals;
  provider authorization and deletion still belong to SSO.

- Add a selected Authentication profile for the production OAuth proxy
  callback. It counts the trusted tenant, client IP and authenticated original
  preview transaction without inventing a user identifier or device.

- Admit exact SSO directory-sync-cancel through the existing privileged
  profile. Counters bind to the retained generation and original attempt;
  this grants no organization or directory write authority on its own.

- Admit only exact SSO directory-sync-start through the existing privileged
  protected profile. Its tenant/admin/organization-source-provider/network
  counters preserve original attempt and expiry; generation IDs and distinct
  idempotency keys cannot create fresh resource buckets. The stable resource
  encoder grants no directory or organization authority. Apply, status
  and aliases retain their existing closed defaults.

- Admit only the exact disabled SAML provider registration through its own
  privileged command counters. Keep current signals, scope and expiry bound
  to the original intent without granting organization or activation authority.

- Admit exact disabled OAuth provider registration through its own privileged,
  tenant/actor/provider/network-bound counters, retaining required current
  signals, original scope and exclusive expiry. This grants no organization
  permission or provider enablement; OIDC reservations, SAML and aliases remain
  separate.

- Admit exact SSO provider disablement through its own privileged,
  operation-bound counters without granting provider or organization authority.

- Add opt-in, counted and audited anonymous SSO discovery admission. It
  binds only tenant, peer network and trusted browser-device counters and
  preserves the original decision freshness through disclosure.

- Admit exact SSO provider enablement through its own privileged,
  operation-bound counters without granting provider or organization authority.

- Admit the exact SSO provider credential rotation through privileged,
  operation-bound counters without granting organization credentials authority.

- Apply operation-bound credential-mutation risk and counters to stored OAuth
  provider-token refresh before the provider request.

- Admit the exact SSO provider metadata update through privileged, operation-bound
  counters. Keep required signals and the current organization checks at the
  SSO owner. No provider enablement or credential rotation is selected.

- Admit exact disabled OIDC provider registration through existing privileged
  protected counters, retaining current required signals, original scope and
  expiry. This grants no organization permission, domain proof or enablement;
  unselected provider operations and aliases retain closed classifications.

- Add explicit identifier-free OAuth provider discovery for signin-start and
  callback. Tenant, network and trusted browser-device admission remain counted
  and audited; other operations still require their original dimensions. The
  opt-in policy is bound to retained admission without changing default custody.

- Admit exact digest-only API-key import through the existing protected
  credential-mutation profile and transaction-owned user/session/network
  counters. Mandatory provider signals, original scope and expiry remain
  enforced. This grants neither import authority nor new-key issuance;
  aliases and unselected recovery actions remain closed.

- Admit exact-session active-organization changes through the protected
  privileged profile with tenant, actor, session-resource and network counters.
  Current signals remain mandatory; this grants neither organization access
  nor permission to change another session. Reads, team selection and aliases
  retain their existing closed classifications.

- Prospective passkey registration can prepare a closed protected counter
  projection using the actual original browser flow, tenant, network and device.
  Credential-mutation limits, deny policy and transaction-owned reservation
  remain unchanged; no authenticated subject or session is fabricated.

- Explicit startup `PolicyConfig.PasskeyDiscovery` admits genuine identifier-free
  passkey signin with the existing authentication limits, required signals and
  tenant/network/device buckets. Identified logins retain their identifier
  counter; other operations and malformed/extra dimensions still deny. Retained
  admission binds the selected policy and cannot renew original freshness.

- Apply the existing tenant/subject safe-read counters to authenticated passkey
  inventory. This enables rate admission only, not public discovery or access
  to another user's credentials; session and self-user authorization remain
  the native inventory owner's requirements.

- Classify anonymous upgrade as a protected credential mutation with original
  transaction-owned counters. This does not enable native upgrade or substitute
  for verified permanent-account authority and anonymous-session possession.

- Admit exact anonymous self-deletion through the existing credential-mutation
  policy and transaction-owned subject/session/network counters. This is neither
  anonymous authentication nor deletion permission; aliases and unfinished
  upgrade stay closed.

- Admit organization-owned domain-evidence publication and revocation through
  protected privileged policy and transaction-owned actor/resource counters.
  This is risk admission, not domain verification or organization permission;
  missing signals, unlisted aliases and unfinished SSO actions stay closed.
- Admit exact organization custom-role assignment and revocation through the
  existing privileged signal policy and protected actor/resource counters.
  Unknown actions, aliases and missing signals continue to fail closed.
- Prepare opaque phone-recovery evidence use through authorized original native
  resolution without exposing persistence records. Missing, denied, failed,
  unknown, foreign or expired originals yield no usable proof or replacement
  issuance; current durable use and protected effects remain separately required.

- Permit provider-only HIBP preparation for exact phone-reset completion when
  its native risk-evidence owner retains original/current velocity authority.
  No caller velocity, other Authentication exemption or recovery permission is
  introduced; ordinary complete assessments still require velocity.

- Derive original phone-evidence counter custody at coordinator-owned primary
  time without redispatching counters or providers. Native consumers must still
  authenticate the original committed attempt and current durable windows;
  signed evidence alone does not establish current allowance.

- Admit explicit organization domain reservation and withdrawal through the
  protected privileged profile, with current provider signals and exact
  transaction-owned actor/resource counters. This grants no domain proof or
  organization permission; reads, verification and unlisted aliases stay closed.

- Admit explicit invitation expiry through the protected privileged profile,
  requiring current provider signals and transaction-owned actor/resource
  counters. This grants no organization permission or invitation authority;
  unlisted aliases still deny.

- Require state-neutral read counters for username availability instead of
  treating it as unmetered public discovery. Selected availability consumers
  must honor the bounded tenant and trusted subject-or-network rate profile.

- Expose an immutable copy of trusted CAPTCHA flow bindings for provider
  transport idempotency, without exporting token replay or admission authority.

- Classify OAuth consent continuation as a protected privileged operation with
  transaction-owned counters and mandatory provider signals. Unlisted aliases
  remain denied; this admission grants no consent or authentication authority.

- Classify the distinct native post-verification signin command as counted,
  audited Authentication admission. Verification-only and managed-address
  confirmation retain their CredentialMutation policy.

- Bind risk assessment to the current public identity kernel contracts without
  changing action limits or granting authentication authority.

- Align owned capability dependencies with the v2 issuer-scoped contracts.

- Select separate proof-bound email-change confirmation counters without a
  fabricated session. Preserve canonical protected limits, original observation
  lifetime and exact action/subject/grant identity; verification-only stays closed.

- Support original-continuation secondary OTP completion under the protected
  anonymous MFA counter policy, preserving limits, original freshness and
  child/subject isolation without inventing an authenticated session.

- Prepare anonymous MFA OTP login-send counters against the original browser
  flow and resolved account, without inventing a session or allowing newly
  issued children to reset the browser budget. Existing limits and absolute
  evidence expiry remain unchanged; native send composition is still pending.

- Admit original-continuation recovery-code completion through the same protected
  anonymous MFA counter policy as TOTP, without synthesizing a session.

- Classify one-time TOTP URI disclosure as a protected credential mutation,
  with transaction-owned admission and the existing per-command attempt budget.
  It is not an unclassified or state-neutral read.

- Retain protected provider facts in the existing native admission custody
  codec under a distinct profile. Restore across restart without provider IO,
  recheck original expiry at primary time without callbacks under locks, and
  reject mismatched native counter policy. Authentication custody stays separate.

- Collect owned protected-operation provider facts through the bounded risk
  evaluator without reading or mutating deferred velocity. Recheck original
  scope and expiry without provider redispatch; provider-only results cannot
  grant authentication or command-counter allowance.

- Add an explicit anonymous TOTP login-completion counter projection using
  authenticated subject and original child capability, without inventing a
  session. Preserve protected credential-mutation limits and failure policy;
  session-based activation/step-up and email confirmation remain separate.
  Native adapter charging and public MFA composition are still pending.

- Separate protected credential-mutation provider assessment from transaction-
  owned velocity allowance. Required provider and HIBP failures still deny;
  caller-supplied velocity cannot bypass native atomic counters. Ordinary
  complete assessment remains unchanged.

- Prepare and validate sessionless registration-link confirmation counters
  using the authenticated original grant ID as a distinct keyed dimension.
  Preserve tenant/subject limits and original evidence lifetime; normal
  session-based mutation profiles remain unchanged. Preparation grants no
  proof authentication or transactional allowance.

- Add `AuthenticationAdmission.CheckAt` for native transactions to recheck
  authenticated original risk facts at trusted primary time without configured
  callbacks under locks. Original bounds remain exclusive and cannot renew;
  existing clock-based `Check` remains compatible. Native workflow adoption
  and full release qualification remain pending.

- Apply the canonical Authentication abuse profile to password verification:
  count and audit the exact `identity.password.verify` attempt before password
  work instead of unconditionally denying the operation. Required signals,
  throttling and unavailable-state denial still apply; admission is not a
  credential check or permission to issue a proof. Refresh catalog provenance
  and retain closed denial for newly cataloged recovery/pre-auth operations.

- Retain genuine counted/audited Authentication admission in signed native
  custody under existing risk keys. Restart rechecks the original facts and
  exclusive expiry without provider, counter or audit IO; configuration,
  scope and custody tampering deny. Pin source versions and a startup callback
  configuration identity. Store the native projection only in the owning
  encrypted preparation output. Public OTP Send integration remains pending.

- Validate genuine counted, audited Authentication admission against its
  original operation, tenant, attempt and keyed subject dimensions. Rechecking
  preserves the earliest original expiry without another provider or counter
  call; fabricated, foreign, restrictive and unaudited results deny. This does
  not replace current identity authority or transaction-owned one-time use.

- Bind the private native connection to its original activated primary chain
  and exact journal owner. Reject foreign graphs and substituted journal
  connections before composition instead of relying on namespace equality.
  Current checks preserve original custody and never revive replay callbacks;
  concrete public factories and live composition remain under development.

- Add a private owned-adapter connection for journal-before-native execution
  and original-result conservation. Unresolved intent or terminal ambiguity
  never permits redispatch. Concrete adapter factories and live composition
  remain under development; no application callback or new authority is added.

- Let the configured journal read an opaque counter result's original
  declaration through its matching logical command. Snapshot copies preserve
  outcome and timestamps even after expiry; projection grants neither dispatch
  authority nor positive admission and does not authenticate the adapter.

- Derive counter-signal freshness from original authoritative observations and
  window bounds, not each invocation's local dispatch start. Native latency
  can no longer let matching replay increase the absolute evidence expiry;
  execution deadlines and command preparation limits remain independent.

- Carry exact activated recovery custody through a separate current-primary
  eligibility check without widening replay callbacks or renewing expiry.
  Copies cannot cache an allowance; native continuity, exact-marker enforcement
  and journaled execution remain independently required before traffic.

- Carry the configured native owner's acknowledgement of exact marker
  confirmation separately from primary confirmation and current eligibility.
  Issuance rechecks original recovery authority; pure historical identity reads
  do not renew or restore it. Primary activation and native continuity remain
  independently required before traffic admission.

- Let a configured velocity native owner derive its own read-only verifier
  without accepting an unrelated capability. Verification cannot grant native
  issuance, effects or healthy admission; zero ownership denies derivation.

- Carry recorded primary publication confirmation through opaque exact-chain
  custody. Revalidate original lease, covered cut and persisted confirmation
  without renewing expiry; confirmation alone cannot enable native traffic.

- Bind covered velocity closure and native publication acknowledgement to the
  existing separated authority graph, preserving the original primary cut,
  continuous journal provenance and lease expiry. Foreign, substituted or stale
  custody cannot qualify; publication acknowledgement remains distinct from
  replay progress and primary healthy admission. Concrete adapter activation
  and native IO remain required.

- Add public opaque velocity recovery custody with separate journal and native
  issuance capabilities. Genuine history holders and foreign authority graphs
  cannot fabricate configured native acknowledgements. Preserve original
  snapshots, unresolved outcomes and exact primary lease checks; concrete IO,
  durable applied progress and healthy activation remain adapter-owned.

- Add stable shared velocity replay identities preserving existing PostgreSQL
  journal digest bytes. Lookup remains unchanged through policy/dimension-key
  rotation or later preparation, so changed intent conflicts at the original
  attempt. Copied digests grant no mutation, replay or epoch-health authority;
  adapter consumption and restart reconstruction remain required.

- Add immutable CAPTCHA use prechecks and signed native consuming custody with
  exact original flow, separate consuming command/actor, retained-key integrity
  and non-renewing exclusive expiry. These local checks grant no durable use or
  mutation authority; coordinator reservation and atomic finalization remain
  required before protected actions can consume evidence.

- Add restricted replay-key identity projections for durable CAPTCHA rotation
  custody. Newly prepared native configuration commitments bind original replay
  secrets as well as versions; replacing a secret cannot authenticate a new
  alias under an old version. Retain historical signed configuration and response
  recovery without changing original aliases or expiry.

- Add immutable callback-free CAPTCHA custody configuration for native adapters.
  Authenticate original signed commands under the exact selected verifier,
  policy and retained keys without dummy executors or constructor cycles.
  Preserve executable issuer validation and original exclusive validity;
  restoration grants neither commitment nor protected-use authority.

- Restore signed native CAPTCHA command custody without raw tokens or provider
  calls, preserving exact flow, original aliases, nonce and exclusive validity.
  Retained keys preserve historical results; restored intents permit recovery
  only and cannot start verification or issuance again. Durable execution and
  protected consumption still require the official coordinator adapter.

- Admit exact-flow, profile-bound CAPTCHA verification through a core-owned
  evidence issuer with bounded callbacks, explicit bindings and score policy.
  Preserve original validity, token-bound command identity, retained-key
  recovery and committed-only opaque disclosure; unknown outcomes reveal
  nothing. Provisional signed candidates remain subject to native atomic
  issuance and later protected-use reservation, not bearer-only authority.

- Derive CAPTCHA replay identities in the risk core using the pinned provider-
  scope HMAC framing and unchanged raw token bytes. Opaque preparation binds
  closed trusted flows separately from command-independent replay lookup,
  retains key-version aliases and rejects automatic custody serialization.
  This grants no provider verification or durable one-use issuance authority;
  native contributor and canonical service composition remain required.

- Add immutable administrative lockout-intent preparation with exact CAS
  versions, explicit duration ceilings and operation-specific keyed subjects.
  Preparation rejects authentication/recovery and broad tenant/network targets;
  it grants no authorization or durable mutation and preserves original TTL.

- Add opt-in required canonical decision audit to non-issuing evaluation.
  Audit loss suppresses Allow without erasing committed counter outcomes;
  original record identity and validity remain unchanged during recovery.
  Existing unaudited development and native phone-event ownership remain
  explicit; durable risk-service reconciliation is still required.

- Expose an owned sorted HIBP policy snapshot so adapters reject incompatible
  cache validity before provider requests; disabled policies remain explicit.

- Add opt-in operation-bound HIBP facts with bounded breach counts and safe
  failure classifications. Risk policy owns positive-fact and outage denial;
  provider cache age remains distinct from short-lived local assessment validity.
  Existing counter/carrier observation bounds and signal numeric identities stay
  unchanged. Provider and password-workflow adapters remain separate composition.

- Authenticate ephemeral commands against an adapter's exact immutable policy
  and complete retained key custody without clock or store dispatch. Foreign,
  incomplete and protected command custody denies; non-secret key versions are
  available for adapter rotation metadata. Existing dispatch APIs are unchanged.

- Validate native evidence-use startup custody against the issuer's exact
  policy and complete retained integrity/linkage key set without callbacks or
  time sampling. Matching configuration grants no reservation or use authority.

- Prepare command-owned protected counter scopes from explicit policy and
  primary time without callbacks, with separate keyed authority and exact
  current-scope validation. Ephemeral dispatch remains unchanged and rejects
  these commands; native durable mutation and outcome recovery remain required.

- Recheck signed evidence-use projections against complete original recovery
  and subject inputs and current provider configuration using primary time,
  without callbacks or renewal of the original validity interval. Journal and
  current-counter checks remain required before protected mutations.

- Bridge authenticated evidence-use prechecks into signed native-command
  projections with separate issuance/consumer identity and unchanged expiry.
  Restoration checks both retained key lanes but grants no reservation authority.

- Add local phone-evidence prechecks binding the original issuance intent and
  presented bearer to a separate proposed consuming command without renewing
  expiry. Prechecks grant no journal, reservation or mutation authority.

- Reconcile concurrent exact evidence retries through authorized original-result
  resolution when another submission wins after the initial absence read.
  Replay retains the original reference and expiry; fresh-result proof checks
  remain enforced and unconfirmed or unavailable responses disclose nothing.

- Add phone-only evidence issuance orchestration with complete counted risk and
  owned carrier evaluation, exact phase-derived purpose, original-freshness
  bounds, signed typed native command reconstruction and versioned opaque
  references. Prior command resolution precedes provider work; failed/unknown
  outcomes disclose no artifact and committed replay preserves the original.
  Source versions are required for issuance; non-issuing APIs remain compatible.
  The durable PostgreSQL executor, consumption and full risk Service are pending.

- Add opt-in counted source evaluation with one frozen velocity owner and
  exact policy-bound mutation phases. Threshold decisions use complete
  post-state; later cancellation or expired provider work cannot renew counter
  freshness or erase a known attempt. Retry delays exclude elapsed provider
  time while preserving configured caps. Source-only configurations remain
  available; durable issuance and protected-command participation are pending.

- Add disabled-by-default mandatory carrier-risk evaluation for both phone-reset
  phases, with exact parent-operation binding, version-pinned source ownership,
  original two-minute freshness ceilings and denied adverse/ambiguous facts.
  Opaque evaluator-bound assessments are preparation inputs, not durable
  RiskEvidence or recovery permission; issuance/consumption remains unfinished.

- Add exact phase-bound counter command preparation with scoped versioned HMAC
  keys and bounded single-dispatch post-state normalization. Original observation
  freshness survives replay; cancellation and ambiguity cannot invent usable
  evidence or erase a known commit. Durable adapters, journal recovery and
  protected transaction participation remain required before workflow adoption.

- Add bounded server-source orchestration with startup mandatory-source ownership,
  request-independent clock/factor resolution, original-fact expiry across provider
  work, fail-closed timeouts and explicit expensive-source skips after verified deny.
  Non-issuing decisions remain non-authoritative; durable issuance is not enabled.

- Add immutable closed operation admission and scoped deterministic assessment
  with mandatory-signal completeness, exclusive freshness, fixed decision
  precedence and action-specific fail-closed behavior. Configuration remains
  explicit; generated canonical metadata preserves selected-profile ceilings.
  These checks do not issue evidence, mutate counters or execute workflows.
