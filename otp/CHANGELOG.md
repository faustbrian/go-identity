# Changelog

## Unreleased

- Add `SigninResult.MFAContinuationBindings`: the same validation as
  `ValidateMFAContinuation`, returning the validated continuation scope and
  proof so transport never reads unvalidated bindings.
- Add `NewDecoyChallenge`: an issued challenge for a suppressed send whose
  random code is discarded at once, so nothing can verify it.
- Add `SigninDeniedError`, wrapping `identity.NotCommittedError`, for a
  charged signin denial; a rollback after a server fault is never this error.
- Add `Verifier.EvaluateSigninDenial`: a signin-purpose, consume-mode
  denial that charges the challenge exactly like a wrong code even when the
  code matches, for a recipient whose factor state forbids single-factor
  signin.
- Add `SendDeniedError`, a definite risk denial of a send that replays under
  its key. `SendLimitedError` also reports a risk throttle.

- Add `SendLimitedError`, the definite refusal of an OTP send by its send
  family's resend interval or hourly limit, carrying the remaining wait
  (`RetryAfter`, whole seconds in 1s..1h).

- Add an explicit non-final OTP/phone signin MFA result with original
  continuation metadata and reveal-once capability custody. Reject session
  credentials and replay proof without enabling a native MFA workflow.

- Add the transport-neutral email-code password reset and code-free original
  recovery contracts. Bind sessionless email recovery in disjoint v12 custody
  to its original mailbox, browser and policy epoch, without enabling native
  reset execution or changing phone signup and earlier authorization frames.

- Prepare consuming phone signup verification only for the original
  SMS and anonymous pre-auth scope, with a distinct Verify command record.
  Existing phone verification and other OTP profiles stay unchanged.

- Add explicit continuation custody for public phone signup. Bind the
  original pre-auth transaction, identifier commitment and remember policy
  to the SMS verification challenge without changing existing OTP profiles.
  The new constructor does not issue a challenge, account, or session.

- Add explicit email-OTP-origin first-password action custody in disjoint v9/v10
  authorization domains, retaining complete original session/identifier/CSRF
  provenance, self-user target, policy epoch and original deadline. Only email
  step-up and exact command-bound password-set consumption may select it; this
  creates no proof or permission and does not enable a native Password workflow.
  Existing ordinary/MFA frames and accessors remain unchanged.

- Adopt authentication v3 opaque code and proof values while retaining v2
  bearer credentials. Original challenge custody, proof age, purpose/attempt
  policy, replay behavior and stored formats remain unchanged.

- Bind completed password/MFA session provenance in distinct v7/v8 OTP
  authorization domains, preserving existing v3/v4 single-factor bytes and
  original authentication times. No proof or freshness is created by custody.

- Preserve explicit sessionless phone-recovery pre-auth custody without a
  remember policy, in a distinct v6 authorization-binding domain. Add the
  closed phone-recovery conjunction denial transition against the existing
  SMS attempt budget; independent factor evidence remains MFA-owned and this
  primitive neither consumes TOTP replay nor enables a reset workflow.

- Add a distinct SMS-only phone-verification purpose with workflow-separated
  code digests. This primitive does not enable phone enrollment or signin.

- Expose bounded original change/session sources for transport rate admission
  without code comparison, attempt debit or renewed authority. Add explicit
  typed primary-change recovery catalog definitions alongside existing OTP
  verification recovery; existing operation contracts are preserved.

- Add distinct authenticated primary-email change issuance, consuming-confirm
  and code-free recovery contracts. Exact consuming scope binds genuine original
  change correlation, a real identifier and original self-user session; generic
  verification, check-only and link/code aliases cannot select that profile.

- Bind email-change targets to authentic original request ciphertext and exact
  candidate/factor generations. A bounded command locator permits native origin
  reconstruction without another store; parsing itself grants no authority.
  Complete primary-replacement orchestration remains under development.

- Add independent authenticated pending-email OTP verification and code-free
  recovery contracts with canonical target/generation binding. Existing Send,
  Check and Signin interfaces remain unchanged; verification issues no session.

- Compose current session custody backed by supported envelope v2. Existing
  workflow/HTTP contracts and original credential lifetimes are unchanged.

- Use authentication v2 and authorization v3 public values with current identity,
  delivery and session contracts. Composed callers must use matching major-version
  types; original challenge custody and purpose/attempt policy remain unchanged.

- Add an explicit MFA-continuation authorization arm that retains original
  consumed-primary correlation without reopening ordinary pre-auth or treating
  partial authentication as a session. Its purpose-bound consuming attempts
  preserve the original browser namespace, subject, child scope and remember
  choice. Existing authorization/fingerprint profiles remain unchanged. Native
  enrollment, durable admission and complete secondary-OTP wiring remain pending.

- Add an optional code-free sign-in source reader contract for original
  identifier rate admission. Preserve existing Send/Signin interfaces and
  immutable redacted source scope; discovery grants no login authority and
  must not compare codes, debit attempts or deliver credentials. Native
  source verification and transport integration remain under development.

- Preserve the original committed session ID independently of the full session
  payload in sign-in results. Authorized historical recovery can report that ID
  after payload cleanup without fabricating a session or redelivering tokens.

- Add optional pre-auth-only `SigninService` and immutable code-free consuming
  recovery contracts. Preserve Send-only implementers and reuse session-owned
  reveal-once issuance/CSRF custody. Native consuming orchestration and MFA
  continuation remain under development; this contract alone cannot log in.

- Add independent non-consuming `CheckService` and code-free original-attempt
  recovery contracts without expanding the existing Send-only interface.
  Checks accept no caller-selected attempt or idempotency identity and grant
  no proof, reservation, session or protected workflow authority.

- Bind complete original synchronizer CSRF state into authenticated-session
  OTP continuations, code digests, attempt fingerprints and sealed records.
  Tokenless historical bindings remain unchanged. Durable adapter custody and
  protected HTTP token/origin enforcement remain under development.

- Pin the committed session pre-auth transaction contract already consumed by
  OTP authorization; the earlier session revision did not contain that API.

- Add the storage-neutral public Send service contract, explicit disjoint
  pre-auth/session possession and bounded trusted request input. Results retain
  server-owned command identity and enumeration-safe outcome without revealing
  recipient existence, challenge issuance or message delivery. No caller can
  select risk clearance or allocate its own Send command identity.

- Expose immutable native `SendPreparer` composition with copied template/locale
  policy and invocation-local digest/render/seal work. Callback failure, panic
  and cancellation return no challenge or secret diagnostics. This preparation
  grants no issuance or admission authority; the durable public Send service,
  risk and recipient orchestration remain unfinished.

- Develop owned Send preparation that generates one code for the complete-scope
  keyed digest and versioned email/SMS rendering, preserving purpose, policy,
  expiry and remember bindings. Require synchronous protected delivery custody
  before returning digest-only preparation; cancellation and sealing errors
  yield no usable challenge or secret-bearing error. This remains private work
  toward public Send, whose admission and replay composition are unfinished.

- Add explicit complete original authenticated-session custody for OTP
  continuations. Bind the exact session, family, authority vector, lookup digest,
  remember policy and original authentication timeline without renewing them.
  Reject anonymous, cross-tenant, cross-subject and session-signin substitutions.
  Existing ID-only and bound pre-auth profiles keep their framing. Structural
  custody is not credential possession, active primary state or permission.

- Add explicit complete original pre-auth custody for OTP continuations,
  preserving nonce, origin, callback, policy, cookie commitment, original
  timeline and remember choice in the keyed server-attempt binding. Reject
  cross-tenant, changed remember and anonymous namespace substitution. Legacy
  ID-only constructors and v1 framing stay unchanged; structural custody is
  not cookie possession, primary activity or one-use admission.

- Add code-free keyed scope correlation under an explicit retained digest-key
  version, permitting private native lookup without plaintext destinations or
  unkeyed address hashes. Rotation does not remap historical scope bindings.

- Add authenticated code-free storage projections for original command-bound
  server attempts. Restore the same submitted code and recovery identity without
  a new ID or renewed validity, and reject changed record fields or retired keys.
  Current authority, counted challenge verification and durable replay remain
  the native transaction owner's responsibility.

- Add command-bound OTP submission preparation with complete structural
  command scope and code-free command/attempt recovery. Tenant, subject and
  required target mismatches fail closed; legacy preparation retains its exact
  fingerprint profile. Preparation does not grant durable dispatch authority.

- Add immutable primary challenge snapshots and bounded attempt policy
  evaluation. Non-consuming checks have their own cap while all admitted
  comparisons share the profile's total budget, including successful checks;
  exact expiry, scope and versions fail closed.
  Evaluation is provisional and grants no proof or durable reservation.

- Add explicit disjoint session/pre-auth OTP continuations, preserving resolved
  session remember policy without persistence upgrades. Add server-issued
  attempt identities and keyed exact-submission fingerprints with code-free
  recovery metadata. Preparation grants no authentication or consumption;
  durable counted attempts and protected mutations remain unfinished.

- Add complete exact workflow-scoped keyed code digests and constant-time
  retained-key comparison through opaque authentication codes. Unknown/retired
  versions fail closed; digest matching is not authentication or consumption.
  Add bounded non-disclosing raw destination custody; channel canonicalization
  remains owned by the email/phone workflow. Durable counted attempts remain
  unfinished.

- Add explicit closed-purpose OTP profiles and bounded cryptographic code
  generation with rejection sampling and ephemeral callback custody. No implicit
  policy defaults or weak-randomness fallback. Durable challenge issuance,
  keyed digest storage, attempt accounting, consumption and login are unfinished.
