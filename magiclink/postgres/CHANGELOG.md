# Changelog

## Unreleased

- A request or consume that fails at the caller's deadline is reported as a
  deadline, and a CAPTCHA or risk call failing there counts as an outage,
  even when the driver cancels before the context's timer fires, through
  `identity.CallerCause`; it was reported as unavailable or unknown. A call
  that succeeded keeps its result while the context is live.
- A committed request stays accepted with no error when the caller's
  context ends after the commit. A consume whose caller context has ended,
  including a deadline passed by the wall clock, keeps its commit outcome and
  reports the caller's cause, but withholds the session token, cookie, CSRF
  token and MFA proof. A committed CAPTCHA issuance is carried into use
  instead of being treated as an outage.
- The grant checks in consume, the consume rate source, the prospective
  origin and delivery generation read the capability issuer's configured
  `Issuer.Crypto.Clock` instead of the process clock, so they judge on the
  same clock as the issuer's own verification.

- Judge the database-stamped grant on this host's clock across clocks in
  consume, the consume rate source, the prospective origin and delivery
  generation (`capability.Verify` and `Possession.Authorize`), and stop
  ordering the grant after the application-stamped browser flow exactly:
  stamps may lead by up to `identity.MaximumStampLead`, further ahead is
  refused, and deadlines are decided no earlier than now.

- A request whose origin, callback or browser flow is refused before any
  command exists, including an unknown or foreign flow, returns
  `magiclink.FlowRefusedError`. Forbidden answers after the request key is
  reserved keep `identity.ForbiddenError`.

- Admit the browser flow on database time across clocks in request and
  consume preparation, commit and MFA checks: a flow stamped up to
  `identity.MaximumStampLead` ahead of database time is admitted, one
  further ahead is refused, and its expiry is decided no earlier than
  database time. Application-clock admissions stay exact.

- A risk Deny or Throttle decision on a request, ordinary or CAPTCHA, is
  journaled before the generation start marker as its `NotCommitted` result,
  identically for known and absent recipients, and replays under the key.
  `RequestService.RiskRefusal` reports it and a throttle's remaining wait.
  With CAPTCHA selected this applies only after the response verified.

- Selected CAPTCHA requests verify the provider response during admission,
  before the generation start marker, under a fresh issuance and velocity
  attempt. A provider rejection is a definite refusal (`NotCommitted`) whose
  idempotency key is admitted again at once; an outage stays retryable. The
  provider response no longer enters the request intent, so a same-key retry
  with another token replays or retries instead of conflicting. Add
  `RequestService.CaptchaRejected`.

- Add `ConsumeConfig.LastLoginMethod` and `LastLoginMethodID`: a successful
  magic-link signin records the method as the durable last-login observation
  inside its own commit. Both go together and the policy must allow the
  method. MFA challenge selection refuses them, since enrolled accounts
  complete in the MFA owner and never record.

- Add immutable bounded `ConsumeService.WithOriginalRequestProfiles` selection
  for authenticated historical refusal metadata. A retained prospective signup
  link can return `SignupDisabledError` only under current result-access and
  original signed/encrypted/browser custody; retained profiles never authorize
  old signup, risk or session decisions. Unknown profiles still deny.
- Distinguish restrictive fresh current evaluator results as `RiskDeniedError`
  before credential generation or consuming effects, without reclassifying
  invalid risk custody or other preparation failures.

- Return typed `magiclink.SignupDisabledError` when the deployment has not
  selected signup. The refusal remains before address parsing, lookup,
  preparation and delivery; signin-only behavior is unchanged.

- Classify exact authenticated expired callbacks only after current policy and
  original browser, tenant, recipient and callback admission. Reuse opaque
  capability expiry provenance and original request reconstruction, without a
  grant conversion, consumption, signup or session effects.

- Add optional required CAPTCHA for native link requests through
  `NewRequestServiceWithCaptcha`. The original acknowledged preparation owns
  verification and encrypted signed use custody; final request/delivery consumes
  evidence atomically, including suppressed recipients. Exact retries and recovery
  repeat neither provider work nor delivery. The ordinary profile stays unchanged.

- Verify queued delivery erasure for a real held and later unheld existing
  recipient against the published Capability and delivery adapters. Cleanup
  does not send another message or alter the original request receipt.

- Record the selected existing or prospective recipient class in final
  issuance-bearing magic-link plans. No-issuance plans and encrypted
  preparation stay unchanged. Deploy compatible kernel readers first.

- Opt into canonical request-selected email locales through the existing
  renderer and encrypted delivery owner. Bind the effective chain in keyed
  request intent: identical retries retain the original result, while changed
  chains conflict without another message. Disabled profile and intent bytes,
  credential scope and recovery custody remain unchanged.

- Adopt authentication v3 proof identity and signin-state values while
  retaining v2 browser bearer credentials. Original proof age, one-use policy,
  expiry, transaction/recovery behavior and stored formats remain unchanged.

- Compose supported envelope v2 custody and matching public native participants.
  Callers supplying envelope/keyring services must use `/v2` types; stored
  ciphertext, original authority lifetimes and transaction ownership stay intact.

- Use current public workflow, HTTP and native participants with matching
  primitive-major values; retain original issuance, proof and journal custody.

- Adopt identifier v2 input and normalization types through public source
  dependencies. Callers sharing these typed values must use `go-identifier/v2`;
  stored profile/version bindings and selected workflow behavior are unchanged.

- Adopt capability v2 public proof/grant types and explicit trusted issuer
  policy. Update capability imports and issuer-owned keys/configuration; token
  framing and native transaction/recovery ownership remain unchanged.

- Enable explicitly configured public signup-by-link through original browser
  request, encrypted delivery and atomic account/session creation. Existing
  verified accounts sign in without duplicate creation. Authenticate prospective
  original custody for HTTP quota admission without fabricating current users;
  use the corrected mailbox/browser supersession family for resends.

- Retain existing-recipient original login custody even when requested through
  the signup-enabled profile. Preserve submitted input identity while selecting
  storage format from actual creation; required MFA completion and exact request
  retries no longer misinterpret existing accounts as prospective creation.

- Commit explicitly selected enrolled-TOTP primary login as an atomic signed
  MFA continuation, consuming the original link without creating a session.
  Preserve original browser, primary expiry, remember policy and factor epoch
  in encrypted preparation; audit failure rolls back all challenge effects.
  Retry and proof-free recovery retain outcome without credential redelivery.
  Complete public TOTP session completion remains in development.

- Opt into primary-link requests for known MFA-enrolled accounts while retaining
  original factor generation in signed issuance. The default still suppresses
  enrolled accounts; challenge consumption and public MFA login remain unfinished.

- Reconstruct original magic-link primary metadata from authenticated consumed
  parent custody and committed encrypted request history for MFA completion.
  Match the whole original payload, recipient, browser scope and signed lifetime;
  never request the primary bearer again or renew historical risk permission.
  Public MFA completion and challenge branching remain unfinished.

- Retain complete signin request commands in a versioned encrypted origin
  profile inside the existing preparation journal. Preserve legacy retry
  decoding without relabeling old ciphertext. Origin-only reads fail closed for
  legacy records whose original command fields cannot be recovered; upgrade all
  request writers before enabling the forthcoming MFA challenge workflow.

- Consume original prospective links through protected account creation, real
  empty-factor and authorization initialization, one-use finalization and
  session issuance. Creation and session lifecycle effects share the same
  transaction; collisions and storage failures roll back. Replay and recovery
  never recreate bearer custody. Public signup remains disabled while required
  MFA continuation and complete transport composition are unfinished.

- Generate prospective identity only after original journal admission, retain
  it in encrypted request output and fence availability again before staging.
  Occupied mailboxes receive neutral acknowledgements without delivery or
  account creation. Consuming composition can authenticate the exact committed
  original creation intent without renewing request risk or regenerating IDs;
  public signup remains disabled until creation and session wiring is complete.

- Bind prospective signup payloads to frozen creation IDs, attributes and
  mailbox policy without manufacturing existing user or factor authority.
  Delivery verification retains the explicitly selected issuer limits;
  public signup request/consume composition remains in development.

- Bind resends to the exact original recipient/browser scope and atomically
  supersede earlier unused links. Validate original browser authority before
  returning the typed superseded result; competing consumption retains the
  shared native transaction fence and original recovery provenance.

- Add native original-browser magic-link request, encrypted delivery, scanner
  inspection and explicit atomic capability/session consumption using existing
  owner journals and current recipient/factor/risk authority.
- Add frozen address normalization for shared HTTP destination admission without
  account lookup or recipient disclosure.
- Add purpose-bound consumption rate-source lookup with original browser/grant
  custody, current recipient and exact query-policy revision. It discloses only
  sensitive rate metadata, performs no use reservation, and never renews expiry.
- Preserve authenticated committed request receipts when an accompanying error
  or cancellation prevents successful disclosure; errors do not imply rollback.
- Exercise selected HTTP request/delivery/consumption against native PostgreSQL
  rate, capability and session owners, including foreign-browser denial and replay.
- Complete resend, MFA/signup and reference composition remain in development.
