# CAPTCHA verification facts

Experimental, Go 1.27. This module supplies a stateless neutral verifier and the
exact callback consumed by the existing identity/risk CAPTCHA-evidence issuer.
Selected profiles are Turnstile Siteverify v0/free, reCAPTCHA classic
Siteverify v3/standard, hCaptcha Siteverify Publisher/Pro and CaptchaFox Siteverify
Free; transport adapters are independent nested modules.

`OutcomeSolved` is a provider fact, not permission to perform an operation.
The risk owner derives keyed replay identity, authenticates the original command
and flow, decides policy, and coordinates durable one-use issuance through its
official PostgreSQL adapter. This module owns none of those stores or transitions.
It accepts no caller-selected replay fingerprint and returns no evidence bearer.

## Public composition

- `New(Config, Verifier)` copies an explicit selected profile and borrows the
  bounded concurrent provider and clock. Invalid and typed-nil dependencies fail.
- `Client.Verify(ctx, VerifyRequest)` returns caller-bound native and normalized
  facts, including explicit availability, binding matches and transport failures.
- `Client.Observe` is directly assignable to
  `risk.CaptchaEvidenceIssuerConfig.Verify`. It projects only the upstream
  `CaptchaObservation` fields; native cdata/metadata stay in the neutral result.
- `Config.Capabilities()` reports the supported configured profile, or zero
  capabilities for an invalid configuration. Turnstile supports hostname,
  action, challenge time and provider transport idempotency, not origin or score.
  reCAPTCHA v3 adds score but has no provider idempotency or origin evidence;
  this module never compares scores to a policy threshold.

The [public consumer tests](verifier_test.go) construct the actual opaque
`risk.FlowContext`, preserve it and its canonical command ID unchanged, and assign
the callback to the committed issuer configuration. They do not replace durable
issuance or claim production-provider interoperability. The separate provider
adapter owns its POST/response/neutral/risk-callback tests.

## Configuration and ownership

The Turnstile selection is provider `turnstile`, API `siteverify`, version
`v0`, tier `free`, API profile `siteverify/v0`, plus an explicit public site key,
configuration version, canonical hostname set and expected action. Origins must
be empty and remote-IP disclosure must be false. Optional expected cdata binds
only when explicitly available. There are no inferred endpoints or defaults.

The additive reCAPTCHA selection is provider `recaptcha`, API
`classic_siteverify`, version `v3`, tier `standard`, API profile
`classic_siteverify/v3`. It requires hostname/action/challenge time and finite
score in [0,1] for solved evidence. A score of zero is still a provider fact;
only identity/risk owns score policy. Expected action is 1..64 alphanumeric,
slash or underscore bytes (Google's documented alphabet, within the reference
64-byte budget). Expected cdata, origins and remote-IP disclosure are forbidden.
V2 and Enterprise are not implemented. Its original challenge expires after at
most two minutes; the selected configured age may shorten that bound.

The hCaptcha selection is provider `hcaptcha`, API `siteverify`, reference
contract revision `2026-08-11`, tier `publisher_pro`, API profile
`siteverify/publisher_pro`. Expected action must be empty (unsupported), not the
literal reference sentinel `unsupported`; no action or successful empty match
is fabricated. Credit is optional deprecated native evidence. Returned-sitekey
and score-reason availability remain explicit but unavailable for this documented
tier; configured `SiteKey` is not a returned field. Score, cdata, origins and
remote-IP disclosure are forbidden. Challenge age is at most two minutes.
The provider posts expected `sitekey` for provider-side token binding. hCaptcha
warns that its browser-derived hostname is not authentication; the local exact
comparison is an additional consistency gate, not identity or site-key proof.
Its `not-provided` hostname sentinel cannot be configured as a valid binding.

The CaptchaFox selection is provider `captchafox`, API `siteverify`, reference
contract revision `2026-08-11`, tier `free`, API profile `siteverify/free`. Expected
action must be empty (unsupported). Score, origin, cdata, remote-IP disclosure
and Enterprise insights are unsupported. Configured sitekey is posted for
provider-side binding, not fabricated as a returned field. Hostname is optional
on the wire, but usable evidence requires an exact configured host match.
Challenge timestamps are success-only and error codes failure-only, including
present-empty error arrays. Challenge age is an explicit local bound (1s..5m),
not an inferred numeric provider TTL; all original lifetime/expiry caps remain.

Timeout is 1..15 seconds, evidence lifetime 1 second..2 minutes, challenge age
1 second..5 minutes, token byte limit 1..8192, and concurrent calls 1..256. The
Turnstile adapter additionally bounds tokens to the provider's 2048-character
limit. Hostnames are exact canonical lowercase ASCII DNS names, never suffixes,
wildcards, ports or Unicode strings silently normalized by this module.

Tokens are borrowed only during the synchronous call and must not be mutated
concurrently. Provider callbacks and clocks are trusted, bounded, concurrent-safe
dependencies; they must not retain tokens or block beyond their contexts. The
neutral client owns no goroutines, provider shutdown, replay table, token cache,
audit queue or retry loop. Saturation rejects without queuing. The host stops
callers before shutting down borrowed provider resources.

Successful evidence retains original provider read time and exclusive expiry.
Expiry is capped by both configured lifetime and original challenge time. A
future or expired challenge fails; no positive clock-skew allowance is selected,
matching the risk issuer's existing challenge-time contract. Deadline expiry
during response cleanup or normalization cannot produce solved evidence.

## Failure and privacy contract

Typed `VerifyError` and stable `errors.Is` causes distinguish rejected token,
binding mismatch, unavailable, malformed, throttled, cancelled, ambiguous,
unsupported and overloaded outcomes. Every failure has zero usable expiry.
Results retain the caller's original command and flow even when the provider
returns foreign scope or cancellation wins. Foreign scope still fails with a
binding mismatch; restoring caller attribution does not make evidence usable.
Bounded native facts remain attributable on supported failure paths, but raw
provider errors, unknown fields and response bodies never become diagnostics.
Provider-claimed match flags are replaced by local configured comparisons.

Absent optional fields stay unavailable; present-empty remains distinct. The
native union is closed, bounded and discriminator-checked. Arbitrary maps and
unrecognized provider data are not extension points. Request/result/evidence
formatting redacts automatic diagnostics and automatic serialization is refused.
Do not separately log tokens, cdata, remote addresses or provider bodies.

## Qualification boundary

Canonical rejection and binding-mismatch events are available through the
risk-owned `NewObservedCaptchaEvidenceIssuer` profile, using the shared identity
event builder. Successful verification remains audited by native issuance; this
stateless module emits no competing events. Durable terminal-denial/replay audit
and configuration/secret lifecycle ownership remain unfinished product work.
The explicit native [site-disable profile](configuration.md) is available in
`identity/risk/postgres`; it does not make this stateless verifier a lifecycle
owner or enable managed state on an existing immutable configuration.
This is not the complete canonical CAPTCHA service. Reference/HTTP selection,
durable consumer integration, live provider qualification, complete coverage and
mutation/release gates remain separate work. Other providers, Enterprise,
origin profiles, remote-IP disclosure, endpoint overrides and browser UI
are not implemented by these profiles.

The historical planning constructor requiring a neutral transaction coordinator
and caller-visible replay fingerprint is not implemented: current ownership puts
those concerns in identity/risk and identity/risk/postgres. This module preserves
their actual public callback rather than introducing another issuance engine.

## Managed reCAPTCHA provider-secret rotation

An explicit native profile composes the actual reCAPTCHA Client's
`SecretVerifier` with `risk.CaptchaEvidenceIssuerConfig.SecretVerifier` and
`risk/postgres.NewCaptchaSiteSecretRotation`. It selects the provider credential
named by `captcha.<id>.secret` in the reference configuration catalog, not the
separate replay HMAC key. The neutral `Verify` API and unmanaged startup profile
remain unchanged; there is no new HTTP administration route or global registry.

This finite profile atomically changes a newly provisioned site's active native
revision 1 to active revision 2 under current service-principal authorization.
Old/crossed verifier composition and proof use fail closed; audit and canonical
`captcha.secret_rotated.v1` outbox persistence share the original Work. Existing
replay keys, namespace and required tombstones are retained. The native adapter
documents schema/provisioning order and exact retry/recovery custody.

The profile validates and selects local immutable credential custody. It does
not create or revoke credentials at Google, prove live provider acceptance,
re-enable disabled sites, enroll old rows, or support repeated rotations.
