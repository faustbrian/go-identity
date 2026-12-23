# OTP HTTP transport

## Localized email sign-in errors

Select `NewSigninFeatureWithLocalization` for the email sign-in route, or
`NewEmailSigninFeatureWithLocalization` for the combined Send, sign-in and
recovery feature. Their middleware variants retain the same opt-in. The
default catalog must contain the parameter-free `identity.otp.signin.*`
messages required by `SigninLocalizationConfig`. Bounded `Accept-Language`
negotiation uses the configured default as fallback and honors valid exclusions.
Invalid, oversized or repeated fields are ignored. If text cannot be safely
emitted, only the machine response is returned. Machine codes and status stay
unchanged. Successes, shared-router plaintext denials, Send, recovery, phone
sign-in and the default constructors are not localized.

## Verified-phone SMS signin

`NewPhoneSigninFeature(send, signin, recovery)` explicitly contributes three
operations under `identity/phone`; omission exposes no route or metadata.
Supply the actual native phone signin/source/recovery owners, their same frozen
number policy, retained shared rate owner, exact HTTPS tenant/Origin and secure
flow/device/session cookie configuration. Constructors perform no native IO.

| POST path | Exact JSON fields | Idempotency-Key |
| --- | --- | --- |
| `/v1/phone/send-signin` | `flowID`, `number` | Required |
| `/v1/phone/signin` | `flowID`, `sendCommandID`, `code` | Forbidden |
| `/v1/phone/signin/recover` | `flowID`, `recovery` | Forbidden |

First select a separate pre-auth method bound to `identity.phone.signin`, using
the native phone target commitment, original remember policy and browser
custody. SMS issuance also requires the existing signed device cookie. Native
issuance authenticates that original target/profile before preparing a code;
202 acceptance proves neither account existence nor delivery. Only a fresh
committed consuming signin may deliver session and synchronizer headers.
Recovery returns original code-free history, never credentials or renewed
authority. Unknown outcomes must not be resolved by resubmitting a code.

This profile requires a genuinely verified existing phone and known-empty
native factor authority. It does not select enrollment, password signin,
signup, reset, number replacement or stronger-factor continuation. Preserve the
separate generic email OTP selection. Combine selected phone contributions
under one feature owner; do not register duplicate `identity/phone` features.
The individual `NewPhoneSigninSendHandler`, `NewPhoneSigninHandler` and
`NewPhoneSigninRecoveryHandler` retain the same policies without selecting
routes or schemas. Reference-server composition remains a separate boundary.

## Primary-email replacement

`NewEmailChangeFeature(EmailChangeConfig)` independently selects the following
cookie-only routes. Supply the actual `otp.EmailChangeService` and
`EmailChangeRateSource`, a retained keyed-secret request limiter and verification
limiter, secure session/device cookies, exact HTTPS Origin and stored-session
synchronizer keys. The feature borrows these owners; it creates no workflow store.

| POST path | Exact JSON fields | Idempotency-Key |
| --- | --- | --- |
| `/v1/otp/email-change-request` | `flowID`, `originCommandID`, `addressID` | Required |
| `/v1/otp/email-change-confirm` | `flowID`, `sendCommandID`, `code` | Forbidden |
| `/v1/otp/email-change-confirm/recover` | `flowID`, `recovery` | Forbidden |

First perform the existing fresh-password keyed email-change request. Use its
committed command/candidate as the origin, then independently request/deliver
the OTP. A generic pending-address addition is not replacement authority.
Every route requires the original session cookie, exact Origin and
`X-CSRF-Token`; request also requires the existing signed device cookie.
Request returns safe 202 acceptance, not delivery or replacement. Only fresh
committed confirmation returns `changed:true` with the exact address ID/version.
Recovery returns original durability metadata without address/session credentials,
code comparison, another attempt debit, notification or renewed validity.

Success replaces one genuine primary, queues a notice to its original old
mailbox and invalidates old identifier-bound sessions. No route emits cookies
or synchronizers. Unknown outcomes retain code-free recovery: do not resubmit
the consuming confirmation to find out whether it committed. With the native
`AllowInitialPrimary` opt-in and original `PrimaryOrSoleVerifiedAddress` policy,
the same routes can establish the first primary from a sole verified old mailbox.
That old mailbox retains its identifier/verification history; notice and session
effects are unchanged. HTTP selection alone cannot enable that native profile.
Stronger-factor, current-address OTP and auto-signin are not selected. Ordinary
pending-email verification and link confirmation retain their distinct profiles.

## Pending-email verification

`NewEmailVerificationFeature(EmailVerificationConfig)` independently selects
three cookie-only operations. It requires the actual native email-verification
service/source, strict delivery/challenge rate owners, secure session cookie,
exact HTTPS Origin, retained synchronizer keys and trusted bounded clock/policy.
The feature borrows owners and creates no storage, background work or session.

| POST path | Exact JSON fields | Idempotency-Key |
| --- | --- | --- |
| `/v1/otp/send` | `flowID`, `addressID`, `addressVersion` | Required |
| `/v1/otp/email-verify` | `flowID`, `sendCommandID`, `code` | Forbidden |
| `/v1/otp/email-verify/recover` | `flowID`, `recovery` | Forbidden |

Every request needs the original session cookie, `Origin` and `X-CSRF-Token`.
Send also needs the existing signed `__Host-identity_device` cookie under the
configured browser-device policy; it never mints a replacement. Caller-selected
user/tenant/actor/purpose, Authorization, query/trailer alternatives, extra/null
or duplicate JSON fields deny. Recovery carries the original code-free metadata
returned by completion, never a submitted code.

Send returns 202 acceptance, not verification or delivery. Only fresh committed
completion returns `verified:true` and the exact address ID/version. Recovery
returns original durability metadata without an address; denied originals remain
`not_committed` and uncertainty remains `unknown`. No route emits cookies, tokens
or synchronizers. Original session possession supports history after its own
identifier-authority transition, but does not grant new mutation authority.
This selected verification profile does not support pre-auth, primary replacement,
stronger MFA, auto-signin or multiple Send purposes on the same route. Reference
composition rejects conflicting OTP-signin Send selection explicitly.

## Email-signin Send

`NewEmailSigninSendHandler(EmailSigninSendConfig)` selects only
`POST /v1/otp/send` with closed JSON `flowID` and `email`, exactly one original
flow cookie, one valid existing device cookie, exact initiating HTTPS Origin
and one `Idempotency-Key` header. The trusted host mapping, actor, policy,
target, IP, purpose and channel cannot be overridden by JSON. Use the same
device policy as selected initiation. Missing/invalid custody denies; Send
never creates replacement flow/device cookies. Email owns normalization; the
native Send owner retains primary authentication, counted risk, durable
issuance/suppression and replay, not consumer callbacks.

Share the retained transport rate owner across requests. A 202 response with
`accepted:true` means native acceptance committed, not that an account exists,
a challenge was created or a message was delivered. Ambiguous outcomes remain
503 with safe original command status, never automatic replacement/retry.
Explicit native replay resolution retains the original key and exact input.
No destination, code, device, cookie or session authority appears in responses.
Typed middleware observes detached `SendState.Attempt` metadata and cannot
forge cookie/CSRF output, including trailers.

`NewEmailSigninSendFeature` selects only this handler and concrete wire schema.
`NewEmailSigninFeature(send, signin, recovery)` selects all three operations
under one OTP owner without duplicate flow components. Missing dependencies
fail without partial selection or owner IO. Existing signin/recovery factories
remain unchanged. This is not full multi-purpose Send or a browser-login proof;
SMS, session/MFA purpose profiles and complete runtime/release gates remain.

## Consuming signin

Explicitly opt-in integration: importing base `identity/http` does not require
OTP. `NewSigninHandler(SigninConfig)` constructs only `POST /v1/otp/signin`.
The configuration borrows the selected native OTP signin/source owner and the
retained strict shared auth-rate limiter. No storage or workflow callbacks are
required. Composition supplies exact tenant hosts, origin, secure host-cookie
policies, service actor/policy revision, issuer audience and bounded clock/deadline.

## Request and response

Send strict JSON with exactly `flowID`, `sendCommandID`, and `code`, the original
`__Host-identity_flow` cookie, and exact initiating `Origin`. The flow and Send
locators come from the existing native initiation/Send operations. Do not submit
destination, remember policy, tenant, user, Authorization or Idempotency-Key.
The shared signin IP budget applies before native source lookup, including
rejected possession and outages. The original native source then determines
the canonical identifier rate budget without charging IP again;
the consuming service independently revalidates authority and finalizes atomically.

Fresh committed success returns credential-free `SigninResponse` JSON, one
Secure/HttpOnly host-only session cookie and `X-CSRF-Token`. Store the synchronizer
for protected cookie mutations; never log it. Errors and ambiguity deliver no
credentials. Preserve original recovery correlation and use native code-free
`RecoverSignin` or the explicit recovery handler; do not retry signin as recovery.
Recovery correlation is not permission, proof or current session authority. A prepared attempt can retain
recovery before issuance has observed an outcome; this is reported as `none`,
not rollback or permission to resubmit.

## Status and tradeoffs

`NewSigninHandlerWithMiddleware` exposes the shared typed operation pipeline.
Hooks run before authentication, after authentication, before handling and after
handling. Authentication here means original-flow possession, not user login.
After authentication, `PipelineValue[SigninState]` exposes only detached,
credential-free attempt metadata through `Attempt`; private request input cannot
be replaced. An attempted result is not proof that credentials reached the browser.
Do not retain pipeline state beyond the request. Implicit serialization is denied.

Router middleware rebinding retains the same credential-delivery owner. Hooks may
deny or observe a request, but cannot supply session cookies or synchronizers,
replace original input, or run the native consuming owner twice by repeating
`next`. Cancellation before handling prevents consumption; cancellation after
execution preserves the known outcome without delivering fresh credentials.
This fixed JSON response profile permits no trailers, including credential fields
added during hook unwind.

`NewSigninFeature` and `NewSigninFeatureWithMiddleware` explicitly contribute
only the real signin route and its concrete OpenAPI 3.1.1 wire schema. Pass the
returned feature to the base HTTP selected-handler/router constructors. Omit it
to expose neither the route nor its metadata. Construction performs no native
owner IO. The schema describes closed original-flow JSON and credential-free
results; fresh credentials are delivered only through selected response headers.
Shared router HTTPS/origin denials retain their actual JSON/plaintext media.

## Original outcome recovery

`NewSigninRecoveryHandler(SigninRecoveryConfig)` constructs only
`POST /v1/otp/signin/recover`; it does not advertise a feature or route metadata.
Send exactly `flowID` and the original `recovery` object, with the same flow
cookie and initiating Origin. No code, replacement subject, new attempt or
remember policy is accepted. The recovery object is correlation, not permission:
the native owner validates original custody and current disclosure policy even
after consumption/expiry. It does not require an executable source lookup.
Configure request limits for at least 44 total JSON fields/elements and depth 3;
the existing 32-byte scope digest remains a numeric array, never a string.

Recovery shares the strict signin IP budget before a single native historical
read. It never compares codes, charges an OTP attempt, issues a session or
reveals credentials. A resolved history returns 200 with `signedIn:false`;
`sessionID` on committed history is not a live-login assertion. Unknown outcomes
and unavailable history return 503, retaining authenticated correlation when
the native owner supplies it. Rate denial returns 429 and bounded Retry-After.
Typed middleware uses `PipelineValue[SigninRecoveryState]` and detached `Attempt`
metadata; response custody prevents cookie/CSRF injection, including trailers.

`NewSigninRecoveryFeature` selects only this real handler and concrete recovery
schemas. `NewSigninFeatureWithRecovery` selects signin plus recovery under one
OTP owner, declaring their shared flow-cookie security scheme once. Middleware
variants retain each operation's distinct typed state. Do not supply separate
signin and recovery contributions with the same owner to one router. Constructors
perform no native IO and return no partial feature for missing dependencies.
Omitting recovery exposes neither its route nor metadata. The wire advertises
historical outcomes without cookie/CSRF response headers; runtime scope checks
remain mandatory even when JSON shape validates.

This remains a development checkpoint, not a complete server. Remaining Send
purpose/channel profiles,
composed native browser login, exact coverage/mutation,
clean-consumer and release qualification remain pending. The single-factor
profile must deny when further factors are required; complete MFA continuation
composition remains required. No production memory fallback exists.

Domain owners must honor contexts and be concurrency-safe. The handler owns no
goroutines or resources and never closes borrowed dependencies. The enclosing
server must also bound raw request and response IO. Caller policy is composition
context, not user authentication; the native owner authenticates actual original
cookie possession. Responses are no-store/nosniff; no private errors escape.

## Non-consuming code check

`NewCheckFeature` selects `GET /v1/otp/check` for an original-flow code. The
query holds exactly `flowID` and `sendCommandID`. The code goes only in the
`X-Identity-OTP-Code` header: a custom header forces a CORS preflight, so a
cross-site page cannot send it as a simple request, and a code in the query
is refused with 400 before any rate debit or native work. The original
`__Host-identity_flow` cookie is required; an `Origin`, when a browser sends
one, must be the configured origin.

Every call that reaches the native owner charges one counted attempt and one
check, whether the code is right or wrong, under the code profile's attempt
and check caps. A correct check returns 200 `valid: true` and consumes
nothing else, so the same code can still complete signin. A wrong, expired
or exhausted code returns 403 `invalid_code`. Responses are no-store and
carry no code, session, cookie or recovery.

The route has no CSRF token: its cross-site protection is the custom header.
A deployment's CORS policy must therefore never allow `X-Identity-OTP-Code`
from an untrusted origin; allowing it there would let another site charge
attempts against a user's code. Deployments must also grant the
`identity.otp.check` authorization action to the route's actor, or every
check is denied.

## Selected email-code password reset

`NewPasswordResetFeature(PasswordResetConfig)` independently selects exactly
`POST /v1/otp/send`, `/v1/otp/password-reset` and
`/v1/otp/password-reset/recover`. Supply the same native
`otp.PasswordResetService` and `otp.PasswordResetSourceService` owner. The
published password/PostgreSQL `EmailOTPResetService` implements both; this
transport does not own its code, hidden capability, password or transaction.
Another Send profile cannot share the same route. Omission selects nothing.

The original browser must be issued for `PreAuthEmailOTPPasswordRecovery` and
`EmailOTPPasswordRecoveryAction` with its native mailbox binding. Send takes
only `flowID` and `email`, one `Idempotency-Key`, the original
`__Host-identity_flow` cookie and deployment-signed device cookie. Email-owned
normalization and the shared delivery budget precede the selected native Send.
Its enumeration-safe acceptance does not prove a recipient or delivery.

Completion takes only `flowID`, `sendCommandID`, `code` and `newPassword`, with
the same original browser and signed device. The native source authenticates
original custody before subject/challenge budgets; it is not exposed as an
endpoint. Password bytes are never normalized and temporary secret custody is
destroyed on every return. Only the native joint owner can replace the password
and invalidate required sessions. No reset route emits a session or CSRF token.

Recovery takes only `flowID` and the original returned `recovery` object. It
requires the original browser and exact initiating HTTPS Origin, but not a
currently executable flow or renewed device. It uses verification IP admission
without another source lookup, code/password, comparison, challenge debit or
reset attempt. `completed:false` distinguishes history from new completion;
version/revocation fields describe only an authorized original committed result.
Disposed original output remains unavailable under the native owner's contract.
Retain unknown outcomes and their original correlation; do not retry completion.

All three operations require the exact configured HTTPS tenant Origin, with no
Referer fallback. This is the existing preauth CSRF profile, not a session
synchronizer: `X-CSRF-Token` and `Authorization` are forbidden. Completion and
recovery also forbid idempotency headers. Query, trailers and unknown body
identity/purpose/credential/callback/remember fields deny. Configure decoder
limits for at least 44 JSON fields/elements and depth 3 for recovery. Owners
are borrowed; no constructor performs IO, issues credentials or closes owners.

These handlers alone do not prove the full Reference browser/delivery journey.
Native password reset, prerequisite histories and explicit Reference/HTTP
selection remain required. Ordinary signin, link reset, phone reset and other
OTP Send purposes are unchanged.

## FAQ

- **Can clients change remember policy at completion?** No: initiation owns it.
- **Can a different email avoid the rate budget?** No replacement is accepted.
- **Does source resolution prove login?** No, it is code-free admission only.
- **Does a transport timeout prove rollback?** No; retain returned commitment
  and original recovery correlation when available.

Public API documentation describes configuration and statuses. See
`CHANGELOG.md` for release notes; this module is experimental and unpublished.
