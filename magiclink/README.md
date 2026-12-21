# Magic-link workflows

This experimental module currently provides read-only signed-scope inspection.
The complete durable request, delivery, consumption, resend and session workflow
is in development; this module is not yet a usable passwordless login service.

## Scanner-safe inspection

Construct `NewInspector` with the upstream `capability.Service`, trusted tenant,
exact issuer/audience, exact HTTPS callbacks, explicit lifetime and timeout.
Construction snapshots callback policy without callbacks or IO. Pass the opaque
proof and exact callback to `Inspect`; keep the proof alive until the call ends.
Calls may overlap when the borrowed verifier supports concurrent calls.

Inspection authenticates signature, upstream key/time/revocation policy and the
closed one-use magic-link profile. The profile binds `magiclink.identifier`,
`magiclink.callback` and `magiclink.intent`; the latter is exactly `signin-only`
or `signup-if-allowed`. Callbacks are compared as original strings, not suffixes
or normalized equivalents. Invalid input, scope denial, authenticated expiry
and unavailable authority have redacted typed classifications. Caller
cancellation and deadlines remain context errors. Collaborator panics deny.

Inspection has no consumption or transaction dependency. It never issues,
reserves, consumes, redirects, transfers proof bytes or returns the selected
recipient, user or session. No raw bearer should appear in URLs or diagnostics.

**`SignatureValid` is not login permission.** It says nothing about remaining
uses, supersession, current account/factor/risk authority or original browser
possession. Even a consumed link can retain a valid signature. The eventual
native explicit-consume workflow must recheck the full original intent and
current authority, then consume and issue the session in one protected
transaction. Inspection cannot be used as a session issuer or a replacement
for that workflow.

The module retains the existing capability format and upstream opaque proof.
It adds no token store, replay cache, key engine or consumption table. PostgreSQL
workflow composition, HTTP/reference exposure and final release qualification
remain outstanding.

## Callback policy refusals

Native consumption can return `SignupDisabledError` for an already-issued
prospective link only after authenticating its explicitly retained original
request profile, committed preparation and browser scope under current
result-access policy. The classification does not restore signup permission.
`RiskDeniedError` identifies a restrictive fresh owning risk-evaluator decision
after original callback admission; it retains `identity.ForbiddenError` through
`Unwrap`. Missing, unavailable or invalid risk custody is not a risk denial.
Neither classification authorizes a session, retry, continuation or capability
use. See the [native composition](postgres/README.md) for profile selection.

## Request email language

`RequestRequest.DeliveryLocales` accepts a pre-negotiated delivery chain with at
most eight unique locale tags of at most 35 ASCII bytes. It does not accept a
raw language header or persist a preference. Native composition must explicitly
enable this selection and restrict it to its configured canonical locales;
an empty chain retains the configured order. It never changes authentication
scope, link lifetime or consumption policy. See the [native composition](postgres/README.md).

## Optional request CAPTCHA

`CaptchaRequest` pairs the unchanged original request with a borrowed opaque
`CaptchaToken` of 1..8192 UTF-8 bytes. Validation does not normalize or verify
the response. Keep it immutable during the call and never log or serialize its
field projections. An explicitly configured `CaptchaRequester` binds evidence
to the original tenant, action, pre-auth flow and request, consumes it with the
enumeration-safe outcome, and cannot fall back to ordinary `Request` when the
challenge is missing.
