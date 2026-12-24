# Changelog

## Unreleased

- Add `FlowRefusedError`, which unwraps to `identity.ForbiddenError`, for a
  request refused before any command exists because its origin, callback or
  browser flow is not admitted.
- Extend `SignupDisabledError` to authenticated original prospective callback
  refusal and add redacted `RiskDeniedError` for a restrictive fresh owning
  evaluator result. Neither classification grants consumption or credentials.

- Add redacted `SignupDisabledError` for deployment-wide request policy refusal
  before recipient lookup or commitment, retaining the existing native
  invalid-input classification through `Unwrap`.

- Add credential-free `ExpiredError` for native exact original-expiry admission.
  Invalid, foreign, superseded or mismatched links remain forbidden; this
  historical classification grants no permission to consume or authenticate.

- Add bounded opaque `CaptchaRequest` and the explicitly selected
  `CaptchaRequester` port for native action-bound request protection. Ordinary
  request inputs, enumeration-safe acknowledgements and consumption are unchanged.

- Add bounded pre-negotiated request delivery locales. Native composition must
  explicitly enable and admit the selection; link scope and consumption stay
  unchanged, and an empty selection retains configured delivery.

- Use authentication v3 sign-in state in consuming results. Stable v2 browser
  bearer custody, explicit MFA selection, original link scope and lifetime,
  one-use consumption and metadata-only recovery remain unchanged.

- Compose current session custody backed by supported envelope v2. Existing
  workflow/HTTP contracts and original credential lifetimes are unchanged.

- Use authentication v2 and authorization v3 public values with current identity,
  email and session contracts. Composed callers must use matching major-version
  types; original link custody, expiry and consumption policy are unchanged.

- Adopt capability v2 public proof/grant types and explicit trusted issuer
  policy. Update capability imports and issuer-owned keys/configuration; token
  framing and native transaction/recovery ownership remain unchanged.

- Add an explicit challenge-only consuming result with reveal-once MFA proof
  custody and original method/expiry metadata. A continuation is not a session;
  retry and recovery never redeliver its credential or renew its lifetime.

- Add a redacted typed supersession result for original-browser authenticated
  consumption; replacement invalidation does not authorize a retry or session.

- Add bounded public request and explicit consuming input with opaque grant
  and original browser custody. Validation does not authenticate or consume;
  diagnostic and implicit serialization paths redact sensitive inputs.
  Native request/delivery composition is in development; public consumption
  and a complete login workflow are not yet available.

- Add bounded scanner-safe inspection of original signed magic-link scope.
  Inspection never transfers or consumes the proof and never returns recipient
  or session authority. Signature validity does not assert remaining uses,
  supersession, current account eligibility or permission to log in.
