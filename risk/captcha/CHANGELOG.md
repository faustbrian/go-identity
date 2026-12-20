# Changelog

## Unreleased

- Document the selected native reCAPTCHA-v3 provider-secret rotation and its
  same-owner core/leaf/native composition, separate from replay-key rotation.

- Preserve the caller's original command and flow on rejected or cancelled
  verification when the provider returns foreign scope, without retaining any
  usable expiry or changing native fact attribution.

- Require `golang.org/x/sys` and record its `go.sum` entries so the module
  builds for linux/amd64 in readonly module mode, where `golang.org/x/crypto`
  imports `golang.org/x/sys/cpu`. Behavior is unchanged.

- Add the explicit CaptchaFox Siteverify Free profile with native failure-code
  availability and unchanged risk callback custody; unsupported action, score,
  origin, Enterprise insights and remote-IP disclosure fail closed.

- Add the explicit hCaptcha Siteverify Publisher/Pro profile with optional
  deprecated credit and native error-code availability. Action/score/origin and
  undocumented returned-sitekey proof stay unavailable; prior profiles remain.

- Add explicit reCAPTCHA classic Siteverify v3/standard evidence with score
  availability, native error-code availability and two-minute challenge bounds.
  Scores remain facts for risk-owned policy; Turnstile v0/free is unchanged.

- Add stateless bounded CAPTCHA provider verification and the exact callback for
  the risk-owned issuer, preserving original command/flow custody and private
  typed native evidence without creating replay, policy or durability authority.
  The first selected profile is Turnstile Siteverify v0/free; canonical security
  events and complete module qualification remain pending.
