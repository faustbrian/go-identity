# Changelog

## Unreleased

- Expose the actual immutable Client's same-owner secret-verifier handle for
  opt-in native local credential reload. Preserve hostname/site binding, absent
  action/score/cdata/idempotency and Close custody; no provider or replay keys
  are provisioned and ordinary verification remains unchanged.

- Add bounded hCaptcha Siteverify Publisher/Pro verification and the exact
  neutral risk callback, including expected-sitekey request binding, optional
  credit, native error classes and explicit unavailable action/score evidence.
  No IP disclosure, retries, policy/replay authority or canonical audit engine.
