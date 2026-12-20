# Changelog

## Unreleased

- Bind the actual immutable Client's owned credential/hostname/site to the
  existing opt-in native local reload. Preserve Free field availability,
  no-idempotency/remote-address policy and Close custody; no provider/replay
  keys, driver, native workflow or lifecycle authority is introduced.

- Add explicit CaptchaFox Siteverify Free verification and direct risk callback
  composition with fixed-endpoint POST, expected-site binding, native failure
  codes, bounded parsing, cancellation, secret drainage and redacted errors.
