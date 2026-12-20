# Changelog

## Unreleased

- Expose an opt-in immutable secret-verifier handle from the actual Client's
  copied credential/profile and Observe owner. Binding performs no provider IO,
  reveals no credential, and cannot acquire fresh custody after Close.

- Add bounded Google classic Siteverify v3/standard verification and the neutral
  risk callback, preserving score/action/hostname/challenge and native error
  evidence without risk policy, IP disclosure, replay authority or retries.
  V2 and Enterprise are unsupported; canonical audit and full qualification
  remain separate prerequisites.
