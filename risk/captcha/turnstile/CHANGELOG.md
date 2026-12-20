# Changelog

## Unreleased

- Bind the actual immutable Client's owned credential/hostname/action/cdata to
  the opt-in native local secret-reload profile, with no provider IO or fresh
  custody after Close. Preserve ordinary verification, transport idempotency,
  no-score semantics and existing replay/transaction ownership.

- Reject another provider's neutral profile at construction, before it can
  use the fixed Cloudflare transport. Existing Turnstile v0/free selection
  and neutral replay ownership are unchanged.

- Add the fixed Siteverify v0/free provider with bounded private form requests,
  strict complete JSON, exact configured hostname/action/cdata checks, conserved
  challenge validity and typed native/transport failures. Omit remote IP and
  automatic retries; preserve transport idempotency within one trusted scope.
  Secret custody and shutdown are explicit. Live provider and full release
  qualification are not established by the synthetic protocol/TLS fixtures.
