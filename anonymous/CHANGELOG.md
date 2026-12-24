# Changelog

## Unreleased

- Fix: `AnonymousSubject.RequireActive` admits a database-stamped
  `CreatedAt` up to `identity.MaximumStampLead` ahead of the application
  clock it is judged on, so self-deletion and upgrade read a just-created
  guest while the database leads; the expiry is still judged no earlier than
  now. Requires the go-identity release with `DeadlineInstant`.

- Add explicitly selected, bounded committed-upgrade notification through the
  original possession-bound recovery owner. Stable source/target/command mapping
  supports idempotent application hooks without repeating transfer, revealing
  sessions or adding another durable authority; hook failure stays separate from
  the committed upgrade outcome.

- Add the explicit CAPTCHA-selected anonymous signin port, retaining original
  pre-auth possession, unchanged remember policy and credential-free recovery.
  Ordinary signin and permanent-account upgrade remain separate selections.

- Use authentication v3 target reauthentication proofs for anonymous upgrade
  while retaining stable v2 bearer custody and unchanged upgrade, merge,
  session-transition and original-command recovery policies.

- Expose original expired-lifecycle eligibility without granting maintenance
  or erasure authority or weakening active browser-session requirements.
  Native abandoned-guest cleanup composition remains in development.

- Describe the selected native-cookie HTTP projection and required original
  retry key without changing native proof consumption or recovery semantics.

- Add bounded two-credential upgrade and two-command recovery contracts.
  Target proof, guest possession, explicit merge plan and unchanged remember
  policy remain distinct; replay/recovery is metadata-only and forbids
  implicit credential disclosure. Native authenticated orchestration is still
  required before selecting an upgrade endpoint.

- Define bounded typed upgrade merge decisions with a distinct permanent target,
  canonical conflict ordering and owned snapshots. Plans carry no credentials
  or transfer authority; native atomic upgrade remains in development.

- Reject anonymous TTLs with sub-microsecond remainders during policy
  construction, rather than accepting configuration that native signin cannot
  persist without changing its original expiry.

- Add the authenticated anonymous self-deletion port and original possession-
  bound metadata recovery. Matching native composition enforces current
  retention, atomic disposal and session withdrawal without permanent credentials.
  Upgrade and complete unit qualification remain in development.

- Define bounded self-deletion request custody with exact lifecycle version,
  original credential and CSRF possession, reason and retry identity. Native
  deletion and retention enforcement remain in development.

- Define bounded explicit anonymous policy and original subject/lifecycle
  metadata. Reserved placeholders are not contacts or verification authority;
  durable workflows and complete module qualification remain in development.
- Add bounded original pre-auth signin input and credential-free keyed recovery
  correlation. These structural contracts grant no issuance, possession or
  disclosure authority; native public signin composition remains unfinished.
