# Changelog

## Unreleased

- A guest deletion or upgrade whose guest session is unrecognized or expires
  before request-key preparation now reports `identity.ForbiddenError`
  (HTTP 403) instead of being redacted to unavailable (HTTP 503).
- Fix: restoring a self-deletion admits an observation deadline up to
  20 seconds plus `identity.MaximumStampLead` after its database-stamped
  preparation time, as the deletion phase does.

- Fix: self-deletion and upgrade judge the database-stamped preparation
  time on the application clock, and the deletion observation ceiling on
  database time, within `identity.MaximumStampLead`, so a database clock
  leading or trailing the application no longer refuses them. Requires the
  go-identity release with `DeadlineInstant`.

- Keyed self-deletion now refuses an explicit policy Deny with
  `identity.ForbiddenError` (403) instead of a redacted 503; an authorization
  outage stays unavailable. A wrong guest credential or synchronizer was already
  refused before preparation; the preparation-stage possession check stays as
  defence in depth and returns the same definite denial.

- Keyed upgrade preparation returns a definite denial for a guest or target
  possession or CSRF mismatch, a target session for another user, a remember
  mismatch, a target proof denial or an explicit policy Deny. It reaches
  callers as `identity.ForbiddenError` (403) instead of a redacted 503.
  Authorization outages are unavailable; expired guests, stale subjects and
  stale policy revisions stay retryable.

- Opt in to `KeepSource` for `profile.display_name` with
  `NewUpgradeServiceWithDisplayNameTransfer`. The existing protected upgrade
  copies only the admitted public anonymous display name through Kernel's
  profile writer; target attributes, image, identifiers, credentials and
  security epochs remain unchanged. Append the separate display-name expansion
  and validation histories after collision history before activation. Default
  KeepTarget behavior, legacy replay and metadata-only recovery are retained.

- Support explicit target-preserving collision decisions for display name and
  email/phone/username identifiers. Append `UpgradeCollisionMigrationSource`
  after the original upgrade history before selecting identifier decisions.
  Canonical per-field journals retain original one-time/recovery semantics;
  no contact verification, credential transfer or provider linking is added.

- Select anonymous-cookie signin CAPTCHA with `NewSigninServiceWithCaptcha`
  and `SigninWithCaptcha`. The real original pre-auth flow binds provider
  evidence; existing encrypted generation retains its signed use, and the
  existing protected guest/session transaction finalizes it once. Install the
  existing risk evidence, scope and consuming-use histories first. Ordinary
  signin on the selected service fails closed; recovery needs no provider
  response and reveals no session. Unselected signin and upgrade are unchanged.

- Adopt authentication v3 target proofs in original upgrade intent and
  encrypted request custody. Stable v2 bearer possession, protected upgrade
  effects, original authority deadlines and signed recovery remain unchanged.

- Compose service-owned abandoned-guest cleanup with bounded indexed database-
  time selection, stored disposal/retention policy, current authority fences,
  atomic session/audit/outbox effects and original-command recovery. Hold
  deferrals retain backlog visibility; unknown outcomes never imply rollback.
  Append selected expiry histories after existing disposal/upgrade histories.
  No scheduler, expired-credential admission or HTTP route is enabled.

- Add closed service-expiry lifecycle mapping, same-Work terminalization and
  retained original-command recovery after actual kernel disposal. Append
  `ExpiryMigrationSource` after disposal history: expired deletion is distinct
  from self-deletion, while stored anonymize/retain actions keep their terminal
  classifications. Maintenance authorization, retention and complete-session
  orchestration remain required; these owner APIs expose no cleanup endpoint.

- Provide bounded, read-only original-flow and guest-possession rate sources
  for optional HTTP signin/deletion. Historical custody selects only the
  original retry budget, never active authentication or a new mutation.

- Compose the selected no-resource-transfer permanent-account upgrade with
  real target password reauthentication, both cookies/CSRF, retained original
  intent and separate durable one-use grant issuance. Protected completion
  consumes the grant and target proof atomically with guest disposal, every
  guest session/family revocation and one permanent session. Only its new known
  commit reveals that session; original recovery and replay are metadata-only.
  Install the selected kernel, password, MFA, session, capability and anonymous
  forward histories first. Resource transfer, other factors and HTTP/reference
  composition remain unsupported, not weaker fallback paths.

- Add anonymous-owned original source/target and typed merge commitments plus
  same-Work upgrade/retained recovery storage. Append `UpgradeMigrationSource`;
  existing subject/deletion histories are unchanged. The finite storage profile
  transfers no resources and preserves the target; actual proof/session/retention
  orchestration remains required before enabling upgrade.

- Compose public anonymous signin and exact recovery through real kernel,
  pre-auth, risk, session, authorization, audit and outbox owners. Only a newly
  acknowledged original commit reveals bearer/CSRF; replay never regenerates it.
- Add authenticated anonymous self-deletion with original bearer/CSRF and keyed
  recovery, retention/legal-hold fencing, kernel-owned disposal and complete
  anonymous session/family revocation in one protected transaction. Install all
  three owners' forward disposal histories and the actual protected risk-counter
  history before enabling it. Upgrade/HTTP/reference and qualification remain.

- Begin primary anonymous lifecycle persistence and exact-command creation
  mapping. Kernel/session ownership and original absolute expiry are retained;
  complete workflows and release qualification remain in development.
- Add explicit anonymous-only primary session recognition using current kernel,
  lifecycle, policy and session authority without fabricated credentials or
  verified-user elevation. Original validity and absolute anonymous expiry cap
  every result.
