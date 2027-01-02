# Changelog

## Unreleased

- Every time range check bounds the year in UTC. A time inside year 9999
  only in its own zone, which is year 10000 in UTC, is now refused like its
  UTC instant. Behaviour is unchanged for UTC inputs.

- Add `ErrRetryHorizonExpired`, the definite final answer to an exact retry
  or recovery of a command whose retained evidence was purged after its
  retry horizon.

- Select current modern issuance and one compatible retained verify-only or
  deprecated revision under an immutable absolute migration deadline. Existing
  scope/result/source guards enforce actual-time expiry; non-active revisions
  cannot reveal fresh issuance, while original status recovery stays unchanged.

- Define immutable bounded usage sampling through `UsageObserver` and the
  display-only `Record.LastUsedAt` management projection. Usage never supplies
  credential authority or renews original expiry, epochs or cache validity.

- Admit already-verified organization-owned legacy roots to the existing typed
  source-authority bridge, preserving explicit historical expiry policy and
  bounded current-owner freshness without enabling legacy issuance.

- Expose the selected storage-neutral user-key deletion checkpoint contract.

- Bind optional immutable private metadata to original organization creation.
  Absent metadata retains historical creation intent; ownership and secret
  custody remain separate from the human manager.

- Add explicit self-owned modern quota capacity reduction to keyed Update.
  Preserve the immutable refill policy and original historical quota snapshot.

- Add a separate exact-user administrative revocation request and port. Retain
  the real human actor separately from the target, including suspended owners.

- Add separate administrator-to-user safe metadata request and read contracts.
  The explicit target never replaces the authenticated human actor.

- Add bounded flat metadata replacement to the existing keyed update. Omission
  preserves fields, an explicit empty object clears them, and exact replay
  preserves the original safe snapshot without changing credential authority.

- Define an additive keyed administrator port for bounded expired-key cleanup.
  Continuations retain the original cutoff and exact replay returns the
  original tombstone count without changing existing service interfaces.

- Opt into request-only authentication using a single explicitly selected
  API-key header and the native verifier. Reuse scoped user authority within
  the original request without another debit, session or cookie.

- Add an explicitly selected modern organization positive-metadata codec with
  distinct current-organization reader, lookup and authenticated purpose. Preserve
  creator/owner separation, non-expanding grants and earliest original freshness;
  existing USER constructors, exported struct shapes and stored bytes are unchanged.

- Add explicitly composed encrypted modern USER positive metadata projections.
  Every admitted attempt still invokes the actual atomic verifier exactly once;
  restoration only narrows its current grant/original deadline and never replaces
  quota or ambiguity. Preserve known committed unlimited/debited history without
  a principal after later authority denial. Add typed original permission-
  reduction recovery custody without widening released structs or enabling cache
  authority, legacy/organization projection or new default profiles.

- Add distinct modern organization-source binding and observation contracts.
  Keep integration ownership independent of creator membership, retain separate
  organization aggregate/credential epochs and original bounded freshness, and
  preserve original organization/primary-clock windows without retiming. Leave
  existing USER structs/methods unchanged. Actual native authority/fencing
  is required; no human principal or legacy organization exchange is implied.

- Admit already-authenticated USER sources from an explicit verify-only
  legacy SHA-256 configuration, preserving imported expiry or selected absence.
  Source observations remain bounded by their original read-start deadline;
  modern validation/issuance and verifier/service signatures are unchanged.

- Add modern user-key `SourceAuthorityBinding` and separate current
  `SourceAuthorityObservation` contracts for already-authenticated delegation
  sources. Retain exact roots, non-expanding grants and original expiry without
  claiming bearer/human authentication. Existing service/verifier interfaces,
  defaults and fingerprints are unchanged; real native observation/fencing is
  required and organization/legacy sources remain unselected.

- Add opt-in modern token-bucket quota configuration and bounded historical
  metadata to the existing atomic verifier contract. Exact positive debits bind
  the original attempt; possible-debit outcomes expose no principal and require
  same-ID reconciliation. Unlimited/legacy defaults and fingerprint bytes remain
  unchanged. Native quota migration and authority are required for actual use.

- Clarify Update's existing protected-preparation charging contract: an admitted
  attempt is charged once before generation, including when final application
  fails. Domain, required audit and lifecycle effects remain atomic together;
  original recovery cannot charge or execute the intent again.

- Add optional keyed name/permission Update contracts without expanding Service.
  Explicit self/organization ownership, non-expanding grants, version fencing
  and original recovery preserve credential identity and legacy absent expiry.
  Only proven committed results may carry safe metadata; no secret is returned.

- Add optional safe metadata Get/List contracts without expanding the existing
  Service interface. Explicit self/organization ownership, selected configuration
  filters and bounded live-view pagination grant no credential or mutation
  authority and never expose secrets or digests.

- Add explicitly selected no-expiry legacy import and verification contracts,
  preserving an absent historical expiry without inventing a deadline. Default
  legacy and all modern profiles still require expiry; current owner eligibility
  and the original bounded authority evidence remain mandatory.

- Add an explicit organization creation extension that cannot be ignored by
  an older self-owned service. Organization create/rotate results retain the
  real human manager separately from their owner, require exact selected
  schemas, and preserve reveal-once and uncertain/status-only recovery custody.

- Represent known organization-key verification and same-tenant digest-import
  snapshots without fabricating a human owner. Organization credential epochs
  must match exactly, preventing a later owner epoch from reviving old keys;
  user-key policy epoch and unknown-key denial behavior remain unchanged.
- Keep legacy credential and verifier custody redacted inside private diagnostic
  wrappers as well as direct formatting, without changing digest bytes or APIs.
- Add explicit verify-only bare SHA-256 credential and digest-only import
  contracts, preserving stable typed metadata and source versions without
  changing modern parsing, HMAC digests or retained configuration bytes.
- Add modern tenant/configuration-bound HMAC API-key secret custody with
  reveal-once delivery and status-only unknown-outcome recovery contracts.
- Add explicit self-owned management, current-authority grant intersection,
  version-fenced Narrow/Revoke decisions, and exact atomic verification attempt
  contracts for the uncached unlimited-quota profile. Unsupported profiles deny.
- Keep shared tenant/configuration authority distinct from each key's credential
  root, with scoped verification evidence and independently fenced permission
  reduction outcomes.
