# Changelog

## Unreleased

- A wrong secret on an organization-owned key now answers exactly as it does
  on an active organization's key, whatever the organization's state:
  preparation records a withdrawn organization instead of refusing before the
  secret is compared, so the archive is no longer disclosed to a caller
  without the secret. A matching secret is still refused. The withdrawn key
  still makes its permission decisions, so an authorization outage answers
  the same for both. Those decisions present a synthetic "0" for
  organization.version and organization.credential-version; an
  `Authorization` policy must decide on them without returning an error.

- `VerifyAndConsume` refuses an organization-owned key definitely, with
  nothing claimed, debited or committed, when its organization is no longer
  active at the key's credential epoch. The in-Work credential fence stays as
  the backstop for an archive that races the check; a retry gets the definite
  refusal. A fresh attempt at a retained revision past its cutoff, or on a
  superseded configuration, now gets the same undisclosed answer as a
  withdrawn configuration on every profile, so the cutoff is not disclosed; a
  retired retained revision stays a definite refusal. A storage failure while
  observing such an attempt is unavailable, no longer a denial. One limit
  remains: `ReconcileVerifyAndConsume` still distinguishes the never-claimed
  past-cutoff attempt from a withdrawn one, which was claimed.
- `ErrRetryHorizonExpired` is now the domain `apikey.ErrRetryHorizonExpired`
  itself, so transports importing only the domain recognise a purged
  command's exact retry. Its text is now "apikey: retry horizon expired".
  `Update` now returns the committed receipt with it instead of
  `UnavailableError` when the update's purged result is gone.

- Add `RetireConfigurationRevision`, which retires the installed retained
  revision after its cutoff so a later revision can be adopted: it pages the
  retained tombstones to the current revision, then removes the retained row
  and advances the configuration epoch. It refuses while a live retained key
  or a retained key's command effect remains, and returns the new
  `ErrSchemaNotReady` until the command-effects key index is valid. See
  revision.md.
- `DeleteExpired` expires a key stored at the retained revision at the
  retained cutoff when its own deadline is later.
- Verification treats a key row stored at another revision of the requested
  configuration as no candidate, a definite denial instead of
  `UnavailableError`.

- `NewPermissionNarrowingSweeper` accepts a primary with a retained revision.
  A stale key at the retained revision is decided and narrowed under its own
  stored revision while the retained lease is open (enabled row and cutoff
  held at database time); it keeps its revision and cutoff. After the cutoff
  the sweeper skips it without failing the page.

- `Rotate` now rotates a retained-revision key within its live verification
  lease (selected retained profile, enabled retained row and cutoff at
  database time). The old key is revoked at its own stored revision; the
  successor is a current-revision key that keeps the original deadline but
  not the retained cutoff. After the cutoff a new rotation is a definite
  `ErrDenied`, while the retry of a rotation committed before it returns its
  original receipt. The retained row and its cutoff are never rewritten.

- `NewUserAnonymization` accepts a primary with a retained revision. Scrub
  and the completion residue lock the parent configuration, then the exact
  installed retained row (`FOR SHARE`, ignoring its cutoff and enabled
  switch, as terminal work does), and decode each older key under its stored
  revision, so a user holding keys of both revisions is anonymized
  completely, also after the cutoff. Nothing renews the retained cutoff. A
  key under a configuration the primary does not serve still fails closed.

- `Update` now updates a retained-revision key in place at its own stored
  revision, within its live verification lease: the selected retained
  profile, the enabled retained row and its cutoff at database time. A
  retained key can keep or narrow its grant but not widen it. After the
  cutoff, or with the retained row disabled, a new update is a definite
  `ErrDenied`, while the retry of an update committed before the cutoff
  returns its original receipt. The retained row and its cutoff are never
  rewritten, and the key keeps its revision and expiry.

- `ReconcilePermissionReduction` again reports a reduction that has not
  committed as unknown: a missing effect row means purged evidence, and
  `ErrRetryHorizonExpired`, only when the coordinator's retained claim
  shows the command committed. The pool role reads the claim and journal
  tables to tell them apart.

- Add `UserAnonymization`, the identity/apikey and identity/apikey/valkey user
  anonymization consumer: it revokes the user's keys, blanks their Name and
  Metadata, removes their command evidence (blanking legacy import provenance
  in place), and records signed acknowledgements, with
  `UserAnonymizationMigrationSource`.

- Add `PermissionNarrowingSweeper`: a scheduled, paged sweep that narrows
  stored user and organization key grants to current permission policy, each
  key as its own fenced reduction command under a maintenance actor limited to
  `identity.apikey.update` per owner.

- Add command evidence retention: `CommandEvidenceMigrationSource`, the
  trusted bounded `PurgeCommandEvidence(ctx, horizon, limit)` maintenance call
  and `ErrRetryHorizonExpired`, which an exact retry of a purged command or
  verification attempt returns instead of re-executing or reporting an unknown
  or unavailable outcome.

- Add `OrganizationArchiveRevoker`: a trusted service-actor worker that durably
  revokes an organization's keys once its credential epoch advanced past them
  (archive or deletion; restore never rewinds the epoch). Bounded batches run
  through the original coordinator journal with `api_key.organization_archive_revoked.v1`
  and the `identity.api_key.organization_archive_revoke` audit, resume from a
  per-epoch checkpoint (`OrganizationArchiveMigrationSource`) and replay exactly
  on retry. Keys of the current epoch and user-owned keys are untouched. Pin the
  go-organization credential-epoch reader. `RevokeOrganization` drives one
  organization to completion; the revoker is a go-organization lifecycle
  observer for committed archives, and `ReconcileOrganizationArchives` is the
  paged recovery sweep for drives lost to a crash. A failing organization is
  reported in the sweep's `Failed` list without stopping the page,
  never-archived organizations cost no batch, and the revoker requires the
  organization metadata index.

- Support the `PermissionReductionRevoke` disposition for modern user and
  organization keys. The reduction stores revoke the key (deny-all grant,
  revoked status, `api_key.revoked.v1`, `identity.api_key.delete` audit) and
  replay it by the original command. Verification under Revoke revokes the key
  in the verifying Work with the same pair and never authenticates it; the
  plan declares the pair from the configured disposition. A Revoke service
  refuses a legacy configuration, whose imported keys stay Narrow-only. Pin the
  identity/postgres kernel that admits the Revoke verification pair.

- Select one compatible bounded retained modern configuration revision beneath
  the existing current configuration authority, with explicit deployment CAS,
  original attempt/debit custody and current-only issuance. Enforce the original
  cutoff and fresh current authority before returning any principal. Individual
  Revoke of a retained-revision key writes its terminal tombstone under current
  authority; a disabled configuration still never discloses an original outcome.
- Decode each key under its own stored revision in user-deletion revocation and
  DeleteExpired, and let administrators revoke retained keys after the cutoff.
  A finite attempt retried after the cutoff keeps its original receipt.
  Permission reduction, Rotate and Update of retained keys still fail closed.
- Keep expiry and deletion working for tenants provisioned at the current
  revision, revoke retained keys while their retained row is disabled, and
  leave unlimited originals undisclosed under a withdrawn configuration.

- Select bounded last-used observation in the original successful verification
  Work, with independent per-key sampling state and current Get/List projection.
  Preserve default behavior, canonical key bytes, epochs, quota and original
  validity/cache deadlines; denied attempts and original replay do not observe use.

- Admit bounded metadata during ordinary user-owned creation through the
  original atomic Work, preserving omitted intent, present empty values,
  original replay and reveal-once credential custody.

- Observe and fence selected legacy organization roots through the existing
  native source-authority owner, including explicitly absent historical expiry.

- Restore organization verification snapshots across their configured clock
  uncertainty without retiming owner evidence or extending its original deadline.

- Select imported USER verify-only permission maintenance through the original
  Store and native Work, preserving ordinary modern selection and existing
  ownership, grant-reduction and reconciliation semantics.

- Explicitly select administrator revocation of configured verify-only imported
  USER keys through the existing Work and original receipt. Preserve digest and
  historical ownership/lineage without broadening the modern administrator path.

- Opt into exact pending-deletion USER-key tombstone batches through existing
  Work, audit/outbox and command recovery. Persist authenticated progress and
  acknowledge only the committed full set; preserve organization/neighbor keys.

- Persist bounded organization creation metadata inside the original create
  Work and receipt, without a later update or new authority/schema. Preserve
  absent request fingerprints and deny this input on USER creation.

- Reduce a modern USER key's token-bucket capacity through the original Update
  Work. Clamp actual native allowance without reset, retain original refill and
  replay snapshots, and make every debit consume the applied per-key ceiling.

- Admit exact modern USER administrator revocation with original native bearer,
  current actor and target/configuration policy. Atomically retain the deny-all
  tombstone, epochs, audit, lifecycle and command; keyed retries are receipt-only.
  Suspended targets are supported without weakening current administrator status.

- Admit explicit administrator metadata Get/List for an active same-tenant
  target under current human, exact target and configuration permissions.
  Reuse indexed reads without verification, quota or credential mutations.

- Persist bounded immutable metadata replacements through keyed user and
  organization Update. Nil preserves metadata; present-empty clears it. Get/List
  and exact replay retain authorized copied snapshots without advancing security
  epochs for metadata alone. Existing empty-record bytes and omitted-metadata
  command digests remain compatible; no migration is required.

- Opt in to Get/List metadata for an original native email or phone OTP
  bearer. Restrict results to the caller's own keys and preserve the original
  validity deadline. Default password, organization and mutation paths are
  unchanged.

- Add bounded tenant-administrator cleanup of expired keys. Keep deny-all
  tombstones, return the original page on keyed replay, and commit mutation
  with the protected audit and lifecycle entries.

- Verify request-only API-key authentication with the native quota owner.
  Reuse one original user grant without another debit, retain lost-commit
  ambiguity without minting authority, and deny the next revoked request.

- Return a definitive verification denial for a valid inactive USER owner
  instead of reporting a temporary source outage. Malformed authority and
  storage errors remain unavailable.

- Pass the concrete organization credential authority to `NewOrganizationService`.
  Existing organization repository callers pass `repository.CredentialAuthority()`.
  Base consumers no longer compile the full organization PostgreSQL adapter.
  Authority, freshness, migrations and Work fences are unchanged.

- Compare session proof assurance through Auth v3 while preserving v2 bearer custody.

- Add a fixed-organization/service-actor permission-reduction Store using the
  existing original preparation, coordinator and atomic required effects. Current
  organization authority is independent of creator membership; exact recovery,
  rollback and non-expanding grants retain native custody without a new schema or
  journal. Existing USER Store scope, source guards and fingerprint bytes remain.

- Add an explicit fixed-USER/service-actor permission-reduction Store for modern
  keys. Re-evaluate actual current policy, fence independent owner/actor/config/
  key authority through existing Work, and atomically retain exact key lifecycle
  and original metadata. Unknown outcomes expose only genuinely captured original
  recovery custody; absent pre-Apply effects remain Unknown and require the exact
  original decision for retry. Preserve the full bounded grant ceiling, including
  maximally JSON-escaped permissions, in original preparation and retry.
  Existing service/default/legacy/organization
  profiles, journals, schema and verification/quota behavior are unchanged.

- Add distinct modern organization-source observation and real-Work fencing.
  Consume actual organization credential authority independently of creator
  membership, retain exact key roots/current policy and original bounded
  freshness in each owner's original clock domain without retiming, and deny
  blocked owners or revoked roots. Existing USER APIs,
  native journals/schema and verification/debit semantics remain unchanged.

- Extend current source observations and existing-Work fences to explicitly
  configured verify-only legacy USER keys. Preserve digest-only import, canonical
  IDs and absent historical expiry without extending current evidence or enabling
  legacy issuance; modern issuance and existing SQL/lock order are unchanged.

- Add secret-free current authority observation and same-Work final fencing for
  already-authenticated modern user-owned key sources. Read real current owners,
  retain independent key/configuration epochs and narrow grants without another
  verification, debit, mutation or principal. Post-wait expiry and withdrawal
  deny; a later genuine read never changes historical proof/root/expiry. Reuse
  existing schema and coordinator; no organization/legacy delegation is selected.

- Add opt-in authoritative modern token buckets for user/organization keys using
  PostgreSQL-time continuous exact fractional refill in the existing verifier
  Work. Install the independent additive quota migration before finite selection;
  existing migration bytes and unlimited/legacy behavior remain unchanged.
  Exact attempt replay/reconciliation cannot charge, refill or renew authority;
  lost commit acknowledgements return typed possible-debit results with no
  principal. Required-effect rollback also rolls back the debit.

- Support keyed name and non-expanding permission updates for current self or
  explicitly selected organization owners, preserving modern/legacy credential
  identity, lineage and expiry. Name-only changes do not advance security epochs;
  narrowing advances the existing epochs once. Domain/audit/outbox effects are
  atomic; the existing preparation owner charges an admitted attempt once, even
  if final apply fails. Exact retries/recovery retain original snapshots
  without generating or revealing keys. Metadata changes emit `api_key.updated.v1`
  without representing permission removal or renewed authentication authority.

- Add current-human safe metadata Get/List for exact self or explicit
  organization ownership across selected modern/legacy profiles, including
  revoked, expired and no-expiry records. Reads expose neither credentials nor
  digests and do not verify, debit or mutate keys. Pagination survives native
  reconstruction and repeats current authorization on every live-view page.
- Add independent opt-in user/organization metadata paging indexes and
  per-configuration result limits. Access paths remain optimizer-dependent;
  native/caller deadlines bound the complete read. Apply the selected migration before
  using List; old issuance, verification and exact-key Get remain compatible.
  Ordinary transactional index builds require bounded deployment/lock deadlines
  and temporarily block key writers. Uninstalled selected indexes fail closed.

- Support digest-only legacy imports with an absent expiry under an explicitly
  selected `AllowLegacyNoExpiry` configuration. Preserve canonical source
  metadata and original bounded authority evidence through verification and
  recovery; rotation creates a finite modern successor and revocation remains
  terminal. Default legacy and modern expiry requirements are unchanged.

- Add explicitly selected organization-owned creation, digest-only import,
  verification, rotation, revocation and original status recovery through the
  existing native coordinator. Creator membership removal denies that person's
  management without revoking the organization's independent key; owner archive
  and restore cannot revive its previous credential epoch. Required effects,
  reveal-once custody and original non-renewable validity remain atomic.
- Add optional populated-state organization-owner migration without rewriting
  user records or historical checksums. Existing user management and canonical
  bytes retain their shape; ordinary unselected services deny organization paths.

- Add an explicit user-owned verify-only SHA-256 import profile through the
  existing native authority/coordinator, preserving canonical IDs, distinct
  source/record versions, original absolute times, restrictions and tombstones.
  Imports accept no plaintext and produce no issuance/reveal event.
- Add additive populated-state migration and exact legacy configuration checks.
  Bare verification uses server-selected bounded digest lookup; rotation makes
  a modern successor with a non-expanding expiry and no old-root authority.
  Source retries recover original outcomes; stale/conflicting updates fail
  explicitly rather than resurrecting credentials.
- Add a bounded read-only deployment configuration check for exact existing
  active profiles. It neither provisions nor resets disabled authority;
  first-install initialization retains its existing conflict semantics.

- Add native modern human-owned API-key issuance, reveal-once recovery,
  zero-overlap rotation and revocation using actual password bearer authority,
  protected admission and the existing identity coordinator.
- Implement unlimited-quota verification and secret-free original-attempt
  reconciliation with current authority, bounded non-renewable validity,
  atomic permission narrowing and separate authentication/update effects.
  Exact retries retain their original identity after subsequent key changes.
- Preserve the full supported 64-permission, 128-byte ceiling through
  verification and recovery, including JSON-escaped permissions. Snapshot,
  effect and storage bounds account for encoded records without weakening
  individual key-record limits.
- Require the original primary authentication to remain within the
  15-minute sensitive-operation window for create, rotate and revoke,
  including protected execution. Session refresh or a recent read cannot
  extend it. Fractional clock budgets conservatively floor verification
  deadlines to PostgreSQL precision rather than strand retained attempts.
- Reject Revoke reduction at native construction. This selected Narrow-only
  profile cannot represent a terminal revocation as a permissions-change event.
- Preserve identical failed-attempt replay after independent key transitions
  using the coordinator's existing authenticated preparation, including when
  protected effects rolled back. Complete incoming intent is still compared
  before returning original results; no second attempt journal is introduced.
