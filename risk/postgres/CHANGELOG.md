# Changelog

## Unreleased

- Every time range check bounds the year in UTC. A time inside year 9999
  only in its own zone, which is year 10000 in UTC, is now refused like its
  UTC instant. Behaviour is unchanged for UTC inputs.

- `VelocityPruneMigrationSource` now returns two steps: the watermark at
  `Version`, then an additive `velocity_retirements` table at `Version+1`.
  `VelocityJournal.Prune` records one row there, without the attempt
  digest, fingerprint or keys, for every pending or unknown attempt it
  retires, in the same transaction. Behavior change: until the second step
  is applied, a prune batch that would retire an unresolved attempt fails
  instead of dropping it unrecorded, and so does the identity/risk
  anonymization wait that runs the prune: apply the second step
  immediately before switching traffic to the new code. Applied earlier,
  while older code still runs, the table fails that code's closed risk
  schema vetting, so global compromise and global logout cascades
  reconcile as pending until the new code runs, and attempts the older
  prune retires in that gap are not audited. Audit rows are never pruned;
  they hold no identifiers. After a native store expiry, a tenant with an
  unresolved pending attempt fails closed in recovery until that attempt
  reaches `VelocityPruneAge` (about two hours plus the stamp lead) and the
  prune retires it.

- The journal's pending recovery finds an attempt by its identity alone and,
  when the row holds a different fingerprint than the caller's rebuilt
  command (for example after a policy flag change), binds the row's own
  recorded binding instead of refusing. Retaining its native receipt is a
  compare-and-set from pending to committed: one concurrent recovery
  writes, later ones with the same snapshot write nothing, and any other
  state or snapshot is refused. A non-pending row under another fingerprint
  returns `risk.ErrInvalidCounterCommand`.

- Fix `VelocityRecovery.ReadPage` refusing every journal row of a
  passkey-discovery command, which records only tenant, network and device.
  Recovery failed closed for any tenant with such history. A row now pages
  its targets in policy order when the policy could have prepared its
  dimension set under any flag setting, so history recorded with discovery
  on still pages after discovery is turned off.

- Add `DurableCounterStore.Prune` and `RetainedThrough` with
  `DurableCounterPruneMigrationSource`. The prune retires expired windows
  with their aliases and attempts recorded at least `DurableCounterPruneAge`
  (1h) ago, all of which carry keyed digests of user identifiers, keeps the
  scope's records count in step and skips a scope a live charge holds. The
  migration adds `attempts.recorded_at` nullable with no default, then sets
  its default for new rows and stores an immutable `legacy_through` that
  every older NULL row counts as recorded at, then builds two indexes
  concurrently; no step rewrites a table. Behavior change: a command
  prepared at least the one-hour maximum window ago (`DurableCounterPruneAge`
  less `identity.MaximumStampLead`) is refused with
  `VelocityAttemptExpiredError` instead of charged afresh. The identity/risk anonymization contributor
  takes the store as `Durable` and waits for its prune too.

- Behavior change: `VelocityJournal.RecordAttempt` refuses an attempt
  prepared longer ago than its window plus the one-hour Valkey replay horizon
  with `VelocityAttemptExpiredError`, including an exact retry of an attempt
  whose journal row still exists, which previously replayed its receipt.
  `Prune` now also retires pending and unknown attempts past
  `VelocityPruneAge`, since no retry can resolve them after that, so an
  abandoned attempt no longer blocks recovery closure or the identity/risk
  anonymization wait. The anonymization wait retries no faster than every
  30 seconds.

- Add `VelocityJournal.Prune`, a bounded tenant retention prune of resolved
  velocity journal attempts recorded at least `VelocityPruneAge` (2h) ago,
  with their targets, aliases and snapshots. It takes the writers' shared
  scope lock and skips locked rows, and each batch advances a sealed
  per-namespace `pruned_through` watermark (`VelocityPruneMigrationSource`).
  Recovery closure and resume accept a missing applied head only within that
  watermark with no row beyond it; any other gap stays unavailable.
  `RecordAttempt` refuses an attempt prepared longer ago than its window plus
  the Valkey replay horizon with `VelocityAttemptExpiredError`. The
  identity/risk anonymization contributor takes the journal as `Velocity`
  and acknowledges only once every attempt recorded at or before admission
  is pruned. `RetainedThrough` reports the oldest such attempt.

- Add `UserAnonymizeContributor`, the `identity/risk` user anonymization
  consumer, with `UserAnonymizeMigrationSource` for its checkpoint. Expired
  issued and CAPTCHA evidence of the user keeps its digests, versions, state
  and command, while its sealed response is replaced by a tombstone that
  never opens (or removed from finished CAPTCHA evidence); a replay that
  reaches it fails closed. Live evidence keeps the consumer pending, and the
  acknowledgement waits until `VelocityWindow` (1s..1h) has passed since
  admission, so Valkey velocity state has expired; pending results carry a
  `RetryAfter`. The schema vetting allowlist covers the checkpoint.

- Fix: the clock-lead swaps decide ownership of their replacement check from
  the comment marker alone. The expression digest after it is still written
  but no longer compared, so a PostgreSQL major upgrade that prints the
  expression differently does not strand an interrupted swap; a same-named
  check without the marker is still refused with SQLSTATE 55000.

- Fix: the clock-lead check swaps bind their replacement check to the
  migration with a comment holding its expression digest. A same-named check
  without that binding is refused with SQLSTATE 55000 by every stage instead
  of being adopted, so the original check is never dropped for it. A genuine
  rerun of a stage still changes nothing.

- A failure at the caller's deadline is reported as a deadline even when the
  driver cancels before the context's timer fires, through
  `identity.CallerCause`; it was reported as unavailable.
- Add IssuedEvidenceClockLeadMigrationSource and
  CaptchaIssuedEvidenceClockLeadMigrationSource. They replace the two-minute
  lifetime CHECK on issued_evidence and captcha_issued_evidence with one that
  allows two minutes plus identity.MaximumStampLead. issued_at is database
  time, while the expiry derives from the application clock, so evidence at
  its full lifetime was refused with SQLSTATE 23514 whenever the database
  trailed. Install each source (Version..Version+2) after MigrationSource or
  CaptchaMigrationSource; see the README for the stage order and lock levels.
  The encrypted journal checks admit the same 2m5s lifetime.
- The clock-lead swap stages, including those of
  CounterChargeClockLeadMigrationSource and
  VelocityAttemptClockLeadMigrationSource, are now safe to rerun. Cutover
  refuses to drop the original CHECK before the replacement is validated.

- Add CounterChargeClockLeadMigrationSource and
  VelocityAttemptClockLeadMigrationSource. They replace the
  prepared_at<=observed_at check on counter_charges and the
  recorded_at>=prepared_at check on velocity_attempts with checks that let an
  application-clock prepared_at lead database time by
  identity.MaximumStampLead. Without them a database clock trailing the
  application clock rejects counter charges and velocity attempts with
  SQLSTATE 23514, which denies sign-in. Consumers must add both sources to
  their migration list: CounterChargeClockLeadMigrationSource
  (Version..Version+2) after CounterMigrationSource, and
  VelocityAttemptClockLeadMigrationSource (Version..Version+2) after
  VelocityMigrationSource. Commit each of the three stages (expand NOT VALID,
  validate, drop the original) separately.

- Judge counter admission, the velocity journal and CAPTCHA original
  ciphers against the clock that prepared them, within
  identity.MaximumStampLead, instead of ordering database time against an
  application-clock PreparedAt.

- Add `MapCaptchaUsePhoneOTPSignin`, binding one signed CAPTCHA use to the
  `identity.phone.signin` command and refusing every other operation.

- With `Config.SuppressedInitiation`, `PrepareEvidenceUse`,
  `ValidateRiskEvidenceCommand` and the reservation, check and finalize
  participants also accept the kernel's
  `PhonePasswordResetSuppressedRequestOperation`. It consumes only
  subjectless initiation evidence and never with a user. Use preparation,
  validation, check and finalize also require the command's `AnonymousFlowID`
  to be the pre-auth flow the evidence was issued for; reservation sees no
  flow and relies on that later check. Without the opt-in a suppressed
  reservation is refused, while release and recovery of one still work.
  Current use checks the same durable counters for both requests, and
  neither request can consume the other's evidence.

- Add subjectless phone reset initiation evidence for a suppressed request
  (an absent, unverified or ineligible account), selected with
  `Config.SuppressedInitiation`. It is journaled as `IssueSuppressedOperation`
  (the same operation, bound to the anonymous pre-auth flow) by an executor
  from `NewSuppressedExecutor`, whose caller names that flow as an
  `identity.anonymous-flow` resource and which requires the evaluated request
  to have bound the same flow. Install `IssuedEvidenceSuppressionMigrationSource`
  and check it at startup with `CheckIssuedEvidenceSuppressionStorage` first.
  Stored subjectless rows hold no plaintext number, and completion evidence can
  never be subjectless.

- Add `MapCaptchaUseOTPSend` to attach signed one-use CAPTCHA evidence to the
  exact anonymous pre-auth email OTP send, preserving its original cookie.
  Issued and suppressed (absent-recipient) sends map identically.

- Pending acknowledgements return `GlobalCompromisePendingError`, which is
  `ErrGlobalCompromisePending` and names the reason (`PendingCheckpoint`,
  `PendingSchemaViolation` or `PendingSchemaUnconfigured`) and, for the schema
  reasons, the schema.

- Add `GlobalCompromiseReconciler`, the only production caller of the
  identity/risk global-cascade acknowledgements. `RecordCheckpoint` persists
  a risk/valkey `VelocityGlobalObservation`, accepted only when sealed by the
  configured `NativeVerifier`'s owner, for a configured tenant's current
  healthy epoch;
  `Reconcile` acknowledges a compromise or logout cascade once only when every
  tenant has a checkpoint observed at or after the request, within the
  freshness window and still on its healthy epoch, and every configured
  risk schema (`RiskSchemas`, which must include the journal's schema)
  passes the no-global-binding proof, and no other schema on the primary
  holds a risk table (an installed risk schema missing from `RiskSchemas`
  keeps it pending). Both hold every configured tenant's
  shared velocity scope lock, so a recovery cannot retire a checked epoch
  before the transaction commits. Cancellation and deadlines are preserved,
  not reported as unavailable. Otherwise it returns
  `ErrGlobalCompromisePending`. `GlobalCompromiseCheckpointMigrationSource`
  adds the checkpoint table.

- Add the risk schema no-global-binding proof used by the identity/risk
  global-compromise acknowledgement: a closed allowlist of every risk table
  and column with its exact type, a check that no foreign key leaves the risk
  schema into the global-authority tables and no column uses the global
  authority's version type, closed sets of risk schema functions (with
  vetted bodies, digested independently of the schema name) and user
  triggers (each executing its vetted function in the same schema), no
  views, foreign tables or row security policies, no catalog dependency on
  the global-authority objects, and a registry in which every
  contributor declares its global binding (none, or a proven live recheck).
  Every PostgreSQL test install is vetted against it, and a completeness
  test requires every table, added column, function body and trigger of
  every exported migration source, `CounterKeyVersionMigrationSource`
  included, to be vetted.

- `OwnedEligibility` now issues a primary-timed eligibility: its current
  healthy-state check also returns the primary's `clock_timestamp()` from the
  same locked read, so native observations under it are dated by primary time.
  Existing eligibility checks are unchanged.

- Emit `risk_valkey.epoch_unavailable.v1` when a published epoch is
  invalidated: `PrepareUnavailableLifecycle` and `InvalidateHealthyLifecycle`
  advance the epoch's lifecycle revision from its publication head once and
  stage the event through a `RiskEpochUnavailableLifecycleWriter` in the
  audited invalidation transaction. An epoch without a recorded publication
  event emits nothing. `VelocityUnavailableLifecycleMigrationSource` retains
  the withdrawal head. `AcquireRetiringLifecycle` emits the same event once
  when a new boot epoch retires an epoch, or a same-epoch takeover clears its
  publication, while its lifecycle head is an unwithdrawn publication,
  including one a Renew or Restart already cleared. Renew never emits; a later
  publication supersedes an earlier withdrawal. Each emitting acquisition
  stages the protected `identity.risk_valkey.retire_epoch` audit with the same
  command, worker and correlation, so the cause joins through the command ID;
  a reused command is refused with `ConflictError`. Invalidation of a
  still-healthy epoch whose head is already a withdrawal proceeds without an
  event. Pin the root with the retirement security event.
  `VelocityRetirementLifecycleInput.PolicyID` is required; an empty or
  non-canonical policy ID is rejected. Reconciling an invalidation that met a
  foreign withdrawal head and emitted nothing is a no-op success.

- Record each recovery lease generation's replay completion once:
  `PrepareReplayCompletion` and `PrepareCoveredClosureCompleted` insert a
  native completion row and stage `risk_valkey.replay_completed.v1` through a
  `RiskReplayCompletedLifecycleWriter` in the closure transaction.
  `VelocityReplayCompletionMigrationSource` adds the completion table, unique
  per tenant, boot epoch and generation, and a concurrent unique index making
  a boot epoch unique per tenant across namespaces. Pin the root and kernel
  modules with the replay completion arm, and the canonical outbox with its
  replay completion writer.

- Bind kernel directory authority into HIBP cache reset and configuration
  change. `HIBPCacheResetExecutorConfig` requires `GlobalAuthorityID`; Prepare
  refuses a missing or disabled tenant and records the directory authority in
  the command, and Work requires it again, so a disable, restore or epoch
  change after Prepare is refused as Forbidden and not committed. Execute also
  refuses a command naming another deployment's directory authority.
  `PrepareReset` and `PrepareChange` take the directory admission. Commands
  prepared by earlier versions no longer decode: re-prepare only commands that
  never reserved. Read committed or unknown older commands through Recover;
  re-preparing a committed reset would emit a second reset event.

- Require `GlobalAuthorityID` on `HIBPConfigurationChangeExecutorConfig` and
  deny current HIBP configuration, and therefore screening, for a tenant that is
  missing or disabled in the kernel directory. The observation records the
  directory versions, so a disable or restore during provider IO denies and a
  restore never revives an earlier observation. Migration: set
  `GlobalAuthorityID` and seed directory authority for every HIBP tenant; a
  wrong `GlobalAuthorityID` or an unseeded tenant reads as Forbidden, the same
  as a disabled tenant.

- Compose the existing observed HIBP checker with actual native current
  configuration and risk-policy/key custody, before and after provider access.
  Preserve original observation validity and native assessment; add no cache,
  storage, key engine or default activation.

- Add one explicitly provisioned authoritative risk-policy generation owner,
  actual immutable Authentication-limit tightening and current non-secret
  policy/key metadata projection. Preserve same-key counter windows and original
  evidence validity; fence selected native phases through original Work with
  current service authority, required audit and canonical outbox.

- Add the selected managed CAPTCHA configuration revision 2 to 3 transition
  through the original site authority. Retain both command effects for recovery
  without enabling disabled sites, rotating credentials or calling providers.

- Preserve dedicated required-password input/generated custody in the exact
  capability-bound counter profile. Add two forward-only short-lock CHECK
  expansions without scanning or changing existing counter rows and allowances.

- Add selected HIBP concrete configuration changes on the existing provisioned
  profile, with current service custody, expected-version CAS, original Work,
  required audit and canonical outbox. Separate forward schema/enrollment from
  traffic and preserve original reset evidence and recovery.

- Compose the actual CaptchaFox Free Client with the existing selected native
  credential rotation, required audit/outbox Work and retained replay custody.
  No operation, lifecycle arm, schema, driver or transaction owner is added.

- Compose the actual Turnstile-v0 Client with the existing selected native
  provider-secret rotation, original audit/outbox Work and replay retention.
  No new operation, lifecycle arm, schema or transaction owner is introduced.

- Compose the actual hCaptcha Publisher/Pro Client with the existing selected
  native provider-secret rotation, original audit/outbox Work and replay
  retention. No new operation, lifecycle arm, schema or transaction is added.

- Add one explicitly provisioned reCAPTCHA-v3 provider-secret rotation from
  active revision 1 to 2, with same-Work audit/outbox, retained original retries,
  current verifier admission and unchanged replay-key/tombstone custody. Use
  separate bounded forward schema and new-site provisioning sources; disabled
  sites cannot be re-enabled and existing rows are not silently enrolled.

- Add opt-in provisioned HIBP profile reset through original Coordinator Work,
  expected-version CAS, current service epoch, required audit and canonical
  outbox. Authenticate current selection separately from historical recovery;
  failed effects roll back together without touching the provider/cache.

- Export original authenticated pending/committed retention custody only through
  the activated journal's internal native-recovery connection. Reuse the same
  sealed attempt and terminal writer; missing or immutable Unknown/noncommit rows
  deny, with no new intent, schema or default admission change.

- Export original authenticated pending/committed retention custody only through
  the activated journal's internal native-recovery connection. Reuse the same
  sealed attempt and terminal writer; missing or immutable Unknown/noncommit rows
  deny, with no new intent, schema or default admission change.

- Deny crossed current/next immutable verifier composition before provider IO
  in the selected managed configuration profile, retaining later native fences.

- Opt in to one actual reviewed verifier configuration change on the existing
  native site authority. Fence old/current custody at issuance and protected
  use; atomically retain original command/event, audit and canonical outbox.
  Explicit forward schema/genesis and disabled terminal state are preserved.

- Persist the opt-in canonical risk epoch publication through the original
  confirmation transaction, retaining exact revision, audit/outbox custody and
  replay. Exercise the real TLS Valkey acknowledgement consumer separately.

- Add explicit provisioned-site authority and a disable-only native command.
  Selected issuance and current proof use consult the same primary revision;
  audit and canonical outbox effects commit atomically. Legacy immutable
  configurations remain unchanged. Install the separate schema/provisioning and
  canonical outbox migrations before selecting this profile.

- Opt in to canonical exhausted-window audit in the existing terminal-declaration
  transaction. Require committed counts above the original limit, preserve
  original receipt/command and exact duplicate recovery, and roll back audit,
  outcome and snapshots together. Existing defaults are unchanged.

- Preserve distinct administrative password-set verifier custody while binding
  its native protected counters; scalar-only administrative commands deny.

- Opt in to canonical replay audit in the existing original applied-progress
  transaction. Retain one immutable event for duplicate and unknown-commit
  reconciliation; audit failure and fresh replay roll back. Ordinary defaults
  and lifecycle delivery are unchanged.

- Opt in to canonical publish-epoch audit in the existing primary publication
  confirmation transaction. Retain the immutable event for exact replay and
  unknown-commit reconciliation; audit failure and fresh replay roll back.
  Healthy admission, lifecycle delivery and existing defaults are unchanged.

- Explicitly attach the canonical risk-Valkey unavailable audit to the original
  native health invalidation transaction. Retain one immutable event across
  ambiguity and exact replay; failed audit stages roll back invalidation and
  newly prepared replay events cannot invent another transition. Defaults and
  lifecycle publication remain unchanged.

- Map signed one-use CAPTCHA evidence onto the exact anonymous OTP signin
  command without losing its original opaque code or pre-auth cookie custody.

- Recover an original durable admission result through
  `DurableCounterStore.Recover` without charging again, renewing timestamps or
  registering keys. Missing, changed or corrupt history remains unavailable;
  both allowed and denied attempts preserve their committed original charge.

- Judge a durable counter command's PreparedAt on the application clock that
  stamped it, not the database clock. A database clock trailing the
  application clock by a few milliseconds rejected fresh commands with
  ErrInvalidCounterCommand. A command prepared after the store's clock is
  still rejected. DurableCounterConfig gains an optional Clock (default
  time.Now) that should match the coordinator's clock.

- Reserve and finalize selected passkey CAPTCHA against its signed original
  anonymous flow. Keep the final self-user command distinct and require live
  policy and original deadlines for use, but not for historical recovery.

- Preserve original OAuth proof, cookie and verifier custody when
  preparing or restoring protected first-password counters. Existing
  OTP and OAuth callback counter profiles remain separate.

- Enable protected OAuth reauthentication counters for the exact start and
  callback profiles. Retain the original bearer and joint callback custody
  without refreshing time or allowance on retry.

- Map and restore signed CAPTCHA custody for the original username
  registration command while preserving the separately selected email owner.

- Add a separate exact anonymous username/password sign-in CAPTCHA mapper and
  restoration, preserving original opaque password, pre-auth cookie, protected
  fields and signed one-use custody. Retain the explicit email/phone mappers,
  selected verifier and shared coordinator without adding a schema.

- Add a separate exact anonymous phone/password sign-in CAPTCHA mapper and
  restoration, retaining original opaque password, pre-auth cookie and signed
  one-use custody. Keep the email-only mapper, current verifier selection and
  shared coordinator reservation/finalization unchanged; no schema is added.

- Preserve exact typed first-password custody when preparing durable risk
  counters. Reject generic first-password commands; leave other profiles
  and existing counter evidence unchanged.

- Map the exact trusted-device completion into the original anonymous
  child counter. Keep its browser, attempt and expiry binding without
  treating the device as a TOTP or recovery code.
  Staged PostgreSQL constraint evolution keeps prior counter histories intact.

- Map one-use CAPTCHA evidence into exact anonymous email/password sign-in
  custody without replacing the typed password or original pre-auth cookie.
  Keep durable reservation and finalization in the existing coordinator.

- Add opt-in encrypted retention of the exact signed original CAPTCHA proof
  for provider-free recovery and use preparation after restart. Read legacy
  responses without inventing a proof or extending their expiry.

- Prepare and restore only exact native SSO directory-sync-start with stable
  organization/source/provider resource counters instead of its unique
  generation record. The original authenticated admin, tenant, attempt, network,
  retained keys and exclusive expiry remain bound to coordinator reservation.
  This reuses existing protected counter migrations and grants no directory
  ownership, organization permission or reconciliation authority. Publish the
  updated risk module before adopting this adapter's new resource helper.

- Bind explicit account unlink to the existing protected user/session/network
  counters. Original password preparation and the attached unlink capability
  use the same charge; retry restores its original time and digest-key aliases
  without granting fresh allowance. This adds no new risk store or schema.

- Add opt-in `RetainCounterKeyVersions` and the forward-only
  `CounterKeyVersionMigrationSource`. Original protected charges retain their
  immutable key versions in the same transaction; existing rows remain unknown
  rather than receiving invented history. OAuth linking can read those versions
  and reconstruct its original counter intent across retained-key additions
  without changing time, network, allowance or expiry. New charges still require
  the complete current key set; missing original keys deny. Unselected profiles
  keep their existing schema prerequisites and SQL.

- Prepare original OAuth account-link callback counters without inventing a
  provider subject or signed grant. Use the existing protected policy,
  reservation and current-check participants; original user/session/network,
  primary time and retained key aliases survive restoration without renewal.
  This grants no provider, session, policy or account-link authority.

- Prepare and restore protected counters for canonical explicit self-user
  account-link commands without converting them into generic feature commands.
  Bind the exact original user/session, trusted network, time and retained digest
  aliases; changed context, missing keys and expired original intervals deny.
  Existing charge/current-check/recovery owners remain responsible for durable
  allowance, and this preparation alone enables no account-link execution.

- Expose `Repository.ValidateCounterOnlyOperation` for native workflows without
  provider-evidence admission. It validates the repository's actual protected
  velocity-only profile and rejects unenforced mandatory provider signals,
  without restricting richer policies used by provider-aware workflows.

- Add exact anonymous passkey signup counter preparation using the original
  bound browser flow and trusted network/device without inventing an account
  or session. Registration retains its protected five-attempt/fifteen-minute
  budget and transaction-owned denial. Install the optional forward
  `PasskeySignupCounterMigrationSource` after selected histories; it preserves
  installed optional profiles, existing allowances and original evidence.
  Native browser/protocol and account/session authority remain mandatory.

- Keep protected anonymous-upgrade mutation counters bound to the original
  guest record and guest session while command user/actor identify the distinct
  permanent target. Only the exact native upgrade profile accepts this mapping;
  existing mutation and privileged counter ownership is unchanged.

- Preserve joint phone password-reset input, capability, independent SMS/TOTP
  and browser custody when binding independently issued completion evidence.
  Native phone evidence can now check current original durable counters and
  atomically finalize its exact reserved generation through the shared
  coordinator. Select the same `DurableCounterStore` used for issuance through
  `Config.UseCounters`, after installing its existing counter and reservation
  histories. Missing current authority denies; original expiry is never renewed
  and unknown outcomes retain the reservation for existing recovery.
  The pinned public coordinator supports initiation execution only; completion
  mapping/restoration awaits its joint consuming profile.

- Use supported secret-envelope v2 internally for original admission custody,
  preserving stored formats and containing arbitrary provider diagnostics.
  Byte-key configuration and public admission contracts are unchanged.

- Use current public kernel, audit and outbox participants with authentication
  v2 and authorization v3 values; retain the same native transaction boundary.

- Add exact native managed email-change counter preparation and optional
  `EmailChangeCounterMigrationSource`. Append the selected grant dimension while
  retaining installed constraint expressions, populated allowance and timestamps;
  no existing MFA/browser or verification counter history is rewritten.

- Add durable PostgreSQL fixed-window admission with transactional multi-counter
  charges, authenticated original replay, retained key-rotation continuity and
  explicit tenant/capacity bounds. Fresh installations need no Valkey history.
  Apply the independent DurableCounterMigrationSource before selecting this
  store; existing protected counters and Valkey histories remain unchanged.

- Preserve original code/browser custody through secondary OTP completion
  counter mapping. Select `MFAOTPCompletionCounterMigrationSource` after the
  existing completion/recovery/login-send histories before charging that lane.
  Populated allowances and evidence remain unchanged; browser-flow counters
  remain exclusive to sending. Public OTP verification/session composition is
  still required.

- Prepare anonymous MFA OTP login-send counters against the original browser
  and resolved account while preserving cookie custody and empty journal user
  ownership. Reservation/current checks require the exact registered native
  MFA source; caller-selected subjects are insufficient. Install the forward
  `MFALoginSendCounterMigrationSource` after the selected protected, verification
  and MFA-completion histories. Existing windows, aliases, snapshots and limits
  remain unchanged. Public OTP login sender composition is still pending.

- Retain distinct recovery-code/browser custody through protected MFA counters.
  Install `MFARecoveryCounterMigrationSource` after completion counter history
  before selecting recovery completion; existing allowance and timing persist.

- Preserve original session-bearer custody when preparing protected feature
  counters, including MFA enrollment. Counter preparation still grants no
  authentication authority; the owning workflow performs its primary checks.

- Prepare anonymous native TOTP completion counters from the original signed
  continuation subject and child, retaining opaque code/browser custody and
  protected limits. Reservation and current admission require sealed native
  completion scope. Install `MFACompletionCounterMigrationSource` after the
  protected and registration counter histories; existing evidence is preserved.

- Support original-grant-bound sessionless registration confirmation counters
  through the existing protected coordinator. Restore exact original grant
  identity and freshness without fabricating a session; preserve session-based
  counter behavior. Install the separately allocated forward
  `VerificationCounterMigrationSource` before selecting this lane; existing
  windows, aliases, charges and snapshots are preserved without allowance reset.

- Preserve authenticated password-change hash, session and proof custody through
  protected counter preparation and restoration without renewing its original
  timestamps. Hash-only commands remain rejected; counter preparation does not
  authenticate the proof or grant password-change permission.

- Retain the original native-confirmed activation chain across matching and
  ambiguous-commit reconciliation. Owned journal export binds that chain and
  current eligibility to the same concrete primary owner under one outer
  timeout. Partial custody and invalidated copies deny without renewing expiry.
  The owned native public factory and live composition remain unfinished.

- Bind activated velocity custody to the concrete primary journal through an
  opaque owned connection. Persist acknowledged intent before native work,
  conserve original terminal declarations and deny stale or foreign admission
  without callbacks or cached health. The native public factory and complete
  live composition remain required; this does not activate public traffic.

- Export activated velocity eligibility through this adapter's concrete current
  primary health check. Foreign, expired, invalidated or changed custody denies;
  no caller health callback, cached allowance or timestamp renewal is accepted.
  Native continuity and journaled public-store execution remain required.

- Activate an exact covered, primary-confirmed and native-confirmed velocity
  snapshot under the existing primary writer fence. Retain original cut and
  expiry; record actual activation time separately. Current eligibility checks
  do not widen replay custody, and matching retries preserve all timestamps.
  Invalidation is terminal for that activation and reconciles ambiguous commits
  without clearing counters or lockouts. Install the forward activation
  migration: legacy healthy rows without activation provenance become
  unavailable while their retained facts and windows remain intact. Native
  continuity and owned public-store execution are still required for traffic.

- Restart a live velocity recovery traversal after projection loss with new
  generation-bound custody and zero applied progress. Preserve the original
  expiry, history origin and journal lifetime; stale closure and publication
  cannot survive. Matching retries reconcile successful commit ambiguity
  without erasing successor progress. The applied and publication migrations
  are required. Restart does not activate traffic or authorize native effects.

- Export recorded velocity publication confirmation into exact configured core
  custody without writing or refreshing the primary record. Every use rechecks
  original lease, covered cut and recorded confirmation; stale custody denies.
  Retained lease and coverage checks preserve caller cancellation after primary
  IO. Export remains distinct from native continuity and healthy admission.

- Record the configured native owner's exact covered-cut publication in the
  primary epoch without reopening traffic or extending the original lease.
  Matching retries reconcile commit ambiguity without refreshing confirmation;
  renewal and takeover clear superseded records. Install the additive
  publication migration for confirmation; existing lease/page APIs remain
  usable without it. Confirmation is not proof of present native continuity.

- Export primary-authenticated covered velocity closure through the configured
  recovery graph without renewing its lease or cut. Stable keyed identity binds
  original scope, applied progress and continuous coverage; stale or uncovered
  custody cannot reach the native consumer. Export is not healthy admission.

- Add primary full-window coverage checks to recovery closure. The forward
  coverage migration records journal lifetime in the existing epoch owner;
  unknown historical provenance requires a full-window warmup, while renewal,
  takeover and a new projection boot preserve established continuity. Stable
  cuts alone remain insufficient for native health. Legacy lease/page APIs do
  not require the optional coverage migration.

- Prepare an opaque durable recovery closure in the existing epoch owner after
  all retained changes are applied. Its writer fence rejects new same-scope
  evidence while preserving unchanged terminal replay; renewal or expiry
  invalidates the closure and reopens evidence admission. Matching retries
  recover the original cut after commit ambiguity. Closure grants neither
  historical-coverage proof nor native publication or healthy admission.

- Resume velocity replay from authenticated durable applied progress, preserving
  same-owner renewal while replaying from zero after takeover or a new epoch.
  Corrupt anchors, stale leases and ambiguous commits disclose no cursor;
  unresolved suffix history remains discoverable. Resumption grants no health
  or native-effect authority and requires the applied-progress migration.

- Authenticate original recovery records into issuer-bound public cross-adapter
  custody with privately retained, separately paired issuance capabilities, and
  checkpoint attributable terminal effects in scoped journal order. The opt-in
  forward applied-progress migration preserves populated history and starts
  with no applied authority. Duplicate acknowledgements are idempotent; missing,
  unresolved, corrupt, foreign issuance and stale ownership fails closed.
  Legacy lease/page construction remains supported without owned replay.
  Healthy publication and
  complete native recovery composition remain unfinished.

- Preserve original authenticated velocity attempt identities and fingerprints
  in restricted recovery projections. Use the core's stable replay profile for
  journal insertion and terminal lookup without changing retained digest bytes,
  seals, outcomes or window times. Corrupt history returns no partial page;
  projection grants no counter mutation or healthy-epoch permission.

- Document and exercise public CAPTCHA issuance/recovery with the real audit
  and lifecycle PostgreSQL contributors, including anonymous/admin scopes,
  ambiguous acknowledgement, original response conservation and atomic
  rollback after effect writes. No application-owned effect stores are needed.

- Execute native CAPTCHA current-use checks and atomic terminal finalization in
  the protected coordinator transaction. Reject expired, altered or foreign
  evidence before mutation and commitment. Release only after rollback or
  unanimous primary noncommit proof, including after verifier removal or
  expiry; unresolved and divergent ownership remains retained, never reusable.

- Add native CAPTCHA consuming reservation and exact-generation takeover in the
  existing coordinator transaction. Require committed original issuance and
  complete signed evidence/consumer linkage; conserve expiry and reservation
  time, denying stale lock-wait prechecks and terminal/foreign ownership without
  partially advancing command authority. Domain consumption remains unfinished.

- Preserve signed CAPTCHA consuming custody alongside protected feature
  target/version fields through `MapCaptchaUse`. Authenticate exact native
  plans under selected current verifier configuration without invoking callbacks
  or conflating risk and authorization policies. This construction/admission
  boundary grants no durable consumption or protected-mutation authority.

- Add an opt-in forward CAPTCHA consuming-custody migration preserving issued
  evidence and encrypted responses. Reserved and terminal consuming states
  require complete journal-bound ownership and original-expiry constraints;
  unresolved legacy consuming history fails the upgrade instead of being reset.
  Runtime protected consumption remains under development.

- Add owned public CAPTCHA execution and independently current-authorized
  original-response recovery through the shared coordinator. Bind immutable
  trusted pre-auth, authenticated or administrator flow to the verified caller;
  conserve encrypted original responses across restart and lost acknowledgement,
  without provider reevaluation, new bearers or renewed historical expiry.
  Protected consumption and complete lifecycle/release profiles remain pending.

- Add an independently allocated forward CAPTCHA scope-custody upgrade. Preserve
  populated aliases and serialize new reservations against retained key versions,
  denying omitted keys and disjoint-key races without scanning token history.
  Referenced versions cannot be deleted while retained aliases depend on them.
  Pin version-to-secret commitments and require original reviewed retained
  custody for populated upgrades; omission or same-version secret substitution
  fails closed. Conserve original pending ownership across retained-key additions.

- Add selected immutable CAPTCHA profile authentication, durable all-alias
  reservation and exact-generation rebind, same-Work encrypted issuance and
  primary participant recovery. Preserve replay ownership across domain rollback
  and original database-bound validity. The public issuance executor, complete
  rotation/retirement policy and protected-use workflow remain unfinished.

- Add a separately selected forward CAPTCHA custody migration. Preserve
  committed replay winners, all retained fingerprint aliases/key versions and
  distinct user/anonymous evidence storage independently of payload erasure.
  Installation requires the existing kernel/risk namespace and does not enable
  runtime issuance or protected consumption; native executor work remains open.

- Add token-free native CAPTCHA issuance command mapping for user and anonymous
  flows, strict signed-custody restoration, and separate encrypted original
  response custody. Preserve original aliases, metadata and validity; altered
  command scope or metadata cannot decrypt historical responses. These are
  preparation contracts, not a completed durable CAPTCHA issuance executor.

- Add explicitly selected native administrative lockout start/end contributors
  with current policy and actor-epoch checks, original primary-time freshness,
  exact-version CAS and same-transaction canonical effects. End preserves the
  original interval; selected admission requires attributable domain history.
  Install the new forward domain-version migration and authorization authority
  schema before enabling mutation. Existing profiles remain unchanged; the
  owned workflow executor reads actor epochs and resolves the original committed
  snapshot without caller-written transactions, refreshed retry permits or
  substituting latest state. Canonical risk-service composition remains pending.
  This selected profile requires the authorization authority contract at the
  same revision already consumed by the kernel and core risk module.

- Add forward-only lockout transition storage preserving populated restriction
  versions, original intervals and keyed roots. Native linkage requires a
  canonical opaque record ID and an exact same-tenant start/end command;
  partial custody and inconsistent end state fail. Installation grants no
  transition authority. Native start/end execution and ended-state admission
  remain unfinished; existing interval-only admission stays unchanged.

- Add opt-in current durable lockout enforcement under protected-command locks.
  Active restrictions survive retained-key rotation and counter-window reset;
  unavailable state denies and expiry uses original exclusive primary time.
  Install the forward lockout migration before selecting `EnforceLockouts`.
  Existing counter-only development setup is unchanged. Authorized mutation,
  overrides, recovery routes and complete risk-service composition remain pending.

- Add bounded authenticated velocity change pages under exact live recovery
  custody. Late lower-sequence declarations and post-empty insertions remain
  discoverable without renewing original history or claiming effects/health.
  Install the forward replay migration before upgrading all writers; original
  authenticated history receives bounded native position initialization while
  unsealed legacy history remains unavailable. Renewal preserves continuation
  with its new lease; stale, foreign and takeover custody deny.

- Authenticate complete native velocity intent and terminal history atomically,
  retaining original windows and values and rejecting altered or missing seals
  before readback or replay. Install the new forward integrity migration before
  upgrading all writers. Earlier experimental rows remain unchanged/unsealed
  and fail closed; no automatic backfill blesses unverifiable history. Native
  replay traversal, external-result recovery and health publication remain pending.

- Synchronize velocity intent/result transactions with recovery ownership using
  one scoped database lock held through commit or rollback. Acquisition drains
  overlapping insertions and declarations without losing later evidence or
  renewing history. Cancellation while waiting grants no receipt. Replay scan
  completeness and external effects remain separate unfinished work.
  Upgrade or stop earlier experimental journal writers before relying on drain;
  mixed-version writers do not share this guarantee.

- Add primary database-time velocity recovery leases with one scoped owner,
  monotonic generation takeover, retired-boot denial and exact superseding
  renewal receipts. Initialization records no replay progress or healthy state;
  ambiguous commits grant no custody. Native replay completeness and Valkey
  effect/health publication remain unfinished.

- Atomically retain complete original velocity results and reconstruct historical
  terminal outcomes through `RecordResult` and `ReadResult`. Exact receipt custody,
  persisted scope and every retained alias are rechecked. Conflicting terminal
  declarations, incomplete history and unrepresentable snapshots fail closed;
  matching replay never refreshes observations. Unknown cannot become noncommit
  or authorize redispatch. External-result reconciliation and Valkey replay/health
  publication remain separate unfinished work.

- Persist authenticated ephemeral attempt intent and all retained target aliases
  atomically through `VelocityJournal`. Pending replay cannot redispatch, changed
  intent cannot overwrite its journal, and unknown commits expose no receipt.
  Install the additive `VelocityIntentMigrationSource` and use the updated risk
  dependency. It preserves populated velocity/evidence history without inventing
  snapshots. This does not enable terminal completion, recovery or healthy Valkey.

- Add forward-only `VelocityMigrationSource` recovery storage for keyed ephemeral
  attempts, original snapshots, retained aliases and unavailable-by-default boot
  epochs. Existing evidence and protected-counter migration history is unchanged.
  This is storage support only: native journaling, fenced replay and atomic Valkey
  health publication remain required before enabling the ephemeral adapter.

- Add opt-in native consuming-command preparation authenticated against the
  installed issuer's complete original recovery scope and provider configuration.
  Mismatched policy or retained signing/linkage keys fail setup. Raw scope remains
  only in the opaque in-memory command, not the signed plan or journal; historical
  check times and expiry are preserved. This does not activate domain execution;
  current-counter checks and atomic journal finalization remain required.

- Recheck original protected-counter charge custody and locked current windows
  before domain mutation and final commit. Expired original evidence, missing
  snapshots, changed key history or missing original aliases deny without a new
  charge or allowance reset. Exact takeover and retained-key rotation preserve
  current admission. Lockout/override policy remains separate unsupported work.

- Add opt-in native protected-command counters with primary-time fixed windows,
  saturating counts, retained-key rotation continuity and original command-linked
  snapshots. Replay and exact owner takeover never charge again; denied attempts
  remain charged with their failure audit and receipt. Charge linkage supports
  noncommit reconciliation without claiming a domain commit. Install the additive
  `CounterMigrationSource` after evidence reservation history. Domain admission,
  lockout policy, key retirement and bounded pruning remain pending.

- Reconcile native initiation reservations and terminally release them only
  after unanimous authoritative noncommit proof through the shared coordinator.
  Exact historical custody survives policy changes and expiry without granting
  new use; unknown or mismatched evidence stays reserved. Release, failure audit
  and aborted receipt commit together. Upgrade the coordinator dependency before
  enabling recovery; domain apply/finalize and phone orchestration remain pending.

- Add native initiation reservation and exact-generation takeover through the
  sole identity coordinator. Signed use, current risk policy, complete stored
  linkage and post-lock primary expiry are checked before ownership; missing or
  conflicting custody cannot create a journal or durable command prefix.
  Historical issuance replay preserves its original response after legitimate
  reservation/terminal states. Install the reservation migration and upgrade
  the executor before enabling this profile. Protected domain execution and
  completion's OTP/capability phases remain unsupported.

- Add the forward-only reservation-state migration after the existing issuance
  history. Populated legacy and opaque evidence retains its original encrypted
  response and expiry; ownership is initially absent and is constrained to one
  complete same-tenant command/fingerprint/generation binding. This provides
  the journal schema, not executable reservation or consumption authority.

- Accept the canonical production audit contributor alongside the original
  explicitly supported v1 composition identity. Foreign contracts, owners and
  versions remain rejected; production audit/outbox effects share native
  issuance, rollback and original-response recovery.

- Add the official authenticated issuance executor and private primary original
  response resolution. Same-Work issuance, exact-intent replay and retained-key
  rotation preserve original references and expiry; conflicting, pending,
  denied and corrupt histories cannot restart providers or disclose candidates.
  Consumption and complete risk-service behavior remain unfinished.

- Add the native issuance contributor: database-time issued evidence and
  encrypted original-response custody commit atomically with required protected
  audit, lifecycle and command receipt. Locked recovery preserves pending state
  on positive or inconsistent native evidence instead of inferring rollback.
- Use opaque command IDs for new evidence aggregate identities so audit and
  lifecycle projections do not reveal private keyed intent digests. Append the
  issuance-identity migration while preserving existing install bytes and
  legacy encrypted rows; new compositions select the complete forward history.
- Add the signed native evidence-issuance command schema and exact-intent record
  mapping, preserving original evaluation validity and purpose separation.
- Add scope-bound encrypted original-response custody with retained wrapping-key
  rotation, plus the forward-only issued-evidence migration source. Durable
  execution, recovery and one-use consumption remain in development.
