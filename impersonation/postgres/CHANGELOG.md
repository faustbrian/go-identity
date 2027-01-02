# Changelog

## Unreleased

- Every time range check bounds the year in UTC. A time inside year 9999
  only in its own zone, which is year 10000 in UTC, is now refused like its
  UTC instant. Behaviour is unchanged for UTC inputs.

- Configurable quorum and direct-start readers decode status-revoked grants.
  Every reader, current quorum, inventory and reason retention, uses the
  status-aware projection whenever the status revocation history is
  installed, whatever the service selected, so a status-revoked grant
  never makes a grant or a whole tenant unreadable after the selection
  changes.
- Status-origin revocation now covers configurable quorum and direct-start
  grants. Add `NewConfigurableQuorumServiceWithStatusRevocation` and
  `NewDirectStartServiceWithStatusRevocation`. The status contributor proves
  each reached grant's whole lineage against that grant's own required
  approvals, so grants from before a quorum change or a switch between
  direct start and approval-based profiles are revoked in the same pass and
  never delay a ban. `StatusRevocationMigrationSource`
  gains versions 20-22, which widen `status_revocations.before_version` to
  1..34 in three steps (NOT VALID, VALIDATE, drop the fixed-one check) so no
  step scans under an exclusive lock.
- Add `UserAnonymizeReasonContributor`, the identity/impersonation user
  anonymization consumer. It erases the encrypted reasons of every terminal
  grant that names the user, and never denies or revokes a grant. A live grant
  keeps the scope pending until it expires or is decided, and a grant with a
  held participant keeps it pending and held. `Resume` is the bounded
  scheduled pass over pending scopes; `CheckSchema` refuses a reason predicate
  replaced without the anonymization branch. `UserAnonymizeReasonMigrationSource`
  installs its storage in its own namespace and refuses any chain narrower
  than v1-v13.
- Judge across clocks: the actor's password+TOTP session and its TOTP age
  are judged at the session's deadline instant when a command prepares or
  applies on database time, and the acceptance window on the accepting
  service's clock. The start preflight, derived use, self-stop and the
  direct and configurable status projections judge database-stamped
  approval decisions, activation starts and stored expiries at
  `identity.DeadlineInstant` of the application clock. A stamp up to
  `identity.MaximumStampLead` ahead is admitted; one further ahead is still
  refused. Requires the root and session releases with `DeadlineInstant`,
  `Session.DeadlineInstant` and `GetResult.Validate`.

- Revoke every fixed-one grant and active derived session of a suspended or
  banned actor or target inside the original status Work. Use is denied at
  once, the terminal cause is recorded per grant, retries return the original
  receipt and a later restore cannot revive the grant. Opt in through
  `NewServiceWithStatusRevocation` and `NewStatusRevocationContributor`.
  Only authority live at the status change is revoked; expired history keeps
  its Expired state. It needs a fixed-one-only database, and reason erasure,
  inventory and current-quorum reads must run from the status-aware service;
  configurable-quorum and direct-start services fail closed on a
  status-revoked grant. Resolve an Unavailable status change after a lock
  conflict with approve, start or deny through RecoverUserStatus.

- Add opt-in approved Start admission after original-session, stored-grant
  and exact target/scope authorization, before retained-key or receipt reads
  on both first attempts and retries. Existing direct-Go Start is unchanged.

- Add explicit versioned terminal reason retention with bounded tenant scans,
  native participant legal holds, atomic one-way custody erasure and preserved
  safe lineage, approval-quorum projections and original command receipts.

- Add opt-in, tenant-scoped exact actor/target search with filter-bound
  continuations and independent online index migrations.

- List safe tenant-local grant and derived-session metadata through the
  current ordinary administrator and an acknowledged primary access audit.

- Recover the exact original stopped Grant under separate private permission
  without changing child Stop or replacing the checked ordinary parent.

- Recover the original typed active Grant and historical child metadata with
  separate private-result permission. Start's original reveal-once delivery
  stays independent; historical recovery never restores a bearer or CSRF.

- Read current typed quorum and its exact stored version in one authorized
  snapshot. Natural expiry does not advance the version. The existing Go and
  HTTP quorum responses are unchanged.

- Opt in to an exact typed denied Grant result with separate private-policy
  permission. Preserve any original partial approvals and the original
  deadline without changing receipt-only recovery or HTTP.

- Opt in to the full native typed revoked Grant with an explicit private
  result policy. It returns the original history without changing revocation,
  receipt-only recovery or HTTPS disclosure.

- Return the exact post-command quorum from a keyed Approval or authorized
  recovery. Later approvals do not change the historical result. The native
  projection includes decision metadata, not private approval reasons, and
  preserves the existing native policy's range of one to 32 reviewers.

- Return the original typed pending Grant from a committed keyed Request or
  authorized recovery, even after subsequent grant transitions. Receipt-only
  and HTTP callers keep their existing contract.

- Add an opt-in keyed direct Start for an explicitly selected no-approval
  policy. It creates one bounded marked child and no approval record, retains
  its original receipt across retries, and uses the existing online authority,
  independent revoke, self-stop, audit and lifecycle owners. The forward-only
  v12 schema preserves previously installed migration histories.

- Correlate a distinct reviewer's approval with its exact original grant,
  predecessor and reason. Same-key recovery keeps the original decision
  after later approvals. Fixed-one policy now receives the exact grant ID.
  Expose the native approval quorum so transport cannot misstate the result.

- Correlate pending grant requests with an idempotency key. Exact retries
  recover the original grant and never refresh its preparation or issue a
  child credential. Optional transport admission uses the current ordinary
  administrator and runs before key lookup or mutation.

- Select a durable quorum of distinct reviewers. Keep a grant pending
  until its exact configured threshold is met, preserve the original
  receipts, and require every reviewer to remain current at Start and Use.
  Support version-bound self-stop, partial denial and administrative revoke.
  Reconcile interrupted commands using the original grant's quorum even after
  the currently authorized policy changes its threshold.

- Read the quorum and safe approval metadata for one exact grant using an
  explicitly authorized, fresh ordinary administrator over the Denial profile.

- Add opt-in distinct-administrator denial of an exact pending request.
  Preserve the private reason, exact replay and one terminal effect across
  current and predecessor approval/revocation writers.

- Add native keyed Start over the existing durable request-key owner. Only the
  acknowledged original execution can deliver the child secret pair; exact
  retries and restart recovery disclose only the original command result.

- Add opt-in impersonated self-stop with a separate child CSRF proof. Resume
  only the caller's original still-valid parent session, without issuing a
  bearer, and recover the exact terminal receipt after restart.

- Add opt-in administrator revocation of pending, approved or active grants.
  Keep old approval and activation writers from reviving a revoked grant,
  and recover the original terminal receipt without disclosing the reason.

- Add an opt-in PostgreSQL activation history and one derived credential per
  approved grant. Check current actor, target, approval and parent authority
  on every use. Keep raw bearers out of storage and do not reissue on replay.

- Add opt-in PostgreSQL pending impersonation requests and one exact approval
  by a different password-plus-TOTP administrator. Keep grant, decision,
  retained receipt and successful audit/outbox effects atomic.
- Encrypt both reasons, fence original requester authority, and recover the
  exact result without reopening the grant or issuing a session.
