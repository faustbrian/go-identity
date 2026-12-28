# Changelog

## Unreleased

- `RecoverPendingCounter` resolves a pending attempt the journal holds
  under a different fingerprint than the caller's rebuilt command, such as
  after a policy flag change altered its dimensions. It reads the native
  receipt by the journal's recorded binding, admits the binding as history
  under any flag setting, and retains only a complete committed receipt;
  otherwise the row stays pending. The rebuilt command still gets
  `risk.ErrInvalidCounterCommand` and no result; a retry with the original
  command gets its committed result. A recorded binding this configuration
  can never plan, such as one naming a removed key version or a changed
  profile, returns `risk.ErrInvalidVelocityRecovery` and its row stays
  pending. Previously such a row was refused on every retry and stayed
  pending.
- Restore and pending recovery admit SSO discovery history while SSO
  discovery is off (`risk.Policy.AdmitHistory`), so turning it off no longer
  stalls a tenant's velocity recovery.

- Restore admits journal history under the dimensions any setting of the
  policy's narrowing flags prepared (`risk.Policy.AdmitsHistoryDimensions`),
  so turning passkey or OAuth discovery, or OAuth proxy forwarding, on or
  off no longer refuses earlier history and stalls velocity recovery. Live
  commands still follow the current flags.
- Fix: identifier-free discovery commands are planned. risk freezes SSO
  discovery, and passkey or OAuth discovery without an identifier digest,
  to tenant, network and device; the owner re-admitted the operation's
  four-dimension profile and refused them with ErrInvalidCounterCommand,
  both for live commands and for their journal history at restore. Both
  checks now use `risk.Policy.AdmitsCounterDimensions`, which still
  refuses any dimension list the policy never prepares.
- Add `TopologyClusterReplicated`: `TopologyCluster` with exactly one
  online replica per primary. Each shard keeps the replicated-primary
  contract on its own connections: the replica's lineage, offset and lag
  are profiled with the shard's frozen slot ownership, every write waits
  for `WAIT 1` on the exact connection, and a role or lineage change, such
  as a failover, retires only that shard. The next `CheckTopology` rebuilds
  the map onto the promoted primary once the epochs moved forward. A
  primary without exactly one connected replica refuses the map.
  `ClusterHosts` must list every replica's hostname as well as every
  primary's (up to 128 hosts), so the rebuild can admit a promoted
  replica; a map whose replica announces an unlisted host is refused.
- Bind a routed cluster shard's continuity to its own node, config epoch
  and frozen slots. The cluster's current epoch is global, so another
  shard's failover or migration raises it; only a decrease now retires
  the shard, where an increase used to retire every shard.
- Add `TopologyCluster`: a multi-shard cluster of primaries without replicas.
  `CheckTopology` reads a frozen slot map from the configured seed: every
  slot owned by exactly one connected primary, each announcing a DNS
  hostname verified against the configured trust, with no replicas,
  failing nodes or migrating slots. Each decision runs as one EVAL on the
  primary owning its one hash slot; a plan whose keys span slots fails
  before IO. A redirect, a failed profile or lost continuity retires only
  that shard and marks the map stale. Only the next `CheckTopology` may
  rebuild the map, after full re-verification and only when the cluster
  and node epochs moved forward; a shard profile refusal at that check
  stales the map even without decision traffic. Operations before the
  first map are unavailable. `VelocityRecoveryConfig.ClusterHosts` is
  required for this topology: shards are admitted only when they announce
  one of those hostnames, so the credential never reaches a host a member
  merely announces. Resharding windows are outages for the shards they
  touch; reshard during maintenance.
- Add `ReplayHorizon`, the one-hour life of the velocity probe and replay
  keys the mutation and recovery replay scripts write.

- Tolerate a PostgreSQL-stamped replay boundary up to
  identity.MaximumStampLead ahead of Valkey TIME when judging replay
  publication. Lease expiry is unchanged.

- Add `VelocityRecovery.CheckTopology`: one bounded, read-only probe that
  refuses an endpoint not matching the selected topology profile without
  retiring the owner, so startup and readiness can fail early. Results are
  single-flighted and reused for 5s.

- `GlobalCompromiseCheckpoint.Observation` returns the observation sealed by
  this store's native owner, released only after the marker read and the
  post-read bracket succeed. Its accessors report the sealed values.

- `GlobalCompromiseCheckpoint.ObservedAt` returns the primary UTC time of the
  authenticated check made before the native marker read, a lower bound on
  the observation. A checkpoint now requires a primary-timed eligibility; an untimed one
  fails closed.

- `ErrOutcomeUnknown` and `ErrUnavailable` now report the v1 contract
  identities `identity/risk/valkey:outcome-unknown` and
  `identity/risk/valkey:unavailable`. Match them with `errors.Is`, not by
  message.

- Add `VelocityRecovery.CheckpointGlobalCompromise`, the ephemeral store's
  subordinate observation for one global-compromise cascade: the journal's
  current published boot epoch proved healthy by the read-only marker check.
  It fails closed (no checkpoint) on a missing, unhealthy or unreachable
  marker and writes no Valkey state; the identity/risk owner reconciles it
  into its one acknowledgement.

- Keep a caller's own cancellation or deadline during the replicated-primary
  WAIT after a read-only script (current check, pending-recovery read) as that
  caller's outcome instead of retiring the shared owner for every tenant. After
  any script that can write, every WAIT failure, including the caller's own
  cancellation or deadline, still retires the owner. A lost or cancelled reply
  from a write-capable script now also retires the replicated owner, so a later
  read-only recovery cannot admit a possibly committed, unacknowledged attempt.

- Select a fixed single-shard cluster primary with original node and epoch
  continuity, bounded exact all-slot ownership and no replicas. Cross-slot
  requests fail before IO. A positive MOVED, ASK, TRYAGAIN or CLUSTERDOWN reply,
  migration, reset or epoch change retires the owner without following, retrying
  or renewing retained evidence; transport loss and caller cancellation remain
  per-operation unknown outcomes. The `valkey-tls-cluster` testenv service runs
  the live profile test. Existing standalone and replicated-primary selections
  remain distinct and unchanged.

- Add explicit single-replica `replicated-primary` selection without changing
  standalone behavior. Retain original server and replication lineage, require
  bounded same-connection acknowledgement after each atomic native operation,
  and deny observed lag, link, role or continuity loss without reconnecting,
  renewing evidence or erasing an already acknowledged commit. Automatic
  failover, Sentinel and cluster routing remain unsupported.

- Explicitly recover complete original native commits after durable retention
  rollback using the original activated primary connection. Read-only receipt
  lookup shares current marker/time/continuity authority and cannot resend,
  refresh expiry or promote missing, pending, foreign or explicit Unknown state.

- Explicitly recover complete original native commits after durable retention
  rollback using the original activated primary connection. Read-only receipt
  lookup shares current marker/time/continuity authority and cannot resend,
  refresh expiry or promote missing, pending, foreign or explicit Unknown state.

- Restore missing configured counter roots from acknowledged original journal
  snapshots during fenced recovery even when aliases survive. Conflicting
  aliases still deny; replay, counts and original expiry are not renewed.

- Bind the ephemeral counter adapter to the current public risk contracts;
  fixed-window charges and provider-failure policy are unchanged.

- Expose read-only current health for the original activated primary journal.
  Checks require exact native confirmed custody, server time and transport
  continuity, with fresh primary eligibility around native IO. No counter
  command, intent, marker repair or expiry renewal occurs; the observation is
  momentary and cannot replace per-effect admission. Lost, foreign, expired or
  closed custody denies without granting recovery or retry authority.

- Permanently stop native admission and cancel owned work even when shutdown
  starts with an already-canceled or expired context. Previously issued counter
  handles cannot continue mutation after that shutdown. The original context
  error remains attributable; a later bounded Close can finish joining cleanup.

- Add an owned standalone TLS recovery owner and journal-fenced counter factory.
  Credentials and trust are copied; native issuance stays private in one core
  graph per transport lifetime. Replacements cannot adopt old activation.
  Original primary custody supplies every current check and journal result;
  errors preserve committed outcomes while denying admission. Explicit shutdown
  cancels all copies without closing primary resources. Joint PostgreSQL/native
  composition, other topology profiles and release verification remain pending.
  Clone bounded TLS cipher/curve preferences and reject unsupported callback,
  certificate, ALPN and ECH inputs so post-construction caller mutation cannot
  change native handshake policy.
  Require bounded serialized PEM trust instead of opaque caller trust pools,
  excluding retained certificate references and unbounded pool constraints.

- Check current-primary eligibility and exact native confirmed custody without
  counter writes, marker repair or expiry renewal. This private check denies
  primary terminal replay after marker loss; concrete public composition remains
  unfinished.

- Bind private native debit to configured current-primary eligibility and the
  exact original confirmed marker. Recheck primary eligibility after the effect;
  later failure denies admission while preserving acknowledged commit truth.
  The journal-fenced public store remains unfinished.

- Exercise the private admission path against a real TLS standalone Valkey
  server, including immutable replay, concurrent debits and missing-marker
  denial. Primary custody is simulated; public composition is not activated.

- Retain an opaque configured-native acknowledgement only after exact marker
  confirmation, bounded transport continuity and final primary checks. Lost,
  late or substituted IO exposes no acknowledgement and never resends. This
  checkpoint does not activate the public counter store or publish primary
  healthy state.

- Separate explicit recovery fence initialization/renewal from per-record
  restoration. A disappeared live fence now denies restoration without writes
  or acknowledgement instead of silently reinstalling it. Initialization
  retains configured scope and current primary checks before and after IO;
  it does not authorize resumed applied progress or public activation.

- Require the exact independently retained confirmed marker before native
  debit or replay; reject historical epoch-only requests. Bracket each effect
  with bounded read-only primary/noeviction/run-identity checks, retaining the
  original eviction baseline and denying after observed profile loss even if
  old metadata returns. Preserve attributable committed outcomes on later
  profile failure while denying admission. Credentials now require INFO.
  These private checks do not complete reset continuity or public activation.

- Confirm only an exact existing published native cut after configured primary
  recorded-confirmation checks. Preserve every original field, counter and
  exclusive expiry; matching retries do not write and missing markers are not
  repaired. Ambiguous effects never trigger resend. This private checkpoint
  does not establish all-counter continuity, public activation or readiness.

- Publish exact primary-covered cuts under an existing original native replay
  fence, preserving keyed cut identity, applied position, coverage and expiry.
  Matching retries do not rewrite state; stale, lost or conflicting fences and
  ambiguous effects expose no publication custody. Bare epoch and merely
  published markers cannot debit. The private mutation engine requires a
  structured, non-expired confirmed marker; paired primary confirmation and
  the production writer of that marker remain unimplemented.

- Reconstruct native restore plans from owned authenticated original history,
  including retained aliases and dimension-addressed snapshots, without a new
  command or raw attempt. Reject unresolved history and missing retained keys.
  Read through the configured public journal verifier rather than a private
  cross-module import; foreign, unconfigured and stale ownership exposes no plan.
  Private native recovery retains its own issuance, derives the matching journal
  verifier, and acknowledges committed history only after exact fenced restore
  and a final primary ownership check. Failed effects expose no acknowledgement.
  Explicit noncommit requires fenced native absence: conflicting/unresolved
  attempt roots or retained directory linkage deny without writes or TTL renewal.
  Public activation and joint primary/native healthy publication remain pending.

- Use the core stable replay identity matching retained PostgreSQL attempt
  bytes, independent of preparation time and dimension-key rotation. The new
  private `irv2` layout rejects old markers rather than silently treating them
  as reconstructible history. Original-intent conflicts remain non-debiting;
  authenticated recovery composition and public activation remain unfinished.

- Add private native recovery fencing and committed-snapshot restoration.
  Exact owner/generation and logical expiry reject stale recovery effects;
  restoration preserves cumulative counts, original windows and replay expiry
  without debit or healthy publication. Journal composition remains pending.

- Wire the private standalone counter transport to the native client with
  verified TLS, bounded physical connections, pre-allocation response framing,
  cancellation and joined shutdown. Ambiguous outcomes never trigger resend;
  acknowledged cancellation errors preserve outcome without leaking diagnostics.
  Public activation, recovery and real-server interoperability remain pending.

- Add private bounded RESP2 framing that rejects hostile length declarations and
  partial frames before an allocating client parser can receive their headers.
  Native client wiring and real-server proof remain pending.

- Add the private native multi-dimension fixed-window Lua debit: preserved
  logical roots across retained digest versions, original replay snapshots,
  exact window boundaries, bounded replay capacity and pending-result fencing.
  Offline script execution is covered; real Valkey and recovery remain pending.

- Add private bounded dispatch classification: no retry after ambiguous transport
  outcomes, preserved commit truth after cancellation, and no positive admission
  from unhealthy epochs. Real Valkey transport and mutation remain unfinished.

- Add bounded preparation for native ephemeral risk commands: exact retained
  key/policy custody, keyed same-slot tenant partitions, immutable replay
  identity and strict post-mutation reply validation. Native counter mutation,
  journal-fenced recovery and public store construction remain unavailable.
