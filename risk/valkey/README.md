# Ephemeral identity risk — Valkey

**Development checkpoint, not a release-complete risk adapter.** The module targets
Go 1.27. The owned Authentication risk prerequisite and public OTP Send are not
complete. An owned journal-fenced store is available; there is no healthy default.
Joint real PostgreSQL/native recovery and full release verification remain pending.

## Explicit pending known-commit recovery

If native mutation commits but primary result retention fails, preserve the
original `CounterCommand` and known result. Ordinary `Mutate` still refuses
pending history and never resends. While the same owner, activated journal and
exact native receipt remain current, explicitly call
`native.RecoverPendingCounter(ctx, connection, originalCommand)`. Pass the same
opaque connection from the PostgreSQL owner's `OwnedJournal`; applications
cannot supply a result, marker, replacement epoch or recovery callback.

The native owner reads only the original complete committed replay, using its
exact current confirmed marker, server time and transport continuity. The
primary authenticates the original sealed intent and retains through that same
row's existing `RecordResult` transition. No lock spans native IO. Repeating an
acknowledged recovery is exact and idempotent while native history survives;
ordinary authenticated terminal replay remains the normal subsequent path.

Missing/pending native history, missing primary intent, mismatched fingerprint,
foreign owner or invalidated/expired custody deny. Explicit primary Unknown and
noncommit remain immutable. Absence is never proof of noncommit or resend
permission. Neither counters, native replay TTL nor original snapshot times are
renewed. A known result accompanying a later error must be preserved, but that
error denies use. Success is historical result retention, not credential or
freshness authority; the core must consume the original post-state and freshness.
One configured native Timeout bounds the entire crossing, with original caller
cancellation/deadline retained. Existing `Close` and primary pool ownership apply.

The selected integration proof uses real PostgreSQL and standalone TLS Valkey,
including actual terminal-write rollback, same-row recovery and original replay
without another debit. Other topology/loss profiles and complete W2 qualification
are separate; this operation does not resurrect health after loss or restart.

## Owned public composition

`NewCredential` copies bounded native authentication input. Construct
`NewVelocityRecovery(VelocityRecoveryConfig{...})` with explicit canonical DNS
`rediss` endpoint, verified TLS trust, namespace/replay key, policy/digest keys,
100ms–10s timeout, 1–200 slots and `Topology: "standalone"`. Configuration and
credentials are redacted, immutable after copying and non-serializable. No
network IO or native health is established by construction. Alternatively select
`Topology: "replicated-primary"` for the fixed primary plus one online replica,
or `Topology: "cluster-single-shard"` for the fixed all-slot cluster profile below,
or `Topology: "cluster"` for the multi-shard profile below, or
`Topology: "cluster-replicated"` for the same profile with one replica per primary.
Sentinel, automatic failover and other cluster profiles are rejected, not
approximated; an empty topology remains invalid.
Call `CheckTopology(ctx)` at startup and from readiness. It runs the same
read-only profile script once, on its own connection bounded by
min(Timeout, 2s), and refuses an endpoint that does not match the selected
profile (for example a standalone profile pointed at a primary with replicas)
with an error matching `ErrUnavailable`. It never retires the owner; the first
operation against a mismatched endpoint does. Concurrent calls share one probe
and a result is reused for 5s, so readiness polling cannot storm the endpoint.
The supported TLS client profile copies trust and bounded cipher/curve
preferences. It rejects custom clock/entropy, verification, certificate and
session callbacks, client certificates, ALPN and ECH rather than retaining
caller-owned work or allowing later caller mutation to change a handshake.
Supply `TrustPEM` (1–65536 bytes, at most 32 header-free CERTIFICATE blocks,
with only whitespace between blocks); `TLS.RootCAs` must be nil. Parsed trust
roots are fully owned, with no opaque pool constraints or caller certificate
references. Certificate syntax is validated at construction; TLS enforces
chain and hostname validity. Changing trust requires a replacement owner.

The owner creates exactly one existing core custody graph and retains its native
issuance capability privately. `PrimaryAuthorities` returns only that graph's
journal issuer and native verifier for concrete PostgreSQL recovery configuration.
Copies share the same transport and shutdown lifetime; a replacement constructor
creates a different graph and cannot adopt its predecessor's activated connection.
The same owner performs `Fence`, `Restore`, `Publish` and `Confirm`; these wrap
the existing bounded native operations without application effect/checker callbacks.
The primary adapter still owns acquisition, history, coverage, confirmation and
activation. This public surface is not replacement application-written orchestration;
the complete reference recovery workflow remains platform work.

After primary activation, pass its inferred opaque `OwnedJournal(ctx, healthy)`
output to `native.OwnedCounterStore(ctx, connection)`. Applications cannot name
the internal binder or substitute a separately selected chain. The factory
derives the exact original chain through its own verifier and binds only its
configured command validation, read-only current check and atomic native effect.
One outer timeout bounds each composed store operation. Construction does not
inspect/debit native counters or promise health; every operation checks current
primary eligibility, original expiry, exact confirmed marker and continuity.

For a momentary readiness observation, pass that same opaque connection to
`native.CheckCurrent(ctx, connection)`. One outer native timeout bounds original
graph/namespace authentication, current primary eligibility and read-only
confirmed-marker/server-time/transport-continuity checking. Current primary
eligibility is checked again after native IO. Nil/canceled contexts, zero or
foreign journals, closure, lost markers and expired original custody deny.
The operation prepares no counter command and performs no intent, replay or
counter access, marker repair, TTL renewal or evidence issuance. Do not cache
success as traffic authority; native mutation independently checks its effect
boundary. A positive observation is not full reference-server readiness.

Acknowledged intent precedes any effect. Original receipt callbacks conserve
terminal outcomes, and terminal replay never redispatches. Pending/unknown or
changed original intent denies without retries; an acknowledged commit survives
later errors, which still deny positive admission. Primary transactions finish
before native IO. Call `Close(ctx)` on the recovery owner even after later
composition fails: it cancels all copies, closes idle connections and joins
active cleanup under the caller/adapter bound. It never closes the primary pool.

## Current behavior

The native owner can check current eligibility without dispatching a debit.
It authenticates the existing healthy custody, reads only the exact confirmed
marker under bounded server-time and transport-continuity checks, and rechecks
current primary eligibility afterward. Missing, altered, expired or merely
published markers deny; the check never repairs state or renews expiry. This is
the required native check for journal terminal readback, not permission to resend
pending/unknown attempts. Atomic debit independently
rechecks the exact marker at its effect boundary.

Private command preparation accepts only authentic core ephemeral commands
whose immutable policy identity and every retained digest key match the local
configuration. It rejects protected-command authority and zero epochs.

All keys of one atomic command use a single HMAC-derived tenant hash tag.
Deployment namespace and tenant are framed separately; dimension aliases retain
the core's versioned keyed digests. Keys contain no raw destination, network,
device, tenant or attempt. Core `VelocityReplayIdentity` preserves PostgreSQL
uint64-framed attempt bytes and binds tenant, operation, phase and
attempt independently of the changing intent fingerprint, so changing input
cannot evade conflict detection by selecting a new replay key.

The private physical layout is now `irv2`, separating it from the never publicly
activated `irv1` raw-attempt-derived layout. Old health/replay keys cannot enable
or reconstruct this profile; there is no fallback or automatic migration.
Both adapters must select the same stable namespace and replay key. This byte
compatibility does not authenticate history or complete recovery composition.

The dedicated namespace key must remain stable across dimension-key rotation.
Missing retained aliases fail preparation. This check does **not** prove
historical retirement or make a new epoch healthy. A tenant's multi-dimension
decision requires co-location; per-dimension sharding is not an atomic fallback.

Strict private reply decoding requires the exact fingerprint and complete ordered
post-state, canonical bounded decimal integers, exact window duration and
original server observation. It never samples a new clock. Malformed, foreign,
partial or imprecise numeric replies return `ErrOutcomeUnknown` without positive
facts; only a complete explicit noncommit declaration returns noncommit.

The private dispatch boundary rejects invalid/cancelled inputs before IO,
derives a 100ms..10s bound without extending the caller's earlier deadline,
requires an independently retained exact confirmed marker, and sends one
prepared mutation plan exactly once. The atomic script compares the complete
marker before returning even an old replay; epoch-only requests are rejected.
This private input is not a public authority constructor. Transport errors and incomplete
acknowledgements are unknown, with redacted diagnostics and no retry. A complete
acknowledged commit remains committed after cancellation or expiry of the
adapter's own deadline; the accompanying error prevents clean admission even
when the caller's longer deadline is still live. A complete pre-write
unhealthy-epoch response is noncommit plus unavailable, never clean admission.
Current dispatch tests replace the
transport boundary; they do not prove a Valkey script or real server mutation.

The private owned current-admission crossing authenticates a genuine core
command against its configured layout and the exact tenant/namespace recovery
chain. It checks the distinct current-primary eligibility before native IO,
derives the original confirmed marker without caller-selected time or epoch,
and rechecks primary eligibility after the effect. It invokes no replay-only
checks after activation. A later primary failure preserves any acknowledged
effect while denying admission; it never retries or renews custody. This is not
a standalone public store: the owned factory binds this crossing to the primary
journal and conserves its original result afterward. The Reference composes
the joint recovery through `reference.StoreConfiguration.Velocity`
(`ComposeStores`, then `RecoverVelocity`) and proves velocity admission on live
TLS Valkey for the standalone, replicated-primary and cluster-single-shard
topologies, with fail-closed loss for the latter two.

## Private native transport

The private native transport sends the exact embedded EVAL through
adapter-owned synchronous RESP2 IO. It validates a canonical `rediss` DNS endpoint,
explicit credentials, verified TLS 1.2 or newer and caller-owned trust roots,
then clones the TLS configuration. Construction performs no IO or health
publication. Credential formatting is redacted and serialization is rejected.

One physical connection and one command owner per slot enforce the configured
1..200 connection bound. Capacity waiting, dialing, TLS, startup and EVAL share
the caller's earlier deadline or the configured 100ms..10s limit. Cancellation
closes blocked IO; shutdown permanently rejects new work, cancels active work,
closes idle connections and joins its cancellation callbacks within its bound.
There are no background client workers, discovery, redirects, transparent
reconnects, caching or automatic mutation retries. A later explicit operation may
open another connection to the same endpoint, under the original immutable
continuity baseline; known terminal loss denies before another dial.
AUTH must receive exact success; HELLO 2 must confirm RESP2 and the explicitly
selected standalone or cluster mode before any EVAL. Request encoding is
binary-safe and bounded to 32768 bytes before allocation. The bounded RESP2
reader protects startup and mutation replies before decoding. Complete acknowledged outcomes
survive late cancellation, but cannot grant timely admission.

Each effect is bracketed by two bounded read-only profile EVALs on that same
owned connection. The default standalone profile reads selected `INFO` sections
and requires a primary with no connected replicas, `noeviction`, a nonzero server run ID and
a canonical eviction counter. Credentials therefore also need permission for
`INFO`; inability to read the profile fails closed. The first eligible run ID
and eviction count remain fixed for the transport's lifetime. Reconnects and
old metadata returning cannot replace the baseline. Once acquired, any observed
profile uncertainty/loss is terminal for that transport. In-flight operations
recheck this shared condition after cleanup. An attributable mutation reply
survives a later profile failure, but the error prevents clean admission.
These are three EVALs total (two read-only and one effect), never a mutation
retry, all under the original operation deadline.

### Explicit replicated-primary profile

`TopologyReplicatedPrimary` selects one configured primary with exactly one
online normal replica. Every decision still uses one complete same-slot EVAL;
cross-slot plans fail before IO. The profile additionally requires no coordinated
failover, a canonical primary replication ID, bounded replication offsets, and
replica acknowledgement lag of at most one second. A role, link/count, lineage,
eviction or boot change observed after the initial baseline permanently retires
that owner. Returning old metadata cannot heal it or initiate another connection.
No discovery, Sentinel, cluster routing, MOVED/ASK follow or implicit retry exists.

After the effect, `WAIT 1` runs on that exact owned connection, using only the
remaining original deadline and a nonzero millisecond timeout. The complete
replica acknowledgement and second profile check are both required. A complete
Lua committed reply remains original historical commit truth if the later WAIT
fails; the error denies admission and does not permit another debit or turn that
truth into retryable Unknown. Lost effect replies remain unresolved as before.
After any script that can write, every WAIT failure retires the owner for
every tenant, including the caller's own cancellation or deadline, because the
write's replication stays unproven. Only after a read-only script (current
check or pending-recovery read), which has no write for WAIT to prove, does the
caller's own cancellation or deadline return that caller's context error and
leave the shared owner serving other callers. A lost or cancelled reply from a
write-capable script also retires the owner: the script may have committed
without any acknowledgement, and no later read can prove its replication.
Neither WAIT nor profile checks renew marker, replay, counter or evidence expiry.
The original current PostgreSQL eligibility and native confirmation remain
mandatory; replication never supplies another authority or durable lockout.

[WAIT](https://valkey.io/commands/wait/) acknowledges preceding writes from the
same client connection. It does **not** make Valkey strongly consistent or safe
to fail over, so this profile never adopts a promoted replica. A new recovered
owner and original primary replay are required after observed loss. These INFO
samples also retain the existing limits on unobserved selective loss between
reads. Supported atomicity is the single primary's Lua operation, not a
transaction spanning nodes or durable acknowledgement from every storage layer.

`TestReplicatedPrimaryLiveValkey` exercises the public native recovery/store
against the repository's isolated TLS Valkey 9.1 primary/replica fixture: original
restoration and expiry, matching replay, concurrent atomic debits, current/marker
denial and explicit replica detachment followed by terminal admission denial.
Primary custody is simulated in this native test; it does not prove PostgreSQL
composition, automatic failover, cluster routing or complete W2 qualification.

### Explicit single-shard cluster profile

`TopologyClusterSingleShard` is one configured primary owning all 16,384 healthy
slots, with no replicas and at most one empty connected primary peer. This is
not a seed, routing client or multi-shard profile. Each complete native decision
still uses one same-tenant hash tag and one atomic EVAL; cross-slot construction
fails before dialing. The endpoint must directly serve the selected all-slot
owner. Another node, partial ownership, migration or multi-shard view denies.

The read-only native profile additionally checks bounded `CLUSTER INFO`, `MYID`
and `NODES` facts. It freezes original node identity and current/configuration
epochs; legal initial zero epochs remain original rather than being replaced.
The membership bound precedes the at-most-two-node view, and only closed scalar
facts leave the script. Existing 128-byte element and full-frame bounds remain
unchanged. Credentials must permit those three read-only cluster subcommands
in addition to the existing native operations.

A positive `MOVED`, `ASK`, `TRYAGAIN` or `CLUSTERDOWN` reply, detected before
redaction, permanently retires that owner, as does a reset, node or epoch change
seen by the next profile check. These replies are redacted unknown outcomes, not
noncommit declarations, alternate endpoints, ASKING or automatic retries.
Transport loss and caller cancellation stay per-operation unknown outcomes, as
in standalone; they do not retire the shared owner for other tenants. Current primary journal eligibility, exact native confirmation,
original replay and expiry retain their owners. No cache authority, durable
lockout, new evidence lifetime or replication guarantee is added.

`TestClusterSingleShardLiveValkey` exercises the same public native recovery,
store and admission path against the repository's `valkey-tls-cluster` fixture:
a TLS Valkey 9.1 all-slot primary and an empty primary peer. It also observes
real MOVED and migration ASK denial, no healing after the slot is restored, and
separate epoch-bump and HARD-reset denial. Run it from the repository root:

```sh
(cd tools && GOWORK=off go build -o "${TMPDIR:-/tmp}/testenv" ./testenv)
"${TMPDIR:-/tmp}/testenv" -services=valkey-tls-cluster -- sh -c 'cd risk/valkey &&
  IDENTITY_RISK_VALKEY_TEST_ENDPOINT="$VALKEY_TLS_ENDPOINT" \
  IDENTITY_RISK_VALKEY_TEST_CA="$VALKEY_TLS_CA_FILE" \
  IDENTITY_RISK_VALKEY_TEST_PASSWORD_FILE="$VALKEY_TLS_PASSWORD_FILE" \
  GOWORK=off go test -tags=integration -count=1 -run "^TestClusterSingleShardLiveValkey$" .'
```

The profile follows [CLUSTER INFO](https://valkey.io/commands/cluster-info/),
[NODES](https://valkey.io/commands/cluster-nodes/) and
[RESET](https://valkey.io/commands/cluster-reset/). Complete multi-shard routing,
replica combinations and topology qualification remain separate required work.

The protocol fields follow [Valkey INFO](https://valkey.io/commands/info/) and
the [8.0.0 command definition](https://github.com/valkey-io/valkey/blob/8.0.0/src/commands/info.json).
The profile reads are **not atomic with the effect**. They do not attest
selective deletion, flush/fence reinstatement, statistics laundering or every
possible loss between reads. A new transport alone cannot confer health; full
recovery and current PostgreSQL healthy eligibility still require owned
composition before public activation.

Offline tests exercise the synchronous transport and verified TLS through
memory-only `net.Pipe` fixtures. The integration-tagged
`TestOwnedCurrentAdmissionLiveValkey` also exercises a disposable TLS Valkey
8.0.0 standalone server: recovery-marker transitions, matching replay with
unchanged payloads and absolute expiries, concurrent debits, current-primary
denial and missing-marker denial. It uses simulated primary custody; it does
not prove PostgreSQL/Valkey composition, replicated/cluster topology,
journal-fenced recovery or public store activation. Those remain required.

## Native fixed-window script

### Private recovery effects

Fenced committed-history recovery can reconstruct a missing configured counter
root while its consistent aliases survive. It retains the original cumulative
snapshot and absolute expiry, never revives an expired window or grants current
traffic health. Foreign or conflicting alias roots still deny without writes.

Private `ownedRecovery.publish` consumes the configured opaque covered closure,
not projected fields or an ordinary stable cut. It verifies the original
primary lease/cut before IO, checks the namespace, and atomically replaces only
the exact existing replay fence with `published` custody retaining the original
epoch, generation, owner, exclusive expiry, keyed cut ID, applied position,
traversal bounds, continuous journal start and one-hour maximum. Empty covered
history is valid but still requires an existing native fence. Missing/reset,
conflicting or expired fences deny; identical publication retries return the
same digest without writes or expiry changes. Only an attributable reply plus
final original-primary checks exposes `VelocityPublication`. Lost or late
acknowledgements expose none and never trigger a resend.

The private native confirmation path now retains an opaque acknowledgement of
its exact successful marker transition after final primary checks, under one
unchanged deadline. A lost/late acknowledgement or observed continuity loss
returns no custody and is never implicitly retried. Its historical facts can
be consumed by the primary activation owner, but cannot certify current
eligibility or bypass the exact-marker/native-continuity debit checks.

Publication is **not primary confirmation or usable health**. Bare epochs and
`published` markers cannot authorize mutation. The private engine recognizes
only a bounded, non-expired `confirmed` cut representation, including when
reading old mutation replies. Private `ownedRecovery.confirm` now writes that
representation only from current exact primary confirmation and the matching
existing published marker. It uses its native issuer's own derived verifier,
checks primary custody before and after IO, preserves every cut field and the
original logical/physical expiry, and never repairs a missing marker. Exact
explicit retries are read-only; ambiguous effects never trigger a resend.
This marker makes the mutation engine's exact-match predicate eligible, not safe
public admission by itself: confirmed marker
syntax or equality alone does not establish surviving counters or primary
healthy state. The script's expected-marker check is now implemented; joint
primary healthy eligibility and
native boot/fence continuity across reset remain required before activation.
This checkpoint proves a fenced marker transition, not survival of all earlier
restored counters after eviction/reset or supported Valkey interoperability.

Recovery now has separate fixed native scripts for fence installation/renewal
and restoration. The owned recovery boundary initializes/renews its fence
explicitly before traversal. Per-record restoration never invokes fence
installation: a disappeared live fence denies without repairing the marker or
any counters, including matching replay. Initialization is not permission to
resume old applied progress after loss; the complete composition must restart
recovery from primary-owned zero progress before a new projection can activate.

A fence binds the boot epoch,
exact uint64 generation, random owner and original microsecond expiry. Native
server time rejects expired effects even while physical TTL rounding retains
the key. Same-generation renewal requires exact current custody and a later
expiry; takeover requires expiry and a strictly greater generation. Matching
installation replay performs no write or TTL renewal.

Restoration runs only under the exact live `replaying` marker. It restores
cumulative counts with monotonic original windows rather than increments or
summing snapshots; delayed declarations cannot roll a counter backwards.
Expired snapshots are not resurrected. Original complete mutation replies and
replay retention are preserved. Bounded capacity checks and all record validation
precede writes. Partial restore failures leave the marker replaying; a later
owned reconciliation can repeat known committed history without another debit.
The native transport performs no automatic resend and accepts only an exact
attributable acknowledgement within its deadline.

Private owned recovery now consumes the core's issuer-bound lease/history
contract. Trusted composition retains native issuance separately and derives
its journal verifier from that issuer. Original tenant, namespace, attempt,
aliases, policy and dimension-addressed snapshots are reconstructed without
preparing a fresh command or recovering raw identifiers. Pending/unknown,
foreign ownership and missing retained aliases never reach native IO.
After exact fenced native restoration, current primary ownership is rechecked
before issuing an acknowledgement of that original history. Explicit primary
noncommit additionally requires a read-only fenced native absence proof: any
retained attempt root or matching directory entry denies, including conflicting,
unresolved or corrupt state. This proof neither clears state nor refreshes TTL.
Failed, late or ambiguous effects expose no acknowledgement and are not resent.

These are private effect boundaries, not a complete recovery service. They do
not persist applied journal progress, establish cross-store clock bounds or
publish health on their own; the owned `VelocityRecovery` and the Reference
composition supply the journal, the writer-fenced publication and public store
activation. Unit tests run the exact Lua offline; the live integration tests
above run it against real TLS Valkey 9.1.

The embedded production Lua now implements a single prepared multi-dimension
debit. Its keys include health, replay, eight capacity probes and up to sixteen
digest aliases: at most twenty-six supplied keys in one slot.
Each dimension has one logical root. New versions point to its oldest retained
root; old and new writers increment the same count without summing aliases or
sliding the window. Conflicting roots and unproven retirement fail closed.

Server `TIME` controls microsecond `[start, expiry)` windows; physical TTLs round
up to milliseconds without extending the logical boundary. Matching replay
returns the original complete snapshot and observation without writes or TTL
renewal. Changed fingerprints cannot charge the same replay identity again.
All existing types, bounded fields and logical roots are checked before debit.
A capacity reservation or pending replay fence prevents another debit after a
script error with partial effects; such an error is unknown, not rollback. Every
allocation uses a single `SET PXAT`, so even failure before the following command
cannot leave a new record without expiry.

The private profile caps active replay entries at **4096 per tenant/epoch** and
retains each for **one hour**. Each attempt has eight fixed probes into those
slots. Probe exhaustion rejects before mutation and can occur before all 4096
slots are occupied; there is no hidden retry or alternative attempt ID. Expiry
needs no scan or growing index. Duplicate replay never refreshes a reservation.
Active entries are never evicted, and counts are never saturated. After retention,
the existing PostgreSQL journal must still prevent redispatch of old attempts.
The script does not independently grant that authority or publish health.

Offline tests execute the exact embedded Lua with only Redis commands replaced.
The test-only Lua 5.1 VM is `github.com/yuin/gopher-lua` v1.1.2, MIT licensed,
upstream revision `b87eac29661715e48e1a2868d76b853e0e757c4c`, pinned by `go.sum`.
It is not imported by production code or a substitute Valkey engine. Update it
only after upstream/license review and rerunning the script assertions. Tests
do not certify native timing, concurrency, replication, cluster routing or OOM
behavior. Separate integration tests use the public native constructor and
factory against real TLS standalone and explicitly selected replicated-primary
Valkey with simulated primary callbacks. They do not establish concrete
PostgreSQL composition; full recovery/reference activation, automatic failover,
cluster profiles and release verification remain pending.

Protocol references: [EVAL](https://valkey.io/commands/eval/) and
[TIME](https://valkey.io/commands/time/). Every accessed key is supplied in
`KEYS`; script source is fixed rather than generated per command.

## Ownership and operations

Native transport preparation also includes a private bounded RESP2 frame reader.
It validates a whole frame before forwarding a length header to an allocating
client parser: at most 4096 wire bytes, 128 bytes per string, 32 elements per
array, 64 total nodes and four nested array levels. Malformed or partial input
poisons the stream without forwarding that frame or preserving IO diagnostics.
Only one connection reader may use it; connection deadlines and closing remain
the connection owner's responsibility. RESP3, pushes and large management or
discovery replies are excluded from this private profile. The native transport
uses this reader for startup, profile, effect and replica-acknowledgement frames.

Valkey owns ephemeral windows only. `risk/postgres` retains durable intent,
results and recovery leases/pages; it does not become a second counter store.
The selected native transport never supplies primary journal authority or
automatic background recovery. Private dispatch cannot manufacture health.

The closed native RESP2 profile does not compose cache or rate-limit single-key
admission into non-atomic decisions. Server-time/TTL/cardinality bounds, no
hidden retries, `noeviction` readiness and original journal-fenced publication
remain mandatory. Multi-shard cluster routing and automatic failover are unsupported.

## Adoption, examples and FAQ

Use the owned `VelocityRecovery` and its original primary journal composition,
then the core `risk.CounterCoordinator` contract through `OwnedCounterStore`.
Neither constructor nor configuration grants a healthy epoch. Do not fabricate
application-owned recovery callbacks or substitute native profile observations
for current primary eligibility. Full qualification remains pending.

**Does matching command preparation allow OTP issuance?** No. It is a storage
plan, not a current risk decision, bearer, epoch receipt or execution permission.

**Does missing state mean zero attempts?** No. Loss/reset must remain unavailable
until the existing PostgreSQL recovery authority proves replay and publication.

**Are release gates passed?** No. The selected topologies and journal replay
run on real infrastructure, the Reference proves digest-key rotation keeps
history, and the PostgreSQL owner emits the lifecycle events
`risk_valkey.epoch_published.v1`, `risk_valkey.replay_completed.v1` and
`risk_valkey.epoch_unavailable.v1` through the canonical outbox. Retiring an
old digest key remains unproven, and cancellation/ambiguity, a supported Valkey
version matrix (only 9.1 is tested), exact coverage and mutation,
clean-consumer/source-pin and release checks remain pending.

### Multi-shard cluster profile

`TopologyCluster` selects a cluster of primaries without replicas. The
configured endpoint is only the seed: `CheckTopology` reads every primary's
node ID, announced DNS hostname, client port, config epoch and exact slot
ranges, one page per node from a single `CLUSTER NODES` snapshot, and
freezes a map in which every slot has exactly one connected primary. It
refuses replicas, failing, handshaking or address-less nodes, migrating or
importing slots, IP-only or non-canonical hostnames, more than 64 shards,
slot ranges whose text exceeds 128 bytes, and pages from different
snapshots, and any shard announcing a hostname outside the required
`ClusterHosts` allowlist, so the credential reaches only configured hosts.
Each shard gets its own owner connection pool, with the
announced hostname as its TLS server name, and its own profile, which pins
the shard's exact slot ownership and the shard count besides the node and
epoch continuity of the single-shard profile.

A decision is atomic within one hash slot. Every key of a decision shares
one hash tag, so it runs as one EVAL on the owning primary; a plan whose
keys span slots fails before IO. Operations before the first map are
unavailable. MOVED, ASK, TRYAGAIN and CLUSTERDOWN deny as unknown and are
never followed; with any failed profile or lost continuity they retire only
that shard and mark the map stale, while other shards keep serving. Only the
next `CheckTopology`, at startup or readiness, may rebuild the map; a shard
whose profile it refuses stales the map there too, without decision
traffic. The rebuild
re-reads complete coverage and verified hostnames and accepts the new map
only if the cluster epoch and every retained node's config epoch moved
forward and every new shard passes its profile.

Resharding is an outage for the shards it touches. A primary with no slots,
a migrating or importing slot, and an ASK reply during a migration all fail
the map or retire the source shard, and the next `CheckTopology` refuses to
rebuild until the slot moves are complete and every primary owns slots
again. Risk decisions on those slots fail closed for that window; reshard
during a maintenance window. A node's slot list may be up to 4096 bytes of
`CLUSTER NODES` text, read in pages; the map digest covers only node IDs,
addresses, flags, masters, config epochs, link states and slots, so
routine gossip between pages does not refuse a rebuild.

### Replicated multi-shard cluster profile

`TopologyClusterReplicated` is the multi-shard profile with exactly one
connected replica per primary; a primary with none or several, a replica of
a node outside the map, a replica that owns slots or is failing refuses the
map. Each shard's profile adds the replicated-primary checks (one online
replica, its lineage, offset and at most one second of lag) to its frozen
slot ownership, with a cluster of twice as many members as shards. Every
write waits for `WAIT 1` on the exact connection under the original
deadline, exactly as the replicated-primary profile. A failover changes the
old primary's role and retires only that shard; the next `CheckTopology`
rebuilds the map onto the promoted primary when the epochs moved forward.
`ClusterHosts` must list every replica's hostname as well as every primary's,
up to 128 hosts: a map whose replica announces an unlisted host is refused at
`CheckTopology`, so a missing entry fails at startup, not at the first failover.
Give every node, primaries included, `tls-replication yes` and `masterauth`: a
failover demotes the old primary into the promoted node's replica, and until it
follows, that shard has no replica and stays refused.

In both routed cluster profiles a shard's continuity binds its own node ID,
config epoch, slots and boot. The cluster's current epoch is global and rises
when another shard fails over or migrates, so it only has to stay at or above
the shard's baseline; a single-shard cluster still binds it exactly.
