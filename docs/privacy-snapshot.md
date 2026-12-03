# Privacy snapshot V1

This profile implements the snapshot/fragment integrity requirements of the
identity-platform lifecycle specification. It is not a portable export server.
Source snapshots are immutable integrity evidence, not current eligibility.

## Signed request intent

`PrivacyExportRequestCommand` is the distinct kernel command for full-subject
`identity-portable-json-v1` admission. It freezes all 23 ordered contributor
projection declarations, expected identity/authority/privacy versions, exact
human/session binding, policy/schema/correlation and artifact limits. It accepts
1 MiB..1 GiB and whole-second TTLs of 15 minutes..7 days. No caller checkpoints,
export ID, custom scope or format are accepted: the locked durable owner must
allocate the export and next privacy epoch and capture the cuts.

`PrivacyExportIntentDigest` hashes the domain
`identity-privacy-export-request-v1`, zero byte and a definite CBOR array of 20
items: command/tenant/user/actor IDs, actor kind, operation, policy ID/version,
schema ID/version, correlation ID, expected identity/authority/privacy versions,
session ID/version, maximum bytes, artifact TTL seconds, fixed format, and an
array of `[contributor ID, projection ID]` pairs. Integers use shortest unsigned
encoding; strings use definite UTF-8 text. Record ID and link mode must be empty.

`BuildPrivacyExportProofPayload` prepares, but does not sign or authorize, a
non-bearer one-use capability with exactly one audience and one caveat,
`intent_digest` in lowercase hexadecimal. Subject/resource are the exact user;
tenant/operation are literal bindings. Its whole-second validity interval is
at most five minutes. Only trusted composition may issue after current policy
and fresh human/session checks. `NewPrivacyExportRequestCommand` checks the
verified grant's exact metadata and copies inputs; it does not establish issuer
trust, time validity, freshness or consume anything.

This command currently has **no PostgreSQL execution mapping**.
The metadata constructor cannot fabricate original opaque proof custody. Snapshot V1 wire IDs remain
strictly canonical 128-bit; imported directory ID mapping is an unfinished
admission prerequisite, not permission to rewrite imported identity IDs.

## Configured request and recovery service

`NewPrivacyExportService` composes the existing `UnitOfWork`, exact upstream
authorization service, bounded query/redaction policy, capability service and
one to 32 retained evidence keys. No domain-store callback, transaction handle,
second command journal or worker registration is introduced. The configuration
and projection inputs are copied; dependencies must be concurrent-safe and
honor context deadlines. Methods own no background work or resource lifetime.

`Request` takes unsigned `Intent`, the original opaque `Proof` and authenticated
`ActorScope`. Only the same current human may request their own export. The exact
binding must match configured policy/schema/operation, and configured issuer,
audience, purpose and exclusive proof age are checked without rewriting intent.
`Command.PrivacyExportProof` retains original request-memory custody for the
durable owner to reverify and atomically reserve/consume. It does not transfer,
consume or serialize bearer material. A metadata-only command lacks that custody.

`Recover` takes the original unsigned intent and current actor context, not an
expired proof. It queries only the same scoped command through `UnitOfWork`,
then validates exact retained intent and the snapshot's recorded key version.
Neither a new export nor a mutation is performed. An unauthorized or malformed
observation cannot claim that the prior operation rolled back. Bad/unverifiable
receipts stay outcome-unknown. Known committed/not-committed/conflict/in-progress
outcomes survive dependency errors, cancellation and disclosure failures.

Only queued `ExportID` and `Status` are projected, through a second current
authorization decision and the registered redaction policy for the
`identity.privacy-export` resource (`export_id`, `status` fields). Integrity
records and contributor cuts are not public service results. Error details are
redacted. Denied disclosure cannot turn a known commit into rollback.
Disclosure authorization runs after owner and redaction work. Each operation
samples the configured clock once; final decision time advances that trusted
sample by process-local monotonic elapsed time, not wall-clock subtraction or
a new validity-evidence sample. Proof issuance and snapshot timestamps remain
unchanged. Runtime service formatting is redacted and serialization forbidden.

The platform-owned PostgreSQL mapping must still enforce current active user,
authority/privacy fences, actual fresh session, destructive-state/legal policy,
original proof and complete cuts under locks; it must atomically consume proof,
capture the snapshot and persist queued admission. Replay/recovery must recheck
current observation eligibility. Root service tests use a deliberate UnitOfWork
boundary owner and **do not prove those PostgreSQL invariants**. Workers,
publication, download, status/cancel and privacy lifecycle remain unfinished.

## Queued admission receipts

`CommandResult.PrivacyExport` is the exclusive committed request receipt branch;
nil is omitted from JSON to preserve every prior receipt representation. It
retains the complete snapshot record so JSON replay does not lose the opaque
snapshot's data. `CommandResult.Validate` checks the exact request binding,
complete structural snapshot, positive authority version, overflow-safe next
privacy epoch, bounded artifact policy and nonzero intent/integrity digests.
It rejects other kernel/feature payloads and any request status except queued.
The immutable request result must never become ready when a worker later finishes.

`ValidatePrivacyExportRequest` additionally matches every request binding,
captured identity version, authority/privacy fences, artifact policy, projection
profile and intent digest, then verifies the snapshot with its retained evidence
key. Its returned snapshot owns copied metadata. Known not-committed, conflict,
unknown and in-progress outcomes return no snapshot and do not need an unused
evidence key; they still require exact binding and a clean outcome shape.
Grant verification is not repeated here: recovery matches the original intent
after proof expiry without consuming it. No caller may treat either validation
method as proof of authorization, actual commit, cut provenance or publication.
Those facts still require the platform-owned service and locked durable adapter.

## Sealed artifact metadata

After independently validating the actual redacted fragment bytes and canonical
archive, the trusted worker calls `SealExportManifestV1` with the original
queued receipt and the retained snapshot evidence key. The manifest authenticates
all 23 fragment records in snapshot order, including proven absence. It records
the digest and length of the canonical archive before encryption, envelope 1 and
the positive encryption key version, the digest of the opaque storage reference,
and creation and exclusive expiry as UTC Unix microseconds. The archive and the
sum of canonical fragment lengths each fit the original admission bound. Expiry
is creation plus the admitted TTL; reconstruction never renews it.

The V1 HMAC-SHA-256 domain is `identity-privacy-export-manifest-v1` followed by
a zero byte. The deterministic CBOR tuple is schema major/minor, export/tenant/
subject IDs, privacy epoch, evidence-key version, snapshot and intent digests,
then three definite arrays: original expected authority version, previous
privacy epoch, maximum bytes and TTL in microseconds; archive metadata in the
order above; and the ordered fragment records. Each fragment follows its struct
field order, with each checkpoint encoded as a major/minor/position tuple. IDs
and enums are text, digests are byte strings, and integer encoding is minimal.
The resulting MAC is the record's `Digest`; it is not part of this tuple.

Persist `Record()` explicitly and use `VerifyExportManifestV1` on reconstruction.
The opaque value refuses JSON serialization; the record is sensitive and must
not be logged. Verification does not read archive bytes or establish current
primary authority, committed publication, erasure or permission to download.
The durable worker/download owner must check those boundaries separately.

## Portable JSON rendering

`WritePrivacyExportPortableV1` writes one compact `identity-portable-json-v1`
document to trusted private staging. It writes the `format` and
`schema_version` fields, then `identity`, `accounts`, `identifiers`, `sessions`,
`devices`, `organizations`, `memberships` and `consents` in that order, then a
manifest of the exact snapshot and all contributor digests. Empty sections
are explicitly omitted in the manifest; provider-held and legal-hold
limitations are closed reason codes, not provider payloads or legal authority.
The returned byte count and SHA-256 describe the complete plaintext document.

V1 source rows are compact canonical JSON objects in category, contributor
and opaque-ID order. For each data contributor the renderer independently
rebuilds that owner's canonical JSON array and checks its byte length and
SHA-256, so dropping even one source row or substituting a later value fails.
The existing locale journal is a canonical singleton: the exact source
object contributes to the digest, but only the locale and original subject
ID are rendered. Each category uses a closed field and owner allowlist; a
digest does not make an unknown key or credential owner portable.

The renderer holds only a bounded row, fixed-size digests and manifest
metadata. It checks the admitted ceiling before each write. It owns neither
the iterator nor the sink and cannot cancel dependencies that ignore their
contexts; the worker must supply a bounded, cancellable private staging sink
and discard all partial bytes on any error. This API does not activate the
other contributors, encrypt or publish an object, or reserve download rights.

## Adoption

Trusted secret composition supplies `NewPrivacyExportEvidenceKey(version,
material)` with an independent random 32-byte key and positive version. The
constructor copies bytes, rejects all-zero material, and does not prove entropy
or provenance. Keys are redacted, immutable and concurrent-safe. Their retention
owner must retain old versions for every surviving snapshot/evidence record;
never re-sign an old snapshot during rotation. Go cannot guarantee zeroization
of all copies; this API makes no such promise.

The identity command's primary-authority transaction must construct the entire
`PrivacyExportSnapshotSpecV1`: exact scope, random export/command IDs, positive
identity version/privacy epoch/lifecycle sequence, UTC Unix microseconds and
every ordered contributor cut. `SealSnapshotV1` validates, copies and authenticates
it. It performs no IO or authorization and cannot prove the caller captured
the cuts correctly. Persist its `Record` in that same transaction; a commit
whose outcome is unknown must not start an export or allocate a replacement ID.
Reconstruction uses `VerifySnapshotV1` with the **recorded** retained key version;
unknown keys or any modified metadata deny, not default or upgrade.

V1's lifecycle wire profile requires canonical nonzero 128-bit IDs encoded in
22 unpadded base64url characters for export, tenant, subject and command.
This restriction does not rewrite or normalize imported canonical directory IDs.
The imported-ID/export-scope reconciliation remains required before enabling
privacy export for a directory profile outside this wire representation.
No existing directory API is restricted by this additive construction API.

## Registered closed cuts

`PrivacyExportContributorsV1` returns all 23 semantic owners in ASCII order,
including `identity/i18n`. Storage adapters are not additional contributors.
The entire set is required even when a contributor has no data. Missing/extra/
duplicate/out-of-order members fail before evidence construction.

Contract, checkpoint and fragment schemas are fixed at 1.0; manifest is 1.
`subject-journal-v1` names a contributor-owned append-only full-subject cut;
`staged-subject-fragment-v1` names an immutable full-subject fragment staged in
the request transaction. These are storage-neutral registered enums, not SQL
names. Each projection commits an initial empty position **1**, then advances
monotonically with its subject-scoped authoritative mutations. Zero is invalid.
No timestamp, aggregate CAS, replica position or current read substitutes for
the checkpoint. Each contributor must implement its chosen projection and
exact-cut visibility/retention before composing runnable export admission.

The V1 closed scope selector is `["subject"]` for every contributor; the tuple
also explicitly binds tenant, subject and semantic contributor. It selects all
exportable subject data in that contributor, not an arbitrary named resource.
New selectors/projection semantics require an explicit versioned profile change.

## Canonical bytes

The codec implements only these closed tuples, not a general CBOR parser. It
uses RFC 8949 definite arrays, shortest integers/lengths, UTF-8 text for canonical
IDs/enums and byte strings for fixed digests. No maps, floats, tags or arbitrary
fields are admitted. Tuple order is fixed and meaningful.

Scope HMAC input is ASCII `identity-privacy-export-scope-v1`, one zero byte and
CBOR `[tenant_id, subject_id, contributor_id, ["subject"]]`.

Snapshot HMAC input is ASCII `identity-privacy-export-snapshot-v1`, one zero byte
and the 13-item CBOR tuple:

```
[schema_major, schema_minor, export_id, tenant_id, subject_id, command_id,
 identity_version, privacy_epoch, lifecycle_sequence, manifest_version,
 requested_at_unix_microseconds, contributor_bindings, evidence_key_version]
```

Each binding is the exact eight-item array:

```
[contributor_id, contract_major, contract_minor, projection_id,
 scope_key_digest, checkpoint_major, checkpoint_minor, checkpoint_position]
```

The snapshot digest itself is omitted from MAC input. Verification checks all
versions, IDs, positions and recomputed scope digests before the snapshot MAC;
MAC comparisons use `crypto/hmac.Equal`. Metadata is under 4 KiB for this closed
profile. Caller mutation during a call is forbidden; afterward every snapshot
and returned record is independently owned. There are no locks or goroutines.

## Fragment boundary

`ValidateFragment` requires the same export/tenant/subject/command, privacy epoch,
key version, snapshot digest, contributor/contract, projection/scope digest,
requested and observed checkpoint, fragment schema, classification, actual byte
length and SHA-256 of actual canonical content. The explicit byte maximum must
be positive and at most 1 GiB; bounds precede synchronous hashing. Callers own
the bounded bytes and must not mutate them concurrently. This pure function
does not perform streaming IO and does not hide retries or cancellation work.

`data` requires nonempty content. `not-applicable` requires exactly zero bytes
and SHA-256(empty), but remains an assertion requiring the contributor's exact-
cut absence proof. Silence, missing keys, timeout or unavailable projections
cannot be converted into absence. Metadata/digest checks do not prove canonical
JSON, content schema, redaction or actual checkpoint visibility; each registered
contributor and composed coordinator must prove those independent obligations.

Typed snapshot/spec/record/fragment/key formatting is redacted. Exported metadata
is pseudonymous personal data intended for controlled persistence and must not
be logged. The final artifact is still the specified bounded uncompressed
redacted UTF-8 JSON, never this CBOR integrity tuple.

## Verification and remaining scope

Tests exercise complete manifest admission, tampering, copied storage, numeric/
timestamp boundaries, official RFC integer/length examples, an independently
encoded scope tuple, exact fragment metadata/content and absence classification.
Fuzz tests exercise hostile scope/cut reconstruction. This does not certify
general CBOR interoperability, durable reads, atomic admission, final epoch
rechecks, contributor privacy schemas, object encryption, downloads, erasure,
retention/holds or composed lifecycle closure. Their implementation and exact
release/coverage/mutation gates remain required.
