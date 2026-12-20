# Selected typed native email export checkpoint

`LifecycleCheckpointContributor.ContributeLifecycle` accepts the separately
selected `LifecycleCheckpointExport` command. It does not reinterpret an
anonymization/deletion cascade as an export. `ExportSnapshot` is the original
sealed V1 snapshot; tenant, subject, command, identity version and privacy epoch
must match it. SnapshotID and Generation are zero. PolicyVersion is the original
privacy request's policy version, while ContributorVersion selects the native
email contract. Shape and a valid snapshot do not grant current authority.

The finite native profile is the already-public birth-tracked email state and
verification-history projection. Select
`email/postgres.NewExportLifecycleProjection()` in the original contributor
registry instead of another email factory. It uses the same native tracking,
original lifecycle cut, history coverage, canonical encoding and bounds. It
does not replace legacy factories or silently add/remove the separate combined
delivery-metadata profile. Register only one email projection.

The native factory dispatches only inside the original authenticated staged
export Work. The email adapter implements the storage-neutral public port with
`NewExportLifecycleContributor(work)` during that callback. The borrowed closed
Work supplies its already-sealed snapshot, original request policy and exact
registered contributor; it exposes no pool, transaction, arbitrary SQL,
recipient, plaintext getter, alternate sink, new command or commit capability.
Only its fixed Capture can read the original projection and encrypt/stage it.
Another valid snapshot or policy cannot substitute for that original Work.

The command/result binding is checked before and after the native invocation.
`ValidateExportFor` checks the exact original command, snapshot/cut, contract,
scope digest, fragment metadata, content digest and classification. The native
owner still checks current invocation authority and computes the digest over
the actual bytes. A callback cannot return an uncaptured or substituted plan;
duplicate capture and retained invocation deny. Failure discards the original
transaction's staged bytes under its existing coordinator authority.

Applied/not-applicable are staging outcomes for this operation, not known
commit, worker disclosure, publication or erasure. Export results contain only
the original Fragment and matching ContentDigest, with no retirement count,
hold or lifecycle acknowledgement. The original owner must commit before its
existing authenticated worker may read the encrypted fragment. A later privacy
epoch may deny disclosure without rewriting retained bytes.

The native adapter owns no store, journal, schema, transaction, pool, goroutine
or key. Existing identifier/history SQL, original query types and budgets are
unchanged. All cohort writers must still select original native lifecycle and
birth-history tracking. Missing history, stale scope/cut, unknown contracts or
overflow fail closed; no prefix, historical inference or second checkpoint is
created. Existing bounds remain 128 current identifiers and 256 transitions.

The new fields are zero for existing anonymization/deletion commands/results;
their legacy validation, serialization and actual owner admission remain
unchanged. They reject a populated export snapshot. Export rejects cascade
fields and produces no acknowledgement usable for account closure.

Publication order is Kernel's private snapshot transport and closed native
email invocation, then this email module's typed port/adapter with the actual
published Kernel pin, then the dedicated Reference consumer. No root snapshot
wire format, installed schema or earlier migration changes. Existing factories
and old clients can remain selected during rollout. The finite profile does
not establish whole-email W2/W3 closure, zero-email deletion, history erasure
or provider interoperability.
