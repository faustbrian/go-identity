# Optional combined MFA device projection

Select `NewMFADevicesPrivacyExportContributor()` **instead of**
`NewTOTPPrivacyExportContributor()` for the existing
`identity/mfa/privacy-cut-v1` staged subject projection. Both retain the same
descriptor; the contributor registry rejects registering them together. A
separate trusted-device contributor would duplicate this owner and cannot
establish a second MFA cut. No default, manifest, migration or reader selection
changes here.

The native factor/reference and recovery histories, trusted-device issuance and
immutable-identity revocation histories, and the optional nonpartial
`(tenant_id,user_id,device_id)` trusted-device index from
`PrivacyExportTrustedDeviceSubjectMigrationSource` must already be installed.
The exact source candidate uses Identity
`1ec19564170e23a45a4b494b14e7bf2055b7f04c`, which includes that prerequisite.
Only a cohort whose relevant native writers have **always** selected subject
lifecycle tracking qualifies. Neither a positive position nor enabling tracking
today proves earlier history. Imports, direct SQL and intermediate/untracked
deployments remain unqualified; this profile does not certify their absence.

## Writer/cut boundary at `1ec19564170e23a45a4b494b14e7bf2055b7f04c`

* `trusted_device_issue.go` admits issuance only after locked TOTP completion
  and actual same-Work replacement-session issuance. `issued_at` comes from
  that original session. `trusted_device_completion.go` consumes the selected
  continuation and optionally revokes the old row and inserts a new successor;
  nonrotation changes neither portable field.
* `session/postgres/issue_effect.go` stages the actual inserted session's user.
  `postgres/domain.go` takes the native tenant transaction lock and advances
  the subject position after lifecycle persistence; `lifecycle_position.go`
  attributes anonymous consuming completion to that actual session subject.
  Capture and fragment use the same lock and original staged Work, and fragment
  refuses a changed cut. Position alone does not establish writer qualification.
* `trusted_device_revoke_phase.go` owns one/all revocation and its same-user
  lifecycle event. Its store updates state, version and revocation attribution,
  not `device_id` or `issued_at`. Session signout, session revoke and expiry
  cleanup do not write trusted-device rows. No native trusted-device expiry or
  deletion writer exists in this tracked source.
* `user_anonymize_trusted_device.go` revokes and erases protected payloads while
  retaining original IDs/instants. The ordinary immutable-identity trigger and
  erasure guard preserve these portable fields; disposed rows cannot be deleted
  or truncated. The guard does **not** prevent arbitrary external deletion of
  undisposed rows, so no external/untracked-write qualification is implied.

The query first selects at most 101 all-state subject rows, then point-checks
their same-user native TOTP/reference and committed retained issuing command
with an unretired original claim. An unsupported/missing original stays visible
as a failure, never an omitted row. Revoked, expired and payload-erased metadata
remain selected. No token, digest, factor payload or session record is read.
Rotation preserves the predecessor's original issuance and creates a distinct
successor under the consuming `identity.mfa.trusted-device-use` command. Each
retained row is checked against its own issuing purpose/command; revocation
command, current factor state and enrollment version are not substituted for
original custody. Native factor revocation and account payload erasure retain
the factor/reference identity, so they do not erase this association.

The unchanged TOTP codec validates the complete factor partition once. The
combined codec preserves persisted opaque IDs and original UTC instants, orders
the single portable device section by ID, and rejects cross-table collisions
rather than duplicating a TOTP or inventing a namespaced ID. Its complete bound
is 100 rows across both kinds; lookahead overflow fails without partial staging.

## Verification boundary

Combined/TOTP unit cases, the exact native projection-plan test in normal and
race modes, race-tagged vet, module verification and formatting passed locally
on standard Go 1.27.5. The units cover exact rows/allowlist, native UTC instants,
unmatched custody, unsupported factors, ordering, cross-table collisions, total
overflow, complete absence, duplicate-owner rejection and missing original Work.
The earlier source-only instruction deferred execution until after source was
authored, so no failing RED phase or test-driven implementation is claimed.

The direct storage witness includes retained active/revoked device rows, both
native issuing purposes, foreign same-subject rows, no-match partitions,
lookahead overflow and unproved original/factor associations. Persisted
IDs/instants and bounded normal all-state subject/original-command point paths
were checked with unrelated native devices/factors growing from 1000 to 12000.
This remains native storage/codec/query evidence, not actual staged Work,
read-your-cut, production latency or whole-M37 completion proof. The prepared
genuine Reference issue/revoke witness and staged Work proof, whose writer
cohort, original actor/custody and tracked position must be observed through the
existing native owner, remain separate and unexecuted here. That witness does
not execute consuming rotation; the
rotation boundary above is source-traced, not runtime-qualified. No Reference
qualification is claimed here.
