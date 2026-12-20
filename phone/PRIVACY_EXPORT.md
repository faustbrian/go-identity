# Selected native verification-history export

The provider-neutral phone goal requires canonical identifiers and verification
history. The PostgreSQL composition can select
`kernel.NewPhoneWithVerificationHistoryPrivacyExportContributor()` instead of
the existing current-contact-only `NewPhonePrivacyExportContributor()`.
Register only one phone contributor. The email and old phone fragment formats
are unchanged. This does not qualify whole-export, phone anonymization/deletion,
provider interoperability or the entire phone unit.

Before enabling writers, apply the forward-only
`PhoneVerificationHistoryMigrationSource` after identifier and lifecycle-position
history. Set both `CoordinatorConfig.TrackLifecyclePositions` and
`TrackPhoneVerificationHistory` on every native writer in the selected new-user
cohort. Real user creation atomically records coverage; migration, a later phone
operation, replay of an old creation and export never backfill older users.
Mixed tracked/untracked writers and imported subjects are not a qualified cohort.
Missing coverage or a gap in native identifier/verification versions is unavailable,
never an inferred empty history.

History belongs to the existing native Work. Enrollment, verification, restart,
replacement, primary changes and removal retain original command/identifier IDs,
native versions, verification state, microsecond timestamps and removal metadata.
Verified phone signup and permitted phone/password registration use that same
owner. Rollback removes the history with its mutation; exact command replay does
not create another entry. The history table contains no phone values, OTPs, raw
provider/risk payloads, normalization secrets or recipient content.

The explicit selected payload schema is
`identity.phone.verification-history.v1`: canonical **current** phone identifiers
and actual retained metadata, including removed identifiers' history. Retired
phone numbers are not reconstructed from keyed retirement digests. The complete
profile is bounded to 128 current identifiers and the native Work's 256 history rows, with a
sentinel detecting overflow. Over-budget or inconsistent history returns no
fragment. The native subject-prefixed primary keys bound the reads.

The original authorized export transaction holds the subject lock, checks its
exact lifecycle cut and encrypts the fragment under the existing snapshot,
policy, contributor and digest binding. Later mutations and profile selections
cannot rewrite staged bytes. Workers read the retained original fragment; they
do not query today's history to rebuild an old snapshot. No new export authority,
worker, SQL callback, public route or repair workflow is introduced.
