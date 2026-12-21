# Selected anonymous display-name transfer owner

This is a Kernel prerequisite, not activation of another anonymous profile.
Ordinary upgrade keeps the permanent target unchanged. The native anonymous
owner must explicitly select `KeepSource` for `profile.display_name` before
using this entry; no identifier, credential or application-resource transfer
is supported.

`NewAnonymousUpgradeProfileDomain` borrows the exact enlisted Repository and
selects its registered source/target attribute schemas. `SourceField` must be
the actual anonymous signin profile's admitted display-name field, a public,
output-readable system-owned scalar string. The target schema must match its
existing complete document. The constructor performs no IO.

After real guest and permanent-target admission, call `Read` with the original
final-upgrade binding. Retain the returned versions/configuration/name commitment
and append `AnonymousUpgradeProfileFields(intent)` before command fingerprinting.
There is no caller-supplied replacement name. The native participant implements
`AnonymousUpgradeProfileContributor` and returns this original intent only for
the selected typed display-name decision; the method is pure and bounded.

Within that participant's original `ApplyFeature`, after provisional capability
consumption and before guest disposal, call `domain.Apply`. It derives the
stored source value again under the original Work, verifies both optimistic
versions, then reuses `Repository.persistAttributeUpdate`. Only the target's
built-in name and ordinary aggregate version change. Image, complete additional
fields, identifiers, credentials and both identities' security epochs remain
unchanged by this effect. Existing anonymous disposal/session withdrawal retain
their separate original effects and authority.

`AnonymousDisposalDomain.ApplyUpgrade` refuses a selected transfer whose exact
profile effect is missing. Its normal `CheckUpgrade` also verifies the target's
complete resulting snapshot at final commit. The existing source-disposal
journal is written in that same transaction after the profile effect; it remains
the original Kernel recovery evidence even if target profile data later changes.
No additional command, transaction, effect ledger, session successor or recovery
authority is introduced. An error poisons Work, and an ambiguous commit must use
the original upgrade recovery rather than reapplying a transfer.

Legacy contributors do not implement this optional selection port and keep the
original no-transfer behavior. A claimed transfer without the typed selection
port fails closed. Native/HTTP activation and genuine PostgreSQL acceptance are
separate work; this prerequisite alone does not enable `KeepSource` requests.
