# Resource-owned typed fields

`NewResourceAttributeProcessor` reuses Identity's `AttributeSchema`, field/value
types and preparation pipeline for one explicitly configured non-user resource.
It does not treat an organization ID as a user ID or rewrite its operation into
a user operation.

Trusted startup composition freezes the exact resource type, distinct create,
update and read actions, policy ID/revision, canonical resource validator,
normalizer, value validator, clock/deadline and registered redaction reasons.
Requests supply the exact tenant/resource/schema version and an already
authenticated owner's decision context. A request cannot choose another resource
kind or operation. `identity.user` and self-write schemas are rejected; existing
`AttributeProcessor` APIs and user/self policy semantics are unchanged.

`Prepare` retains the existing types, 128-field/256-KiB payload ceilings,
per-value bounds, lossless zero/empty values, normalization, validation and
per-field upstream write-class/sensitivity decisions. Only the configured create
action fills omitted defaults. Updates never clear omitted fields or repopulate
defaults. Returned values and lists are independently owned.

`Project` validates the supplied snapshot, requires current read policy, omits
schema-output-denied and secret fields, and intersects the remaining fields with
the registered exact redaction partition. Unknown/duplicate/malformed fields,
stale schema/policy, denied admission, callback failure/panic and cancellation
release no partial values. Output does not normalize or fill absent defaults.

This processor owns no authentication, sessions, storage, commands, migrations,
aggregate lifecycle or version fences. The resource owner must bind every field
and schema/policy identity into its own atomic command, recheck current authority
and persist values under its own schema. Read composition must obtain a current
consistent snapshot before projection. Prepared values are not an authority
token or a durable result, and these generic ceilings do not establish that a
resource's native command envelope can hold them. Owners may select stricter
catalog limits without changing the existing user profile.
