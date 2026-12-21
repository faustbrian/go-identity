# USER-owned creation metadata

Explicitly select `Config.UserCreateMetadata` with `FeatureConfig.Create` to
admit an optional `metadata` string object on the existing
`POST /v1/apikey/create`. The default closed body still rejects this field.
No additional route, credential owner or policy is selected.

Omission retains historical creation intent and response bytes. A present `{}`
binds empty metadata; a populated object uses the existing immutable metadata
contract: at most 16 fields, token keys of 1..64 bytes, control-free UTF-8 string
values of at most 256 bytes, and 4096 canonical JSON bytes. Null, nested objects,
duplicate keys and invalid bounds deny before current-session/rate admission.
The selected decoder needs at least 84 fields for the four root members,
all 64 permissions and all 16 metadata members. Ordinary body/depth limits remain.

Native creation owns atomic persistence with the original Work, current human
authorization, audit and effects. The first invocation can reveal the committed
secret once. Exact same-key retries return the original record and metadata,
never another secret; changed metadata conflicts with the original intent.
Metadata grants no authority and cannot select a user, organization or tenant.

`OrganizationOwned` continues to admit an optional organizationID. Metadata on
that owner arm still requires `OrganizationCreateMetadata`; selecting
`UserCreateMetadata` alone does not admit organization metadata. The two flags
may be explicitly selected together. Selecting only organization metadata still
requires organizationID and leaves USER metadata denied. Neither flag selects
legacy import, verification, administrator management or another policy.
