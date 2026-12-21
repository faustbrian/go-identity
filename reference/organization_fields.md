# Select ordinary organization fields

`OrganizationConfiguration.OrganizationFields` explicitly selects the native
organization owner's typed ordinary metadata profile. It does not select member,
team, role or invitation fields. Configure a closed `organization.OrganizationFieldsConfig`
with declared input/output permissions, administrator/system write policy,
sensitivity, normalization, value validation and current redaction. Its schema
version owns callback semantics as well as structural compatibility.

```go
configuration.Organization.OrganizationFields = &declaredFields
configuration.HTTPOrganization.Create = true
configuration.HTTPOrganization.Update = true
configuration.HTTPOrganization.Get = true
configuration.HTTPOrganization.OrganizationFields = true
```

The final flag independently augments those selected HTTP routes. It requires
the native schema and at least one of create/update/get. Direct consumers may
instead select `features.OrganizationFields()` without enabling HTTP. This
handle borrows the existing native `OperationService`: it adds no repository,
alternate policy owner or transport-generated command identity. Original-key
admission, current session/action/per-field authority, version checks, atomic
effects, replay and recovery remain native-owned. Graph startup, tenant,
cancellation and shutdown guards remain in force.

## Optional forward history

Enabling the profile appends the independent `identity_organization_fields`
history, owned by `organization/postgres`, with the exact native
`OrganizationFieldsMigrationSource` bytes. Its empty side tables are an
additive expansion; no legacy rows are backfilled, existing migration prefix
or checksums changed, or comparable organization snapshot widened. Plan and
apply the selected `organization/postgres` history through the existing
Reference migration operator before initializing a field-enabled graph. Startup
rejects an absent/incompatible optional history. No request applies migrations.
Keep the old unselected graph available until the expansion is applied; it does
not depend on those tables. Schema/profile changes require the native explicit
migration strategy rather than silently reinterpreting stored fields.

## Existing wire with explicit selection

On the existing bearer create/update POSTs, add both `schemaVersion` and
`fields`, preserving the sole original `Idempotency-Key` header:

```json
{"name":"Example","slug":"example","schemaVersion":1,"fields":[{"name":"enabled","kind":"bool","value":false},{"name":"counter","kind":"int64","value":"0"}]}
```

Update retains the required organization ID, exact organization version, name
and slug. Actual field-only changes may keep those strings unchanged. Omitted
update fields survive; defaults are create-only and a true no-op conflicts.
Matching keys recover the original typed command; changed intent conflicts.
The mutation response retains the native `organization-fields` recovery schema.
Unknown is not permission to execute a new command. No post-mutation read,
automatic retry or new HTTP recovery endpoint is added.

`GET /v1/organization/get?organizationID=…&view=fields` returns the separate
current organization/schema/field projection. Int64 values are canonical decimal
strings; false and zero remain explicit. Native output permission and redaction
omit fields; the transport adds no defaults or reconstructed values. A legacy organization
with no stored selected profile returns `schema:null` and `fields:[]`. No
membership is stitched from another read, and denial returns no partial view.
Omitting `view` retains the exact default membership-bearing response, even
when this profile is selected. Raw create/update requests also remain unchanged.

The closed native profile admits at most 16 declared string/bool/int64 fields,
64-byte names, 4096-byte strings and an 8192-byte named-scalar field envelope
including schema headers. Configure adequate explicit network limits for the
desired bounded subset; the HTTP module does not raise inbound limits. No
arbitrary JSON, lists, times, secret/indexed fields, self-write semantics or
caller-supplied schema identity/fingerprint/authority is selected.
