# Selected organization fields

The existing bearer create, update and get routes may explicitly select the
organization owner's ordinary typed-field profile. No member, team, role or
invitation fields are selected. The native original-key owner retains current
session, action and per-field authorization, normalization, create defaults,
protected admission, transaction effects, replay and recovery.

## Composition

Configure the native contributor's `OrganizationFields` with the same trusted
`organization.OrganizationFieldsConfig` used to compute this leaf's profile.
Apply the native optional `OrganizationFieldsMigrationSource` before selecting
that native profile. Borrow its existing `*postgres.OperationService`; do not
replace it with direct prepare/execute calls or a transport-generated command ID.

```go
profile, err := declaredFields.Profile()
if err != nil {
    return err
}
httpConfig.OrganizationFields = &organizationhttp.OrganizationFieldsConfig{
    Service: nativeOperations,
    Profile: profile,
}
feature, err := organizationhttp.NewFeature(organizationhttp.FeatureConfig{
    Config: httpConfig,
    Create: true,
    Update: true,
    Get: true,
})
```

This leaf snapshots the structural configuration at construction and performs
no owner IO then. The normal raw create/get `Service`, `MetadataUpdater`, session
and shared administrative/safe rate owners remain required for the selected
routes. Omitting `OrganizationFields` preserves the old closed request schemas,
default responses and optional-storage independence. Selecting it without any
create/update/get route is invalid. The profile is trusted deployment structure,
not an authorization capability or a caller-submitted schema override.

Keep the existing network envelope limits. To admit the complete 16-field
profile, choose sufficient explicit body/decoded-byte and structural limits;
`MaximumBodyBytes: 65536`, `MaximumDecodedBytes: 65536`, `MaximumFields: 128` and
`MaximumDepth: 4` accommodate this bounded shape. The independent native maximum
still applies: at most 16 declared string/bool/int64 fields, 64-byte names,
4096-byte strings and an 8192-byte named-scalar field envelope including schema
headers. This is not permission to wrap arbitrary JSON, use unbounded maps or
raise a deployment's inbound limits implicitly.

## Write

On `POST /v1/organization/create`, retain the sole original `Idempotency-Key`
header and add both `schemaVersion` and `fields`:

```json
{"name":"Example","slug":"example","schemaVersion":3,"fields":[{"name":"count","kind":"int64","value":"0"},{"name":"enabled","kind":"bool","value":false}]}
```

`POST /v1/organization/update` additionally retains `organizationID` and the
exact `organizationVersion`, with the existing required name and slug. Actual
field-only changes may keep those strings unchanged. Omitted update fields
survive; create defaults are not reapplied. `fields:[]` explicitly selects the
schema with no supplied replacements; defaults remain native-owned on create.
A true no-op update conflicts. The schema version must match the configured
profile. Fields must be unique exact `{name,kind,value}` objects; int64 values
are canonical decimal strings, not JSON numbers. Null, unsupported kinds and
inactive or extra arms are rejected. No schema ID, fingerprint or authority
override is accepted from a request.

The mutation response is unchanged except its native recovery scope explicitly
identifies the `organization-fields` command schema. Preserve the original key
and typed request for retries. Matching retries recover the original outcome;
changed field intent conflicts. Unknown outcomes retain validated original
correlation, never authorize executing a new command. No post-mutation field
read, automatic retry or HTTP recovery endpoint is added.

## Read

`GET /v1/organization/get?organizationID=…&view=fields` returns only the native
current field projection:

```json
{"organization":{"id":"organization-a","name":"Example","slug":"example","version":2},"schema":{"id":"organization-extra","version":3},"fields":[{"name":"enabled","kind":"bool","value":false}]}
```

The root/native owner applies output permission and redaction before projecting.
The transport emits only returned scalar values; it never reconstructs omitted
fields, replaces them with defaults, or fabricates membership from a second
read. A legacy organization without stored fields returns `schema:null` and
`fields:[]`. A configured organization may also return an empty array after
redaction. Denial or unavailability returns no partial field view. The original
session's validity and exact tenant/organization/profile are checked before
disclosure; the response is no-store and issues no credentials.

Omitting `view` retains the exact existing membership-bearing get response,
even when fields are configured. `view=fields` is rejected unless this profile
is selected. Other values, duplicate selectors and caller identity overrides
are rejected. Generated wire documentation advertises only selected behavior.
