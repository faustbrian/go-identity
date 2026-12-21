# Selected team fields

`Config.TeamFields` augments only explicitly selected
`POST /v1/organization/team/create` and `POST /v1/organization/team/update`.
It adds no HTTP read route, typed list projection or separate persistence owner.
Raw bodies, team lists, original receipt wire and organization-field selection
remain unchanged.

## Composition

Install the native team's optional field migration and select the root
`organization.TeamFieldsConfig` on the existing native contributor first.
Borrow that same native original-key `OperationService` for the HTTP ports:

```go
profile, err := declaredTeamFields.Profile()
if err != nil {
    return err
}
transport.TeamCreator, transport.TeamUpdater = nativeOperations, nativeOperations
transport.TeamFields = &organizationhttp.TeamFieldsConfig{
    Service: nativeOperations,
    Profile: profile,
}
feature, err := organizationhttp.NewFeature(organizationhttp.FeatureConfig{
    Config: transport,
    TeamCreate: true,
    TeamUpdate: true,
})
```

`transport` retains its existing HTTPS tenant/network mapping, current bearer
Sessions, administrative rate admission, clock and bounded duration. The
constructor snapshots the structural selection. The matching configured native
owner must outlive concurrent HTTP calls. Supplying this configuration without
selecting create or update is rejected; it grants no authority.

The raw creator/updater remain required for the selected routes so ordinary
bodies keep their original native owner. Typed bodies require both
`schemaVersion` and `fields`; unselected or half-selected metadata is rejected.
The deployment provides schema identity/fingerprint, never the caller.

## Requests and results

Retain the original unchanged `Idempotency-Key` header and strict bearer
transport. For example, a field-only update preserves the team name:

```json
{
  "organizationID": "organization-a",
  "teamID": "engineering",
  "organizationVersion": 7,
  "teamVersion": 2,
  "name": "Engineering",
  "schemaVersion": 1,
  "fields": [
    {"name": "label", "kind": "string", "value": "Platform"},
    {"name": "counter", "kind": "int64", "value": "0"},
    {"name": "enabled", "kind": "bool", "value": false}
  ]
}
```

Only the selected ordinary string/bool/int64 vocabulary is accepted: at most
16 named scalar fields, names at most 64 UTF-8 bytes and strings at most 4096
UTF-8 bytes. Integers are canonical signed decimal strings, preserving all 64
bits; null values, inactive arms, JSON objects, unsupported kinds and alternate
schema/authority fields are rejected. The root's exact team-specific named
scalar envelope, including its schema headers, must fit 8192 bytes.

The native owner applies declarations, defaults only on create, normalization,
current manager/per-field authority and exact organization/team versions.
Omitted updates survive; an actual field-only change is allowed and a true
no-op conflicts. HTTP never derives permission from the structural profile or
stitches a later membership/read into a mutation result.

The response remains the existing mutation receipt with selected
`organization-team-fields` recovery framing. Matching retries recover that
original outcome under current authority; changed intent conflicts. Denial,
conflict and unknown outcome retain existing error/reconciliation behavior.
No retry rebuilds authority or automatically redispatches unknown work.

Read selected values separately through native `GetTeamFields`.
That owner applies current manager/read policy, schema policy,
declared output permission, redaction and final authority fences. A create or
update receipt is not a current field view. Existing team list responses do
not acquire additional field reads.

The focused [transport tests](team_fields_test.go) cover selected/raw bodies,
original key/epochs/scalars, closed bounds, native outcome framing and the
generated request/response wire. Native persistence and the genuine composed
Reference journey are separate acceptance boundaries.
