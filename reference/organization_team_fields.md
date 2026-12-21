# Selected ordinary team fields

`OrganizationConfiguration.TeamFields` selects the existing native team's
closed ordinary scalar profile. Select native teams with
`Core.Teams.LifecycleVersion: 1` and supply the matching root
`organization.TeamFieldsConfig` with its exact schema, input/output permissions,
write policy, normalization, value validation, redaction and registered reasons.
It does not select organization, member, role or invitation fields.

```go
configuration.Organization.Core.Teams = organization.TeamConfig{
    Version: 1, MaximumTeams: 10, MaximumMembers: 100, LifecycleVersion: 1,
}
configuration.Organization.TeamFields = &declaredTeamFields
configuration.HTTPOrganization.TeamCreate = true
configuration.HTTPOrganization.TeamUpdate = true
configuration.HTTPOrganization.TeamFields = true
```

The HTTP flag augments only existing selected create/update routes and requires
the native profile. It does not expose a GET route or alter list projections.
Direct consumers select `features.OrganizationTeamFields()`; its
`CreateTeamFields`, `UpdateTeamFields` and `GetTeamFields` methods borrow the same
native original-key owner. There is no new repository, policy engine, Work,
command identity or retry journal. Graph initialization, tenant, cancellation
and shutdown guards apply before native current session/action/per-field
authority and exact organization/team versions.

## Optional forward history

The existing team and team-lifecycle histories must be installed first.
The selection appends the independent `identity_organization_team_fields`
history owned by `organization/postgres`, using exact public
`TeamFieldsMigrationSource` bytes. Its empty side tables are an additive
expansion: no legacy values are backfilled, installed prefixes/checksums are
rewritten, or comparable `Team`/`Organization` snapshots are widened.

Plan and apply the selected `organization/postgres` history with the existing
Reference migration operator **before** initializing a field-enabled graph.
Startup rejects absent/incompatible optional history; HTTP requests never
apply migrations. Keep the unselected graph available until the expansion
is applied. The native migration bounds referenced-table lock waits and has
no destructive Down. Disabling selection leaves raw paths and tables intact;
retain matching configuration for supported historical recovery.

## Existing wire and separate read

On the existing bearer `POST /v1/organization/team/create` and
`POST /v1/organization/team/update`, add both `schemaVersion` and `fields`.
Preserve the sole original `Idempotency-Key`, IDs, exact organization/team
versions and bounded name. A field-only update keeps the existing name:

```json
{"organizationID":"organization-a","teamID":"team-a","organizationVersion":7,"teamVersion":2,"name":"Engineering","schemaVersion":1,"fields":[{"name":"label","kind":"string","value":"Platform"},{"name":"enabled","kind":"bool","value":false}]}
```

The selected vocabulary has at most 16 string/bool/int64 scalars, names at most
64 UTF-8 bytes and strings at most 4096 UTF-8 bytes, with the exact team-specific
named-scalar envelope including headers bounded to 8192 bytes. Integers use
canonical decimal strings. The native owner rejects undeclared fields and
denied input/write permissions; normalization/defaults are create-only where
declared, omitted updates survive, and true no-ops conflict.

Mutation results remain original `StoreResult`/HTTP receipts, not current field
or membership views. Matching retries recover original history under current
authority; changed intent conflicts and unknown outcomes never authorize
automatic redispatch. Raw create/update bodies, ordinary organization fields
and team list wire remain unchanged.

Read separately with the graph handle's `GetTeamFields` and an exact
`organization.TeamReadRequest`. The native manager/read owner applies canonical
team-read and schema policy, declared output permissions, current redaction
and final authority fences. A schema allow does not replace canonical read
authority. Legacy missing profiles stay absent without read-time defaults.
No HTTP GET or per-team list fan-out is added.

The dedicated [HTTPS acceptance](organization_team_fields_https_integration_test.go)
uses the canonical genuine signup, verification and password-session fixture.
It creates an ordinary legacy team before field tables, applies only the new
optional field history, then exercises typed HTTPS create, field-only update,
original retries, denials, direct graph field reads and unchanged raw/list wire.
The [offline graph tests](organization_team_fields_test.go) cover native borrowing,
selection, tenant/lifetime guards and exact optional history identity.
