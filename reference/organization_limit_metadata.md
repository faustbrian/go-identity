# Reference organization limit metadata

`StoreSet.OrganizationLimitMetadata()` reads scalar limits from the validated
native organization policy retained by the store composition. It performs no
I/O and can be called before startup or after close. The result is a detached
value, not a workflow handle, an authorization decision, or a usage report.

A false presence result means there is no store graph. A true result with
`OrganizationEnabled` false means the store graph did not select the native
organization profile; all other fields are then zero or false. Otherwise the
metadata reports the actual configured limits, not the Reference catalog's
suggested defaults:

| Field | Retained native configuration and semantics |
| --- | --- |
| `MaximumPerUser` | `organization.max_per_user`: active organization memberships per user within a tenant, 1..1,000. |
| `MaximumMembers` | `organization.max_members`: members per organization, 1..100,000. |
| `MaximumTeams` | `organization.max_teams`: teams per organization, 0 disables teams, maximum 10,000. |
| `TeamQuotaIncludesDeleted` | When the separately selected native team lifecycle profile is enabled, terminally deleted team identities also consume `MaximumTeams`. |
| `MaximumRetainedCustomRoles` | Custom-role identity quota per organization, including deleted tombstones; 0 disables custom roles, otherwise the native owner accepts 1..100. This is narrower than the catalog's `organization.max_roles` range of 1..1,000 and does not count only current active roles. |
| `InvitationsEnabled` | Whether the separate native invitation owner was selected. |

The invitation owner's validated `organization.max_pending_invitations` and
`organization.invitation_ttl` are not exposed by the retained native owner.
The capability issuer's maximum lifetime does not establish either value. No
team change batch size, lifecycle limit, role label, permission catalog, policy
ID, user ID, organization ID, invitation value or deployment configuration is
returned. This is a bounded metadata accessor, not a complete Reference
configuration manifest or evidence of organization readiness.
