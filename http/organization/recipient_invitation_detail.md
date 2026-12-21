# Select recipient invitation detail

Keep `FeatureConfig.InvitationGet` selected and configure the existing
`Config.Invitations`, `Sessions`, shared `SafeRate`, HTTPS tenant `Network`,
trusted `Now` and bounded `MaximumDuration`. Additionally supply the actual
native invitation owner as `Config.RecipientInvitationDetails`, whose narrow
`RecipientInvitationDetailReader` port accepts the existing
`organization.InvitationGetMineRequest` and returns `organization.Invitation`.
Owners are borrowed for the feature's lifetime and must support concurrent
requests. Construction performs no reads or IO.

The opt-in adds one explicit request view to the existing canonical operation:

```text
GET /v1/organization/invitation/get?view=recipient&invitationID=invitation-a
```

`view` must be exactly `recipient`; `invitationID` is required. Do not send
`organizationID`, even empty. The current authenticated recipient comes from
the original bearer, never from a query parameter or invitation ID. The native
`GetMine` owner retains the existing current-session, verified-identifier,
directory and self-list policy checks; organization membership is not required.
This adapter does not authorize access independently or issue credentials.

Omitting `view` retains the manager request exactly:

```text
GET /v1/organization/invitation/get?organizationID=organization-a&invitationID=invitation-a
```

That request still calls the existing owner-only `Get`, never `GetMine`.
Unknown or empty views and ambiguous query combinations return `400`; native
forbidden, invalid-input and unavailable failures retain their existing HTTP
mapping. No failed read falls back to another view, lists to find the ID, or
returns partial data. Without `RecipientInvitationDetails`, the recipient
query is rejected and not advertised. Supplying the port without selecting
`InvitationGet` exposes neither the get route nor its view metadata.

Both views return the existing closed `InvitationReadResponse`:

```json
{"invitation":{"id":"invitation-a","organizationID":"organization-a","role":"member","status":"pending","version":1,"expiresAt":"2026-10-25T12:00:00Z"}}
```

Only safe ID, organization ID, role, lifecycle status, version and expiry are
returned. Recipient addresses and identifiers, invitation proof, delivery
custody and acceptance permission are not disclosed. The existing original
session validity, safe-rate admission, bounded no-store JSON and final response
checks apply without session renewal, mutation, retry or another route alias.
OpenAPI retains `identity.organization.invitation.get` on its one canonical
method/path and describes the two mutually exclusive query forms only when
the recipient reader is selected.
