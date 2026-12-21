# Select recipient invitation detail over HTTP

With the existing native `Organization.Invitations`, `Session`, shared
`HTTPRate` and organization safe-rate configuration selected, keep
`HTTPOrganization.InvitationGet` enabled and separately set
`HTTPOrganization.RecipientInvitationDetails` to `true`.

The additional selection requires `InvitationGet`; it does not implicitly
enable an operation or replace the manager default. Composition rejects an
inconsistent selection before constructing organization HTTP rate owners.
It borrows the existing `OrganizationRecipientInvitationDetails()` handle,
including the composed graph's lifetime and tenant guard, and supplies it to
the published HTTP module's typed `RecipientInvitationDetails` port. No
independent reader, repository, authorization policy or credential mechanism
is created.

The selected recipient request is:

```text
GET /v1/organization/invitation/get?view=recipient&invitationID=invitation-a
```

Supply the current original bearer as for the existing invitation reads.
`view` is exactly `recipient`; `invitationID` is required. `organizationID`
is forbidden in that view, including an empty value. The native `GetMine`
owner retains the current verified-recipient, identifier, directory and
self-list policy checks; the ID is only a locator and membership is not
required. The response is the existing safe `invitation` wrapper containing
only ID, organization ID, role, status, version and expiry.

Omitting `view` still requires `organizationID` plus `invitationID` and calls
the existing owner-only manager `Get`. No view falls back to another on
failure. There is no new method, path, operation ID, authentication profile,
session renewal, mutation, retry, delivery status or invitation proof output.
The existing shared safe-rate and bounded no-store response behavior apply.
OpenAPI advertises the recipient selector only when explicitly selected.

The direct Go-only accessor remains independent of this HTTP option. Leaving
`RecipientInvitationDetails` false preserves the manager-only HTTP get
contract even when the direct accessor is available.
