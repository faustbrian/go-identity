# Read the current session's active member

Select `Organization.ActiveSelection` in the reference store configuration.
Enable only `HTTPOrganization.MemberActiveGet` to mount the safe bearer read:

```sh
curl --fail-with-body --header "Authorization: Bearer $SESSION_TOKEN" \
  https://identity.example/v1/organization/member/active-get
```

The session must have selected its organization through the existing active-set
operation. No organization, user or session query parameter is accepted. An
unselected session returns `{"selected":false,"membership":null}`; a selected
session returns only the current member's user ID, static role and version.
The application policy must allow `identity.organization.member.active-get`.
Removed members and revoked sessions are forbidden, never reported as absence.

Native consumers obtain `features.Organizations()` and call `GetActiveMember`
with `organization.ActiveOrganizationReadRequest`. This uses the same current
PostgreSQL session and membership owners, without mounting HTTP. No cookie,
MFA, passkey or caller-selected organization profile is enabled by this flag.
