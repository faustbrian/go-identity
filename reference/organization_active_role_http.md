# Select the active member's role display over HTTP

Enable the existing native `Organization.ActiveSelection` profile, `Session`
and shared `HTTPRate`, then explicitly set
`HTTPOrganization.MemberActiveRoleGet = true`. Supply the existing organization
safe-rate namespace, emergency bound and degradation callback. This read does
not require administrative rate configuration, dynamic-role manager readers,
invitations or another role-policy profile.

```text
GET /v1/organization/member/active-role-get
```

The transport borrows `FeatureSet.OrganizationActiveRoleDisplay()` and passes
that graph-bound reader to the HTTP module's `ActiveRoleReader` port. It creates
no repository, policy owner, authorization grant or credential mechanism.
Graph initialization, tenant, cancellation and shutdown guards remain in force.
Construction performs no owner reads or IO. The direct accessor still works
independently of HTTP selection; importing a module or obtaining that accessor
does not mount this route.

Supply the original password bearer and no query or body. The native owner
retains the distinct `identity.organization.member.active-role-get` action and
the exact current session, selected organization, membership and final epoch
checks. No session, tenant, organization, actor, user, resource, permission or
policy override, idempotency key or cookie fallback is accepted. Shared
`rate.safe` admission does not authorize the read. The existing active-member
route remains independently selected and unchanged.

An admitted session without an active organization returns:

```json
{"selected":false,"role":null}
```

A selected response contains `organizationID`, `staticRole`, `dynamicRoles`
and the observed organization, member, member-authorization, dynamic-policy and
team-binding versions. The static role names the deployed policy ID/version,
not an implicit permission list. Each dynamic role retains its ID/name/version
and exact permission/resource/allow-or-deny statements; there is no flattened
allow list or inferred binding-source provenance. The custom-role array is
always present, including `[]` for the static-only profile. The native bounds
remain 32 identities including the static role and 128 total custom statements,
with no truncation or partial result on overflow or authority failure.

This is detached **display metadata, not permission authority or a reusable
lease**. Use native `CheckPermission` for actual resource decisions. Responses
do not include session IDs, bearer custody, credential or authentication proof
fields. Selection neither changes policy nor renews a session, and no failed
read falls back to the active-member or manager operations. The existing
bounded no-store response and safe error mapping remain unchanged.
