# Select the active member's role display

Supply the published native organization service as `Config.ActiveRole`, which
implements `ActiveRoleReader.GetActiveRole`. Explicitly select
`FeatureConfig.MemberActiveRoleGet`. Supply the existing `Sessions`, shared
`SafeRate`, HTTPS tenant `Network`, trusted `Now` and bounded `MaximumDuration`.
No ordinary organization `Service`, manager role reader or `AdminRate` is needed.
The owners are borrowed for the feature's lifetime and must honor cancellation
and concurrent requests. Construction performs no reads or IO.

```text
GET /v1/organization/member/active-role-get
```

The route accepts the original Authorization bearer and no query or body.
It does not accept a session, organization, actor, user, resource, permission or
policy override, an idempotency key, or cookie authority. Shared `rate.safe`
admission does not authorize the read. The native owner independently enforces
the exact `identity.organization.member.active-role-get` action, current session
selection, membership and final organization/member epochs. The existing
`/v1/organization/member/active-get` operation remains separately selected and
unchanged. Supplying an owner alone exposes no operation.

An unselected session returns explicit none:

```json
{"selected":false,"role":null}
```

A selected response is a closed display projection:

```json
{"selected":true,"role":{"organizationID":"organization-a","staticRole":{"role":"member","policyID":"deployed-policy","policyVersion":2},"dynamicRoles":[{"id":"reader","name":"Reader","version":8,"statements":[{"permissionID":"document.read","resourceID":"document-a","effect":"allow"},{"permissionID":"document.read","resourceID":"document-b","effect":"deny"}]}],"organizationVersion":7,"memberVersion":4,"memberAuthorizationVersion":5,"dynamicPolicyVersion":1,"teamBindingsVersion":1}}
```

The static descriptor names the actual static role and opaque deployed policy;
it does not enumerate static-policy grants. Each custom role preserves its
native ID, name, version and exact permission/resource/allow-or-deny statements.
There is no flattened permission allow list and no inferred binding-source
provenance. At most 32 identities including the static role and 128 total custom
statements are returned. Overflow fails closed without truncation. An empty
custom-role list is `[]`, including when the native dynamic-role profile is off.

The display is **not an authorization decision or a reusable authority lease**.
Use the native `CheckPermission` operation for each actual resource decision.
No session ID, bearer, credential, authentication proof, new grant, renewal,
mutation or policy change is returned. Native denied, invalid and unavailable
outcomes retain the existing safe HTTP errors; no failure falls back to another
member or manager read or returns a partial role display. Original-session
validity, bounded no-store JSON and final response checks remain in force.

The canonical operation ID, GET path, `rate.safe` and no-CSRF bearer profile
are unchanged from the HTTP catalog. The typed owner is the published
`GetActiveRole(ActiveOrganizationReadRequest) (ActiveRoleSummary, error)`, not
the planning snapshot's draft scalar `EffectiveRole` projection.
