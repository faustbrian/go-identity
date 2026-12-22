# Role-directory consumer

`FeatureSet.Organizations().ListRoleDirectory` is a direct Go read after graph
tenant, initialization, cancellation and drain admission. It delegates to the
same native session, current-manager membership and `identity.organization.role.list`
policy owner as role management. Selecting `HTTPOrganization.RoleListDirectory`
together with `RoleList` serves the same page on `GET /v1/organization/role/list`;
without it that route keeps its custom-only page.

Read `RoleDirectoryEntry.Static()` for the actual scoped static role enum and
deployed policy identity/epoch. Read `Dynamic()` for a copied persisted role,
including its real record version, full bounded name and exact resource/effect
statements. These are provenance snapshots, not assignments or a permission
union; continue using `CheckPermission` for each resource and its deny precedence.

Pass continuations back unchanged. Limits 1..200 are accepted; the unchanged
retained dynamic identity ceiling is 100, so no more than 103 active static and
dynamic entries can exist. A changed policy, actor, organization, membership or
authorization generation invalidates continuation. Static-only native reads
need no custom-role migration. Legacy raw `ListDynamicRoles` remains unchanged.

The dedicated integration consumer uses genuine local signup, email verification
and sessions, original organization membership and role writes, direct binding,
resource-specific Allow/Deny, kind-boundary paging and current generation denial.
It does not fabricate statement identities or exercise the separately unresolved
active-role contract. Root and native producer publication/pins are prerequisites
for standalone Reference builds; source-workspace checks alone do not prove pins.
