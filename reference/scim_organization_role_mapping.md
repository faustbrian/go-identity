# Select an explicit custom role from observed directory edges

Select the existing `DirectorySync.GroupSource.Roles.Apply` profile with its
explicit `DirectoryRoleMappingConfig`. Obtain current Group and User inventory
from the authorized native directory source; keep its actual local User link
separate from the SCIM resource ID.

Construct `scimorganization.NewDirectoryRoleMapper` from that immutable policy
and call `SelectDirectoryRoleTarget` with a `DirectoryGroupMappingObservation`.
Supply the exact tenant, organization, provider, connection, mapping version,
direct Group/member resource IDs and actual local User link. The returned team
and custom role are explicit configuration selections, never inferred from a
Group display name. Wrong scope, stale version, unmapped source or a different
local link yields `ErrMappingDenied` and no target.

The call allocates no child command, chooses no action, writes no native state
and advances no SSO checkpoint. It does not prove source activity, target
eligibility or role authority. Use the existing native SSO role inspection and
Apply owners for those independent decisions.

The focused `TestReferencePostgresDirectoryGroupRoleApplyHTTPS` journey reads
real source inventories before consuming this API, checks altered source/link
denials and retains its unchanged-state assertion around the read-only preview.
Its existing native Apply, HTTPS permission checks and source-removal denial
remain authoritative for actual role effects.
