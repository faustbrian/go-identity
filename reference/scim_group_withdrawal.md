# Selected managed Group source withdrawal

Set `HTTPManagedSCIMConnectionReconcileConfiguration.GroupWithdrawal` to opt
the existing `/v1/scim/connection-reconcile` route into one exact Group source
withdrawal. Leave `MembershipWithdrawal` false; User and Group Apply profiles
are mutually exclusive. Omitting both preserves the existing dry-run profile.
The original HTTPS host/Origin, cookie, CSRF, administrator permission and rate
admission remain required. No new route or public connection lifecycle is added.

Supply one explicit Group/User-to-team mapping and the original native SSO
generation ID and complete one-child removal batch. Obtain its contributor
from the public native `DirectoryGroupSyncService.ForGeneration`; retain the
source, pool and policy owners for the Reference graph lifetime. The SSO/team
histories and actual admitted generation must already exist before enabling
this borrowed profile. Reference does not create a generation or another grant
writer. Recompose the graph to select another original batch or mapping.

The selected route accepts only `mode: apply`, `limit: 1` and an empty cursor.
The native SCIM parent retains its original candidate, while the SSO registered
service-account child independently validates source and grant authority and
settles its checkpoint. Only that child's committed removal returns `remove: 1`.
After an unknown outcome, repeat the same key and selector against the same
generation, batch, child IDs and predecessor; never allocate a replacement child.
Local/different-source grants, roles, identities and SCIM projections stay with
their existing owners. Group add/update, scanning and continuation remain off.
