# Current member role display

`FeatureSet.OrganizationActiveRoleDisplay()` explicitly selects a typed direct
reader from the existing organization graph. The graph must already have
`OrganizationConfiguration.ActiveSelection` enabled. The accessor performs no
I/O and can be retained before startup; reads require successful graph
initialization, the configured tenant and an open graph. Selecting this reader
does not enable an HTTP route or another authentication or role profile.

```go
reader, err := features.OrganizationActiveRoleDisplay()
if err != nil {
    return err
}
summary, err := reader.GetActiveRole(ctx, organization.ActiveOrganizationReadRequest{
    Authentication: authentication,
    CorrelationID:  correlationID,
})
```

The request's existing password bearer selects the exact session. It has no
organization, user or session override. The same native operation owner requires
the distinct `identity.organization.member.active-role-get` action and performs
current session, selection, organization and member rechecks. This reader does
not create policy grants or fall back to another authentication profile.

`organization.ActiveRoleSummary` is display data, never an authorization result
or a reusable authority lease:

- `StaticRole` identifies the actual static role and its deployed policy
  ID/version; it does not enumerate that opaque policy's grants.
- `DynamicRoles` retains the effective role records and their exact statement
  resource IDs and Allow/Deny effects. The native owner resolves the already
  selected direct/team/provider projection; the summary does not identify which
  binding supplied a role and does not enable another projection.
- Session, organization, member and configuration versions describe the observed
  snapshots. Use the existing exact-resource `CheckPermission` operation for
  every permission decision, not these versions or displayed roles.

An admitted session without an active organization returns `Selected == false`,
its session ID/version and zero role/epoch fields. Denial and unavailable graphs
remain errors, not an empty successful display. Native limits are 32 total role
identities including the static role, and 128 total dynamic statements counting
both Allow and Deny. Overflow fails closed without truncation. Returned dynamic
role slices belong to the caller; changing them grants no authority and changes
no stored record.

The Reference tests cover selection, graph guards, native delegation and handle
redaction without starting services. Authenticated PostgreSQL display behavior
belongs to the published organization native module's tests; those results are
not a Reference end-to-end or HTTP claim.
