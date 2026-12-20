# Select a configured User from a directory inventory

Opt into the existing `DirectorySync.UserSource` configuration and its
`DirectoryUserApplyConfiguration`, then obtain the initialized
`FeatureSet.DirectoryUserApply()` handle. Inventory discovery requires the
separate `identity.sso.directory-sync-inspect-user-inventory-drift` permission;
User Apply permission alone does not permit discovery.

Call `ObserveInventoryDrift` with the current generation, provider, mapping
version, predecessor checkpoint and a bounded snapshot budget. Preserve each
returned `Source.ResourceID` and `Source.UserID`; the source resource ID is not
a substitute for its persisted local User link.

Construct `scimorganization.NewDirectoryUserMapper` from the exact selected
User configuration and pass a `DirectoryUserMappingObservation` to
`SelectDirectoryUserTarget` for each observed User. Supply the selected tenant,
organization, provider, connection and mapping version plus the two observed
identifiers. The result contains the configured local User only when every
coordinate and actual link agrees. An inventoried but unconfigured User or a
changed connection, version or local link returns `ErrMappingDenied` without
a target. A zero mapper or malformed observation returns
`ErrInvalidMappingInput`.

This selection needs no synthetic SSO delta or child command and works when
admission is not selected. It grants no source, User, organization or repair
authority and advances no checkpoint. Source activity and drift remain the
native inventory's observations, not decisions made by the mapper. Existing
inventory and Apply behavior is unchanged; this adds no HTTP route or worker.

The focused `TestReferencePostgresDirectoryUserApplyHTTPS` journey consumes
the genuine Reference inventory for one configured and one unconfigured User,
checks changed connection/version/link denial, and verifies that the read-only
selection does not change protected native effects.
