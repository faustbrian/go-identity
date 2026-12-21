# Organization API-key source authority

Select the existing `APIKeyConfiguration.OrganizationOwned` profile and actual
organization owners. For legacy roots, also select its existing verify-only
`LegacyConfiguration`, canonical-ID admission and migration history. Import
only digest/metadata and authenticate the unchanged credential with the genuine
`FeatureSet.APIKeys()` verifier before constructing
`apikey.NewOrganizationSourceAuthorityBinding` from its successful result.

`APIKeyService.ObserveOrganizationSourceAuthority` then reads the actual current
key, organization, tenant, configuration and permission policy. It neither
authenticates another bearer nor debits quota. The owner remains the integration's
organization, never its creator. Removing the creator's membership denies their
management but does not revoke this independent source. Root revocation or owner
withdrawal denies subsequent observations.

A composing contributor may use `RequireOrganizationSourceAuthority` inside its
existing native `Work`, and again at final commit. This retains the native exact
API-key actor, tenant, organization and root fences. It creates no transaction,
delegation grant, token, human session or alternative authority.

Preserve both owners' original freshness timestamps and use their earliest
deadline. Finite credential expiry also caps the deadline. An absent historical
expiry is accepted only under `AllowLegacyNoExpiry`; it never removes the
bounded freshness requirement. Retained handles deny after graph closure, and
graphs without the organization profile cannot use these methods.
