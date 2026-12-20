package reference

// HTTPTransportLimits returns selected ordinary HTTP bounds, if the retained
// router metadata is available. It does not report raw server limits.
func (summary DiagnosticsSummary) HTTPTransportLimits() (HTTPTransportLimitsMetadata, bool) {
	return summary.httpTransportLimits, summary.hasHTTPTransportLimits
}

// OrganizationLimits returns selected retained organization metadata. A present
// zero value means the graph has no organization profile, not an absent read.
// Invitation quota and TTL remain unavailable from the existing owner.
func (summary DiagnosticsSummary) OrganizationLimits() (OrganizationLimitMetadata, bool) {
	return summary.organizationLimits, summary.hasOrganizationLimits
}

// HTTPPreAuthSessionLifetime returns selected HTTP pre-auth lifetime metadata,
// before remember-policy resolution. False means unselected or unavailable;
// RememberDefault=false is a valid configured value, not absence.
func (summary DiagnosticsSummary) HTTPPreAuthSessionLifetime() (SessionLifetimeMetadata, bool) {
	return summary.httpPreAuthSessionLifetime, summary.hasHTTPPreAuthSessionLifetime
}

// HTTPEnterpriseSAMLSessionLifetime returns the independently selected HTTP
// SAML policy. False means unselected or unavailable, not a pre-auth fallback.
func (summary DiagnosticsSummary) HTTPEnterpriseSAMLSessionLifetime() (SessionLifetimeMetadata, bool) {
	return summary.httpEnterpriseSAMLSessionLifetime, summary.hasHTTPEnterpriseSAMLSessionLifetime
}

// SCIMProtocolLimits returns selected ordinary SCIM profile metadata. A present
// value with nil profiles means neither profile is selected. Every returned
// pointer is caller-owned, preserving immutable summaries and their copies.
func (summary DiagnosticsSummary) SCIMProtocolLimits() (SCIMProtocolLimitsMetadata, bool) {
	metadata := summary.scimProtocolLimits
	if managed := metadata.ManagedResources; managed != nil {
		metadata.ManagedResources = new(*managed)
		if managed.GroupMembers != nil {
			metadata.ManagedResources.GroupMembers = new(*managed.GroupMembers)
		}
		if managed.Bulk != nil {
			metadata.ManagedResources.Bulk = new(*managed.Bulk)
		}
	}
	if bulk := metadata.PreprovisionedBulk; bulk != nil {
		metadata.PreprovisionedBulk = new(*bulk)
		if bulk.DiscoveryPageMax != nil {
			metadata.PreprovisionedBulk.DiscoveryPageMax = new(*bulk.DiscoveryPageMax)
		}
		if bulk.Bulk != nil {
			metadata.PreprovisionedBulk.Bulk = new(*bulk.Bulk)
		}
	}
	return metadata, summary.hasSCIMProtocolLimits
}

// DomainProofPolicy returns selected retained initial domain policy metadata,
// if the composed Organization and SSO owners expose it. It is not domain proof.
func (summary DiagnosticsSummary) DomainProofPolicy() (DomainProofPolicyMetadata, bool) {
	return summary.domainProofPolicy, summary.hasDomainProofPolicy
}
