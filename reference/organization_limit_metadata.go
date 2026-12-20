package reference

// OrganizationLimitMetadata is the detached scalar configuration of the
// selected Reference organization profile. It does not report current usage,
// availability, permissions, membership or organization data.
type OrganizationLimitMetadata struct {
	OrganizationEnabled bool
	// MaximumPerUser bounds active organization memberships per user within a tenant.
	MaximumPerUser uint64
	// MaximumMembers bounds members per organization.
	MaximumMembers uint64
	// MaximumTeams bounds teams per organization. Zero disables native teams.
	MaximumTeams uint64
	// TeamQuotaIncludesDeleted means the selected native team lifecycle profile
	// counts terminally deleted team identities toward MaximumTeams.
	TeamQuotaIncludesDeleted bool
	// MaximumRetainedCustomRoles bounds retained custom-role identities per
	// organization, including deleted tombstones, not just active roles. Zero
	// disables custom roles; the current native owner's selected range is 1..100.
	MaximumRetainedCustomRoles uint64
	// InvitationsEnabled identifies the independent native invitation selection.
	// Its policy limits are not available as safe scalar metadata.
	InvitationsEnabled bool
}

// OrganizationLimitMetadata returns the actual organization limits retained
// after store composition. A false result means no store graph is available;
// a true result with OrganizationEnabled false means the profile is unselected.
// This metadata remains available before startup and after closing the graph.
// It performs no I/O and does not expose raw policy, role catalogs or handles.
// The native invitation owner does not expose its pending invitation quota or
// lifetime, and the issuer's capability lifetime is not the invitation TTL.
func (s StoreSet) OrganizationLimitMetadata() (OrganizationLimitMetadata, bool) {
	if s.state == nil {
		return OrganizationLimitMetadata{}, false
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	if s.state.features == nil || s.state.features.organization == nil {
		return OrganizationLimitMetadata{}, true
	}
	owner := s.state.features.organization
	return OrganizationLimitMetadata{
		OrganizationEnabled:        true,
		MaximumPerUser:             owner.permissionConfig.MaximumPerUser,
		MaximumMembers:             owner.permissionConfig.MaximumMembers,
		MaximumTeams:               owner.permissionConfig.Teams.MaximumTeams,
		TeamQuotaIncludesDeleted:   owner.permissionConfig.Teams.LifecycleVersion == 1,
		MaximumRetainedCustomRoles: owner.permissionConfig.DynamicRoles.MaximumRoles,
		InvitationsEnabled:         owner.invitations != nil,
	}, true
}
