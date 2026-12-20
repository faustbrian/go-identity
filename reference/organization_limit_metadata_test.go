package reference

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/faustbrian/go-capability/v2"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

func TestReferenceOrganizationLimitMetadataReportsRetainedPolicy(t *testing.T) {
	// The native graph retains these independent configuration owners. No
	// invitation service or role operation is invoked by metadata projection.
	owner := &organizationState{
		permissionConfig: organization.Config{
			PolicyID:         "organization-test-policy",
			PolicyVersion:    7,
			MaximumPerUser:   73,
			MaximumMembers:   503,
			MaximumPerTenant: 2001,
			Teams:            organization.TeamConfig{Version: 1, MaximumTeams: 39, MaximumMembers: 61, LifecycleVersion: 1},
			DynamicRoles: organization.DynamicRoleConfig{
				Version: 1, MaximumRoles: 17,
				Catalog: []organization.Permission{{ID: "test-permission", Action: "document.read", ResourceType: "document"}},
			},
		},
		teams:         true,
		teamLifecycle: true,
		dynamicRoles:  true,
		invitations:   &organizationpg.InvitationService{},
		limits:        capability.Limits{MaxLifetime: 72 * time.Hour},
	}
	state := &storeState{features: &featureState{organization: owner}}
	stores := StoreSet{state: state}
	want := OrganizationLimitMetadata{
		OrganizationEnabled: true, MaximumPerUser: 73, MaximumMembers: 503,
		MaximumTeams: 39, TeamQuotaIncludesDeleted: true, MaximumRetainedCustomRoles: 17, InvitationsEnabled: true,
	}
	metadata, present := stores.OrganizationLimitMetadata()
	if !present || metadata != want {
		t.Fatalf("organization metadata = %+v, present = %t, want %+v", metadata, present, want)
	}
	wire, err := json.Marshal(metadata)
	if err != nil || string(wire) != `{"OrganizationEnabled":true,"MaximumPerUser":73,"MaximumMembers":503,"MaximumTeams":39,"TeamQuotaIncludesDeleted":true,"MaximumRetainedCustomRoles":17,"InvitationsEnabled":true}` {
		t.Fatal("metadata must expose only selected scalars, without invitation or permission configuration")
	}
	metadata.MaximumPerUser = 1000
	metadata.MaximumMembers = 100000
	metadata.MaximumTeams = 10000
	metadata.TeamQuotaIncludesDeleted = false
	metadata.MaximumRetainedCustomRoles = 100
	metadata.InvitationsEnabled = false
	if next, present := stores.OrganizationLimitMetadata(); !present || next != want {
		t.Fatal("changing the returned metadata changed retained organization policy")
	}
	state.mu.Lock()
	state.closed = true
	state.mu.Unlock()
	if closed, present := stores.OrganizationLimitMetadata(); !present || closed != want {
		t.Fatal("closing a graph changed its organization configuration metadata")
	}
}

func TestReferenceOrganizationLimitMetadataDistinguishesUnselectedFromDisabled(t *testing.T) {
	if metadata, present := (StoreSet{}).OrganizationLimitMetadata(); present || metadata != (OrganizationLimitMetadata{}) {
		t.Fatal("zero store handle reported a configuration")
	}
	for _, state := range []*storeState{{}, {features: &featureState{}}} {
		if metadata, present := (StoreSet{state: state}).OrganizationLimitMetadata(); !present || metadata != (OrganizationLimitMetadata{}) {
			t.Fatal("a store graph without the organization profile did not report its unselected configuration")
		}
	}

	for _, tc := range []struct {
		name  string
		teams organization.TeamConfig
		roles organization.DynamicRoleConfig
		want  OrganizationLimitMetadata
	}{
		{
			name: "core only", want: OrganizationLimitMetadata{OrganizationEnabled: true, MaximumPerUser: 1, MaximumMembers: 100000},
		},
		{
			name:  "teams only",
			teams: organization.TeamConfig{Version: 1, MaximumTeams: 10000, MaximumMembers: 4},
			want:  OrganizationLimitMetadata{OrganizationEnabled: true, MaximumPerUser: 1, MaximumMembers: 100000, MaximumTeams: 10000},
		},
		{
			name:  "teams with terminal deletion",
			teams: organization.TeamConfig{Version: 1, MaximumTeams: 10000, MaximumMembers: 4, LifecycleVersion: 1},
			want:  OrganizationLimitMetadata{OrganizationEnabled: true, MaximumPerUser: 1, MaximumMembers: 100000, MaximumTeams: 10000, TeamQuotaIncludesDeleted: true},
		},
		{
			name: "custom roles only",
			roles: organization.DynamicRoleConfig{Version: 1, MaximumRoles: 100,
				Catalog: []organization.Permission{{ID: "test-permission", Action: "document.read", ResourceType: "document"}}},
			want: OrganizationLimitMetadata{OrganizationEnabled: true, MaximumPerUser: 1, MaximumMembers: 100000, MaximumRetainedCustomRoles: 100},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			owner := &organizationState{
				permissionConfig: organization.Config{MaximumPerUser: 1, MaximumMembers: 100000, Teams: tc.teams, DynamicRoles: tc.roles},
				teams:            tc.teams.MaximumTeams != 0,
				teamLifecycle:    tc.teams.LifecycleVersion == 1,
				dynamicRoles:     tc.roles.Version != 0,
			}
			stores := StoreSet{state: &storeState{features: &featureState{organization: owner}}}
			if metadata, present := stores.OrganizationLimitMetadata(); !present || metadata != tc.want {
				t.Fatalf("organization metadata = %+v, present = %t, want %+v", metadata, present, tc.want)
			}
		})
	}
}
