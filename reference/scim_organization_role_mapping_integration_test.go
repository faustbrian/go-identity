//go:build integration

package reference_test

import (
	"context"
	"errors"
	"testing"

	scim "github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
	"github.com/faustbrian/go-sso"
)

// Select explicit role policy from actual native inventory, not from a
// fabricated effect delta or by treating a SCIM resource ID as a local User ID.
func proveReferenceSCIMOrganizationRoleMapping(t *testing.T, ctx context.Context, source referenceDirectorySCIMSource, config scimorganization.DirectoryRoleMappingConfig) {
	t.Helper()
	mapper, err := scimorganization.NewDirectoryRoleMapper(config)
	if err != nil {
		t.Fatal("construct the selected immutable Group-role policy", err)
	}
	scope := source.config.Scope
	observed, err := source.groups.ObserveDirectorySource(ctx, scope)
	if err != nil {
		t.Fatal("authenticate the exact native directory source", err)
	}
	bindings, err := observed.Bindings()
	if err != nil {
		t.Fatal("retain the original authenticated source partition", err)
	}
	budget := scim.SnapshotBudget{Resources: source.config.Limits.SnapshotResources, Bytes: source.config.Limits.SnapshotBytes}
	groups, err := source.groups.ReadDirectoryGroupInventory(ctx, observed, budget)
	if err != nil || !groups.Complete {
		t.Fatal("read the real complete source Group inventory", err)
	}
	users, err := source.groups.ReadDirectoryUserInventory(ctx, observed, budget)
	if err != nil || !users.Complete {
		t.Fatal("read the real complete source User inventory", err)
	}
	selected := 0
	for _, group := range groups.Groups {
		if group.Deleted || group.ResourceID != config.Roles[0].GroupID {
			continue
		}
		for _, member := range group.Members {
			if member.Type != "User" || member.ResourceID != config.Directory.Members[0].MemberID {
				continue
			}
			for _, user := range users.Users {
				if user.ResourceID != member.ResourceID {
					continue
				}
				observation := scimorganization.DirectoryGroupMappingObservation{
					TenantID: bindings.Scope.TenantID, OrganizationID: bindings.Scope.OrganizationID,
					ProviderID: sso.ProviderID(bindings.Scope.ProviderID), ConnectionID: bindings.Scope.ConnectionID, MappingVersion: config.Directory.MappingVersion,
					GroupID: group.ResourceID, MemberID: member.ResourceID, UserID: user.UserID,
				}
				want := scimorganization.DirectoryRoleMappingTarget{TeamID: config.Roles[0].TeamID, RoleID: config.Roles[0].RoleID, UserID: user.UserID}
				if target, err := mapper.SelectDirectoryRoleTarget(observation); err != nil || target != want || target.UserID != config.Directory.Members[0].UserID {
					t.Fatal("real source edge and actual local link lost the explicit team/role selection", err)
				}
				selected++
				for _, alter := range []func(*scimorganization.DirectoryGroupMappingObservation){
					func(o *scimorganization.DirectoryGroupMappingObservation) { o.ConnectionID = "other-connection" },
					func(o *scimorganization.DirectoryGroupMappingObservation) { o.MappingVersion++ },
					func(o *scimorganization.DirectoryGroupMappingObservation) { o.UserID = "other-user" },
					func(o *scimorganization.DirectoryGroupMappingObservation) { o.GroupID = "owner" },
				} {
					changed := observation
					alter(&changed)
					if target, err := mapper.SelectDirectoryRoleTarget(changed); !errors.Is(err, scimorganization.ErrMappingDenied) || target != (scimorganization.DirectoryRoleMappingTarget{}) {
						t.Fatal("foreign or unconfigured observed source selected role targets", err)
					}
				}
			}
		}
	}
	if selected != 1 {
		t.Fatal("expected exactly one real configured direct source edge and actual local User link")
	}
}
