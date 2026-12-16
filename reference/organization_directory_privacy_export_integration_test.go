//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scimorganization "github.com/faustbrian/go-scim/organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

const referenceOrganizationDirectoryPrivacyExportTest = "TestReferencePostgresOrganizationDirectoryPrivacyExport"

// Only core Identity, Organization and Directory partitions are qualified.
// Other owners retain the existing component fixture's explicit absence
// controls. This does not qualify every production owner.
func TestReferencePostgresOrganizationDirectoryPrivacyExport(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, directorySync: true,
		directorySyncStandalone: true, directoryGroupRoleApply: true,
	})
}

// The shared graph installs visibility and lifecycle histories and selects
// tracking before signup or Organization/Directory writes. This journey borrows
// its genuine registered password member and native SCIM generation; it does not
// assign the incumbent mixed-role journey's unsupported direct custom role.
func proveReferenceOrganizationDirectoryPrivacyExport(t *testing.T, ctx context.Context, f liveStores,
	selected reference.StoreConfiguration, deps reference.ReferenceDependencies, configs []deliverypg.WorkerConfig,
	features reference.FeatureSet, owner, member organizationTestHuman, source referenceDirectorySCIMSource,
	generation referenceDirectoryProjection, predecessor [32]byte, origin string) [32]byte {
	t.Helper()
	if _, err := identity.ParseSubjectID(string(member.user)); err != nil || len(member.cookies) != 1 {
		t.Fatal("directory export requires the original registered canonical password subject", err)
	}
	port, err := features.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	repository, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	epoch := func() uint64 {
		t.Helper()
		observed, err := repository.ObserveCredentialAuthority(ctx, organization.CredentialAuthorityQuery{
			TenantID: otpTenant, OrganizationID: referenceDirectoryOrganization,
		})
		if err != nil {
			t.Fatal("observe the genuine Organization writer version", err)
		}
		return observed.Version
	}
	committed := func(result organization.StoreResult, err error) {
		t.Helper()
		if err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("commit the pure-directory fixture through the native Organization owner", err)
		}
	}
	committed(port.AddMember(ctx, organization.AddMemberOperationRequest{
		Authentication: owner.auth, IdempotencyKey: teamCRUDKey(t, "directory-export-member"),
		OrganizationID: referenceDirectoryOrganization, OrganizationVersion: epoch(), UserID: member.user,
		Role: organization.RoleMember, CorrelationID: "directory-export",
	}, "127.0.0.1"))
	teamID, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	roleID, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	team, role := organization.ID(teamID), organization.ID(roleID)
	committed(port.CreateTeam(ctx, organization.CreateTeamOperationRequest{
		Authentication: owner.auth, IdempotencyKey: teamCRUDKey(t, "directory-export-team"),
		OrganizationID: referenceDirectoryOrganization, OrganizationVersion: epoch(), TeamID: team,
		Name: "Directory export team", CorrelationID: "directory-export",
	}, "127.0.0.1"))
	committed(port.CreateDynamicRole(ctx, organization.CreateDynamicRoleOperationRequest{
		Authentication: owner.auth, IdempotencyKey: teamCRUDKey(t, "directory-export-role"),
		OrganizationID: referenceDirectoryOrganization, OrganizationVersion: epoch(), RoleID: role,
		Name: "Directory export reader", CorrelationID: "directory-export",
		Statements: []organization.RoleStatement{{PermissionID: "document-read", ResourceID: "one", Effect: authorization.Allow}},
	}, "127.0.0.1"))
	committed(port.AssignTeamDynamicRole(ctx, organization.AssignTeamDynamicRoleOperationRequest{
		Authentication: owner.auth, IdempotencyKey: teamCRUDKey(t, "directory-export-team-role"),
		OrganizationID: referenceDirectoryOrganization, OrganizationVersion: epoch(), TeamID: team,
		TeamVersion: 1, RoleID: role, RoleVersion: 1, CorrelationID: "directory-export",
	}, "127.0.0.1"))

	edge := source.createGroupEdge(t, ctx)
	// This is the incumbent source fixture's trusted pre-existing account link,
	// not an identity registration, session, password, or export-admission stub.
	linked, err := f.pool.Raw().Exec(ctx, `UPDATE scim.users SET user_id=$6
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`,
		string(edge.scope.TenantID), string(edge.scope.OrganizationID), edge.scope.ProviderID, edge.scope.ConnectionID, edge.userID, string(member.user))
	if err != nil || linked.RowsAffected() != 1 {
		t.Fatal("select the exact pre-existing SCIM account link", err)
	}
	mapping := scimorganization.DirectoryRoleMappingConfig{
		Directory: scimorganization.DirectoryMappingConfig{
			TenantID: edge.scope.TenantID, OrganizationID: edge.scope.OrganizationID,
			ProviderID: sso.ProviderID(edge.scope.ProviderID), ConnectionID: edge.scope.ConnectionID, MappingVersion: generation.MappingVersion,
			Groups:  []scimorganization.DirectoryGroupTeamMapping{{GroupID: edge.groupID, TeamID: team}},
			Members: []scimorganization.DirectoryMemberUserMapping{{MemberID: edge.userID, UserID: member.user}},
		},
		Roles: []scimorganization.DirectoryGroupRoleMapping{{GroupID: edge.groupID, TeamID: team, RoleID: role}},
	}
	policy := referenceDirectoryPolicy{}
	roleFeatures, worker := bindReferenceDirectoryGroupRoleGraph(t, ctx, selected, deps, configs,
		reference.DirectoryGroupRoleApplyConfiguration{Mapping: mapping, Authorization: policy, ApplyAuthorization: policy})
	delta, err := sso.NewDirectoryGroupMembershipDelta(commandIDForReference(t), edge.groupID, edge.userID, sso.DirectoryMembershipAdd)
	if err != nil {
		t.Fatal(err)
	}
	var beforeLifecycle uint64
	var priorContributions int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT p.position,
 (SELECT count(*) FROM organization.directory_team_grants g WHERE g.tenant_id=p.tenant_id AND g.user_id=p.user_id)
 FROM identity.lifecycle_positions p WHERE p.tenant_id=$1 AND p.user_id=$2`, otpTenant, string(member.user)).Scan(&beforeLifecycle, &priorContributions); err != nil || beforeLifecycle == 0 || priorContributions != 0 {
		t.Fatal("tracked canonical subject must precede its first Directory contribution", err)
	}
	granted, err := worker.Apply(ctx, ssopg.DirectoryGroupRoleApplyRequest{
		GenerationID: generation.GenerationID, ProviderID: sso.ProviderID(generation.ProviderID),
		MappingVersion: generation.MappingVersion, PredecessorCheckpoint: predecessor, Delta: delta,
	})
	if err != nil || len(granted.ChildOutcomes) != 1 || granted.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted ||
		granted.ChildOutcomes[0].Binding.UserID != member.user || granted.ChildOutcomes[0].Binding.ActorID != referenceDirectorySCIMActor || granted.Checkpoint == predecessor {
		t.Fatal("the real Directory owner did not commit the canonical member's selected role", err)
	}
	grantScope := organizationpg.DirectoryTeamGrantScope{
		TenantID: edge.scope.TenantID, OrganizationID: edge.scope.OrganizationID, UserID: member.user,
		ProviderID: organization.ID(edge.scope.ProviderID), ConnectionID: organization.ID(edge.scope.ConnectionID),
		GroupID: organization.ID(edge.groupID), TeamID: team,
	}
	attribution, err := repository.ObserveDirectoryTeamRoleAttribution(ctx, grantScope, role)
	if err != nil || !attribution.Membership.Source || attribution.Membership.Local || attribution.RetainedGrantVersion == 0 {
		t.Fatal("the Directory role has no exact native source attribution", err)
	}
	var name, slug string
	var visibility, lifecycle uint64
	if err := f.pool.Raw().QueryRow(ctx, `SELECT o.name,o.slug,t.privacy_export_visibility,p.position
 FROM organization.organizations o JOIN organization.tenant_locks t USING(tenant_id)
 JOIN identity.lifecycle_positions p ON p.tenant_id=o.tenant_id AND p.user_id=$3
 WHERE o.tenant_id=$1 AND o.organization_id=$2`, otpTenant, referenceDirectoryOrganization, string(member.user)).Scan(&name, &slug, &visibility, &lifecycle); err != nil || visibility <= 1 || lifecycle <= beforeLifecycle {
		t.Fatal("original native writers did not establish tracked Organization and Directory cuts", err)
	}
	organizationContent, err := json.Marshal([]any{
		struct {
			ID   string `json:"id"`
			Name string `json:"name"`
			Slug string `json:"slug,omitempty"`
		}{referenceDirectoryOrganization, name, slug},
		struct {
			ID             string   `json:"id"`
			OrganizationID string   `json:"organization_id"`
			Roles          []string `json:"roles"`
		}{referenceDirectoryOrganization, referenceDirectoryOrganization, []string{"member"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	recordID, err := grantScope.RecordID()
	if err != nil {
		t.Fatal(err)
	}
	directoryContent, err := json.Marshal([]any{struct {
		ID             string   `json:"id"`
		OrganizationID string   `json:"organization_id"`
		Roles          []string `json:"roles"`
	}{recordID, referenceDirectoryOrganization, []string{string(role)}}})
	if err != nil {
		t.Fatal(err)
	}
	directory, err := organizationpg.NewPrivacyDirectoryMembershipExportContributor(organizationpg.PrivacyDirectoryMembershipExportConfig{
		MaximumOrganizations: 128, MaximumSourceKeysPerOrganization: 128, MaximumBytes: 64 << 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	paired, err := organizationpg.NewPrivacyExportSubjectDirectoryCompanion(
		organizationpg.PrivacyExportSubjectConfig{MaximumMemberships: 128, MaximumBytes: 64 << 10}, directory)
	if err != nil {
		t.Fatal(err)
	}
	// The native portable renderer requires the genuine core identity row.
	projections := []kernel.Contributor{paired, directory, kernel.NewIdentityPrivacyExportContributor()}
	for _, owner := range identity.PrivacyExportContributorsV1() {
		if owner != "identity" && owner != "organization" && owner != "scim/organization" {
			projections = append(projections, referenceLocalErasureAbsentProjection{owner: owner})
		}
	}
	evidence, err := identity.NewPrivacyExportEvidenceKey(1, [32]byte{0xeb})
	if err != nil {
		t.Fatal(err)
	}
	verification := selected
	configureReferencePasswordProtection(t, &verification, origin)
	selected.PasswordVerification = verification.PasswordVerification
	staged := prepareReferenceStagedPrivacyExport(t, ctx, f, roleFeatures, selected, member, time.Hour,
		"synthetic-registration-password", []identity.PrivacyExportEvidenceKey{evidence}, projections)
	lease, valid := staged.Lease.Record()
	if !valid || lease.Job.UserID != member.user || lease.Snapshot.Record().CommandID != staged.Intent.Binding.CommandID {
		t.Fatal("paired native export lost original password-origin custody")
	}
	for _, expected := range []struct {
		owner   string
		content []byte
	}{{"organization", organizationContent}, {"scim/organization", directoryContent}} {
		binding, selected := lease.Snapshot.Contributor(expected.owner)
		if !selected || binding.ProjectionID != identity.PrivacyExportStagedSubjectV1 || binding.Checkpoint.Position == 0 {
			t.Fatal("original export did not select both native staged owners", expected.owner)
		}
		if expected.owner == "organization" && binding.Checkpoint.Position != visibility {
			t.Fatal("Organization cut differs from the original native visibility")
		}
		var content bytes.Buffer
		fragment, err := staged.Reader.ReadStaged(ctx, staged.Lease, expected.owner, uint64(len(expected.content)), &content)
		if err != nil || fragment.Classification != identity.PrivacyExportFragmentData || fragment.RequestedCheckpoint != binding.Checkpoint ||
			fragment.ObservedCheckpoint != binding.Checkpoint || fragment.ContentLength != uint64(len(expected.content)) ||
			fragment.ContentDigest != sha256.Sum256(expected.content) || !bytes.Equal(content.Bytes(), expected.content) {
			t.Fatal("original paired Work did not retain the exact native fragment", expected.owner, err)
		}
		if err := lease.Snapshot.ValidateFragment(fragment, content.Bytes(), uint64(len(expected.content))); err != nil {
			t.Fatal("native paired fragment does not authenticate against its original snapshot", expected.owner, err)
		}
	}
	proveReferenceOrganizationDirectoryPrivacyArchive(t, ctx, f, staged, evidence, organizationContent, directoryContent, selected, member)
	return granted.Checkpoint
}
