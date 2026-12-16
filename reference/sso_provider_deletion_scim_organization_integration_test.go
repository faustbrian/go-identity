//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/netip"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresSSOProviderDeletionSCIMOrganization(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, ssoProviderDeletionHTTPS: true, ssoProviderDeletionSCIMOrganization: true,
	})
}

func prepareReferenceSSOProviderDeletionOrdinaryMember(t *testing.T, ctx context.Context, features reference.FeatureSet,
	org organization.ID, ownerAuth, targetAuth organization.Authentication,
) identity.UserID {
	t.Helper()
	target, _ := referenceSSOProviderDeletionAuditOperator(t, ctx, features, targetAuth)
	organizations, err := features.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	current, err := organizations.Get(ctx, organization.ReadRequest{Authentication: ownerAuth, OrganizationID: org,
		CorrelationID: "directory-member-current"})
	if err != nil {
		t.Fatal(err)
	}
	members, err := organizations.ListMembers(ctx, organization.ReadRequest{Authentication: ownerAuth, OrganizationID: org, Limit: 100,
		CorrelationID: "directory-member-version"})
	if err != nil || members.NextCursor != "" {
		t.Fatal("read exact genuine target membership", err)
	}
	var version uint64
	for _, member := range members.Members {
		if member.UserID == target.UserID && member.Active {
			version = member.Version
		}
	}
	if version == 0 {
		t.Fatal("genuine target membership absent")
	}
	updated, err := organizations.UpdateMember(ctx, organization.UpdateMemberOperationRequest{Authentication: ownerAuth,
		IdempotencyKey: enterpriseKey(t, "directory-ordinary-member"), OrganizationID: org, UserID: target.UserID,
		OrganizationVersion: current.Organization.Version, MemberVersion: version, Role: organization.RoleMember,
		CorrelationID: "directory-ordinary-member"}, "127.0.0.1")
	if err != nil || updated.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native owner did not create ordinary member incarnation", err)
	}
	return target.UserID
}

func installReferenceSSOProviderDeletionSCIMOrganizationIndexes(t *testing.T, ctx context.Context, f liveStores,
	stores reference.StoreSet, features reference.FeatureSet,
) {
	t.Helper()
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("directory consumer initialized before native inventory indexes")
	}
	source, err := stores.SSOProviderDeletionSCIMOrganizationIndexMigrations(ctx)
	if err != nil {
		t.Fatal(err)
	}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	namespace, err := backend.ForNamespace(reference.SSOProviderDeletionSCIMOrganizationIndexNamespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, namespace)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("install native concurrent directory indexes", err)
	}
}

// Invoke before genuine browser deletion admission, with a genuine ordinary
// member from the existing registration/admission fixture. Only historical
// provider provenance is seeded here; sessions and deletion are never fabricated.
func prepareReferenceSSOProviderDeletionSCIMOrganizationHistory(t *testing.T, ctx context.Context, f liveStores,
	org organization.ID, provider sso.ProviderID, user identity.UserID,
) ssopg.ProviderDeletionSCIMMembershipGrantTarget {
	t.Helper()
	for _, query := range []string{
		`INSERT INTO organization.provider_role_sources(tenant_id,organization_id,provider_id,generation,mapping_version,active)
 VALUES($1,$2,'directory-independent-provider',3,4,true)`,
		`INSERT INTO organization.teams(tenant_id,organization_id,team_id,name,version)
 VALUES($1,$2,'directory-retained-team','Retained team',1)`,
		`INSERT INTO organization.team_memberships(tenant_id,organization_id,team_id,user_id,state,version,organization_member_version)
 SELECT tenant_id,organization_id,'directory-retained-team',user_id,'active',1,version
 FROM organization.memberships WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND state='active' AND role='member'`,
	} {
		args := []any{otpTenant, org}
		if bytes.Contains([]byte(query), []byte("$3")) {
			args = append(args, user)
		}
		result, err := f.pool.Raw().Exec(ctx, query, args...)
		if err != nil || result.RowsAffected() != 1 {
			t.Fatal("seed retained local team membership for genuine ordinary member", err)
		}
	}
	result, err := f.pool.Raw().Exec(ctx, `INSERT INTO organization.directory_membership_grants
 (tenant_id,organization_id,user_id,member_version,provider_id,connection_id,resource_id,version,active)
 SELECT tenant_id,organization_id,user_id,version,$4,'directory-target-connection','directory-target-user',1,true
 FROM organization.memberships WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND state='active' AND role='member'
 UNION ALL
 SELECT tenant_id,organization_id,user_id,version,'directory-independent-provider','directory-peer-connection','directory-peer-user',5,true
 FROM organization.memberships WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND state='active' AND role='member'`, otpTenant, org, user, provider)
	if err != nil || result.RowsAffected() != 2 {
		t.Fatal("retain exact target and independent membership contributions", err)
	}
	result, err = f.pool.Raw().Exec(ctx, `INSERT INTO organization.directory_team_grants
 (tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,version,organization_member_version,active)
 SELECT tenant_id,organization_id,$4,'directory-target-connection','directory-target-group','directory-retained-team',user_id,1,version,true
 FROM organization.memberships WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3`, otpTenant, org, user, provider)
	if err != nil || result.RowsAffected() != 1 {
		t.Fatal("retain exact target team contribution", err)
	}
	var version uint64
	if err := f.pool.Raw().QueryRow(ctx, `SELECT version FROM organization.memberships WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3`, otpTenant, org, user).Scan(&version); err != nil {
		t.Fatal(err)
	}
	return ssopg.ProviderDeletionSCIMMembershipGrantTarget{ConnectionID: "directory-target-connection", ResourceID: "directory-target-user",
		UserID: user, MemberVersion: version, ExpectedVersion: 1,
		Survivor: organizationpg.SSOProviderDeletionDirectoryMembershipGrantSurvivor{
			Source: organizationpg.DirectoryMembershipSource{TenantID: otpTenant, OrganizationID: org, ProviderID: "directory-independent-provider",
				ConnectionID: "directory-peer-connection", ResourceID: "directory-peer-user", UserID: user},
			ExpectedVersion: 5, SourceGeneration: 3, MappingVersion: 4,
		}}
}

// Invoke after genuine browser admission of the original nine-consumer cascade,
// before any sibling consumer runs. Repeated calls reconstruct the native owner.
func proveReferenceSSOProviderDeletionSCIMOrganization(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet,
	org organization.ID, provider sso.ProviderID, cascade organization.CascadeID, generation uint64,
	operator organization.Authentication, signing ssopg.ProviderDeletionSCIMAcknowledgementConfig, target ssopg.ProviderDeletionSCIMMembershipGrantTarget,
) (ssopg.ProviderDeletionSCIMOrganizationConsumerApplicationResult, identity.CommandID) {
	t.Helper()
	handle, err := features.SSOProviderDeletionSCIMOrganization()
	if err != nil {
		t.Fatal("selected graph did not expose directory consumer", err)
	}
	r := reference.SSOProviderDeletionSCIMScope{Authentication: operator, Network: netip.MustParseAddr("127.0.0.1"),
		ProviderID: provider, CascadeID: cascade, Generation: generation}
	before := referenceSSOProviderDeletionState(t, ctx, f, string(org), string(provider))
	preservedHistory := referenceSSOProviderDeletionDirectoryPreserved(t, ctx, f, org, target.UserID)
	if before.pending != 9 || before.cascadeState != "pending" {
		t.Fatal("directory proof requires authentic pending nine-consumer admission")
	}
	page, err := handle.Observe(ctx, r, 1)
	if err != nil || len(page.Teams) != 1 || len(page.Memberships) != 0 || !page.More {
		t.Fatal("directory observation did not retain both active tails", err)
	}
	foreign := r
	foreign.Generation++
	if out, err := handle.Observe(ctx, foreign, 1); err == nil || len(out.Teams)+len(out.Memberships) != 0 {
		t.Fatal("foreign generation observed directory authority", err)
	}
	blocked, err := handle.Acknowledge(ctx, r, "")
	if err == nil || blocked.Acknowledgement.Valid() {
		t.Fatal("active team and membership tails produced a proof", err)
	}
	failed := blocked.Command.Binding.CommandID
	if failed != "" && (blocked.Command.Validate() != nil || blocked.Command.Outcome != identity.CommitOutcomeNotCommitted) {
		t.Fatal("blocked acknowledgement did not prove noncommit")
	}
	team := page.Teams[0]
	teamTarget := ssopg.ProviderDeletionSCIMDirectoryTeamTarget{ConnectionID: team.Scope.ConnectionID, GroupID: team.Scope.GroupID,
		TeamID: team.Scope.TeamID, UserID: team.Scope.UserID, ExpectedVersion: team.Version}
	teamResult, err := handle.RetireTeamGrant(ctx, r, teamTarget, "")
	if err != nil || teamResult.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("exact team contribution did not retire", err)
	}
	blocked, err = handle.Acknowledge(ctx, r, failed)
	if err == nil || blocked.Acknowledgement.Valid() {
		t.Fatal("remaining membership tail produced a proof", err)
	}
	if blocked.Command.Binding.CommandID != "" {
		if blocked.Command.Validate() != nil || blocked.Command.Outcome != identity.CommitOutcomeNotCommitted {
			t.Fatal("membership-tail acknowledgement did not prove noncommit")
		}
		failed = blocked.Command.Binding.CommandID
	}
	page, err = handle.Observe(ctx, r, 1)
	if err != nil || len(page.Teams) != 0 || len(page.Memberships) != 1 || page.More {
		t.Fatal("retired team did not expose exact membership prefix", err)
	}
	observed := page.Memberships[0]
	if observed.Source.UserID != target.UserID || observed.Source.ConnectionID != target.ConnectionID || observed.Version != target.ExpectedVersion || observed.MemberVersion != target.MemberVersion {
		t.Fatal("observed membership escaped original target")
	}
	result, err := handle.RetireMembershipGrant(ctx, r, target, "")
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("exact membership contribution did not retire", err)
	}
	handle, err = features.SSOProviderDeletionSCIMOrganization()
	if err != nil {
		t.Fatal(err)
	}
	replay, err := handle.RetireMembershipGrant(ctx, r, target, "")
	if err != nil || !reflect.DeepEqual(replay, result) {
		t.Fatal("exact retirement replay changed original command", err)
	}
	if replay, err := handle.RetireTeamGrant(ctx, r, teamTarget, ""); err != nil || !reflect.DeepEqual(replay, teamResult) {
		t.Fatal("exact team replay changed original command", err)
	}
	application, err := handle.Acknowledge(ctx, r, failed)
	if err != nil || !application.Acknowledgement.Valid() || application.Command.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("empty native tails did not apply directory-only proof", err)
	}
	wire, err := application.Acknowledgement.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	proof, err := identity.ParseLifecycleAcknowledgementV1(wire, signing.Keys[signing.CurrentKeyVersion])
	if err != nil || proof.Record().ConsumerID != "scim/organization" || proof.Record().Generation != generation || proof.Record().CascadeID != identity.CascadeID(cascade) {
		t.Fatal("proof did not authenticate exact directory consumer and generation", err)
	}
	recovered, err := handle.Acknowledge(ctx, r, failed)
	if err != nil || !reflect.DeepEqual(recovered.Command, application.Command) {
		t.Fatal("directory application replay lost original command", err)
	}
	recoveredWire, err := recovered.Acknowledgement.MarshalBinary()
	if err != nil || !bytes.Equal(wire, recoveredWire) {
		t.Fatal("directory application replay changed signed proof", err)
	}
	defer clear(recoveredWire)
	var preserved bool
	err = f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT state='active' AND version=$4::numeric FROM organization.memberships WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3)
 AND (SELECT active AND version=5 FROM organization.directory_membership_grants WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND provider_id='directory-independent-provider')
 AND (SELECT state='active' FROM organization.team_memberships WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND team_id='directory-retained-team')`, otpTenant, org, target.UserID, target.MemberVersion).Scan(&preserved)
	if err != nil || !preserved {
		t.Fatal("directory retirement changed local or independent authority", err)
	}
	if got := referenceSSOProviderDeletionDirectoryPreserved(t, ctx, f, org, target.UserID); got != preservedHistory {
		t.Fatal("retirement changed local member/team epochs or independent grant/source history")
	}
	want := before
	want.pending--
	if got := referenceSSOProviderDeletionState(t, ctx, f, string(org), string(provider)); !reflect.DeepEqual(got, want) {
		t.Fatal("directory consumer changed a sibling or finalized provider")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(cascade))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	commandRaw, err := base64.RawURLEncoding.Strict().DecodeString(string(application.Command.Binding.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(commandRaw)
	var stored []byte
	var exact bool
	err = f.pool.Raw().QueryRow(ctx, `SELECT scim_acknowledgement,
 state='applied' AND scim_ack_key_version=7 AND applied_command_id=$3
 AND (SELECT count(*)=8 AND bool_and(state='pending') FROM sso_providers.provider_deletion_consumers
 WHERE cascade_id=$1 AND generation=$2 AND consumer_id<>'scim/organization')
 FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$1 AND generation=$2 AND consumer_id='scim/organization'`, raw, generation, commandRaw).Scan(&stored, &exact)
	defer clear(stored)
	if err != nil || !exact || !bytes.Equal(stored, wire) {
		t.Fatal("exact native directory acknowledgement was not durable or changed another consumer", err)
	}
	return application, failed
}

func referenceSSOProviderDeletionDirectoryPreserved(t *testing.T, ctx context.Context, f liveStores,
	org organization.ID, user identity.UserID,
) string {
	t.Helper()
	var snapshot string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'member',(SELECT to_jsonb(m) FROM organization.memberships m WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3),
 'local_team',(SELECT to_jsonb(m) FROM organization.team_memberships m WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND team_id='directory-retained-team'),
 'independent_grant',(SELECT to_jsonb(g) FROM organization.directory_membership_grants g WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND provider_id='directory-independent-provider'),
 'independent_source',(SELECT to_jsonb(s) FROM organization.provider_role_sources s WHERE tenant_id=$1 AND organization_id=$2 AND provider_id='directory-independent-provider'))::text`, otpTenant, org, user).Scan(&snapshot); err != nil {
		t.Fatal("observe exact retained local and independent authority", err)
	}
	return snapshot
}

func proveReferenceSSOProviderDeletionSCIMOrganizationKeyReplay(t *testing.T, ctx context.Context, features reference.FeatureSet,
	operator organization.Authentication, provider sso.ProviderID, cascade organization.CascadeID, generation uint64,
	failed identity.CommandID, original ssopg.ProviderDeletionSCIMOrganizationConsumerApplicationResult, key identity.LifecycleAcknowledgementEvidenceKey,
) {
	t.Helper()
	handle, err := features.SSOProviderDeletionSCIMOrganization()
	if err != nil {
		t.Fatal(err)
	}
	replay, err := handle.Acknowledge(ctx, reference.SSOProviderDeletionSCIMScope{Authentication: operator,
		Network: netip.MustParseAddr("127.0.0.1"), ProviderID: provider, CascadeID: cascade, Generation: generation}, failed)
	if err != nil || !reflect.DeepEqual(replay.Command, original.Command) {
		t.Fatal("key rotation lost exact original native command", err)
	}
	wire, err := replay.Acknowledgement.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	want, err := original.Acknowledgement.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(want)
	proof, err := identity.ParseLifecycleAcknowledgementV1(wire, key)
	if err != nil || !bytes.Equal(wire, want) || proof.Record().EvidenceKeyVersion != 7 {
		t.Fatal("reconstruction re-signed original evidence with current key instead of retained original key", err)
	}
}
