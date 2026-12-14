//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/reference"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
)

const referenceDirectoryMixedDiscoveredWithdrawal referenceDirectoryMixedRecovery = 3

func TestReferencePostgresDirectoryMixedDiscoveredWithdrawal(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, directorySync: true,
		directorySyncStandalone: true, directoryMixedApply: true, directoryMixedRecovery: referenceDirectoryMixedDiscoveredWithdrawal,
	})
}

func proveReferenceDirectoryMixedDiscoveredWithdrawalJourney(t *testing.T, ctx context.Context, f liveStores,
	selected reference.StoreConfiguration, deps reference.ReferenceDependencies, configs []deliverypg.WorkerConfig,
	source referenceDirectorySCIMSource, apply reference.DirectoryMixedApplyConfiguration, explicit *reference.DirectoryMixedApplyService,
	request ssopg.DirectoryMixedApplyRequest, status func() referenceDirectoryProjection,
	permission func(*reference.OrganizationService, authorization.Outcome)) [32]byte {
	t.Helper()
	return proveReferenceDirectoryMixedDiscoveredWithdrawal(t, ctx, f, selected, deps, configs, source, apply, explicit, request, status, permission, 0)
}

func proveReferenceDirectoryMixedDiscoveredWithdrawal(t *testing.T, ctx context.Context, f liveStores,
	selected reference.StoreConfiguration, deps reference.ReferenceDependencies, configs []deliverypg.WorkerConfig,
	source referenceDirectorySCIMSource, apply reference.DirectoryMixedApplyConfiguration, explicit *reference.DirectoryMixedApplyService,
	request ssopg.DirectoryMixedApplyRequest, status func() referenceDirectoryProjection,
	permission func(*reference.OrganizationService, authorization.Outcome), maximumPages uint16) [32]byte {
	t.Helper()
	if len(request.Deltas) != 4 {
		t.Fatal("the witness requires the genuine existing mixed fixture, not a fabricated admission")
	}
	target, err := request.Deltas[0].UserAdmission()
	if err != nil {
		t.Fatal(err)
	}
	other, err := request.Deltas[3].UserAdmission()
	if err != nil || other.ResourceID == target.ResourceID {
		t.Fatal("the witness requires the other genuine mapped User as an unaffected control", err)
	}
	if maximumPages > 0 && target.ResourceID < other.ResourceID {
		target, other = other, target
	}
	initial := status()
	admitted, err := explicit.Apply(ctx, request)
	if err != nil || len(admitted.ChildOutcomes) != 4 || admitted.Checkpoint == ([32]byte{}) {
		t.Fatal("admit the real directory-only Users and existing local Group/role control through the mixed owner", err)
	}
	for _, receipt := range admitted.ChildOutcomes {
		if receipt.Validate() != nil || receipt.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("the genuine mixed setup did not commit all original children")
		}
	}
	if current := status(); current.ReadCount != initial.ReadCount+4 || current.AppliedCount != initial.AppliedCount+4 || current.Checkpoint != base64.RawURLEncoding.EncodeToString(admitted.Checkpoint[:]) {
		t.Fatal("the setup did not settle the genuine original mixed generation")
	}
	response, err := source.native.Execute(ctx, scim.Request{Operation: scim.UserPatch, Credential: source.bearer,
		ResourceID: target.ResourceID, IfMatch: scim.Version(target.SourceRevision), ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`)})
	if err != nil || response.Status != http.StatusOK || response.ETag == "" || string(response.ETag) == target.SourceRevision {
		t.Fatal("retain an exact real inactive SCIM revision without applying organization effects", err)
	}
	repository, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	attribution := func(resource string) organizationpg.DirectoryMembershipAttribution {
		t.Helper()
		observed, err := repository.ObserveDirectoryMembershipAttribution(ctx, organizationpg.DirectoryMembershipSource{
			TenantID: apply.Users.TenantID, OrganizationID: apply.Users.OrganizationID, ProviderID: organization.ID(request.ProviderID),
			ConnectionID: organization.ID(apply.Users.ConnectionID), ResourceID: organization.ID(resource), UserID: identity.UserID(resource),
		})
		if err != nil {
			t.Fatal("observe the exact genuine directory User attribution", err)
		}
		return observed
	}
	beforeTarget, beforeOther := attribution(target.ResourceID), attribution(other.ResourceID)
	if beforeTarget.Local || !beforeTarget.Membership.ContributionActive || !beforeTarget.Membership.Member.Active || !beforeOther.Membership.ContributionActive {
		t.Fatal("the withdrawal target must be an admitted directory-owned incarnation, not a local-only member")
	}
	observe := func() referenceDiscoveredWithdrawalSnapshot {
		t.Helper()
		return observeReferenceDiscoveredWithdrawal(t, ctx, f, request.GenerationID, target.ResourceID, status())
	}
	installReferenceDirectoryMixedCustody(t, ctx, selected, deps, apply)
	apply.RetainPendingInput = true
	budget := scim.SnapshotBudget{Resources: 16, Bytes: scim.DefaultLimits().SnapshotBytes}
	if maximumPages > 0 {
		budget.Resources = 1
		assertReferenceDiscoveredWithdrawalIneligibleFirstPage(t, ctx, source, target.ResourceID, budget)
	}
	invoke := func(worker *reference.DirectoryMixedApplyService, limit uint16) (sso.DirectoryApplyResult, error) {
		if maximumPages == 0 {
			return worker.ApplyDiscoveredWithdrawal(ctx, request.ProviderID, budget)
		}
		return worker.ApplyDiscoveredWithdrawalPages(ctx, request.ProviderID, budget, limit)
	}
	before := observe()
	denyUnselected := func() {
		t.Helper()
		if result, err := invoke(explicit, maximumPages); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) {
			t.Fatal("the unselected explicit-input graph exposed discovered withdrawal", err)
		}
	}
	denyUnselected()
	if observe() != before {
		t.Fatal("unselected discovered withdrawal changed the genuine source or generation")
	}
	if maximumPages > 0 {
		_, retained := bindReferenceDirectoryMixedGraph(t, ctx, selected, deps, configs, apply)
		if result, err := retained.ApplyDiscoveredWithdrawal(ctx, request.ProviderID, budget); !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) {
			t.Fatal("the whole-inventory profile must still refuse this bounded larger source", err)
		}
		if result, err := invoke(retained, 1); !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) || observe() != before {
			t.Fatal("an ineligible first-page cap must leave the genuine source, memberships and generation unchanged", err)
		}
	}
	fault := new(completionCommitFault)
	faultDeps := deps
	faultDeps.PostgreSQL = referenceDiscoveredWithdrawalLostAdoptionPool(t, ctx, f.pool, fault)
	_, interrupted := bindReferenceDirectoryMixedGraph(t, ctx, selected, faultDeps, configs, apply)
	fault.armed.Store(true)
	partial, err := invoke(interrupted, maximumPages)
	if !fault.hit.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(partial, sso.DirectoryApplyResult{}) {
		t.Fatal("the witness did not lose the actual durable adoption COMMIT acknowledgment before child effects", err)
	}
	held := observe()
	if held.generation.State != "reconciling" || held.generation.Version != before.generation.Version+1 ||
		held.generation.Checkpoint != before.generation.Checkpoint || held.generation.ReadCount != before.generation.ReadCount ||
		held.generation.AppliedCount != before.generation.AppliedCount || held.commands != before.commands || held.claims != before.claims ||
		held.audits != before.audits || held.events != before.events || held.control != before.control || len(held.original) != 64 ||
		attribution(target.ResourceID) != beforeTarget || attribution(other.ResourceID) != beforeOther {
		t.Fatal("adoption must retain the exact original without a child journal, membership effect or successor")
	}
	denyUnselected()
	if observe() != held {
		t.Fatal("the unselected graph rebound the retained original")
	}
	// This rebuilt graph receives only the known provider and bounded budget.
	// No original delta, child identity or retained-input decoder is supplied.
	rebuilt, restarted := bindReferenceDirectoryMixedGraph(t, ctx, selected, deps, configs, apply)
	recoveryPages := maximumPages
	if maximumPages > 0 {
		recoveryPages = 1
	}
	result, err := invoke(restarted, recoveryPages)
	if err != nil || len(result.ChildOutcomes) != 1 || result.Checkpoint == ([32]byte{}) || result.Checkpoint == admitted.Checkpoint {
		t.Fatal("the rebuilt genuine Reference graph did not resume the sole retained withdrawal", err)
	}
	receipt := result.ChildOutcomes[0]
	if receipt.Validate() != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Binding.CommandID == "" ||
		receipt.Binding.UserID != identity.UserID(target.ResourceID) || receipt.Binding.TenantID != apply.Users.TenantID ||
		receipt.Binding.ActorKind != authorization.SubjectServiceAccount || receipt.Binding.ActorID != referenceDirectorySCIMActor ||
		receipt.Binding.OperationID != sso.DirectoryUserDeprovisionOperation().OperationID || receipt.Feature == nil || receipt.Feature.Operation != sso.DirectoryUserDeprovisionOperation() {
		t.Fatal("discovered withdrawal lost the exact source-account native child attribution")
	}
	delta, err := sso.NewDirectoryUserDeprovisionDelta(receipt.Binding.CommandID, target.ResourceID, string(response.ETag), sso.DirectoryUserInactive)
	if err != nil {
		t.Fatal(err)
	}
	batch := sso.DirectoryDeltaBatch{TenantID: apply.Users.TenantID, OrganizationID: apply.Users.OrganizationID,
		ConnectionID: apply.Users.ConnectionID, ProviderID: request.ProviderID, Generation: admitted.Generation,
		MappingVersion: request.MappingVersion, PredecessorCheckpoint: admitted.Checkpoint, Deltas: []sso.DirectoryDelta{delta}}
	if checkpoint, err := result.NextCheckpoint(batch); err != nil || checkpoint != result.Checkpoint {
		t.Fatal("the recovered original must bind its exact inactive revision and current generation predecessor", err)
	}
	after := observe()
	afterTarget, afterOther := attribution(target.ResourceID), attribution(other.ResourceID)
	if after.generation.GenerationID != request.GenerationID || after.generation.State != "running" || after.generation.Version != before.generation.Version+2 ||
		after.generation.Checkpoint != base64.RawURLEncoding.EncodeToString(result.Checkpoint[:]) || after.generation.ReadCount != before.generation.ReadCount+1 ||
		after.generation.AppliedCount != before.generation.AppliedCount+1 || after.generation.RejectedCount != before.generation.RejectedCount || after.original != "" ||
		afterTarget.Membership.ContributionActive || afterTarget.Membership.Member.Active || afterTarget.Local || afterOther.Membership != beforeOther.Membership ||
		after.control != before.control || after.commands != before.commands+1 || after.claims != before.claims+1 || after.audits != before.audits+1 || after.events != before.events+1 {
		t.Fatal("the sole withdrawal changed an unaffected member/source, retained settled input or counted the original twice")
	}
	organizations, err := rebuilt.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	permission(organizations, authorization.Allow)
	if repeated, err := invoke(restarted, maximumPages); !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(repeated, sso.DirectoryApplyResult{}) || observe() != after {
		t.Fatal("a settled inactive original was rediscovered or counted twice", err)
	}
	return result.Checkpoint
}

type referenceDiscoveredWithdrawalSnapshot struct {
	generation                       referenceDirectoryProjection
	control, original                string
	commands, claims, audits, events int64
}

func observeReferenceDiscoveredWithdrawal(t *testing.T, ctx context.Context, f liveStores, generation identity.CommandID, target string, projection referenceDirectoryProjection) referenceDiscoveredWithdrawalSnapshot {
	t.Helper()
	result := referenceDiscoveredWithdrawalSnapshot{generation: projection}
	err := f.pool.Raw().QueryRow(ctx, `SELECT
 encode(sha256(convert_to(jsonb_build_array(
  (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM identity.users r),
  (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM scim.users r),
  (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM organization.memberships r WHERE r.user_id<>$2),
  (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM organization.directory_membership_grants r WHERE r.user_id<>$2),
  (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM organization.team_memberships r),
  (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM organization.directory_team_grants r),
  (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM organization.directory_team_role_grants r)
 )::text,'UTF8')),'hex'),
 COALESCE(encode(sha256(pending_original),'hex'),''),
 (SELECT count(*) FROM identity.commands),(SELECT count(*) FROM identity.identity_command_id_claims),
 (SELECT count(*) FROM audit.records),(SELECT count(*) FROM outbox_messages)
 FROM sso_providers.directory_sync_generations WHERE generation_id=$1`, string(generation), target).Scan(
		&result.control, &result.original, &result.commands, &result.claims, &result.audits, &result.events)
	if err != nil || len(result.control) != 64 {
		t.Fatal("observe only source/member digests, custody presence and protected effect counts", err)
	}
	return result
}

func referenceDiscoveredWithdrawalLostAdoptionPool(t *testing.T, ctx context.Context, pool *database.Pool, fault *completionCommitFault) *database.Pool {
	t.Helper()
	traced, err := database.Connect(ctx, database.Config{DSN: pool.Raw().Config().ConnConfig.ConnString(), MaxConns: 4, Configure: func(config *database.PoolConfig) error {
		config.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeDescribeExec
		config.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := fault.dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &referenceDiscoveredWithdrawalCommitConn{completionCommitConn: conn.(*completionCommitConn)}, nil
		}
		return nil
	}})
	if err != nil {
		t.Fatal("compose the isolated native adoption commit-loss connection", err)
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := traced.Close(bounded); err != nil {
			t.Error("close the isolated native adoption commit-loss connection", err)
		}
	})
	return traced
}

type referenceDiscoveredWithdrawalCommitConn struct{ *completionCommitConn }

func (c *referenceDiscoveredWithdrawalCommitConn) Write(p []byte) (int, error) {
	if c.fault.armed.Load() && bytes.Contains(p, []byte("UPDATE sso_providers.directory_sync_generations")) &&
		bytes.Contains(p, []byte("pending_original=$11")) && bytes.Contains(p, []byte("clock_timestamp()<$12")) {
		c.mutation.Store(true)
	}
	return c.completionCommitConn.Write(p)
}
