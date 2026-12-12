//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/reference"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
)

type referenceDirectoryMixedRecovery uint8

const (
	referenceDirectoryMixedExplicit referenceDirectoryMixedRecovery = iota
	referenceDirectoryMixedByID
	referenceDirectoryMixedByProvider
)

func TestReferencePostgresDirectoryMixedRetainedOriginal(t *testing.T) {
	for _, mode := range []struct {
		name     string
		recovery referenceDirectoryMixedRecovery
	}{
		{name: "generation-id", recovery: referenceDirectoryMixedByID},
		{name: "provider-only", recovery: referenceDirectoryMixedByProvider},
	} {
		t.Run(mode.name, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, organization: true, directorySync: true,
				directorySyncStandalone: true, directoryMixedApply: true, directoryMixedRecovery: mode.recovery,
			})
		})
	}
}

// The shared mixed journey supplies its genuine configured User, Group and
// role source before either path applies a child. Only recovery differs here.
func proveReferenceDirectoryMixedRetainedJourney(t *testing.T, ctx context.Context, f liveStores,
	selected reference.StoreConfiguration, deps reference.ReferenceDependencies, configs []deliverypg.WorkerConfig,
	apply reference.DirectoryMixedApplyConfiguration, explicit *reference.DirectoryMixedApplyService,
	request ssopg.DirectoryMixedApplyRequest, status func() referenceDirectoryProjection,
	permission func(*reference.OrganizationService, authorization.Outcome), recovery referenceDirectoryMixedRecovery) [32]byte {
	t.Helper()
	if len(request.Deltas) != 4 {
		t.Fatal("retained witness requires the original interleaved User, Group, role and User batch")
	}
	before := status()
	assertDefaultDenied := func() {
		t.Helper()
		if _, err := explicit.ResumeGeneration(ctx, request.GenerationID); !errors.Is(err, sso.ErrForbidden) {
			t.Fatal("default explicit-input graph exposed retained-generation recovery", err)
		}
		if _, err := explicit.ResumePendingGeneration(ctx, request.ProviderID); !errors.Is(err, sso.ErrForbidden) {
			t.Fatal("default explicit-input graph exposed retained-provider recovery", err)
		}
	}
	assertDefaultDenied()
	if status() != before {
		t.Fatal("unselected recovery changed the generation")
	}
	installReferenceDirectoryMixedCustody(t, ctx, selected, deps, apply)
	apply.RetainPendingInput = true
	fault := &completionCommitFault{}
	faultDeps := deps
	faultDeps.PostgreSQL = referenceDirectoryMixedLostCommitPool(t, ctx, f.pool, fault)
	_, interrupted := bindReferenceDirectoryMixedGraph(t, ctx, selected, faultDeps, configs, apply)

	var childIDs [4]identity.CommandID
	var users [4]identity.UserID
	for i, delta := range request.Deltas {
		if i == 0 || i == 3 {
			admission, err := delta.UserAdmission()
			if err != nil {
				t.Fatal("retained fixture lost its ordered User admission", err)
			}
			childIDs[i], users[i] = admission.CommandID, identity.UserID(admission.ResourceID)
		} else {
			membership, err := delta.GroupMembership()
			if err != nil {
				t.Fatal("retained fixture lost its ordered Group or role edge", err)
			}
			childIDs[i] = membership.CommandID
			for _, mapping := range apply.Groups.Members {
				if mapping.MemberID == membership.MemberID {
					users[i] = mapping.UserID
				}
			}
			if users[i] == "" {
				t.Fatal("retained fixture lacks the explicit Group member mapping")
			}
		}
	}
	var childBytes [4][]byte
	for i, command := range childIDs {
		var err error
		childBytes[i], err = base64.RawURLEncoding.DecodeString(string(command))
		if err != nil {
			t.Fatal("decode the original native child command for durable observation", err)
		}
	}
	assertEffects := func(wantUsers, wantGroups, wantRoles, wantCommands int) {
		t.Helper()
		var userGrants, groupGrants, roleGrants, userAudits, groupAudits, userEvents, groupEvents, roleEvents, commands int
		err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM organization.directory_membership_grants WHERE active),
 (SELECT count(*) FROM organization.directory_team_grants WHERE active),
 (SELECT count(*) FROM organization.directory_team_role_grants),
 (SELECT count(*) FROM audit.records WHERE action=$1 AND outcome=1),
 (SELECT count(*) FROM audit.records WHERE action=$2 AND outcome=1),
 (SELECT count(*) FROM outbox_messages WHERE topic='sso.directory_sync.membership_changed.v1'),
 (SELECT count(*) FROM outbox_messages WHERE topic='sso.directory_sync.team_membership_changed.v1'),
 (SELECT count(*) FROM outbox_messages WHERE topic='sso.directory_sync.team_role_changed.v1'),
 (SELECT count(*) FROM identity.commands WHERE command_id IN ($3,$4,$5,$6) AND state='committed')`,
			sso.DirectoryUserAdmissionOperation().OperationID, sso.DirectoryTeamMembershipOperation().OperationID,
			childBytes[0], childBytes[1], childBytes[2], childBytes[3]).
			Scan(&userGrants, &groupGrants, &roleGrants, &userAudits, &groupAudits, &userEvents, &groupEvents, &roleEvents, &commands)
		wantGroupEvents := 0
		if wantGroups != 0 {
			wantGroupEvents = 1
		}
		if err != nil || userGrants != wantUsers || groupGrants != wantGroups || roleGrants != wantRoles ||
			userAudits != wantUsers || groupAudits != wantGroups || userEvents != wantUsers ||
			groupEvents != wantGroupEvents || roleEvents != wantRoles || commands != wantCommands {
			t.Fatal("retained original omitted or duplicated durable child effects, receipts, audits or events",
				userGrants, groupGrants, roleGrants, userAudits, groupAudits, userEvents, groupEvents, roleEvents, commands, err)
		}
	}
	fault.armed.Store(true)
	partial, err := interrupted.Apply(ctx, request)
	if !fault.hit.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) || partial.Checkpoint != ([32]byte{}) {
		t.Fatal("did not lose the successful first original child's actual COMMIT response", err)
	}
	assertEffects(1, 0, 0, 1)
	var original []byte
	if err := f.pool.Raw().QueryRow(ctx, `SELECT pending_original FROM sso_providers.directory_sync_generations WHERE generation_id=$1`,
		string(request.GenerationID)).Scan(&original); err != nil || len(original) == 0 {
		t.Fatal("interrupted original has no sealed pending input", err)
	}
	for _, mapping := range apply.Users.Members {
		if bytes.Contains(original, []byte(mapping.MemberID)) {
			t.Fatal("pending original exposed a configured source identity")
		}
	}
	assertDefaultDenied()
	var unchanged []byte
	if err := f.pool.Raw().QueryRow(ctx, `SELECT pending_original FROM sso_providers.directory_sync_generations WHERE generation_id=$1`,
		string(request.GenerationID)).Scan(&unchanged); err != nil || !bytes.Equal(unchanged, original) {
		t.Fatal("unselected resume replaced the retained original", err)
	}
	assertEffects(1, 0, 0, 1)

	generationID, predecessor, provider := request.GenerationID, request.PredecessorCheckpoint, request.ProviderID
	request = ssopg.DirectoryMixedApplyRequest{}
	rebound, restarted := bindReferenceDirectoryMixedGraph(t, ctx, selected, deps, configs, apply)
	resume := func() (sso.DirectoryApplyResult, error) {
		if recovery == referenceDirectoryMixedByProvider {
			return restarted.ResumePendingGeneration(ctx, provider)
		}
		return restarted.ResumeGeneration(ctx, generationID)
	}
	if recovery == referenceDirectoryMixedByProvider {
		if _, err := restarted.ResumePendingGeneration(ctx, "another-directory-provider"); !errors.Is(err, sso.ErrForbidden) {
			t.Fatal("fresh worker found an unrelated provider's retained work", err)
		}
		assertEffects(1, 0, 0, 1)
	}
	result, err := resume()
	if err != nil || len(result.ChildOutcomes) != len(childIDs) || result.Checkpoint == ([32]byte{}) || result.Checkpoint == predecessor {
		t.Fatal("fresh service-account graph did not resume the retained original suffix", err)
	}
	for i, receipt := range result.ChildOutcomes {
		operation := sso.DirectoryTeamMembershipOperation()
		if i == 0 || i == 3 {
			operation = sso.DirectoryUserAdmissionOperation()
		}
		if receipt.Validate() != nil || receipt.Outcome != identity.CommitOutcomeCommitted ||
			receipt.Binding.CommandID != childIDs[i] || receipt.Binding.UserID != users[i] || receipt.Binding.OperationID != operation.OperationID ||
			receipt.Binding.TenantID != otpTenant || receipt.Binding.ActorKind != authorization.SubjectServiceAccount ||
			receipt.Binding.ActorID != referenceDirectorySCIMActor || receipt.Feature == nil || receipt.Feature.Operation != operation {
			t.Fatal("retained resume reordered or replaced an original source-account child receipt", i)
		}
	}
	assertEffects(2, 2, 1, 4)
	port, err := rebound.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	permission(port, authorization.Allow)
	after := status()
	if after.GenerationID != generationID || after.Checkpoint != base64.RawURLEncoding.EncodeToString(result.Checkpoint[:]) ||
		after.ReadCount != before.ReadCount+4 || after.AppliedCount != before.AppliedCount+4 || after.RejectedCount != before.RejectedCount {
		t.Fatal("retained resume did not settle exactly the original four children at their successor")
	}
	var cleared bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT pending_original IS NULL AND pending_batch IS NULL FROM sso_providers.directory_sync_generations WHERE generation_id=$1`,
		string(generationID)).Scan(&cleared); err != nil || !cleared {
		t.Fatal("settlement retained confidential original batch input", err)
	}
	if _, err := resume(); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("settled custody exposed a second retained resume", err)
	}
	if !reflect.DeepEqual(status(), after) {
		t.Fatal("settled resume advanced the original checkpoint twice")
	}
	assertEffects(2, 2, 1, 4)
	return result.Checkpoint
}

func installReferenceDirectoryMixedCustody(t *testing.T, ctx context.Context, selected reference.StoreConfiguration,
	deps reference.ReferenceDependencies, apply reference.DirectoryMixedApplyConfiguration) {
	t.Helper()
	compose := func(retain bool) reference.StoreSet {
		configuration := selected
		admin, source := *selected.DirectorySync, *selected.DirectorySync.GroupSource
		mapping := apply
		mapping.RetainPendingInput = retain
		source.Mixed = &reference.DirectoryMixedConfiguration{Apply: &mapping}
		source.Roles = &reference.DirectoryGroupRoleConfiguration{Apply: &reference.DirectoryGroupRoleApplyConfiguration{
			Mapping: *apply.Roles, Authorization: apply.Authorization, ApplyAuthorization: referenceDirectoryPolicy{},
		}}
		admin.GroupSource = &source
		configuration.DirectorySync, configuration.HTTPDirectorySync = &admin, nil
		stores, err := reference.ComposeStores(configuration, deps)
		if err != nil {
			t.Fatal("compose selected custody migration against the original primary", err)
		}
		t.Cleanup(func() {
			bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
			defer stop()
			if err := stores.Close(bounded); err != nil {
				t.Error("close custody migration graph", err)
			}
		})
		return stores
	}
	modules := []reference.ModuleID{"sso/postgres"}
	baseline, err := compose(false).ReferenceMigrationPlan(ctx, reference.ReferenceMigrationPlanRequest{Modules: modules})
	if err != nil || len(baseline.Plan.Steps) != 0 {
		t.Fatal("default mixed selection changed the exact installed generation history", err)
	}
	stores := compose(true)
	request := applyRequest(t, ctx, stores, modules)
	if len(request.Plan.Steps) != 1 || request.Plan.Steps[0].Owner != "sso/postgres" ||
		request.Plan.Steps[0].ID != "2_sso_directory_sync_mixed_custody" ||
		request.Plan.Steps[0].FromVersion != 1 || request.Plan.Steps[0].ToVersion != 2 {
		t.Fatal("retained selection did not append only custody to the existing generation history")
	}
	request.CommandID = commandIDForReference(t)
	request.IdempotencyKey = teamCRUDKey(t, "directory-mixed-retained-custody")
	if result, err := stores.ReferenceMigrationApply(ctx, request); err != nil || result.Result.State() != reference.MigrationApplied {
		t.Fatal("apply the selected custody expansion through the native Reference migration owner", err)
	}
}

// Reuse the established final-COMMIT reader; select only the real User grant
// INSERT, not generation custody or synthetic pending state.
func referenceDirectoryMixedLostCommitPool(t *testing.T, ctx context.Context, pool *database.Pool, fault *completionCommitFault) *database.Pool {
	t.Helper()
	traced, err := database.Connect(ctx, database.Config{DSN: pool.Raw().Config().ConnConfig.ConnString(), MaxConns: 4, Configure: func(config *database.PoolConfig) error {
		config.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeDescribeExec
		config.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := fault.dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &referenceDirectoryMixedCommitConn{completionCommitConn: conn.(*completionCommitConn)}, nil
		}
		return nil
	}})
	if err != nil {
		t.Fatal("owned mixed-child commit-loss connection unavailable", err)
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := traced.Close(bounded); err != nil {
			t.Error("close owned mixed-child commit-loss connection", err)
		}
	})
	return traced
}

type referenceDirectoryMixedCommitConn struct{ *completionCommitConn }

func (c *referenceDirectoryMixedCommitConn) Write(p []byte) (int, error) {
	if c.fault.armed.Load() && bytes.Contains(p, []byte("INSERT INTO organization.directory_membership_grants")) {
		c.mutation.Store(true)
	}
	return c.completionCommitConn.Write(p)
}
