//go:build integration

package impersonationpostgres

import (
	"encoding/base64"
	"errors"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestImpersonationConfigurableQuorumExpiredApprovalRecoveryAfterPolicyChangePostgres(t *testing.T) {
	for _, test := range []struct {
		name             string
		historicalQuorum int
		restartedQuorum  int
		historicalEvent  string
	}{
		{"decisive-two-to-partial-three", 2, 3, "impersonation.approved.v1"},
		{"partial-three-to-decisive-two", 3, 2, "impersonation.approval-recorded.v1"},
		{"decisive-two-to-fixed-one", 2, 1, "impersonation.approved.v1"},
		{"fixed-one-to-partial-two", 1, 2, "impersonation.approved.v1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			testM24ExpiredApprovalRecoveryAfterPolicyChange(t, test.historicalQuorum, test.restartedQuorum, test.historicalEvent)
		})
	}
}

func testM24ExpiredApprovalRecoveryAfterPolicyChange(t *testing.T, historicalQuorum, restartedQuorum int, historicalEvent string) {
	t.Helper()
	ctx, pool := newImpersonationStorageDatabase(t)
	_, _, cfg, writes, requester, firstReviewer, activation := newM24DenialFixture(t, ctx, pool)
	for _, migration := range m24Must((ConfigurableQuorumLifecycleMigrationSource{}).Load(ctx))[9:] {
		m24Exec(t, ctx, pool, migration.UpSQL())
	}
	m24Exec(t, ctx, pool, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES('m24-tenant','approve-admin-2','active',1)`)
	secondReviewer := seedM24PasswordTOTPSession(t, ctx, pool, "approve-admin-2", cfg.Session.Validation.LookupKeys[0], cfg.CSRFKey)
	cfg.Policy = m24Must(impersonation.NewPolicyWithQuorum("m24-distinct-admin", 1, historicalQuorum))
	policy := &m24DistinctQuorumAuthorization{base: writes.base.activation.legacy}
	cfg.Authorization = policy
	var service *Service
	if historicalQuorum == 1 {
		cfg.Policy = m24Must(impersonation.NewPolicy("m24-distinct-admin", 1))
		cfg.Authorization = policy.base
		service = m24Must(NewServiceWithDenial(pool, cfg, activation))
	} else {
		service = m24Must(NewServiceWithConfigurableQuorum(pool, cfg, activation))
	}
	requestID := m24Must(identity.NewCommandID())
	grantID := impersonation.GrantID(requestID)
	policy.grantID = grantID
	request := m24Must(service.PrepareRequest(ctx, RequestInput{
		Authentication: requester, CommandID: requestID, Target: "target-user",
		Scope:    m24Must(impersonation.NewScope([]string{"address.read", "profile.read"})),
		Reason:   m24Must(impersonation.NewReason("private support case request")),
		Duration: 10 * time.Minute, Network: "192.0.2.11",
	}))
	if result := m24Must(service.Execute(ctx, request)); result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("historical quorum request did not commit", result.Outcome)
	}
	approvalReviewer := firstReviewer
	var expectedVersion uint64 = 1
	priorApprovals := 0
	if historicalQuorum > 1 {
		firstApproval := m24Must(service.PrepareApproval(ctx, ApproveInput{
			Authentication: firstReviewer, CommandID: m24Must(identity.NewCommandID()),
			GrantID: grantID, ExpectedVersion: 1, Network: "192.0.2.12",
			Reason: m24Must(impersonation.NewReason("private distinct administrator approval")),
		}))
		if result := m24Must(service.Execute(ctx, firstApproval)); result.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("first historical reviewer did not commit its partial approval", result.Outcome)
		}
		approvalReviewer = secondReviewer
		expectedVersion = 2
		priorApprovals = 1
	}
	assertM24Grant(t, ctx, pool, requestID, "pending_approval", expectedVersion, priorApprovals)

	approvalID := m24Must(identity.NewCommandID())
	approval := m24Must(service.PrepareApproval(ctx, ApproveInput{
		Authentication: approvalReviewer, CommandID: approvalID,
		GrantID: grantID, ExpectedVersion: expectedVersion, Network: "192.0.2.12",
		Reason: m24Must(impersonation.NewReason("private distinct administrator approval")),
	}))
	binding := m24Must(approval.Binding())
	prepared := approval.state
	wantLifecycle := kernel.LifecyclePlan{EventType: historicalEvent, BeforeVersion: expectedVersion, AfterVersion: expectedVersion + 1}
	if prepared.phase.lifecycle() != wantLifecycle || binding.PolicyVersion != 1 {
		t.Fatal("reservation did not retain the exact historical approval lifecycle and policy")
	}
	// Reserve without Begin: no mutation Work has entered, so every native
	// participant must prove absence under the original approval lifecycle.
	reservation, pending, err := prepared.coordinator.ReserveCommand(ctx, binding, prepared.phase.command, prepared.plan)
	if err != nil || reservation == (kernel.Reservation{}) || pending.Outcome != identity.CommitOutcomeInProgress || pending.Binding != binding {
		t.Fatal("approval did not leave its exact charged reservation", pending.Outcome, err)
	}
	raw := m24Must(base64.RawURLEncoding.DecodeString(string(approvalID)))
	var audits, events, charges, snapshots int
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=$1),
 (SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1),
 (SELECT count(*) FROM m24_risk.counter_charges WHERE command_id=$1),
 (SELECT count(*) FROM m24_risk.counter_snapshots WHERE command_id=$1)`, raw).Scan(&audits, &events, &charges, &snapshots); err != nil || audits != 0 || events != 0 || charges != 1 || snapshots != 4 {
		t.Fatal("reserved approval created effects beyond its original charged attempt", audits, events, charges, snapshots, err)
	}
	tag, err := pool.Raw().Exec(ctx, `UPDATE identity.commands SET lease_until=clock_timestamp()-interval '1 second'
 WHERE command_id=$1 AND tenant_id=$2 AND purpose=$3 AND state='pending' AND generation=1 AND command_plan IS NOT NULL`, raw, string(binding.TenantID), binding.OperationID)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("did not expire exactly the reserved historical approval", err)
	}

	// Recovery uses current authorization, but the old command's threshold and
	// event remain historical facts, not a review under the changed threshold.
	cfg.Authorization = &m24Authorization{revision: 2, recovery: map[string]identity.CommandBinding{string(approvalID): binding}}
	var restarted *Service
	if restartedQuorum == 1 {
		cfg.Policy = m24Must(impersonation.NewPolicy("m24-distinct-admin", 2))
		restarted = m24Must(NewServiceWithDenial(pool, cfg, activation))
	} else {
		cfg.Policy = m24Must(impersonation.NewPolicyWithQuorum("m24-distinct-admin", 2, restartedQuorum))
		restarted = m24Must(NewServiceWithConfigurableQuorum(pool, cfg, activation))
	}
	unchangedTables := []string{
		"identity_impersonation.grants", "identity_impersonation.approvals", "identity_impersonation.active_grants",
		"identity_impersonation.revocations", "identity_impersonation.denials", "identity_impersonation.stop_proofs", "identity_impersonation.stops",
		"session_store.sessions", "session_store.families", "session_store.session_issuances",
		"public.identity_outbox_bindings", "public.outbox_messages",
		"m24_risk.counter_windows", "m24_risk.counter_aliases", "m24_risk.counter_charges", "m24_risk.counter_snapshots",
	}
	readUnchangedState := func() []string {
		t.Helper()
		state := make([]string, len(unchangedTables))
		for i, table := range unchangedTables {
			query := `SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text),'[]'::jsonb)::text FROM ` + table + ` r`
			if err := pool.Raw().QueryRow(ctx, query).Scan(&state[i]); err != nil {
				t.Fatal("retain original approval, request, session, lifecycle and charged-attempt custody", table, err)
			}
		}
		return state
	}
	beforeRecovery := readUnchangedState()
	recovered, err := restarted.Recover(ctx, approvalReviewer, binding)
	operation, _ := approvalOperation(approveAction)
	want := identity.CommandResult{Binding: binding, Outcome: identity.CommitOutcomeNotCommitted, Feature: &identity.FeatureReceipt{Operation: operation}}
	if !errors.Is(err, identity.UnavailableError{}) || !reflect.DeepEqual(recovered, want) {
		t.Fatal("changed policy did not settle the exact historical approval as not committed", recovered.Outcome, err)
	}
	assertM24DeniedEffects(t, ctx, pool, approvalID)
	assertM24Grant(t, ctx, pool, requestID, "pending_approval", expectedVersion, priorApprovals)
	if !reflect.DeepEqual(readUnchangedState(), beforeRecovery) {
		t.Fatal("recovery changed historical grant, approval or session custody, emitted lifecycle, or recounted risk")
	}
	settled := snapshotM24QuorumState(t, ctx, pool)
	for range 2 {
		replayed, err := restarted.Recover(ctx, approvalReviewer, binding)
		if !errors.Is(err, identity.UnavailableError{}) || !reflect.DeepEqual(replayed, recovered) {
			t.Fatal("repeated changed-policy recovery replaced the exact non-commit receipt", replayed.Outcome, err)
		}
		if !reflect.DeepEqual(snapshotM24QuorumState(t, ctx, pool), settled) {
			t.Fatal("repeated recovery rewrote settled commands, audit, lifecycle, risk or credential custody")
		}
	}
}
