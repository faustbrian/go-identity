//go:build integration

package impersonationpostgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
)

func TestImpersonationCurrentQuorumVersionLifecyclePostgres(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	_, _, cfg, writes, requester, administrator, activation := newM24DenialFixture(t, ctx, pool)
	policy := &m24QuorumAuthorization{base: writes, revision: 1}
	cfg.Authorization = policy
	service := m24Must(NewServiceWithDenial(pool, cfg, activation))
	grantID := requestM24DenialGrant(t, ctx, service, writes, requester)
	policy.grantID = grantID
	input := QuorumInput{Tenant: administrator.Tenant, Bearer: administrator.Bearer, GrantID: grantID}
	calls := 0
	admit := func(bounded context.Context, actor identity.UserID) error {
		calls++
		if _, ok := bounded.Deadline(); !ok || actor != "approve-admin" || policy.checks < calls {
			t.Error("current quorum admission lacked its bounded context and already-authorized ordinary actor")
		}
		return nil
	}
	approvals := []impersonation.QuorumApproval{}
	assertCurrent := func(status impersonation.Status, version uint64) impersonation.QuorumResult {
		t.Helper()
		before := snapshotM24QuorumState(t, ctx, pool)
		result := m24Must(service.CurrentQuorum(ctx, input))
		want := impersonation.QuorumResult{GrantID: grantID, RequiredApprovals: 1, Approvals: approvals, Status: status, Version: version}
		if !reflect.DeepEqual(result, want) {
			t.Fatal("typed current quorum lost the exact fresh status, version or committed decision metadata")
		}
		previousCalls := calls
		admitted := m24Must(service.CurrentQuorumWithAdmission(ctx, input, admit))
		if calls != previousCalls+1 || !reflect.DeepEqual(admitted, want) {
			t.Fatal("typed current quorum did not admit its exact fresh observation once")
		}
		legacy := m24Must(service.Quorum(ctx, input))
		if legacy.GrantID != result.GrantID || legacy.RequiredApprovals != result.RequiredApprovals || legacy.Status != result.Status || len(legacy.Approvals) != len(result.Approvals) {
			t.Fatal("typed current quorum changed the legacy safe metadata")
		}
		for i, approval := range result.Approvals {
			if legacy.Approvals[i].ApproverID != approval.ApproverID || !legacy.Approvals[i].DecidedAt.Equal(approval.DecidedAt) {
				t.Fatal("typed and legacy quorum observations disagreed on a durable independent decision")
			}
		}
		assertM24QuorumSafeResult(t, legacy, administrator.Bearer)
		encoded := m24Must(json.Marshal(result))
		for _, secret := range []string{"private support case request", "private distinct administrator approval", "private separate administrator revocation", administrator.Bearer.Token(), requester.Bearer.Token()} {
			if bytes.Contains(encoded, []byte(secret)) {
				t.Fatal("current typed quorum disclosed private reason or credential material")
			}
		}
		var legacyFields map[string]json.RawMessage
		if json.Unmarshal(m24Must(json.Marshal(legacy)), &legacyFields) != nil || len(legacyFields) != 4 || legacyFields["version"] != nil {
			t.Fatal("adding typed current version changed legacy quorum JSON")
		}
		if !reflect.DeepEqual(snapshotM24QuorumState(t, ctx, pool), before) {
			t.Fatal("current quorum read mutated grants, sessions, commands, protected effects or counters")
		}
		return result
	}
	pending := assertCurrent(impersonation.StatusPendingApproval, 1)
	approval := m24Must(service.PrepareApproval(ctx, ApproveInput{
		Authentication: administrator, CommandID: m24Must(identity.NewCommandID()), GrantID: grantID, ExpectedVersion: 1,
		Reason: m24Must(impersonation.NewReason("private distinct administrator approval")), Network: "192.0.2.12",
	}))
	if result := m24Must(service.Execute(ctx, approval)); result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("current-quorum fixture approval did not commit")
	}
	var decidedAt time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT decided_at FROM identity_impersonation.approvals WHERE tenant_id=$1 AND grant_id=$2`, string(administrator.Tenant), string(grantID)).Scan(&decidedAt); err != nil {
		t.Fatal("read exact independent decision time", err)
	}
	approvals = []impersonation.QuorumApproval{{ApproverID: "approve-admin", DecidedAt: decidedAt.UTC()}}
	approved := assertCurrent(impersonation.StatusApproved, 2)
	start := m24Must(service.PrepareStart(ctx, StartInput{
		Authentication: requester, CommandID: m24Must(identity.NewCommandID()), GrantID: grantID, ExpectedVersion: 2, Network: "192.0.2.11",
	}))
	active := m24Must(service.ExecuteStoppableStart(ctx, start))
	if active.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("current-quorum fixture activation did not commit")
	}
	assertCurrent(impersonation.StatusActive, 3)
	revoke := m24Must(service.PrepareRevoke(ctx, RevokeInput{
		Authentication: administrator, CommandID: m24Must(identity.NewCommandID()), GrantID: grantID, ExpectedVersion: 3,
		Reason: m24Must(impersonation.NewReason("private separate administrator revocation")), Network: "192.0.2.12",
	}))
	if result := m24Must(service.Execute(ctx, revoke)); result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("current-quorum fixture terminal revocation did not commit")
	}
	assertCurrent(impersonation.StatusRevoked, 4)
	if pending.Status != impersonation.StatusPendingApproval || pending.Version != 1 || len(pending.Approvals) != 0 || approved.Status != impersonation.StatusApproved || approved.Version != 2 || !reflect.DeepEqual(approved.Approvals, approvals) {
		t.Fatal("later current observations rewrote earlier caller-owned snapshots")
	}
	before, previousCalls := snapshotM24QuorumState(t, ctx, pool), calls
	policy.deny = true
	assertDenied := func(result impersonation.QuorumResult, err error) {
		t.Helper()
		if err == nil || !reflect.DeepEqual(result, impersonation.QuorumResult{}) || calls != previousCalls {
			t.Fatal("unauthorized current quorum disclosed a result or reached admission")
		}
	}
	assertDenied(service.CurrentQuorum(ctx, input))
	assertDenied(service.CurrentQuorumWithAdmission(ctx, input, admit))
	policy.deny = false
	rejected := errors.New("synthetic current-quorum quota denial")
	result, err := service.CurrentQuorumWithAdmission(ctx, input, func(bounded context.Context, actor identity.UserID) error {
		_ = admit(bounded, actor)
		return rejected
	})
	if !errors.Is(err, rejected) || !reflect.DeepEqual(result, impersonation.QuorumResult{}) || calls != previousCalls+1 {
		t.Fatal("rejected current-quorum admission returned metadata, swallowed its error or ran more than once")
	}
	if result, err := service.CurrentQuorumWithAdmission(ctx, input, nil); err == nil || !reflect.DeepEqual(result, impersonation.QuorumResult{}) {
		t.Fatal("typed current quorum accepted missing required admission")
	}
	if !reflect.DeepEqual(snapshotM24QuorumState(t, ctx, pool), before) {
		t.Fatal("denied current quorum changed persisted lifecycle state")
	}
	assertM24NoSessionIssuance(t, ctx, pool)
}
