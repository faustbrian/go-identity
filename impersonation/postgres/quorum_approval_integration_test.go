//go:build integration

package impersonationpostgres

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
)

func TestImpersonationConfigurableQuorumDistinctApprovalsPostgres(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	_, _, cfg, writes, requester, firstReviewer, activation := newM24DenialFixture(t, ctx, pool)
	history := m24Must((ConfigurableQuorumMigrationSource{}).Load(ctx))
	if len(history) <= 9 {
		t.Fatal("configurable quorum requires its native migration suffix after v1-v9")
	}
	for _, migration := range history[9:] {
		m24Exec(t, ctx, pool, migration.UpSQL())
	}
	m24Exec(t, ctx, pool, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES('m24-tenant','approve-admin-2','active',1)`)
	secondReviewer := seedM24PasswordTOTPSession(t, ctx, pool, "approve-admin-2", cfg.Session.Validation.LookupKeys[0], cfg.CSRFKey)
	cfg.Policy = m24Must(impersonation.NewPolicyWithQuorum("m24-distinct-admin", 1, 2))
	policy := &m24DistinctQuorumAuthorization{base: writes.base.activation.legacy}
	cfg.Authorization = policy
	service := m24Must(NewServiceWithConfigurableQuorum(pool, cfg, activation))
	scope := m24Must(impersonation.NewScope([]string{"profile.read", "address.read"}))
	requestReason := m24Must(impersonation.NewReason("private support case request"))
	requestID := m24Must(identity.NewCommandID())
	grantID := impersonation.GrantID(requestID)
	policy.grantID = grantID
	request := m24Must(service.PrepareRequest(ctx, RequestInput{
		Authentication: requester, CommandID: requestID, Target: "target-user", Scope: scope,
		Reason: requestReason, Duration: 10 * time.Minute, Network: "192.0.2.11",
	}))
	requestBinding := m24Must(request.Binding())
	policy.base.recovery[string(requestID)] = requestBinding
	pending := m24Must(service.Execute(ctx, request))
	if pending.Outcome != identity.CommitOutcomeCommitted || pending.Binding != requestBinding || pending.Feature == nil || pending.Feature.BeforeVersion != 0 || pending.Feature.AfterVersion != 1 {
		t.Fatal("two-approval request did not retain its exact initial receipt")
	}
	assertM24Grant(t, ctx, pool, requestID, "pending_approval", 1, 0)
	assertM24CommandEffects(t, ctx, pool, requestID, 1)
	originalGrant := m24Must(observeGrant(ctx, pool, requester.Tenant, grantID))
	original := m24Must(openRequest(ctx, cfg.Envelopes, originalGrant.tenant, originalGrant.id, originalGrant.requester, originalGrant.target, originalGrant.digest, originalGrant.payload))
	if original.request.Policy() != cfg.Policy || original.request.Policy().RequiredApprovals() != 2 || original.request.Tenant() != requester.Tenant || original.request.Actor().User() != "request-admin" || original.request.Target().User() != "target-user" || original.request.Target().Version() != 1 || !slices.Equal(original.request.Scope().Permissions(), scope.Permissions()) || original.request.Reason() != requestReason || original.request.Duration() != 10*time.Minute {
		t.Fatal("retained request lost its exact quorum, tenant, actor, target, scope, reason or duration")
	}
	read := QuorumInput{Tenant: firstReviewer.Tenant, Bearer: firstReviewer.Bearer, GrantID: grantID}
	assertQuorum := func(status impersonation.Status, decisions map[identity.UserID]time.Time) {
		t.Helper()
		before := snapshotM24QuorumState(t, ctx, pool)
		result := m24Must(service.Quorum(ctx, read))
		if result.GrantID != grantID || result.RequiredApprovals != 2 || result.Status != status || len(result.Approvals) != len(decisions) {
			t.Fatal("quorum did not expose the exact selected requirement, state and distinct decision count", result.Status, result.RequiredApprovals, len(result.Approvals))
		}
		typed := m24Must(service.CurrentQuorum(ctx, read))
		if typed.GrantID != grantID || typed.RequiredApprovals != 2 || typed.Status != status || typed.Version != uint64(len(decisions)+1) || len(typed.Approvals) != len(decisions) {
			t.Fatal("typed configurable quorum lost the stored grant version or safe metadata", typed.Status, typed.Version)
		}
		seen := make(map[identity.UserID]bool)
		for i, approval := range result.Approvals {
			at, found := decisions[approval.ApproverID]
			if !found || seen[approval.ApproverID] || !approval.DecidedAt.Equal(at) ||
				typed.Approvals[i].ApproverID != approval.ApproverID || !typed.Approvals[i].DecidedAt.Equal(at) {
				t.Fatal("quorum changed, duplicated or invented a reviewer or retained decision time")
			}
			seen[approval.ApproverID] = true
		}
		assertM24QuorumSafeResult(t, result, firstReviewer.Bearer)
		if !reflect.DeepEqual(snapshotM24QuorumState(t, ctx, pool), before) {
			t.Fatal("quorum read changed persisted command, grant, session or participant state")
		}
	}
	decisions := make(map[identity.UserID]time.Time)
	assertQuorum(impersonation.StatusPendingApproval, decisions)
	approvalReason := m24Must(impersonation.NewReason("private distinct administrator approval"))
	approvalInput := func(auth Authentication, version uint64) ApproveInput {
		return ApproveInput{Authentication: auth, CommandID: m24Must(identity.NewCommandID()), GrantID: grantID,
			ExpectedVersion: version, Reason: approvalReason, Network: "192.0.2.12"}
	}
	firstInput := approvalInput(firstReviewer, 1)
	firstPrepared := m24Must(service.PrepareApproval(ctx, firstInput))
	firstBinding := m24Must(firstPrepared.Binding())
	policy.base.recovery[string(firstInput.CommandID)] = firstBinding
	staleInput := approvalInput(secondReviewer, 1)
	stalePrepared := m24Must(service.PrepareApproval(ctx, staleInput))
	first := m24Must(service.Execute(ctx, firstPrepared))
	if first.Outcome != identity.CommitOutcomeCommitted || first.Binding != firstBinding || first.Feature == nil || first.Feature.BeforeVersion != 1 || first.Feature.AfterVersion != 2 {
		t.Fatal("first distinct reviewer did not commit exactly pending version one to version two")
	}
	assertM24Grant(t, ctx, pool, requestID, "pending_approval", 2, 1)
	assertM24CommandEffects(t, ctx, pool, firstInput.CommandID, 1)
	readDecision := func(command identity.CommandID, reviewer identity.UserID) time.Time {
		t.Helper()
		var tenant, grant, actor, target, gotReviewer string
		var digest []byte
		var decision approvalRecord
		if err := pool.Raw().QueryRow(ctx, `SELECT tenant_id,grant_id,requester_id,target_id,approver_id,request_digest,encrypted_payload,decided_at
 FROM identity_impersonation.approvals WHERE tenant_id=$1 AND grant_id=$2 AND command_id=$3`,
			string(requester.Tenant), string(grantID), string(command)).Scan(&tenant, &grant, &actor, &target, &gotReviewer, &digest, &decision.payload, &decision.decidedAt); err != nil {
			t.Fatal("read exact retained reviewer decision", err)
		}
		if tenant != string(requester.Tenant) || grant != string(grantID) || actor != "request-admin" || target != "target-user" || gotReviewer != string(reviewer) || !bytes.Equal(digest, originalGrant.digest[:]) || decision.decidedAt.Before(originalGrant.requestedAt) || !decision.decidedAt.Before(originalGrant.expiresAt) || bytes.Contains(decision.payload, []byte(approvalReason.StorageText())) {
			t.Fatal("reviewer decision lost the original tenant, actor, target, request digest, private reason or decision window")
		}
		decision.commandID, decision.approver = command, reviewer
		reason, epoch, err := openActivationApproval(ctx, cfg.Envelopes, originalGrant, decision)
		if err != nil || reason != approvalReason || epoch != (approvalEpoch{userVersion: 1, authorizationVersion: 1, namespace: cfg.Session.Profile.PolicyNamespace}) {
			t.Fatal("reviewer decision did not retain its exact encrypted intent and authenticated authority epoch", err)
		}
		return decision.decidedAt
	}
	decisions["approve-admin"] = readDecision(firstInput.CommandID, "approve-admin")
	assertQuorum(impersonation.StatusPendingApproval, decisions)
	if replay := m24Must(service.Execute(ctx, firstPrepared)); !reflect.DeepEqual(replay, first) {
		t.Fatal("first decision replay changed its original partial-quorum receipt")
	}
	for _, rejected := range []struct {
		name    string
		auth    Authentication
		version uint64
	}{
		{"duplicate-reviewer", firstReviewer, 2},
		{"requester", requester, 2},
		{"stale-version", secondReviewer, 1},
	} {
		input := approvalInput(rejected.auth, rejected.version)
		before := snapshotM24QuorumState(t, ctx, pool)
		prepared, err := service.PrepareApproval(ctx, input)
		if err != nil {
			if !reflect.DeepEqual(snapshotM24QuorumState(t, ctx, pool), before) {
				t.Fatal("rejected approval preparation changed protected state", rejected.name)
			}
			assertM24CommandEffects(t, ctx, pool, input.CommandID, 0)
		} else {
			result, err := service.Execute(ctx, prepared)
			if err == nil || result.Outcome != identity.CommitOutcomeNotCommitted {
				t.Fatal("invalid reviewer or version added another decision", rejected.name, result.Outcome, err)
			}
			assertM24DeniedEffects(t, ctx, pool, input.CommandID)
		}
		assertM24Grant(t, ctx, pool, requestID, "pending_approval", 2, 1)
		assertQuorum(impersonation.StatusPendingApproval, decisions)
	}
	staleResult, err := service.Execute(ctx, stalePrepared)
	var conflict identity.ConflictError
	if !errors.As(err, &conflict) || conflict.CommandID != staleInput.CommandID || staleResult.Outcome != identity.CommitOutcomeNotCommitted {
		t.Fatal("approval prepared before another decision did not retain an exact noncommitted version conflict", staleResult.Outcome, err)
	}
	assertM24DeniedEffects(t, ctx, pool, staleInput.CommandID)
	assertM24Grant(t, ctx, pool, requestID, "pending_approval", 2, 1)
	assertQuorum(impersonation.StatusPendingApproval, decisions)

	secondInput := approvalInput(secondReviewer, 2)
	secondPrepared := m24Must(service.PrepareApproval(ctx, secondInput))
	secondBinding := m24Must(secondPrepared.Binding())
	if secondBinding.ActorID != "approve-admin-2" || secondBinding.ActorKind != authorization.SubjectUser || secondBinding.TenantID != requester.Tenant || secondBinding.UserID != "target-user" || secondBinding.RecordID != string(grantID) || secondBinding.PolicyID != cfg.Policy.ID() || secondBinding.PolicyVersion != cfg.Policy.Version() {
		t.Fatal("second approval binding lost its distinct authenticated reviewer and exact request policy")
	}
	policy.base.recovery[string(secondInput.CommandID)] = secondBinding
	policy.denyApproval = true
	if result, err := service.Execute(ctx, secondPrepared); !errors.Is(err, identity.ForbiddenError{}) || result.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("prepared second decision ignored current exact-target and scope authorization", result.Outcome, err)
	}
	policy.denyApproval = false
	assertM24CommandEffects(t, ctx, pool, secondInput.CommandID, 0)
	assertM24Grant(t, ctx, pool, requestID, "pending_approval", 2, 1)
	checksBeforeCommit := policy.approvalChecks
	second := m24Must(service.Execute(ctx, secondPrepared))
	if second.Outcome != identity.CommitOutcomeCommitted || second.Binding != secondBinding || second.Feature == nil || second.Feature.BeforeVersion != 2 || second.Feature.AfterVersion != 3 || policy.approvalChecks <= checksBeforeCommit {
		t.Fatal("second distinct current reviewer did not cross quorum exactly once at version three")
	}
	assertM24Grant(t, ctx, pool, requestID, "approved", 3, 2)
	assertM24CommandEffects(t, ctx, pool, secondInput.CommandID, 1)
	decisions["approve-admin-2"] = readDecision(secondInput.CommandID, "approve-admin-2")
	if !readDecision(firstInput.CommandID, "approve-admin").Equal(decisions["approve-admin"]) {
		t.Fatal("second decision rewrote the first reviewer's retained decision")
	}
	assertQuorum(impersonation.StatusApproved, decisions)
	if replay := m24Must(service.Execute(ctx, firstPrepared)); !reflect.DeepEqual(replay, first) {
		t.Fatal("quorum completion replaced the first reviewer's original partial-quorum receipt")
	}
	if replay := m24Must(service.Execute(ctx, secondPrepared)); !reflect.DeepEqual(replay, second) {
		t.Fatal("second reviewer replay changed the original quorum-completing receipt")
	}
	restarted := m24Must(NewServiceWithConfigurableQuorum(pool, cfg, activation))
	if recovered := m24Must(restarted.Recover(ctx, firstReviewer, firstBinding)); !reflect.DeepEqual(recovered, first) {
		t.Fatal("restart recovery replaced the first reviewer's original partial-quorum receipt")
	}
	if recovered := m24Must(restarted.Recover(ctx, secondReviewer, secondBinding)); !reflect.DeepEqual(recovered, second) {
		t.Fatal("restart recovery lost the second reviewer's exact quorum-completing receipt")
	}
	if recovered := m24Must(restarted.Recover(ctx, requester, requestBinding)); !reflect.DeepEqual(recovered, pending) {
		t.Fatal("request recovery changed after distinct quorum completion")
	}
	assertM24Grant(t, ctx, pool, requestID, "approved", 3, 2)
	assertM24CommandEffects(t, ctx, pool, requestID, 1)
	assertM24CommandEffects(t, ctx, pool, firstInput.CommandID, 1)
	assertM24CommandEffects(t, ctx, pool, secondInput.CommandID, 1)
	var sessions, families, issuances int
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM session_store.sessions),
 (SELECT count(*) FROM session_store.families),(SELECT count(*) FROM session_store.session_issuances)`).Scan(&sessions, &families, &issuances); err != nil || sessions != 3 || families != 3 || issuances != 0 {
		t.Fatal("partial or complete quorum issued a session or changed the original administrator sessions", sessions, families, issuances, err)
	}
}

type m24DistinctQuorumAuthorization struct {
	base           *m24Authorization
	grantID        impersonation.GrantID
	denyApproval   bool
	approvalChecks int
}

func (p *m24DistinctQuorumAuthorization) Decide(ctx context.Context, caller authorization.DecisionContext) (authorization.Decision, error) {
	r := caller.Request
	if recovering, _ := r.Resource.Attributes["identity.command.recovery"].Bool(); recovering {
		return p.base.Decide(ctx, caller)
	}
	if r.Action != approveAction && r.Action != quorumAction {
		return p.base.Decide(ctx, caller)
	}
	decision := authorization.Decision{Outcome: authorization.Deny, Revision: p.base.revision}
	if err := ctx.Err(); err != nil {
		return decision, err
	}
	if caller.PolicyRevision != p.base.revision || r.Tenant != "m24-tenant" || r.Subject.Kind != authorization.SubjectUser {
		return decision, nil
	}
	if r.Action == quorumAction {
		if r.Subject.ID == "approve-admin" && r.Resource.Type == "identity.impersonation.grant" && r.Resource.ID == authorization.ResourceID(p.grantID) {
			decision.Outcome = authorization.Allow
		}
		return decision, nil
	}
	grantID, exactGrant := r.Attributes["impersonation.grant-id"].String()
	permissions, exactScope := r.Attributes[scopeAttribute].StringSet()
	// Permit the requester at the policy boundary so separation of duties
	// must still be enforced by the service, not hidden by this fixture.
	eligible := r.Subject.ID == "approve-admin" || r.Subject.ID == "approve-admin-2" || r.Subject.ID == "request-admin"
	if !p.denyApproval && eligible && r.Resource.Type == "identity.user" && r.Resource.ID == "target-user" && exactGrant && grantID == string(p.grantID) && exactScope && slices.Equal(permissions, []string{"address.read", "profile.read"}) {
		p.approvalChecks++
		decision.Outcome = authorization.Allow
	}
	return decision, nil
}
