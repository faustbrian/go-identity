//go:build integration

package impersonationpostgres

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
)

func TestImpersonationConfigurableQuorumRevocationPostgres(t *testing.T) {
	for _, state := range []struct {
		name      string
		decisions int
		active    bool
	}{{"pending-v1", 0, false}, {"pending-v2", 1, false}, {"approved-v3", 2, false}, {"active-v4", 2, true}} {
		t.Run(state.name, func(t *testing.T) {
			ctx, pool := newImpersonationStorageDatabase(t)
			_, _, cfg, writes, requester, firstReviewer, activation := newM24DenialFixture(t, ctx, pool)
			for _, migration := range m24Must((ConfigurableQuorumLifecycleMigrationSource{}).Load(ctx))[9:] {
				m24Exec(t, ctx, pool, migration.UpSQL())
			}
			m24Exec(t, ctx, pool, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES('m24-tenant','approve-admin-2','active',1)`)
			secondReviewer := seedM24PasswordTOTPSession(t, ctx, pool, "approve-admin-2", cfg.Session.Validation.LookupKeys[0], cfg.CSRFKey)
			cfg.Policy = m24Must(impersonation.NewPolicyWithQuorum("m24-distinct-admin", 1, 2))
			legacy := writes.base.activation.legacy
			activePolicy := &m24ActivationAuthorization{legacy: legacy}
			revokePolicy := &m24RevocationAuthorization{activation: activePolicy}
			policy := &m24QuorumRevocationAuthorization{
				quorum: &m24QuorumActivationAuthorization{approvals: &m24DistinctQuorumAuthorization{base: legacy}, activation: activePolicy},
				revoke: revokePolicy,
			}
			cfg.Authorization = policy
			service := m24Must(NewServiceWithConfigurableQuorum(pool, cfg, activation))
			requestID := m24Must(identity.NewCommandID())
			grantID := impersonation.GrantID(requestID)
			policy.quorum.approvals.grantID, revokePolicy.grantID = grantID, string(grantID)
			request := m24Must(service.PrepareRequest(ctx, RequestInput{
				Authentication: requester, CommandID: requestID, Target: "target-user",
				Scope:  m24Must(impersonation.NewScope([]string{"address.read", "profile.read"})),
				Reason: m24Must(impersonation.NewReason("private support case request")), Duration: 10 * time.Minute, Network: "192.0.2.11",
			}))
			if result := m24Must(service.Execute(ctx, request)); result.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("configured request did not commit", result.Outcome)
			}
			approvalReasons := []string{"private first administrator approval", "private second administrator approval"}
			approvalReviewers := []identity.UserID{"approve-admin", "approve-admin-2"}
			var approvalTimes []time.Time
			for index, reviewer := range []Authentication{firstReviewer, secondReviewer}[:state.decisions] {
				approval := m24Must(service.PrepareApproval(ctx, ApproveInput{
					Authentication: reviewer, CommandID: m24Must(identity.NewCommandID()), GrantID: grantID, ExpectedVersion: uint64(index + 1),
					Reason: m24Must(impersonation.NewReason(approvalReasons[index])), Network: "192.0.2.12",
				}))
				if result := m24Must(service.Execute(ctx, approval)); result.Outcome != identity.CommitOutcomeCommitted {
					t.Fatal("configured distinct approval did not commit", index, result.Outcome)
				}
				var decidedAt time.Time
				if err := pool.Raw().QueryRow(ctx, `SELECT decided_at FROM identity_impersonation.approvals
 WHERE tenant_id=$1 AND grant_id=$2 AND request_version=$3`, string(requester.Tenant), string(grantID), int16(index+1)).Scan(&decidedAt); err != nil {
					t.Fatal("read original configured approval timestamp", err)
				}
				approvalTimes = append(approvalTimes, decidedAt)
			}
			version := uint64(state.decisions + 1)
			var use UseInput
			var activeBefore string
			var activeExpiry time.Time
			if state.active {
				start := m24Must(service.PrepareStart(ctx, StartInput{Authentication: requester, CommandID: m24Must(identity.NewCommandID()),
					GrantID: grantID, ExpectedVersion: 3, Network: "192.0.2.11"}))
				started := m24Must(service.ExecuteStoppableStart(ctx, start))
				if started.Receipt.Outcome != identity.CommitOutcomeCommitted || started.Receipt.Feature == nil || started.Receipt.Feature.BeforeVersion != 3 || started.Receipt.Feature.AfterVersion != 4 {
					t.Fatal("configured activation did not create exactly active v4")
				}
				version = 4
				use = UseInput{Tenant: requester.Tenant, Bearer: m24Must(started.Credential.Reveal()), Permission: "profile.read"}
				if used := m24Must(service.ValidateUse(ctx, use)); used.ActorID != "request-admin" || used.TargetID != "target-user" || used.GrantID != grantID || used.GrantVersion != 4 {
					t.Fatal("configured credential did not authorize exact active lineage before revoke")
				}
				if err := pool.Raw().QueryRow(ctx, `SELECT (to_jsonb(a)-'state'-'version')::text,expires_at
 FROM identity_impersonation.active_grants a WHERE tenant_id=$1 AND grant_id=$2`, string(requester.Tenant), string(grantID)).Scan(&activeBefore, &activeExpiry); err != nil {
					t.Fatal("read immutable active lineage before revoke", err)
				}
			}
			var parentBefore string
			parentSnapshot := func() string {
				t.Helper()
				var snapshot string
				if err := pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object('session',to_jsonb(s),'family',to_jsonb(f))::text
 FROM session_store.sessions s JOIN session_store.families f ON f.tenant_id=s.tenant_id AND f.family_id=s.family_id
 WHERE s.tenant_id='m24-tenant' AND s.session_id='session-request-admin' AND s.user_id='request-admin'`).Scan(&snapshot); err != nil {
					t.Fatal("read original actor parent snapshot", err)
				}
				return snapshot
			}
			parentBefore = parentSnapshot()
			originalBefore := m24Must(observeConfigurableGrant(ctx, pool, requester.Tenant, grantID))
			input := RevokeInput{Authentication: firstReviewer, CommandID: m24Must(identity.NewCommandID()), GrantID: grantID,
				ExpectedVersion: version, Reason: m24Must(impersonation.NewReason("private separate administrator revocation")), Network: "192.0.2.12"}
			assertM24RevokeRejectedInputs(t, ctx, pool, service, revokePolicy, input, requester)
			prepared, err := service.PrepareRevoke(ctx, input)
			if err != nil {
				t.Fatal("configured revoke did not prepare its exact immutable or active version", version, err)
			}
			binding := m24Must(prepared.Binding())
			if binding.CommandID != input.CommandID || binding.TenantID != requester.Tenant || binding.ActorID != "approve-admin" || binding.ActorKind != authorization.SubjectUser || binding.UserID != "target-user" || binding.RecordID != string(grantID) || binding.OperationID != revokeAction {
				t.Fatal("configured revoke binding lost exact actor, tenant, target or grant")
			}
			legacy.recovery[string(input.CommandID)] = binding
			competing := input
			competing.CommandID = m24Must(identity.NewCommandID())
			loser := m24Must(service.PrepareRevoke(ctx, competing))
			revokePolicy.denyRevoke = true
			if result, err := service.Execute(ctx, prepared); !errors.Is(err, identity.ForbiddenError{}) || result.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("prepared configured revoke ignored current named authorization", result.Outcome, err)
			}
			revokePolicy.denyRevoke = false
			assertM24CommandEffects(t, ctx, pool, input.CommandID, 0)
			revoked := m24Must(service.Execute(ctx, prepared))
			if revoked.Outcome != identity.CommitOutcomeCommitted || revoked.Binding != binding || revoked.Feature == nil || revoked.Feature.BeforeVersion != version || revoked.Feature.AfterVersion != version+1 {
				t.Fatal("configured revoke did not commit the exact terminal lifecycle", version, revoked.Outcome)
			}
			if state.active {
				if _, err := service.ValidateUse(ctx, use); !errors.Is(err, identity.ForbiddenError{}) {
					t.Fatal("derived use remained authorized immediately after configured revoke committed", err)
				}
			}
			if replay := m24Must(service.Execute(ctx, prepared)); !reflect.DeepEqual(replay, revoked) {
				t.Fatal("configured revoke replay changed the exact original receipt")
			}
			restarted := m24Must(NewServiceWithConfigurableQuorum(pool, cfg, activation))
			if recovered := m24Must(restarted.Recover(ctx, firstReviewer, binding)); !reflect.DeepEqual(recovered, revoked) {
				t.Fatal("configured revoke restart recovery changed exact metadata")
			}
			if _, err := restarted.Recover(ctx, requester, binding); err == nil {
				t.Fatal("requester recovered the distinct revoker's command")
			}
			disclosure := &privateRevokeTestAuthorizer{decision: authorization.Decision{Outcome: authorization.Allow, Revision: authorization.Revision(cfg.Policy.Version())}}
			private := m24Must(NewPrivateRevokeResultService(restarted, disclosure))
			historical, historicalReceipt, err := private.Recover(ctx, firstReviewer, binding)
			grant := historical.Grant
			if err != nil || !reflect.DeepEqual(historicalReceipt, revoked) || grant.ID() != grantID || grant.Status() != impersonation.StatusRevoked || grant.Version() != version+1 ||
				grant.Request().Policy().RequiredApprovals() != 2 || grant.Request().Digest() != originalBefore.digest || grant.Request().Reason().StorageText() != "private support case request" ||
				!grant.RequestedAt().Equal(originalBefore.requestedAt) || !grant.ExpiresAt().Equal(originalBefore.expiresAt) || len(disclosure.calls) != 1 {
				t.Fatal("typed configured revoke recovery changed original receipt, quorum, private request or approval deadline", err)
			}
			decisions := grant.Approvals()
			if len(decisions) != state.decisions || state.active && grant.ExpiresAt().Equal(activeExpiry) {
				t.Fatal("typed configured revoke confused retained decisions or original approval deadline with prior activity")
			}
			for index, approval := range decisions {
				if approval.GrantID() != grantID || approval.RequestVersion() != uint64(index+1) || approval.RequestDigest() != originalBefore.digest ||
					approval.Approver().User() != approvalReviewers[index] || approval.Reason().StorageText() != approvalReasons[index] || !approval.At().Equal(approvalTimes[index]) {
					t.Fatal("typed configured revoke changed ordered original reviewer, private reason, ordinal, request binding or time")
				}
			}
			if state.active {
				for _, validator := range []*Service{service, restarted} {
					if _, err := validator.ValidateUse(ctx, use); !errors.Is(err, identity.ForbiddenError{}) {
						t.Fatal("warm or restarted use authorized after configured active v4 was revoked", err)
					}
				}
				var status, activeAfter string
				var afterVersion int
				if err := pool.Raw().QueryRow(ctx, `SELECT state,version,(to_jsonb(a)-'state'-'version')::text
 FROM identity_impersonation.active_grants a WHERE tenant_id=$1 AND grant_id=$2`, string(requester.Tenant), string(grantID)).Scan(&status, &afterVersion, &activeAfter); err != nil || status != "revoked" || afterVersion != 5 || activeAfter != activeBefore {
					t.Fatal("configured revoke changed active lineage or failed to preserve terminal v5", status, afterVersion, err)
				}
			}
			result, err := service.Execute(ctx, loser)
			var conflict identity.ConflictError
			if !errors.As(err, &conflict) || conflict.CommandID != competing.CommandID || result.Outcome != identity.CommitOutcomeNotCommitted {
				t.Fatal("competing configured revoke did not settle without another terminal effect", result.Outcome, err)
			}
			assertM24DeniedEffects(t, ctx, pool, competing.CommandID)
			fresh := input
			fresh.CommandID = m24Must(identity.NewCommandID())
			if _, err := restarted.PrepareRevoke(ctx, fresh); err == nil {
				t.Fatal("configured revoke admitted another command after terminal settlement")
			}
			assertM24CommandEffects(t, ctx, pool, fresh.CommandID, 0)
			var command, revoker, actor, target string
			var before, after, markers, activations int
			var payload []byte
			if err := pool.Raw().QueryRow(ctx, `SELECT command_id,revoker_id,requester_id,target_id,before_version,after_version,encrypted_payload,
 (SELECT count(*) FROM identity_impersonation.revocations),(SELECT count(*) FROM identity_impersonation.active_grants)
 FROM identity_impersonation.revocations WHERE tenant_id=$1 AND grant_id=$2`, string(requester.Tenant), string(grantID)).
				Scan(&command, &revoker, &actor, &target, &before, &after, &payload, &markers, &activations); err != nil {
				t.Fatal("read exact configured terminal marker", err)
			}
			wantActivations := 0
			if state.active {
				wantActivations = 1
			}
			if command != string(input.CommandID) || revoker != "approve-admin" || actor != "request-admin" || target != "target-user" || before != int(version) || after != int(version+1) || markers != 1 || activations != wantActivations || len(payload) == 0 || bytes.Contains(payload, []byte(input.Reason.StorageText())) {
				t.Fatal("configured revoke lost its single encrypted exact terminal effect")
			}
			if parentSnapshot() != parentBefore {
				t.Fatal("configured revoke changed or replaced the original actor parent")
			}
			originalAfter := m24Must(observeConfigurableGrant(ctx, pool, requester.Tenant, grantID))
			if !sameGrant(originalAfter.grantRecord, originalBefore.grantRecord) || originalAfter.status != originalBefore.status || originalAfter.requiredApprovals != originalBefore.requiredApprovals {
				t.Fatal("configured revoke rewrote the immutable original grant or its approval history")
			}
			var leakedReason int
			if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM audit.records WHERE correlation_id=$1
 AND position(convert_to('private separate administrator revocation','UTF8') in canonical_record)>0`, string(input.CommandID)).Scan(&leakedReason); err != nil || leakedReason != 0 {
				t.Fatal("configured revoke disclosed its private reason in audit metadata", err)
			}
			assertM24CommandEffects(t, ctx, pool, input.CommandID, 1)
			assertM24QuorumActivationNoSessionIssuance(t, ctx, pool)
		})
	}
}

type m24QuorumRevocationAuthorization struct {
	quorum *m24QuorumActivationAuthorization
	revoke *m24RevocationAuthorization
}

func (p *m24QuorumRevocationAuthorization) Decide(ctx context.Context, caller authorization.DecisionContext) (authorization.Decision, error) {
	if caller.Request.Action == revokeAction {
		return p.revoke.Decide(ctx, caller)
	}
	return p.quorum.Decide(ctx, caller)
}
