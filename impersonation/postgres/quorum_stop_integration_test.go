//go:build integration

package impersonationpostgres

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	"github.com/faustbrian/go-identity/session"
)

func TestImpersonationConfigurableQuorumStopPostgres(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	_, _, cfg, writes, requester, firstReviewer, activation := newM24DenialFixture(t, ctx, pool)
	history := m24Must((ConfigurableQuorumLifecycleMigrationSource{}).Load(ctx))
	if len(history) != 11 {
		t.Fatal("configurable stop requires native lifecycle history through v11")
	}
	for _, migration := range history[9:] {
		m24Exec(t, ctx, pool, migration.UpSQL())
	}
	m24Exec(t, ctx, pool, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES('m24-tenant','approve-admin-2','active',1)`)
	secondReviewer := seedM24PasswordTOTPSession(t, ctx, pool, "approve-admin-2", cfg.Session.Validation.LookupKeys[0], cfg.CSRFKey)
	cfg.Policy = m24Must(impersonation.NewPolicyWithQuorum("m24-distinct-admin", 1, 2))
	legacy := writes.base.activation.legacy
	base := &m24QuorumActivationAuthorization{
		approvals:  &m24DistinctQuorumAuthorization{base: legacy},
		activation: &m24ActivationAuthorization{legacy: legacy},
	}
	policy := &m24ConfigurableStopAuthorization{base: base, stop: &m24SelfStopAuthorization{activation: base.activation}}
	cfg.Authorization = policy
	service := m24Must(NewServiceWithConfigurableQuorum(pool, cfg, activation))
	requestID := m24Must(identity.NewCommandID())
	grantID := impersonation.GrantID(requestID)
	base.approvals.grantID, policy.stop.grantID = grantID, string(grantID)
	request := m24Must(service.PrepareRequest(ctx, RequestInput{
		Authentication: requester, CommandID: requestID, Target: "target-user",
		Scope:    m24Must(impersonation.NewScope([]string{"address.read", "profile.read"})),
		Reason:   m24Must(impersonation.NewReason("private support case request")),
		Duration: 10 * time.Minute, Network: "192.0.2.11",
	}))
	if result := m24Must(service.Execute(ctx, request)); result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("configurable stop request did not commit", result.Outcome)
	}
	approvalReasons := []impersonation.Reason{
		m24Must(impersonation.NewReason("private first configurable stop approval")),
		m24Must(impersonation.NewReason("private second configurable stop approval")),
	}
	for ordinal, reviewer := range []Authentication{firstReviewer, secondReviewer} {
		approval := m24Must(service.PrepareApproval(ctx, ApproveInput{
			Authentication: reviewer, CommandID: m24Must(identity.NewCommandID()), GrantID: grantID,
			ExpectedVersion: uint64(ordinal + 1), Reason: approvalReasons[ordinal], Network: "192.0.2.12",
		}))
		if result := m24Must(service.Execute(ctx, approval)); result.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("configurable stop fixture did not retain its distinct approval", ordinal, result.Outcome)
		}
	}
	start := m24Must(service.PrepareStart(ctx, StartInput{Authentication: requester, CommandID: m24Must(identity.NewCommandID()),
		GrantID: grantID, ExpectedVersion: 3, Network: "192.0.2.11"}))
	activated := m24Must(service.ExecuteStoppableStart(ctx, start))
	if activated.Receipt.Outcome != identity.CommitOutcomeCommitted || activated.Receipt.Feature == nil || activated.Receipt.Feature.AfterVersion != 4 {
		t.Fatal("configurable stop fixture did not activate exact v4", activated.Receipt.Outcome)
	}
	bearer := m24Must(activated.Credential.Reveal())
	csrf := m24Must(session.ParseCSRFToken(m24Must(activated.StopCSRF.Reveal())))
	expectedProof := m24Must(csrf.Digest(cfg.CSRFKey, session.CSRFBinding{TenantID: requester.Tenant, SessionID: "impersonation:" + string(grantID), SessionVersion: 4}))
	expectedSpec := m24Must(expectedProof.Bindings())
	var storedDigest []byte
	if err := pool.Raw().QueryRow(ctx, `SELECT csrf_digest FROM identity_impersonation.stop_proofs WHERE tenant_id=$1 AND grant_id=$2`, string(requester.Tenant), string(grantID)).Scan(&storedDigest); err != nil || !bytes.Equal(storedDigest, expectedSpec.Digest[:]) {
		t.Fatal("stop synchronizer was not bound to the actually issued active version four", err)
	}
	use := UseInput{Tenant: requester.Tenant, Bearer: bearer, Permission: "profile.read"}
	if result := m24Must(service.ValidateUse(ctx, use)); result.GrantVersion != 4 {
		t.Fatal("derived grant was not usable as exact active v4 before stop")
	}
	auth := StopAuthentication{Tenant: requester.Tenant, Bearer: bearer, CSRF: csrf}
	input := StopInput{Authentication: auth, CommandID: m24Must(identity.NewCommandID()), Network: "192.0.2.11"}
	wrong := input
	wrong.CommandID = m24Must(identity.NewCommandID())
	wrong.Authentication.CSRF = requester.CSRF
	if _, err := service.PrepareStop(ctx, wrong); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("ordinary parent CSRF substituted for the child-bound stop synchronizer", err)
	}
	prepared := m24Must(service.PrepareStop(ctx, input))
	binding := m24Must(prepared.Binding())
	legacy.recovery[string(input.CommandID)] = binding
	var parentBefore string
	if err := pool.Raw().QueryRow(ctx, `SELECT to_jsonb(s)::text FROM session_store.sessions s WHERE tenant_id=$1 AND session_id='session-request-admin'`, string(requester.Tenant)).Scan(&parentBefore); err != nil {
		t.Fatal("snapshot original parent before stop", err)
	}
	stopped := m24Must(service.ExecuteStop(ctx, prepared, requester.Bearer))
	if stopped.Receipt.Outcome != identity.CommitOutcomeCommitted || stopped.Receipt.Binding != binding || stopped.Receipt.Feature == nil ||
		stopped.Receipt.Feature.BeforeVersion != 4 || stopped.Receipt.Feature.AfterVersion != 5 {
		t.Fatal("stop did not atomically transition the exact active v4 to stopped v5", stopped.Receipt.Outcome)
	}
	parent := m24Must(stopped.Parent.Session.Bindings())
	if stopped.Parent.ValidateAt(time.Now()) != nil || parent.TenantID != requester.Tenant || parent.UserID != "request-admin" ||
		parent.SessionID != "session-request-admin" || parent.FamilyID != "family-request-admin" || parent.Version != 1 || parent.FamilyVersion != 1 {
		t.Fatal("stop replaced the original parent instead of returning its still-current exact session")
	}
	var state, parentAfter string
	var version, markers int
	if err := pool.Raw().QueryRow(ctx, `SELECT state,version,(SELECT count(*) FROM identity_impersonation.stops WHERE tenant_id=$1 AND grant_id=$2)
 FROM identity_impersonation.active_grants WHERE tenant_id=$1 AND grant_id=$2`, string(requester.Tenant), string(grantID)).Scan(&state, &version, &markers); err != nil || state != "stopped" || version != 5 || markers != 1 {
		t.Fatal("stop did not persist exactly one stopped-v5 lineage and marker", state, version, markers, err)
	}
	if _, err := service.ValidateUse(ctx, use); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("committed configurable stop left derived use authorized", err)
	}
	replayed := m24Must(service.ExecuteStop(ctx, prepared, authentication.BearerCredential{}))
	if !reflect.DeepEqual(replayed.Receipt, stopped.Receipt) || replayed.Parent.Authenticated {
		t.Fatal("same-command stop replay changed its original receipt or restored a parent without custody")
	}
	restarted := m24Must(NewServiceWithConfigurableQuorum(pool, cfg, activation))
	if recovered := m24Must(restarted.RecoverStop(ctx, auth, binding)); !reflect.DeepEqual(recovered, stopped.Receipt) {
		t.Fatal("terminal stop recovery did not authenticate the originally issued v4 proof and exact receipt")
	}
	var requestedAt, deadline, activeExpiry, firstDecisionAt, secondDecisionAt time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT g.requested_at,g.expires_at,a.expires_at,
 (SELECT decided_at FROM identity_impersonation.approvals WHERE tenant_id=g.tenant_id AND grant_id=g.grant_id AND request_version=1),
 (SELECT decided_at FROM identity_impersonation.approvals WHERE tenant_id=g.tenant_id AND grant_id=g.grant_id AND request_version=2)
 FROM identity_impersonation.grants g JOIN identity_impersonation.active_grants a ON a.tenant_id=g.tenant_id AND a.grant_id=g.grant_id
 WHERE g.tenant_id=$1 AND g.grant_id=$2`, string(requester.Tenant), string(grantID)).Scan(&requestedAt, &deadline, &activeExpiry, &firstDecisionAt, &secondDecisionAt); err != nil || deadline.Equal(activeExpiry) {
		t.Fatal("configurable Stop fixture must retain distinct original grant deadline and issued child expiry", err)
	}
	originalRequest := m24Must(impersonation.NewRequest(impersonation.RequestInput{
		Tenant: requester.Tenant, Actor: m24Must(impersonation.NewActor(requester.Tenant, "request-admin")),
		Target: m24Must(impersonation.NewTarget(requester.Tenant, "target-user", 1)),
		Scope:  m24Must(impersonation.NewScope([]string{"address.read", "profile.read"})),
		Reason: m24Must(impersonation.NewReason("private support case request")), Duration: 10 * time.Minute, Policy: cfg.Policy,
	}))
	original := m24Must(impersonation.NewPendingGrant(grantID, originalRequest, requestedAt))
	for ordinal, decision := range []struct {
		reviewer identity.UserID
		at       time.Time
	}{{"approve-admin", firstDecisionAt}, {"approve-admin-2", secondDecisionAt}} {
		var err error
		original, _, err = impersonation.Approve(original, impersonation.ApprovalInput{
			GrantID: grantID, ExpectedVersion: uint64(ordinal + 1), Request: originalRequest,
			Approver: m24Must(impersonation.NewActor(requester.Tenant, decision.reviewer)), Reason: approvalReasons[ordinal], At: decision.at,
		})
		if err != nil {
			t.Fatal("construct ordered original private configurable Stop decisions", err)
		}
	}
	terminal := snapshotM24QuorumState(t, ctx, pool)
	disclosure := &privateRevokeTestAuthorizer{decision: authorization.Decision{Outcome: authorization.Allow, Revision: authorization.Revision(cfg.Policy.Version())}}
	private := m24Must(NewPrivateStopResultService(restarted, disclosure))
	for range 2 {
		typed, receipt, err := private.Recover(ctx, auth, requester, binding)
		grant := typed.Grant
		if err != nil || !reflect.DeepEqual(receipt, stopped.Receipt) || grant.ID() != grantID || grant.Status() != impersonation.StatusStopped || grant.Version() != 5 ||
			!reflect.DeepEqual(grant.Request(), originalRequest) || !reflect.DeepEqual(grant.Approvals(), original.Approvals()) ||
			!grant.RequestedAt().Equal(requestedAt) || !grant.ExpiresAt().Equal(deadline) || grant.ExpiresAt().Equal(activeExpiry) {
			t.Fatal("private configurable Stop recovery changed exact stopped v5, original deadline, ordered reviewer reasons or native receipt", err)
		}
		if len(disclosure.calls) == 0 {
			t.Fatal("private configurable Stop history bypassed dedicated disclosure authority")
		}
		caller := disclosure.calls[len(disclosure.calls)-1]
		wantAttributes := authorization.Attributes{
			"impersonation.grant-id":     authorization.StringValue(binding.RecordID),
			"identity.command.id":        authorization.StringValue(string(binding.CommandID)),
			"impersonation.requester-id": authorization.StringValue("request-admin"),
			"impersonation.reviewers":    authorization.StringSetValue([]string{"01:approve-admin", "02:approve-admin-2"}),
			scopeAttribute:               authorization.StringSetValue([]string{"request.reason", "approval.reason"}),
		}
		if caller.Validate() != nil || caller.PolicyRevision != authorization.Revision(cfg.Policy.Version()) || caller.CorrelationID != binding.CorrelationID || caller.Request.Action != "identity.impersonation.stop-result-private" ||
			caller.Request.Tenant != authorization.TenantID(requester.Tenant) || caller.Request.Subject.Kind != authorization.SubjectUser || caller.Request.Subject.ID != "request-admin" ||
			caller.Request.Resource.Type != "identity.user" || caller.Request.Resource.ID != "target-user" || !reflect.DeepEqual(caller.Request.Attributes, wantAttributes) {
			t.Fatal("private configurable Stop authority lost the exact original command or ordered participants, or received private reasons")
		}
	}
	if !reflect.DeepEqual(snapshotM24QuorumState(t, ctx, pool), terminal) {
		t.Fatal("private configurable Stop recovery changed native effects, parent sessions or stopped child lineage")
	}
	if _, err := restarted.ValidateUse(ctx, use); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("restart revived a stopped configurable derived grant", err)
	}
	if err := pool.Raw().QueryRow(ctx, `SELECT to_jsonb(s)::text FROM session_store.sessions s WHERE tenant_id=$1 AND session_id='session-request-admin'`, string(requester.Tenant)).Scan(&parentAfter); err != nil || parentAfter != parentBefore {
		t.Fatal("stop or replay mutated the original parent session", err)
	}
	assertM24CommandEffects(t, ctx, pool, input.CommandID, 1)
	assertM24QuorumActivationNoSessionIssuance(t, ctx, pool)
}

type m24ConfigurableStopAuthorization struct {
	base *m24QuorumActivationAuthorization
	stop *m24SelfStopAuthorization
}

func (p *m24ConfigurableStopAuthorization) Decide(ctx context.Context, caller authorization.DecisionContext) (authorization.Decision, error) {
	if caller.Request.Action == stopAction {
		return p.stop.Decide(ctx, caller)
	}
	return p.base.Decide(ctx, caller)
}
