//go:build integration

package impersonationpostgres

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	"github.com/faustbrian/go-identity/session"
)

func TestImpersonationPrivateStartResultRetainsApprovedActivationAfterStopPostgres(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	_, _, cfg, writes, requester, reviewer, activation := newM24DenialFixture(t, ctx, pool)
	policy := &m24TypedStartAuthorization{base: writes}
	cfg.Authorization = policy
	native := m24Must(NewServiceWithDenial(pool, cfg, activation))
	grantID := requestM24DenialGrant(t, ctx, native, writes, requester)
	approvalReason := m24Must(impersonation.NewReason("private distinct administrator approval"))
	approval := m24Must(native.PrepareApproval(ctx, ApproveInput{
		Authentication: reviewer, CommandID: m24Must(identity.NewCommandID()), GrantID: grantID, ExpectedVersion: 1,
		Reason: approvalReason, Network: "192.0.2.12",
	}))
	if result := m24Must(native.Execute(ctx, approval)); result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("typed Start fixture independent approval did not commit")
	}
	var requestedAt, deadline, decidedAt time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT g.requested_at,g.expires_at,p.decided_at FROM identity_impersonation.grants g JOIN identity_impersonation.approvals p ON p.tenant_id=g.tenant_id AND p.grant_id=g.grant_id WHERE g.tenant_id=$1 AND g.grant_id=$2`, string(requester.Tenant), string(grantID)).Scan(&requestedAt, &deadline, &decidedAt); err != nil {
		t.Fatal("read original approved request and decision timeline", err)
	}
	originalRequest := m24Must(impersonation.NewRequest(impersonation.RequestInput{
		Tenant: requester.Tenant, Actor: m24Must(impersonation.NewActor(requester.Tenant, "request-admin")),
		Target: m24Must(impersonation.NewTarget(requester.Tenant, "target-user", 1)),
		Scope:  m24Must(impersonation.NewScope([]string{"profile.read", "address.read"})),
		Reason: m24Must(impersonation.NewReason("private support case request")), Duration: 10 * time.Minute, Policy: cfg.Policy,
	}))
	pending := m24Must(impersonation.NewPendingGrant(grantID, originalRequest, requestedAt))
	approved, decision, err := impersonation.Approve(pending, impersonation.ApprovalInput{
		GrantID: grantID, ExpectedVersion: 1, Request: originalRequest,
		Approver: m24Must(impersonation.NewActor(requester.Tenant, "approve-admin")), Reason: approvalReason, At: decidedAt,
	})
	if err != nil {
		t.Fatal("construct original private approved Grant oracle", err)
	}
	prepared := m24Must(native.PrepareStart(ctx, StartInput{
		Authentication: requester, CommandID: m24Must(identity.NewCommandID()), GrantID: grantID, ExpectedVersion: 2, Network: "192.0.2.11",
	}))
	active := m24Must(native.ExecuteStoppableStart(ctx, prepared))
	receipt := active.Receipt
	if receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Feature == nil || receipt.Feature.BeforeVersion != 2 || receipt.Feature.AfterVersion != 3 {
		t.Fatal("typed Start fixture did not commit its original approved-to-active transition")
	}
	writes.base.activation.legacy.recovery[string(receipt.Binding.CommandID)] = receipt.Binding
	var startedAt, activeExpiry time.Time
	var parentID string
	var parentVersion uint64
	if err := pool.Raw().QueryRow(ctx, `SELECT started_at,expires_at,parent_id,parent_version FROM identity_impersonation.active_grants WHERE tenant_id=$1 AND grant_id=$2`, string(requester.Tenant), string(grantID)).Scan(&startedAt, &activeExpiry, &parentID, &parentVersion); err != nil || activeExpiry.Equal(deadline) {
		t.Fatal("fixture must distinguish active lifetime from the original approval deadline", err)
	}
	wantGrant, wantSession, err := impersonation.Activate(approved, impersonation.ActivationInput{
		GrantID: grantID, ExpectedVersion: 2, Approval: decision, Actor: originalRequest.Actor(), CurrentTarget: originalRequest.Target(), CurrentPolicy: cfg.Policy,
		ParentSessionID: parentID, ParentSessionVersion: parentVersion, ParentExpiresAt: activeExpiry, At: startedAt,
	})
	if err != nil {
		t.Fatal("construct independent historical active metadata oracle", err)
	}
	disclosure := &privateRevokeTestAuthorizer{decision: authorization.Decision{Outcome: authorization.Deny, Revision: authorization.Revision(cfg.Policy.Version())}}
	private := m24Must(NewPrivateStartResultService(native, disclosure))
	committed := snapshotM24QuorumState(t, ctx, pool)
	hidden, hiddenReceipt, err := private.Recover(ctx, requester, receipt.Binding)
	if !errors.Is(err, identity.ForbiddenError{}) || !reflect.DeepEqual(hidden, impersonation.StartResult{}) || !reflect.DeepEqual(hiddenReceipt, receipt) || len(disclosure.calls) != 1 {
		t.Fatal("private Start denial disclosed history or changed the original committed receipt", err)
	}
	bearer := m24Must(active.Credential.Reveal())
	csrfWire := m24Must(active.StopCSRF.Reveal())
	if _, err := active.Credential.Reveal(); err == nil {
		t.Fatal("original credential was not independently transferred once after private recovery denial")
	}
	if _, err := active.StopCSRF.Reveal(); !errors.Is(err, session.ErrTokenAlreadyRevealed) {
		t.Fatal("original child synchronizer lost independent reveal-once custody", err)
	}
	use := UseInput{Tenant: requester.Tenant, Bearer: bearer, Permission: "profile.read"}
	if _, err := native.ValidateUse(ctx, use); err != nil {
		t.Fatal("private-result denial prevented actual use of the independently delivered child", err)
	}
	disclosure.decision.Outcome = authorization.Allow
	assertHistorical := func(result impersonation.StartResult, observed identity.CommandResult, err error) {
		t.Helper()
		if err != nil || !reflect.DeepEqual(observed, receipt) || !reflect.DeepEqual(result.Grant, wantGrant) || !reflect.DeepEqual(result.Session, wantSession) || result.Grant.Status() != impersonation.StatusActive || result.Grant.Version() != 3 || !result.Grant.ExpiresAt().Equal(deadline) || !result.Session.Bindings().ExpiresAt.Equal(activeExpiry) {
			t.Fatal("private Start recovery changed original private intent, approval, active-v3 metadata or either lifetime", err)
		}
		caller := disclosure.calls[len(disclosure.calls)-1]
		attributes := authorization.Attributes{
			"impersonation.grant-id":     authorization.StringValue(receipt.Binding.RecordID),
			"identity.command.id":        authorization.StringValue(string(receipt.Binding.CommandID)),
			"impersonation.requester-id": authorization.StringValue("request-admin"),
			"impersonation.reviewers":    authorization.StringSetValue([]string{"01:approve-admin"}),
			scopeAttribute:               authorization.StringSetValue([]string{"request.reason", "approval.reason"}),
		}
		r := caller.Request
		if caller.Validate() != nil || caller.PolicyRevision != authorization.Revision(cfg.Policy.Version()) || caller.CorrelationID != receipt.Binding.CorrelationID || r.Action != "identity.impersonation.start-result-private" || r.Tenant != authorization.TenantID(requester.Tenant) || r.Subject.Kind != authorization.SubjectUser || r.Subject.ID != "request-admin" || r.Resource.Type != "identity.user" || r.Resource.ID != "target-user" || !reflect.DeepEqual(r.Attributes, attributes) {
			t.Fatal("private Start policy lost exact current requester, command or participants, or received private reasons")
		}
	}
	assertHistorical(private.Recover(ctx, requester, receipt.Binding))
	if !reflect.DeepEqual(snapshotM24QuorumState(t, ctx, pool), committed) {
		t.Fatal("private Start recovery changed live state or issued another credential")
	}
	stop := m24Must(native.PrepareStop(ctx, StopInput{
		Authentication: StopAuthentication{Tenant: requester.Tenant, Bearer: bearer, CSRF: m24Must(session.ParseCSRFToken(csrfWire))},
		CommandID:      m24Must(identity.NewCommandID()), Network: "192.0.2.11",
	}))
	stopped := m24Must(native.ExecuteStop(ctx, stop, requester.Bearer))
	if stopped.Receipt.Outcome != identity.CommitOutcomeCommitted || stopped.Receipt.Feature == nil || stopped.Receipt.Feature.BeforeVersion != 3 || stopped.Receipt.Feature.AfterVersion != 4 {
		t.Fatal("typed Start fixture did not later stop the actual child")
	}
	if _, err := native.ValidateUse(ctx, use); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("historical typed Start metadata restored stopped child authority", err)
	}
	terminal := snapshotM24QuorumState(t, ctx, pool)
	restartedNative := m24Must(NewServiceWithDenial(pool, cfg, activation))
	restarted := m24Must(NewPrivateStartResultService(restartedNative, disclosure))
	assertHistorical(restarted.Recover(ctx, requester, receipt.Binding))
	for _, denial := range []string{"actor", "csrf", "named-start", "private-policy"} {
		auth := requester
		switch denial {
		case "actor":
			auth = reviewer
		case "csrf":
			auth.CSRF = reviewer.CSRF
		case "named-start":
			policy.deny = true
		case "private-policy":
			disclosure.decision.Outcome = authorization.Deny
		}
		calls := len(disclosure.calls)
		denied, deniedReceipt, err := restarted.Recover(ctx, auth, receipt.Binding)
		policy.deny, disclosure.decision.Outcome = false, authorization.Allow
		if !errors.Is(err, identity.ForbiddenError{}) || !reflect.DeepEqual(denied, impersonation.StartResult{}) {
			t.Fatal("private Start projected history without exact actor, synchronizer, named Start or private authority", denial, err)
		}
		if (denial == "named-start" || denial == "private-policy") && !reflect.DeepEqual(deniedReceipt, receipt) || (denial == "actor" || denial == "csrf") && len(disclosure.calls) != calls {
			t.Fatal("denial replaced the committed receipt or missing original custody reached private policy", denial)
		}
	}
	if !reflect.DeepEqual(snapshotM24QuorumState(t, ctx, pool), terminal) {
		t.Fatal("historical Start recovery or denied disclosure repeated effects after terminal Stop")
	}
	assertM24CommandEffects(t, ctx, pool, receipt.Binding.CommandID, 1)
	assertM24NoSessionIssuance(t, ctx, pool)
}

type m24TypedStartAuthorization struct {
	base authorization.Service
	deny bool
}

func (p *m24TypedStartAuthorization) Decide(ctx context.Context, caller authorization.DecisionContext) (authorization.Decision, error) {
	if caller.Request.Action == startAction && p.deny {
		if recovery, _ := caller.Request.Resource.Attributes["identity.command.recovery"].Bool(); !recovery {
			return authorization.Decision{Outcome: authorization.Deny, Revision: caller.PolicyRevision}, nil
		}
	}
	return p.base.Decide(ctx, caller)
}
