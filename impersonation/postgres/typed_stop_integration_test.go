//go:build integration

package impersonationpostgres

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	"github.com/faustbrian/go-identity/session"
)

func TestImpersonationPrivateStopResultPreservesChildStopAndOriginalParentPostgres(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	native, _, cfg, writes, requester, reviewer, activation := newM24DenialFixture(t, ctx, pool)
	grantID := requestM24DenialGrant(t, ctx, native, writes, requester)
	approvalReason := m24Must(impersonation.NewReason("private distinct administrator approval"))
	approval := m24Must(native.PrepareApproval(ctx, ApproveInput{
		Authentication: reviewer, CommandID: m24Must(identity.NewCommandID()), GrantID: grantID, ExpectedVersion: 1,
		Reason: approvalReason, Network: "192.0.2.12",
	}))
	if result := m24Must(native.Execute(ctx, approval)); result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("typed Stop fixture independent approval did not commit")
	}
	var requestedAt, deadline, decidedAt time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT g.requested_at,g.expires_at,p.decided_at FROM identity_impersonation.grants g JOIN identity_impersonation.approvals p ON p.tenant_id=g.tenant_id AND p.grant_id=g.grant_id WHERE g.tenant_id=$1 AND g.grant_id=$2`, string(requester.Tenant), string(grantID)).Scan(&requestedAt, &deadline, &decidedAt); err != nil {
		t.Fatal("read original Stop request and approval timeline", err)
	}
	originalRequest := m24Must(impersonation.NewRequest(impersonation.RequestInput{
		Tenant: requester.Tenant, Actor: m24Must(impersonation.NewActor(requester.Tenant, "request-admin")),
		Target: m24Must(impersonation.NewTarget(requester.Tenant, "target-user", 1)),
		Scope:  m24Must(impersonation.NewScope([]string{"profile.read", "address.read"})),
		Reason: m24Must(impersonation.NewReason("private support case request")), Duration: 10 * time.Minute, Policy: cfg.Policy,
	}))
	pending := m24Must(impersonation.NewPendingGrant(grantID, originalRequest, requestedAt))
	original, _, err := impersonation.Approve(pending, impersonation.ApprovalInput{
		GrantID: grantID, ExpectedVersion: 1, Request: originalRequest,
		Approver: m24Must(impersonation.NewActor(requester.Tenant, "approve-admin")), Reason: approvalReason, At: decidedAt,
	})
	if err != nil {
		t.Fatal("construct original private Stop approval oracle", err)
	}
	start := m24Must(native.PrepareStart(ctx, StartInput{
		Authentication: requester, CommandID: m24Must(identity.NewCommandID()), GrantID: grantID, ExpectedVersion: 2, Network: "192.0.2.11",
	}))
	active := m24Must(native.ExecuteStoppableStart(ctx, start))
	if active.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("typed Stop fixture actual child activation did not commit")
	}
	bearer := m24Must(active.Credential.Reveal())
	child := StopAuthentication{Tenant: requester.Tenant, Bearer: bearer, CSRF: m24Must(session.ParseCSRFToken(m24Must(active.StopCSRF.Reveal())))}
	for _, wrong := range []StopAuthentication{
		{Tenant: requester.Tenant, Bearer: requester.Bearer.Token(), CSRF: requester.CSRF},
		{Tenant: requester.Tenant, Bearer: bearer, CSRF: requester.CSRF},
	} {
		if _, err := native.PrepareStop(ctx, StopInput{Authentication: wrong, CommandID: m24Must(identity.NewCommandID()), Network: "192.0.2.11"}); !errors.Is(err, identity.ForbiddenError{}) {
			t.Fatal("ordinary bearer or ordinary synchronizer substituted for actual child Stop proof", err)
		}
	}
	prepared := m24Must(native.PrepareStop(ctx, StopInput{Authentication: child, CommandID: m24Must(identity.NewCommandID()), Network: "192.0.2.11"}))
	binding := m24Must(prepared.Binding())
	writes.base.activation.legacy.recovery[string(binding.CommandID)] = binding
	disclosure := &privateRevokeTestAuthorizer{decision: authorization.Decision{Outcome: authorization.Deny, Revision: authorization.Revision(cfg.Policy.Version())}}
	private := m24Must(NewPrivateStopResultService(native, disclosure))
	hidden, committed, err := private.Execute(ctx, prepared, Authentication{})
	receipt := committed.Receipt
	if !errors.Is(err, identity.ForbiddenError{}) || !reflect.DeepEqual(hidden, impersonation.StopResult{}) || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Binding != binding || receipt.Feature == nil || receipt.Feature.BeforeVersion != 3 || receipt.Feature.AfterVersion != 4 || committed.Parent.Authenticated {
		t.Fatal("missing ordinary private authority prevented actual child Stop or disclosed a Grant or parent", err)
	}
	if _, err := native.ValidateUse(ctx, UseInput{Tenant: requester.Tenant, Bearer: bearer, Permission: "profile.read"}); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("child kept application authority after Stop with withheld private history", err)
	}
	terminal := snapshotM24QuorumState(t, ctx, pool)
	assertParent := func(result StopResult, expected bool) {
		t.Helper()
		if !reflect.DeepEqual(result.Receipt, receipt) || result.Parent.Authenticated != expected {
			t.Fatal("private Stop projection changed the committed receipt or native parent observation")
		}
		if expected {
			parent := m24Must(result.Parent.Session.Bindings())
			if result.Parent.ValidateAt(time.Now()) != nil || parent.UserID != "request-admin" || parent.SessionID != "session-request-admin" || parent.FamilyID != "family-request-admin" || parent.Version != 1 || parent.FamilyVersion != 1 {
				t.Fatal("private Stop projection changed the checked exact original ordinary parent")
			}
		}
	}
	hidden, denied, err := private.Execute(ctx, prepared, requester)
	if !errors.Is(err, identity.ForbiddenError{}) || !reflect.DeepEqual(hidden, impersonation.StopResult{}) || len(disclosure.calls) != 1 {
		t.Fatal("private disclosure denial exposed Stop history or lost its independent policy check", err)
	}
	assertParent(denied, true)
	for _, wrong := range []struct {
		auth   Authentication
		parent bool
	}{
		{reviewer, false},
		{Authentication{Tenant: requester.Tenant, Bearer: requester.Bearer, CSRF: reviewer.CSRF}, true},
	} {
		hidden, denied, err := private.Execute(ctx, prepared, wrong.auth)
		if !errors.Is(err, identity.ForbiddenError{}) || !reflect.DeepEqual(hidden, impersonation.StopResult{}) {
			t.Fatal("wrong ordinary actor or synchronizer disclosed historical Stop intent", err)
		}
		assertParent(denied, wrong.parent)
	}
	disclosure.decision.Outcome = authorization.Allow
	assertHistory := func(result impersonation.StopResult, observed identity.CommandResult, err error) {
		t.Helper()
		grant := result.Grant
		if err != nil || !reflect.DeepEqual(observed, receipt) || grant.ID() != grantID || grant.Status() != impersonation.StatusStopped || grant.Version() != 4 || !reflect.DeepEqual(grant.Request(), original.Request()) || !reflect.DeepEqual(grant.Approvals(), original.Approvals()) || !grant.RequestedAt().Equal(requestedAt) || !grant.ExpiresAt().Equal(deadline) {
			t.Fatal("typed Stop lost exact original request, ordered private approval, deadline or historical stopped version", err)
		}
		caller := disclosure.calls[len(disclosure.calls)-1]
		attributes := authorization.Attributes{
			"impersonation.grant-id":     authorization.StringValue(binding.RecordID),
			"identity.command.id":        authorization.StringValue(string(binding.CommandID)),
			"impersonation.requester-id": authorization.StringValue("request-admin"),
			"impersonation.reviewers":    authorization.StringSetValue([]string{"01:approve-admin"}),
			scopeAttribute:               authorization.StringSetValue([]string{"request.reason", "approval.reason"}),
		}
		r := caller.Request
		if caller.Validate() != nil || caller.PolicyRevision != authorization.Revision(cfg.Policy.Version()) || caller.CorrelationID != binding.CorrelationID || r.Action != "identity.impersonation.stop-result-private" || r.Tenant != authorization.TenantID(requester.Tenant) || r.Subject.Kind != authorization.SubjectUser || r.Subject.ID != "request-admin" || r.Resource.Type != "identity.user" || r.Resource.ID != "target-user" || !reflect.DeepEqual(r.Attributes, attributes) {
			t.Fatal("private Stop policy lost exact original actor, command or participants, or received private reasons")
		}
	}
	typed, resumed, err := private.Execute(ctx, prepared, requester)
	assertHistory(typed, resumed.Receipt, err)
	assertParent(resumed, true)
	restartedNative := m24Must(NewServiceWithDenial(pool, cfg, activation))
	restarted := m24Must(NewPrivateStopResultService(restartedNative, disclosure))
	assertHistory(restarted.Recover(ctx, child, requester, binding))
	for _, wrong := range []StopAuthentication{
		{},
		{Tenant: child.Tenant, Bearer: requester.Bearer.Token(), CSRF: child.CSRF},
		{Tenant: child.Tenant, Bearer: child.Bearer, CSRF: requester.CSRF},
	} {
		calls := len(disclosure.calls)
		hidden, _, err := restarted.Recover(ctx, wrong, requester, binding)
		if !errors.Is(err, identity.ForbiddenError{}) || !reflect.DeepEqual(hidden, impersonation.StopResult{}) || len(disclosure.calls) != calls {
			t.Fatal("private Stop recovery accepted missing or substituted actual child proof", err)
		}
	}
	for _, wrong := range []Authentication{{}, reviewer, {Tenant: requester.Tenant, Bearer: requester.Bearer, CSRF: reviewer.CSRF}} {
		hidden, _, err := restarted.Recover(ctx, child, wrong, binding)
		if !errors.Is(err, identity.ForbiddenError{}) || !reflect.DeepEqual(hidden, impersonation.StopResult{}) {
			t.Fatal("child possession alone disclosed private Stop history without the exact original ordinary actor", err)
		}
	}
	assertHistory(restarted.Recover(ctx, child, requester, binding))
	if !reflect.DeepEqual(snapshotM24QuorumState(t, ctx, pool), terminal) {
		t.Fatal("typed Stop replay or history-only recovery changed effects, resumed or reissued a parent")
	}
	assertM24CommandEffects(t, ctx, pool, binding.CommandID, 1)
	assertM24NoSessionIssuance(t, ctx, pool)
}
