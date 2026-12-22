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
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type statusRevocationFixture struct {
	ctx         context.Context
	pool        *database.Pool
	native      *Service
	status      *identity.UserStatusService
	participant *StatusRevocationContributor
	policy      *statusRevocationFixturePolicy
	outbox      *statusRevocationFixtureOutbox
	grant       identity.CommandID
	admin       Authentication
	requester   Authentication
	use         UseInput
	approval    PreparedCommand
	start       PreparedActivation
}

// Reuses the existing synthetic password/TOTP and native request/approval/start
// owners. No fabricated FeatureReceipt, provider, new credential protocol or
// application transaction substitutes for the original public status owner.
func newStatusRevocationFixture(t *testing.T, state string) *statusRevocationFixture {
	t.Helper()
	ctx, pool := newImpersonationStorageDatabase(t)
	_, config, requester, admin := newM24ServiceFixture(t, ctx, pool)
	for _, step := range m24Must((kernel.StatusImpersonationMigrationSource{Version: 80}).Load(ctx)) {
		m24Exec(t, ctx, pool, step.UpSQL())
	}
	for _, step := range m24Must((StatusRevocationMigrationSource{}).Load(ctx))[1:] {
		m24Exec(t, ctx, pool, step.UpSQL())
	}
	for _, step := range m24Must((GrantInventorySearchMigrationSource{}).LoadOffline(ctx)) {
		m24Exec(t, ctx, pool, step.UpSQL())
	}
	policy := &statusRevocationFixturePolicy{ordinary: &m24RevocationAuthorization{activation: &m24ActivationAuthorization{legacy: config.Authorization.(*m24Authorization)}}}
	outbox := &statusRevocationFixtureOutbox{LifecycleContributor: config.Lifecycle}
	config.Authorization, config.Lifecycle = policy, outbox
	lookup := m24Must(session.NewDigestKey(7, bytes.Repeat([]byte{71}, 32)))
	native := m24Must(NewServiceWithStatusRevocation(pool, config, ActivationConfig{LookupKey: lookup}))
	participant := m24Must(NewStatusRevocationContributor(native))
	f := &statusRevocationFixture{ctx: ctx, pool: pool, native: native, participant: participant, policy: policy, outbox: outbox, admin: admin, requester: requester}
	f.status = f.source(t, participant)
	f.grant = m24Must(identity.NewCommandID())
	policy.ordinary.grantID = string(f.grant)
	request := m24Must(native.PrepareRequest(ctx, RequestInput{
		Authentication: requester, CommandID: f.grant, Target: "target-user",
		Scope:  m24Must(impersonation.NewScope([]string{"profile.read", "address.read"})),
		Reason: m24Must(impersonation.NewReason("synthetic status revocation request")), Duration: 10 * time.Minute, Network: "192.0.2.11",
	}))
	if result := m24Must(native.Execute(ctx, request)); result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("original request did not commit")
	}
	f.approval = m24Must(native.PrepareApproval(ctx, ApproveInput{Authentication: admin, CommandID: m24Must(identity.NewCommandID()), GrantID: impersonation.GrantID(f.grant), ExpectedVersion: 1, Reason: m24Must(impersonation.NewReason("synthetic separate approval")), Network: "192.0.2.12"}))
	if state != "pending" {
		if result := m24Must(native.Execute(ctx, f.approval)); result.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("original approval did not commit")
		}
		f.start = m24Must(native.PrepareStart(ctx, StartInput{Authentication: requester, CommandID: m24Must(identity.NewCommandID()), GrantID: impersonation.GrantID(f.grant), ExpectedVersion: 2, Network: "192.0.2.11"}))
	}
	if state == "active" {
		active := m24Must(native.ExecuteStoppableStart(ctx, f.start))
		if active.Receipt.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("original start did not commit")
		}
		f.use = UseInput{Tenant: requester.Tenant, Bearer: m24Must(active.Credential.Reveal()), Permission: "profile.read"}
		if _, err := native.ValidateUse(ctx, f.use); err != nil {
			t.Fatal("actual derived session did not authorize before status", err)
		}
	}
	return f
}

func (f *statusRevocationFixture) source(t *testing.T, participant *StatusRevocationContributor) *identity.UserStatusService {
	t.Helper()
	registry := m24Must(kernel.NewContributorRegistry([]kernel.Contributor{f.native.directory, f.native.config.Audit, f.outbox, participant}))
	coordinator := m24Must(kernel.NewCoordinator(f.pool, registry, f.native.config.Coordinator))
	contracts := map[string]kernel.StatusConsumerContract{}
	for _, id := range (identity.UserStatusCommand{Binding: identity.CommandBinding{OperationID: "identity.user.suspend"}}).RequiredConsumers() {
		contracts[id] = kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{1}}
	}
	contracts["identity/impersonation"] = kernel.StatusImpersonationContract()
	policy := identity.StatusPolicy{MaximumSuspension: time.Hour, BanRequiresReason: true, AllowedTransitions: []identity.StatusTransition{
		{From: identity.StatusActive, To: identity.StatusSuspended}, {From: identity.StatusActive, To: identity.StatusBanned},
		{From: identity.StatusSuspended, To: identity.StatusActive}, {From: identity.StatusBanned, To: identity.StatusActive},
	}}
	owner := m24Must(kernel.NewStatusUnitOfWork(coordinator, f.native.directory, kernel.StatusUnitOfWorkConfig{
		RetentionPolicyVersion: 1, PolicyVersion: 1, Policy: policy, Reasons: []string{"security"}, MaximumCascadeDuration: time.Hour, ConsumerContracts: contracts, Impersonation: participant,
	}))
	return m24Must(identity.NewUserStatusService(f.native.directory, owner, f.policy, func(_ context.Context, input identity.RedactionPolicyInput) (identity.RedactionPolicyDecision, error) {
		return identity.RedactionPolicyDecision{VisibleFields: input.Fields, PolicyID: "status-policy", PolicyVersion: 1, Reason: "visible"}, nil
	}, identity.UserStatusConfig{Query: identity.UserQueryConfig{Clock: clock.System{}, MaximumDuration: 2 * time.Second, PolicyID: "status-policy", PolicyVersion: 1, RedactionReasons: []identity.PolicyReason{"visible"}, ValidateCanonicalUserID: func(context.Context, identity.UserID) error { return nil }}, Policy: policy, PolicyVersion: 1, Reasons: []string{"security"}}))
}

func statusRevocationRequest(t *testing.T, user identity.UserID, operation string, version, authority uint64) identity.UserStatusRequest {
	t.Helper()
	id := m24Must(identity.NewCommandID())
	reason := "security"
	if operation == "identity.user.restore" || operation == "identity.admin.user-unban" {
		reason = ""
	}
	return identity.UserStatusRequest{CommandID: id, TenantID: "m24-tenant", UserID: user, ExpectedVersion: version, ExpectedAuthorityVersion: authority, Reason: reason, CorrelationID: string(id), ActorScope: authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: "approve-admin"}, Action: authorization.Action(operation), Tenant: "m24-tenant", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)}}}}
}

func executeStatusRevocationSource(ctx context.Context, source *identity.UserStatusService, request identity.UserStatusRequest) (identity.UserStatusResult, error) {
	switch request.ActorScope.Request.Action {
	case "identity.admin.user-ban":
		return source.AdminUserBan(ctx, request)
	case "identity.user.restore":
		return source.UserRestore(ctx, request)
	case "identity.admin.user-unban":
		return source.AdminUserUnban(ctx, request)
	default:
		return source.UserSuspend(ctx, request)
	}
}

func TestStatusRevocationOriginalWorkPostgres(t *testing.T) {
	for _, tc := range []struct{ name, state, user, operation string }{
		{"actor-suspend", "active", "request-admin", "identity.user.suspend"},
		{"target-ban", "active", "target-user", "identity.admin.user-ban"},
		{"pending-intent", "pending", "target-user", "identity.user.suspend"},
		{"approved-intent", "approved", "target-user", "identity.user.suspend"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newStatusRevocationFixture(t, tc.state)
			request := statusRevocationRequest(t, identity.UserID(tc.user), tc.operation, 1, 1)
			stale := request
			stale.CommandID = m24Must(identity.NewCommandID())
			stale.ExpectedVersion = 2
			if result, err := executeStatusRevocationSource(f.ctx, f.status, stale); err == nil || result.CommitOutcome == identity.CommitOutcomeCommitted {
				t.Fatal("stale source versions mutated authority")
			}
			foreign := request
			foreign.CommandID = m24Must(identity.NewCommandID())
			foreign.TenantID = "other-tenant"
			foreign.ActorScope.Request.Tenant = "other-tenant"
			if result, err := executeStatusRevocationSource(f.ctx, f.status, foreign); err == nil || result.CommitOutcome == identity.CommitOutcomeCommitted {
				t.Fatal("foreign source mutated grant")
			}
			unauthorized := request
			unauthorized.CommandID = m24Must(identity.NewCommandID())
			unauthorized.ActorScope.Request.Subject.ID = "intruder"
			if result, err := executeStatusRevocationSource(f.ctx, f.status, unauthorized); err == nil || result.CommitOutcome == identity.CommitOutcomeCommitted {
				t.Fatal("unauthorized revoker mutated grant")
			}
			var denied int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity_impersonation.status_revocations`).Scan(&denied); err != nil || denied != 0 {
				t.Fatal("denied source left native terminal intent", err)
			}
			if err := f.participant.ApplyStatusImpersonation(f.ctx, kernel.Work{}); err == nil {
				t.Fatal("foreign Work invoked native mutation")
			}
			var original []byte
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT encrypted_payload FROM identity_impersonation.grants WHERE tenant_id='m24-tenant' AND grant_id=$1`, string(f.grant)).Scan(&original); err != nil {
				t.Fatal(err)
			}
			var result identity.UserStatusResult
			if tc.state == "active" {
				// Use has already read the live projection when its ordinary target
				// permission callback commits the real original status command.
				f.policy.ordinary.activation.beforeTargetUseAllow = func(ctx context.Context) error {
					var err error
					result, err = executeStatusRevocationSource(ctx, f.status, request)
					return err
				}
				if _, err := f.native.ValidateUse(f.ctx, f.use); !errors.Is(err, identity.ForbiddenError{}) {
					t.Fatal("in-flight use survived committed original status", err)
				}
			} else {
				result = m24Must(executeStatusRevocationSource(f.ctx, f.status, request))
			}
			if result.CommitOutcome != identity.CommitOutcomeCommitted {
				t.Fatal("original selected source did not commit", result.CommitOutcome)
			}
			f.assertTerminal(t, result, tc.state, original)
			if tc.state == "pending" {
				f.assertStatusFences(t)
			}
			if tc.state == "active" {
				// The other party's status reaches an already-ended session: it
				// commits without a second terminal cause or reviving use.
				other := identity.UserID("target-user")
				if tc.user == "target-user" {
					other = "request-admin"
				}
				ended := m24Must(executeStatusRevocationSource(f.ctx, f.status, statusRevocationRequest(t, other, "identity.admin.user-ban", 1, 1)))
				var markers int
				if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity_impersonation.status_revocations`).Scan(&markers); err != nil || ended.CommitOutcome != identity.CommitOutcomeCommitted || markers != 1 {
					t.Fatal("already-ended session gained a second terminal cause", ended.CommitOutcome, markers, err)
				}
				if _, err := f.native.ValidateUse(f.ctx, f.use); !errors.Is(err, identity.ForbiddenError{}) {
					t.Fatal("already-ended session authorized use", err)
				}
			}
			if replay := m24Must(executeStatusRevocationSource(f.ctx, f.status, request)); !reflect.DeepEqual(replay, result) {
				t.Fatal("same original replay changed source receipt")
			}
			restarted := f.source(t, m24Must(NewStatusRevocationContributor(f.native)))
			recovered := m24Must(restarted.RecoverUserStatus(f.ctx, identity.UserStatusRecoveryRequest{CommandID: request.CommandID, TenantID: request.TenantID, UserID: request.UserID, ActorScope: request.ActorScope}))
			if !reflect.DeepEqual(recovered, result) {
				t.Fatal("reconstructed original recovery changed receipt")
			}
			f.assertTerminal(t, result, tc.state, original)
			restoreOp := "identity.user.restore"
			if tc.operation == "identity.admin.user-ban" {
				restoreOp = "identity.admin.user-unban"
			}
			restored := m24Must(executeStatusRevocationSource(f.ctx, restarted, statusRevocationRequest(t, request.UserID, restoreOp, 2, 2)))
			if restored.CommitOutcome != identity.CommitOutcomeCommitted {
				t.Fatal("original restore did not commit")
			}
			if tc.state == "active" {
				if _, err := f.native.ValidateUse(f.ctx, f.use); !errors.Is(err, identity.ForbiddenError{}) {
					t.Fatal("restore revived derived authority", err)
				}
			} else if tc.state == "pending" {
				if legacy, err := f.native.Execute(f.ctx, f.approval); err == nil && legacy.Outcome == identity.CommitOutcomeCommitted {
					t.Fatal("retained approval revived status-revoked intent")
				}
			} else {
				if legacy, err := f.native.ExecuteStoppableStart(f.ctx, f.start); err == nil && legacy.Receipt.Outcome == identity.CommitOutcomeCommitted {
					t.Fatal("retained start revived status-revoked intent")
				}
			}
		})
	}
	t.Run("late-outbox-rollback", func(t *testing.T) {
		f := newStatusRevocationFixture(t, "active")
		request := statusRevocationRequest(t, "target-user", "identity.user.suspend", 1, 1)
		f.outbox.fail = true
		failed, err := executeStatusRevocationSource(f.ctx, f.status, request)
		closed, known := errors.AsType[identity.NotCommittedError](err)
		if !known || closed.CommandID != request.CommandID || failed.CommitOutcome != identity.CommitOutcomeNotCommitted {
			t.Fatal("late failure did not prove rollback", failed.CommitOutcome)
		}
		f.outbox.fail = false
		var markers, checkpoints int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM identity_impersonation.status_revocations),(SELECT count(*) FROM identity.status_impersonation_checkpoints)`).Scan(&markers, &checkpoints); err != nil || markers != 0 || checkpoints != 0 {
			t.Fatal("native effect or ack survived source rollback", err)
		}
		if _, err := f.native.ValidateUse(f.ctx, f.use); err != nil {
			t.Fatal("rollback left derived authority terminated", err)
		}
		recovered, err := f.status.RecoverUserStatus(f.ctx, identity.UserStatusRecoveryRequest{CommandID: request.CommandID, TenantID: request.TenantID, UserID: request.UserID, ActorScope: request.ActorScope})
		closed, known = errors.AsType[identity.NotCommittedError](err)
		if !known || closed.CommandID != request.CommandID || recovered.CommitOutcome != identity.CommitOutcomeNotCommitted {
			t.Fatal("original failure recovery was not exact")
		}
		fresh := m24Must(executeStatusRevocationSource(f.ctx, f.status, statusRevocationRequest(t, "target-user", "identity.user.suspend", 1, 1)))
		if fresh.CommitOutcome != identity.CommitOutcomeCommitted {
			t.Fatal("fresh admitted source after rollback did not commit")
		}
		if _, err := f.native.ValidateUse(f.ctx, f.use); !errors.Is(err, identity.ForbiddenError{}) {
			t.Fatal("fresh committed status did not terminate native authority", err)
		}
	})
	t.Run("reason-erasure-continues-past-status-revocation", func(t *testing.T) {
		f := newStatusRevocationFixture(t, "active")
		second := m24Must(identity.NewCommandID())
		request := m24Must(f.native.PrepareRequest(f.ctx, RequestInput{
			Authentication: f.requester, CommandID: second, Target: "target-user",
			Scope:  m24Must(impersonation.NewScope([]string{"profile.read", "address.read"})),
			Reason: m24Must(impersonation.NewReason("synthetic second request")), Duration: 10 * time.Minute, Network: "192.0.2.11",
		}))
		if result := m24Must(f.native.Execute(f.ctx, request)); result.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("second request did not commit")
		}
		input := statusRevocationRequest(t, "target-user", "identity.user.suspend", 1, 1)
		if result := m24Must(executeStatusRevocationSource(f.ctx, f.status, input)); result.CommitOutcome != identity.CommitOutcomeCommitted {
			t.Fatal("status source did not commit")
		}
		f.shiftIntoPast(t, string(f.grant), string(second))
		config := f.native.config
		config.ReasonRetentionPeriod, config.ReasonRetentionPolicyVersion = time.Microsecond, 1
		eraser := m24Must(NewServiceWithStatusRevocation(f.pool, config, ActivationConfig{LookupKey: f.native.activation.key}))
		page, err := eraser.EraseExpiredReasons(f.ctx, "m24-tenant", "", 100)
		var retained int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity_impersonation.grants WHERE tenant_id='m24-tenant' AND octet_length(encrypted_payload)>0`).Scan(&retained); err != nil {
			t.Fatal(err)
		}
		if err != nil || page.Scanned != 2 || page.Erased != 2 || retained != 0 {
			t.Fatal("reason erasure stalled at a status-revoked grant", page, retained, err)
		}
	})
	t.Run("expired-session-stays-expired", func(t *testing.T) {
		f := newStatusRevocationFixture(t, "active")
		f.shiftIntoPast(t, string(f.grant))
		input := statusRevocationRequest(t, "target-user", "identity.user.suspend", 1, 1)
		if result := m24Must(executeStatusRevocationSource(f.ctx, f.status, input)); result.CommitOutcome != identity.CommitOutcomeCommitted {
			t.Fatal("status source did not commit over expired history")
		}
		if markers := f.statusMarkers(t); markers != 0 {
			t.Fatal("naturally expired session relabelled as status-revoked", markers)
		}
		current := m24Must(f.native.CurrentQuorum(f.ctx, QuorumInput{Tenant: f.admin.Tenant, Bearer: f.admin.Bearer, GrantID: impersonation.GrantID(f.grant)}))
		if current.Status != impersonation.StatusExpired {
			t.Fatal("expired session lost its expired state", current.Status)
		}
	})
	t.Run("other-tenant-grant-is-untouched", func(t *testing.T) {
		f := newStatusRevocationFixture(t, "active")
		foreign := storageTestGrant(77)
		foreign.tenant, foreign.requester, foreign.target = "other-tenant", "target-user", "request-admin"
		foreign.requestedAt = time.Now().UTC().Truncate(time.Microsecond)
		foreign.expiresAt = foreign.requestedAt.Add(impersonation.ApprovalLifetime)
		m24Exec(t, f.ctx, f.pool, grantInsertSQL, grantInsertArgs(foreign)...)
		input := statusRevocationRequest(t, "target-user", "identity.user.suspend", 1, 1)
		if result := m24Must(executeStatusRevocationSource(f.ctx, f.status, input)); result.CommitOutcome != identity.CommitOutcomeCommitted {
			t.Fatal("status source did not commit")
		}
		var state string
		var version, markers int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT g.state,g.version,(SELECT count(*) FROM identity_impersonation.status_revocations z WHERE z.tenant_id=g.tenant_id)
 FROM identity_impersonation.grants g WHERE g.tenant_id='other-tenant' AND g.grant_id=$1`, string(foreign.id)).Scan(&state, &version, &markers); err != nil ||
			state != "pending_approval" || version != 1 || markers != 0 || f.statusMarkers(t) != 1 {
			t.Fatal("status change crossed into another tenant", state, version, markers, err)
		}
	})
	t.Run("expired-other-profile-does-not-block", func(t *testing.T) {
		f := newStatusRevocationFixture(t, "active")
		config := f.native.config
		config.Policy = m24Must(impersonation.NewPolicyWithQuorum("m24-two-reviewers", 1, 2))
		other := m24Must(NewServiceWithConfigurableQuorum(f.pool, config, ActivationConfig{LookupKey: f.native.activation.key}))
		otherID := m24Must(identity.NewCommandID())
		request := m24Must(other.PrepareRequest(f.ctx, RequestInput{
			Authentication: f.requester, CommandID: otherID, Target: "target-user",
			Scope:  m24Must(impersonation.NewScope([]string{"profile.read", "address.read"})),
			Reason: m24Must(impersonation.NewReason("synthetic expired other profile")), Duration: 10 * time.Minute, Network: "192.0.2.11",
		}))
		if result := m24Must(other.Execute(f.ctx, request)); result.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("existing other profile request did not commit")
		}
		f.shiftIntoPast(t, string(otherID))
		input := statusRevocationRequest(t, "target-user", "identity.user.suspend", 1, 1)
		if result := m24Must(executeStatusRevocationSource(f.ctx, f.status, input)); result.CommitOutcome != identity.CommitOutcomeCommitted {
			t.Fatal("expired other profile blocked the status change")
		}
		if markers := f.statusMarkers(t); markers != 1 {
			t.Fatal("live fixed-one grant was not the only status-revoked grant", markers)
		}
		if _, err := f.native.ValidateUse(f.ctx, f.use); !errors.Is(err, identity.ForbiddenError{}) {
			t.Fatal("live session survived status change", err)
		}
	})
	t.Run("nonterminal-other-profile-is-not-omitted", func(t *testing.T) {
		f := newStatusRevocationFixture(t, "active")
		config := f.native.config
		config.Policy = m24Must(impersonation.NewPolicyWithQuorum("m24-two-reviewers", 1, 2))
		other := m24Must(NewServiceWithConfigurableQuorum(f.pool, config, ActivationConfig{LookupKey: f.native.activation.key}))
		request := m24Must(other.PrepareRequest(f.ctx, RequestInput{
			Authentication: f.requester, CommandID: m24Must(identity.NewCommandID()), Target: "target-user",
			Scope:  m24Must(impersonation.NewScope([]string{"profile.read", "address.read"})),
			Reason: m24Must(impersonation.NewReason("synthetic other existing profile")), Duration: 10 * time.Minute, Network: "192.0.2.11",
		}))
		if result := m24Must(other.Execute(f.ctx, request)); result.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("existing other profile request did not commit")
		}
		input := statusRevocationRequest(t, "target-user", "identity.user.suspend", 1, 1)
		result, err := executeStatusRevocationSource(f.ctx, f.status, input)
		if _, closed := errors.AsType[identity.NotCommittedError](err); !closed || result.CommitOutcome != identity.CommitOutcomeNotCommitted {
			t.Fatal("fixed-one source silently omitted an affected nonterminal other profile", err)
		}
		var effects int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM identity_impersonation.status_revocations)+(SELECT count(*) FROM identity.status_impersonation_checkpoints)`).Scan(&effects); err != nil || effects != 0 {
			t.Fatal("unsupported source profile left terminal effects or acknowledgement", err)
		}
		if _, err := f.native.ValidateUse(f.ctx, f.use); err != nil {
			t.Fatal("aborted unsupported profile changed original native authority", err)
		}
	})
}

func (f *statusRevocationFixture) assertTerminal(t *testing.T, result identity.UserStatusResult, state string, original []byte) {
	t.Helper()
	before := int16(1)
	if state == "approved" {
		before = 2
	}
	if state == "active" {
		before = 3
	}
	var markerBefore, markerAfter int16
	var intent []byte
	var markers, checkpoints, adminRevocations int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT r.before_version,r.after_version,g.encrypted_payload,
 (SELECT count(*) FROM identity_impersonation.status_revocations),
 (SELECT count(*) FROM identity.status_impersonation_checkpoints WHERE tenant_id=r.tenant_id AND cascade_id=r.cascade_id AND command_id=r.source_command_id),
 (SELECT count(*) FROM identity_impersonation.revocations)
 FROM identity_impersonation.status_revocations r JOIN identity_impersonation.grants g USING(tenant_id,grant_id)
 WHERE r.tenant_id='m24-tenant' AND r.grant_id=$1 AND r.source_command_id=$2 AND r.cascade_id=$3 AND r.source_user_id=$4 AND r.user_version=2 AND r.authority_version=2`, string(f.grant), string(result.CommandID), string(result.Revocation.CascadeID), string(result.User.ID)).Scan(&markerBefore, &markerAfter, &intent, &markers, &checkpoints, &adminRevocations); err != nil || markerBefore != before || markerAfter != before+1 || !bytes.Equal(intent, original) || markers != 1 || checkpoints != 1 || adminRevocations != 0 {
		t.Fatal("status provenance/terminal version/immutable intent/checkpoint mismatch", err)
	}
	current := m24Must(f.native.CurrentQuorum(f.ctx, QuorumInput{Tenant: f.admin.Tenant, Bearer: f.admin.Bearer, GrantID: impersonation.GrantID(f.grant)}))
	if current.Status != impersonation.StatusRevoked || current.Version != uint64(before+1) {
		t.Fatal("current native inspection did not expose status-origin terminal state")
	}
	for _, filter := range []inventoryFilter{{}, {actorID: "request-admin"}, {targetID: "target-user"}} {
		page := m24Must(f.native.readFilteredGrantInventory(f.ctx, "m24-tenant", "", 10, time.Now().UTC(), filter))
		if len(page) != 1 || page[0].Status != impersonation.StatusRevoked || page[0].Version != uint64(before+1) {
			t.Fatal("native inventory did not expose status-origin terminal state")
		}
	}
	if state == "active" {
		var actual string
		var version int16
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT state,version FROM identity_impersonation.active_grants WHERE tenant_id='m24-tenant' AND grant_id=$1`, string(f.grant)).Scan(&actual, &version); err != nil || actual != "revoked" || version != 4 {
			t.Fatal("actual native derived authority was not terminal", err)
		}
		if _, err := f.native.ValidateUse(f.ctx, f.use); !errors.Is(err, identity.ForbiddenError{}) {
			t.Fatal("committed status allowed native derived use", err)
		}
	}
}

func (f *statusRevocationFixture) statusMarkers(t *testing.T) int {
	t.Helper()
	var markers int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity_impersonation.status_revocations`).Scan(&markers); err != nil {
		t.Fatal(err)
	}
	return markers
}

// shiftIntoPast moves whole grant lineages two days back so they expire
// naturally or pass a retention period. It bypasses the immutability triggers
// only inside this test's transaction.
func (f *statusRevocationFixture) shiftIntoPast(t *testing.T, grants ...string) {
	t.Helper()
	tx := m24Must(f.pool.Raw().Begin(f.ctx))
	defer func() { _ = tx.Rollback(f.ctx) }()
	for _, statement := range []string{
		`SET LOCAL session_replication_role=replica`,
		`UPDATE identity.status_cascades c SET requested_at=requested_at-interval '2 days',deadline=deadline-interval '2 days'
 FROM identity_impersonation.status_revocations z WHERE z.tenant_id='m24-tenant' AND z.grant_id=ANY($1) AND c.tenant_id=z.tenant_id AND c.cascade_id=z.cascade_id`,
		`UPDATE identity_impersonation.status_revocations SET revoked_at=revoked_at-interval '2 days' WHERE tenant_id='m24-tenant' AND grant_id=ANY($1)`,
		`UPDATE identity_impersonation.grants SET requested_at=requested_at-interval '2 days',expires_at=expires_at-interval '2 days' WHERE tenant_id='m24-tenant' AND grant_id=ANY($1)`,
		`UPDATE identity_impersonation.approvals SET decided_at=decided_at-interval '2 days' WHERE tenant_id='m24-tenant' AND grant_id=ANY($1)`,
		`UPDATE identity_impersonation.active_grants SET started_at=started_at-interval '2 days',expires_at=expires_at-interval '2 days' WHERE tenant_id='m24-tenant' AND grant_id=ANY($1)`,
	} {
		var err error
		if statement[0] == 'S' {
			_, err = tx.Exec(f.ctx, statement)
		} else {
			_, err = tx.Exec(f.ctx, statement, grants)
		}
		if err != nil {
			t.Fatal("shift lineage into the past", err)
		}
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
}

// assertStatusFences proves each forward fence (migrations 15-19) rejects a
// legacy writer on a status-revoked grant. Every other user trigger on the
// table is disabled inside a rolled-back transaction, so the fence alone is
// observed rather than an earlier immutability check.
func (f *statusRevocationFixture) assertStatusFences(t *testing.T) {
	t.Helper()
	for _, fence := range []struct{ table, trigger, statement string }{
		{"grants", "reject_status_revoked_approval", `UPDATE identity_impersonation.grants SET state='approved',version=2 WHERE tenant_id='m24-tenant' AND grant_id=$1`},
		{"active_grants", "reject_status_revoked_activation", `INSERT INTO identity_impersonation.active_grants(tenant_id,grant_id) VALUES('m24-tenant',$1)`},
		{"revocations", "reject_status_revoked_admin_revocation", `INSERT INTO identity_impersonation.revocations(tenant_id,grant_id) VALUES('m24-tenant',$1)`},
		{"denials", "reject_status_revoked_denial", `INSERT INTO identity_impersonation.denials(tenant_id,grant_id) VALUES('m24-tenant',$1)`},
		{"stops", "reject_status_revoked_stop", `INSERT INTO identity_impersonation.stops(tenant_id,grant_id) VALUES('m24-tenant',$1)`},
	} {
		func() {
			tx := m24Must(f.pool.Raw().Begin(f.ctx))
			defer func() { _ = tx.Rollback(f.ctx) }()
			var others []string
			if err := tx.QueryRow(f.ctx, `SELECT coalesce(array_agg(tgname::text),'{}') FROM pg_trigger
 WHERE tgrelid=('identity_impersonation.'||$1)::regclass AND NOT tgisinternal AND tgname<>$2`, fence.table, fence.trigger).Scan(&others); err != nil {
				t.Fatal(err)
			}
			var present bool
			if err := tx.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid=('identity_impersonation.'||$1)::regclass AND tgname=$2)`, fence.table, fence.trigger).Scan(&present); err != nil || !present {
				t.Fatal("status fence trigger missing", fence.trigger, err)
			}
			for _, other := range others {
				m24Must(tx.Exec(f.ctx, `ALTER TABLE identity_impersonation.`+fence.table+` DISABLE TRIGGER `+pgx.Identifier{other}.Sanitize()))
			}
			_, err := tx.Exec(f.ctx, fence.statement, string(f.grant))
			failure, ok := errors.AsType[*pgconn.PgError](err)
			if !ok || failure.Code != "23514" || failure.Message != "impersonation grant is status-revoked" {
				t.Fatal("status fence did not reject legacy writer", fence.trigger, err)
			}
		}()
	}
}

type statusRevocationFixturePolicy struct{ ordinary *m24RevocationAuthorization }

func (p *statusRevocationFixturePolicy) Decide(ctx context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := dc.Request
	status := r.Action == "identity.user.suspend" || r.Action == "identity.admin.user-ban" || r.Action == "identity.user.restore" || r.Action == "identity.admin.user-unban"
	quorum := r.Action == quorumAction && r.Resource.Type == "identity.impersonation.grant" && string(r.Resource.ID) == p.ordinary.grantID
	if dc.PolicyRevision == 1 && r.Subject.Kind == authorization.SubjectUser && r.Subject.ID == "approve-admin" && r.Tenant == "m24-tenant" && (quorum || status && r.Resource.Type == "identity.user" && (r.Resource.ID == "request-admin" || r.Resource.ID == "target-user")) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 1}, nil
	}
	return p.ordinary.Decide(ctx, dc)
}

type statusRevocationFixtureOutbox struct {
	kernel.LifecycleContributor
	fail bool
}

func (p *statusRevocationFixtureOutbox) PersistLifecycle(ctx context.Context, w kernel.Work) error {
	if err := p.LifecycleContributor.PersistLifecycle(ctx, w); err != nil {
		return err
	}
	if p.fail {
		return identity.UnavailableError{}
	}
	return nil
}
func (p *statusRevocationFixtureOutbox) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return p.LifecycleContributor.(kernel.RecoveryContributor).RecoverParticipant(ctx, w)
}
