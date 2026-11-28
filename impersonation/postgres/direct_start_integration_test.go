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
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func TestImpersonationKeyedDirectStartPostgres(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	positive, _, cfg, writes, requester, reviewer, activation := newM24DenialFixture(t, ctx, pool)
	for _, migration := range m24Must((DirectStartMigrationSource{}).Load(ctx))[9:] {
		m24Exec(t, ctx, pool, migration.UpSQL())
	}
	keyHistory := m24Must((kernel.RequestKeyPreparationMigrationSource{
		Base: kernel.RequestKeyMigrationSource{Base: kernel.MigrationSource{}, Version: 40}, Version: 41,
	}).Load(ctx))
	for _, migration := range keyHistory {
		if migration.Version() >= 40 {
			m24Exec(t, ctx, pool, migration.UpSQL())
		}
	}
	policy := &m24KeyedStartAuthorization{activation: writes.base.activation}
	revocationPolicy := &m24RevocationAuthorization{activation: policy.activation}
	decide := &m24DirectStartPolicy{start: policy, revoke: revocationPolicy}
	cfg.Authorization = decide
	cfg.Policy = m24Must(impersonation.NewPolicyWithoutApproval(cfg.Policy.ID(), cfg.Policy.Version()))
	keys := m24Must(kernel.NewRequestKeyConfig("m24-keyed-start", [32]byte{91}, kernel.CommandQueryPolicy{
		Authorization: decide, Clock: cfg.Session.Validation.Clock, PolicyVersion: cfg.Policy.Version(),
	}))
	custody := KeyedStartCustody{ConfigurationID: "m24-explicit-direct-start", ActiveKey: "m24-start-v1", Keys: map[string][]byte{"m24-start-v1": bytes.Repeat([]byte{92}, 32)}}
	native := m24Must(NewServiceWithDirectStart(pool, cfg, activation))
	service := m24Must(NewKeyedStartService(native, keys, custody))
	positiveWrapper := m24Must(NewKeyedStartService(positive, keys, custody))
	if !service.AllowsDirectActivation() || positiveWrapper.AllowsDirectActivation() || (*KeyedStartService)(nil).AllowsDirectActivation() {
		t.Fatal("keyed owner did not distinguish the selected direct policy")
	}
	input := KeyedDirectStartInput{
		Authentication: requester, Target: "target-user", Network: "192.0.2.11", Duration: 2 * time.Minute,
		Scope:  m24Must(impersonation.NewScope([]string{"profile.read", "address.read"})),
		Reason: m24Must(impersonation.NewReason("private synthetic direct activation")),
		Key:    m24Must(identity.NewIdempotencyKey([]byte("m24-direct-start-original-request"))),
	}
	before := m24KeyedStartEffects(t, ctx, pool)
	denied, err := positiveWrapper.StartWithoutApproval(ctx, input)
	if err == nil || denied.Receipt.Binding != (identity.CommandBinding{}) {
		t.Fatal("a policy requiring approval allowed direct activation")
	}
	assertM24KeyedStartNoSecrets(t, denied)
	wrong := input
	wrong.Authentication.CSRF = reviewer.CSRF
	denied, err = service.StartWithoutApproval(ctx, wrong)
	if !errors.Is(err, identity.ForbiddenError{}) || denied.Receipt.Binding != (identity.CommandBinding{}) {
		t.Fatal("direct Start accepted a foreign session synchronizer", err)
	}
	assertM24KeyedStartNoSecrets(t, denied)
	if m24KeyedStartEffects(t, ctx, pool) != before {
		t.Fatal("denied direct Start mutated native effects")
	}

	started, err := service.StartWithoutApproval(ctx, input)
	if err != nil {
		var mappings int
		if countErr := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.request_key_mappings`).Scan(&mappings); countErr != nil {
			t.Fatal("observe failed direct Start", countErr)
		}
		t.Fatal("first direct Start failed", err, "outcome", started.Receipt.Outcome, "mappings", mappings, "admission", policy.admissionChecks, "start", policy.activation.startChecks)
	}
	receipt := started.Receipt
	grantID := impersonation.GrantID(receipt.Binding.RecordID)
	if receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Binding.OperationID != startAction || receipt.Binding.ActorID != "request-admin" ||
		receipt.Binding.UserID != "target-user" || grantID == "" || string(grantID) == string(receipt.Binding.CommandID) ||
		receipt.Feature == nil || receipt.Feature.BeforeVersion != 0 || receipt.Feature.AfterVersion != 1 {
		t.Fatal("direct Start did not produce the first active version under its own exact command")
	}
	var requested, approvals int
	if err := pool.Raw().QueryRow(ctx, `SELECT
		(SELECT count(*) FROM identity_impersonation.grants WHERE tenant_id=$1 AND grant_id=$2 AND state='requested' AND required_approvals=0),
		(SELECT count(*) FROM identity_impersonation.approvals WHERE tenant_id=$1 AND grant_id=$2)`, string(requester.Tenant), string(grantID)).Scan(&requested, &approvals); err != nil || requested != 1 || approvals != 0 {
		t.Fatal("direct Start did not retain exactly one original intent without a reviewer", requested, approvals, err)
	}
	assertQuorum := func(grant impersonation.GrantID, status impersonation.Status) {
		t.Helper()
		decide.quorumGrant = grant
		read := QuorumInput{Tenant: requester.Tenant, Bearer: requester.Bearer, GrantID: grant}
		got, err := native.Quorum(ctx, read)
		if err != nil || got.GrantID != grant || got.Status != status || got.RequiredApprovals != 0 || got.Approvals == nil || len(got.Approvals) != 0 {
			t.Fatal("direct grant did not report honest zero-reviewer state", status, got, err)
		}
		version := uint64(1)
		if status == impersonation.StatusStopped || status == impersonation.StatusRevoked {
			version = 2
		}
		typed := m24Must(native.CurrentQuorum(ctx, read))
		if typed.GrantID != grant || typed.Status != status || typed.Version != version || typed.RequiredApprovals != 0 || typed.Approvals == nil || len(typed.Approvals) != 0 {
			t.Fatal("typed direct quorum lost the stored version or invented a reviewer", typed.Status, typed.Version)
		}
	}
	assertQuorum(grantID, impersonation.StatusActive)
	bearer := m24Must(started.Credential.Reveal())
	stopCSRF := m24Must(session.ParseCSRFToken(m24Must(started.StopCSRF.Reveal())))
	use := UseInput{Tenant: requester.Tenant, Bearer: bearer, Permission: "profile.read"}
	originalUse := m24Must(native.ValidateUse(ctx, use))
	if originalUse.GrantVersion != 1 || originalUse.ActorID != "request-admin" || originalUse.TargetID != "target-user" || originalUse.GrantID != grantID || originalUse.ExpiresAt.Sub(originalUse.StartedAt) > input.Duration {
		t.Fatal("child use lost its initial version, exact actor chain, or bounded lifetime")
	}
	policy.activation.deniedUseSubject = "target-user"
	if _, err := native.ValidateUse(ctx, use); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("an approval-free grant bypassed current target-effective policy", err)
	}
	policy.activation.deniedUseSubject = ""
	policy.activation.legacy.recovery[string(receipt.Binding.CommandID)] = receipt.Binding
	committed := m24KeyedStartEffects(t, ctx, pool)
	if committed != [6]int{before[0] + 1, before[1] + 1, before[2] + 1, before[3] + 1, before[4] + 1, before[5] + 4} {
		t.Fatal("direct Start did not produce exactly one activation, proof and protected effect", committed, before)
	}
	restartedNative := m24Must(NewServiceWithDirectStart(pool, cfg, activation))
	restarted := m24Must(NewKeyedStartService(restartedNative, keys, custody))
	replayed := m24Must(restarted.StartWithoutApproval(ctx, input))
	if !reflect.DeepEqual(replayed.Receipt, receipt) {
		t.Fatal("restart changed the original committed direct Start receipt")
	}
	assertM24KeyedStartNoSecrets(t, replayed)
	changed := input
	changed.Duration += time.Second
	conflicted, err := restarted.StartWithoutApproval(ctx, changed)
	var conflict identity.ConflictError
	if !errors.As(err, &conflict) || conflicted.Receipt.Binding != (identity.CommandBinding{}) || m24KeyedStartEffects(t, ctx, pool) != committed {
		t.Fatal("changed Start intent disclosed or repeated the original result", err)
	}
	assertM24KeyedStartNoSecrets(t, conflicted)

	policy.stopGrant = string(grantID)
	child := StopAuthentication{Tenant: requester.Tenant, Bearer: bearer, CSRF: stopCSRF}
	stop := m24Must(restartedNative.PrepareStop(ctx, StopInput{
		Authentication: child,
		CommandID:      m24Must(identity.NewCommandID()), Network: input.Network,
	}))
	stopped := m24Must(restartedNative.ExecuteStop(ctx, stop, requester.Bearer))
	if stopped.Receipt.Outcome != identity.CommitOutcomeCommitted || stopped.Receipt.Feature == nil || stopped.Receipt.Feature.BeforeVersion != 1 || stopped.Receipt.Feature.AfterVersion != 2 {
		t.Fatal("self-stop did not terminally advance the exact direct child")
	}
	parent := m24Must(stopped.Parent.Session.Bindings())
	if parent.SessionID != "session-request-admin" || parent.UserID != "request-admin" || parent.Version != 1 {
		t.Fatal("direct Start/Stop changed the ordinary parent")
	}
	if _, err := restartedNative.ValidateUse(ctx, use); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("direct child retained authority after Stop", err)
	}
	assertQuorum(grantID, impersonation.StatusStopped)
	startDisclosure := &privateRevokeTestAuthorizer{decision: authorization.Decision{Outcome: authorization.Allow, Revision: authorization.Revision(cfg.Policy.Version())}}
	privateStart := m24Must(NewPrivateStartResultService(restartedNative, startDisclosure))
	beforeStartRecovery := m24KeyedStartEffects(t, ctx, pool)
	startResult, startReceipt, err := privateStart.Recover(ctx, requester, receipt.Binding)
	if err != nil || !reflect.DeepEqual(startReceipt, receipt) {
		t.Fatal("private direct Start recovery lost the original receipt after Stop", err)
	}
	originalRequest := m24Must(impersonation.NewRequest(impersonation.RequestInput{
		Tenant: requester.Tenant, Actor: m24Must(impersonation.NewActor(requester.Tenant, "request-admin")),
		Target: m24Must(impersonation.NewTarget(requester.Tenant, input.Target, 1)), Scope: input.Scope,
		Reason: input.Reason, Duration: input.Duration, Policy: cfg.Policy,
	}))
	if startResult.Grant.ID() != grantID || startResult.Grant.Status() != impersonation.StatusActive || startResult.Grant.Version() != 1 || len(startResult.Grant.Approvals()) != 0 ||
		!reflect.DeepEqual(startResult.Grant.Request(), originalRequest) || !startResult.Grant.RequestedAt().Equal(originalUse.StartedAt) || !startResult.Grant.ExpiresAt().Equal(originalUse.ExpiresAt) {
		t.Fatal("private direct Start recovery returned current terminal state or changed the original zero-reviewer intent/lifetime")
	}
	wantSession := impersonation.ActiveBindings{
		GrantID: grantID, GrantVersion: 1, TenantID: requester.Tenant, ActorID: "request-admin", TargetID: input.Target, TargetVersion: 1,
		Scope: input.Scope, Policy: cfg.Policy, StartedAt: originalUse.StartedAt, ExpiresAt: originalUse.ExpiresAt,
		ParentSessionID: parent.SessionID, ParentSessionVersion: parent.Version,
	}
	if !reflect.DeepEqual(startResult.Session.Bindings(), wantSession) || len(startDisclosure.calls) != 1 || startDisclosure.calls[0].Request.Action != "identity.impersonation.start-result-private" {
		t.Fatal("private direct Start recovery changed historical child metadata or skipped separate disclosure authorization")
	}
	if m24KeyedStartEffects(t, ctx, pool) != beforeStartRecovery {
		t.Fatal("private direct Start recovery repeated effects or child credential issuance")
	}
	if _, err := restartedNative.ValidateUse(ctx, use); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("private direct Start recovery restored the stopped child's authority", err)
	}
	policy.activation.legacy.recovery[string(stopped.Receipt.Binding.CommandID)] = stopped.Receipt.Binding
	stopDisclosure := &privateRevokeTestAuthorizer{decision: authorization.Decision{Outcome: authorization.Allow, Revision: authorization.Revision(cfg.Policy.Version())}}
	privateStop := m24Must(NewPrivateStopResultService(restartedNative, stopDisclosure))
	beforeStopRecovery := m24KeyedStartEffects(t, ctx, pool)
	stopResult, stopReceipt, err := privateStop.Recover(ctx, child, requester, stopped.Receipt.Binding)
	if err != nil || !reflect.DeepEqual(stopReceipt, stopped.Receipt) || stopResult.Grant.ID() != grantID || stopResult.Grant.Status() != impersonation.StatusStopped || stopResult.Grant.Version() != 2 ||
		!reflect.DeepEqual(stopResult.Grant.Request(), originalRequest) || len(stopResult.Grant.Approvals()) != 0 || !stopResult.Grant.RequestedAt().Equal(originalUse.StartedAt) || !stopResult.Grant.ExpiresAt().Equal(originalUse.ExpiresAt) {
		t.Fatal("private direct Stop recovery changed the exact receipt, stopped v2 intent or original zero-reviewer lifetime", err)
	}
	if len(stopDisclosure.calls) != 1 || stopDisclosure.calls[0].Request.Action != "identity.impersonation.stop-result-private" {
		t.Fatal("private direct Stop recovery skipped separate disclosure authorization")
	}
	if m24KeyedStartEffects(t, ctx, pool) != beforeStopRecovery {
		t.Fatal("private direct Stop recovery repeated effects or child credential issuance")
	}

	other := input
	other.Key = m24Must(identity.NewIdempotencyKey([]byte("m24-direct-start-revocable-child")))
	otherStarted := m24Must(restarted.StartWithoutApproval(ctx, other))
	otherGrant := impersonation.GrantID(otherStarted.Receipt.Binding.RecordID)
	otherBearer := m24Must(otherStarted.Credential.Reveal())
	revocationPolicy.grantID = string(otherGrant)
	revoke := RevokeInput{
		Authentication: reviewer, CommandID: m24Must(identity.NewCommandID()), GrantID: otherGrant, ExpectedVersion: 1,
		Reason: m24Must(impersonation.NewReason("revoke the unrelated direct child")), Network: "192.0.2.12",
	}
	preparedRevoke, err := restartedNative.PrepareRevoke(ctx, revoke)
	if err != nil {
		t.Fatal("prepare independently authorized direct revoke", err)
	}
	revoked := m24Must(restartedNative.Execute(ctx, preparedRevoke))
	if revoked.Outcome != identity.CommitOutcomeCommitted || revoked.Feature == nil || revoked.Feature.BeforeVersion != 1 || revoked.Feature.AfterVersion != 2 {
		t.Fatal("direct revoke did not terminally advance the exact grant")
	}
	policy.activation.legacy.recovery[string(revoke.CommandID)] = revoked.Binding
	if recovered := m24Must(restartedNative.Recover(ctx, reviewer, revoked.Binding)); !reflect.DeepEqual(recovered, revoked) {
		t.Fatal("direct revoke did not recover the exact historical result")
	}
	var directRequestedAt, directExpiresAt time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT requested_at,expires_at FROM identity_impersonation.grants WHERE tenant_id=$1 AND grant_id=$2`, string(requester.Tenant), string(otherGrant)).Scan(&directRequestedAt, &directExpiresAt); err != nil {
		t.Fatal("read original direct intent lifetime", err)
	}
	directRequest := m24Must(impersonation.NewRequest(impersonation.RequestInput{
		Tenant: requester.Tenant, Actor: m24Must(impersonation.NewActor(requester.Tenant, "request-admin")),
		Target: m24Must(impersonation.NewTarget(requester.Tenant, other.Target, 1)), Scope: other.Scope,
		Reason: other.Reason, Duration: other.Duration, Policy: cfg.Policy,
	}))
	disclosure := &privateRevokeTestAuthorizer{decision: authorization.Decision{Outcome: authorization.Allow, Revision: authorization.Revision(cfg.Policy.Version())}}
	private := m24Must(NewPrivateRevokeResultService(restartedNative, disclosure))
	beforePrivate := m24KeyedStartEffects(t, ctx, pool)
	typed, typedReceipt, err := private.Recover(ctx, reviewer, revoked.Binding)
	if err != nil || !reflect.DeepEqual(typedReceipt, revoked) || typed.Grant.ID() != otherGrant || typed.Grant.Status() != impersonation.StatusRevoked || typed.Grant.Version() != 2 || len(typed.Grant.Approvals()) != 0 ||
		!reflect.DeepEqual(typed.Grant.Request(), directRequest) || !typed.Grant.RequestedAt().Equal(directRequestedAt) || !typed.Grant.ExpiresAt().Equal(directExpiresAt) || len(disclosure.calls) != 1 {
		t.Fatal("private direct revoke recovery changed original intent, revoked v2, zero-reviewer history or active lifetime", err)
	}
	if m24KeyedStartEffects(t, ctx, pool) != beforePrivate {
		t.Fatal("private direct revoke recovery repeated effects or child credential issuance")
	}
	use.Bearer = otherBearer
	if _, err := restartedNative.ValidateUse(ctx, use); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("direct child retained authority after independent Revoke", err)
	}
	assertQuorum(otherGrant, impersonation.StatusRevoked)
	assertM24NoSessionIssuance(t, ctx, pool)

	// A crash after exact mapping but before native reservation must not let
	// the restarted invocation mint a replacement credential.
	lost := input
	lost.Key = m24Must(identity.NewIdempotencyKey([]byte("m24-direct-start-lost-invocation")))
	keyScope := kernel.RequestKeyScope{TenantID: requester.Tenant, ActorID: "request-admin", ActorKind: authorization.SubjectUser, Method: "POST", RouteID: startAction}
	lostIntent := m24Must(keyedGrantIntent(custody.ConfigurationID, cfg.Policy, lost.Target, lost.Scope, lost.Reason, lost.Duration))
	invocation := &keyedDirectStartInvocation{service: service, input: lost, scope: keyScope, intent: lostIntent}
	phase := &approvalPhase{service: native, keyedDirectStart: invocation}
	coordinator := m24Must(service.coordinator(phase))
	caller := native.startCaller(keyScope, "identity.request-admission", startAction, string(lost.Target))
	retained, sealed, err := coordinator.ResolvePreparedRequestKey(ctx, keyScope, lost.Key, lostIntent, caller, keyedStartRegistration(), phase)
	if err != nil {
		t.Fatal("retain original interrupted direct Start intent", err)
	}
	defer clear(sealed)
	original := m24Must(invocation.restore(ctx, retained, sealed))
	policy.activation.legacy.recovery[string(original.CommandID)] = original
	beforeLost := m24KeyedStartEffects(t, ctx, pool)
	unknown, err := restarted.StartWithoutApproval(ctx, lost)
	var uncertain identity.UnknownCommitError
	if !errors.As(err, &uncertain) || uncertain.CommandID != original.CommandID || unknown.Receipt.Outcome != identity.CommitOutcomeUnknown ||
		unknown.Receipt.Binding != original || m24KeyedStartEffects(t, ctx, pool) != beforeLost {
		t.Fatal("interrupted original direct Start was retried or misreported as a known result", err)
	}
	assertM24KeyedStartNoSecrets(t, unknown)
}

type m24DirectStartPolicy struct {
	start       *m24KeyedStartAuthorization
	revoke      *m24RevocationAuthorization
	quorumGrant impersonation.GrantID
}

func (p *m24DirectStartPolicy) Decide(ctx context.Context, caller authorization.DecisionContext) (authorization.Decision, error) {
	if caller.Request.Action == quorumAction {
		r := caller.Request
		revision := p.start.activation.legacy.revision
		outcome := authorization.Deny
		if ctx.Err() == nil && caller.PolicyRevision == revision && r.Tenant == "m24-tenant" && r.Subject.Kind == authorization.SubjectUser && r.Subject.ID == "request-admin" &&
			r.Resource.Type == "identity.impersonation.grant" && r.Resource.ID == authorization.ResourceID(p.quorumGrant) && p.quorumGrant != "" {
			outcome = authorization.Allow
		}
		return authorization.Decision{Outcome: outcome, Revision: revision}, ctx.Err()
	}
	if caller.Request.Action == revokeAction {
		return p.revoke.Decide(ctx, caller)
	}
	return p.start.Decide(ctx, caller)
}
