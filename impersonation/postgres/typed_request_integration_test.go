//go:build integration

package impersonationpostgres

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestImpersonationTypedRequestOriginalGrantAfterApprovalAndRestartPostgres(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	_, cfg, requester, approver := newM24ServiceFixture(t, ctx, pool)
	for _, migration := range m24Must((SelfStopMigrationSource{}).Load(ctx))[1:] {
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
	policy := &m24KeyedRequestAuthorization{legacy: cfg.Authorization.(*m24Authorization)}
	cfg.Authorization = policy
	native := m24Must(NewService(pool, cfg))
	keys := m24Must(kernel.NewRequestKeyConfig("m24-keyed-request", [32]byte{93}, kernel.CommandQueryPolicy{
		Authorization: policy, Clock: cfg.Session.Validation.Clock, PolicyVersion: cfg.Policy.Version(),
	}))
	custody := KeyedRequestCustody{
		ConfigurationID: "m24-keyed-request-v1", ActiveKey: "m24-request-v1",
		Keys: map[string][]byte{"m24-request-v1": bytes.Repeat([]byte{94}, 32)},
	}
	service := m24Must(NewKeyedRequestService(native, keys, custody))
	input := KeyedRequestInput{
		Authentication: requester, Target: "target-user",
		Scope:    m24Must(impersonation.NewScope([]string{"profile.read", "address.read"})),
		Reason:   m24Must(impersonation.NewReason("private original typed request reason")),
		Duration: 10 * time.Minute, RequiredApprovals: 1, Network: "192.0.2.11",
		Key: m24Must(identity.NewIdempotencyKey([]byte("m24-typed-original-request"))),
	}
	before := snapshotM24KeyedRequestEffects(t, ctx, pool)
	for _, invalid := range []string{"actor", "csrf", "request-policy"} {
		wrong := input
		switch invalid {
		case "actor":
			wrong.Authentication = approver
		case "csrf":
			wrong.Authentication.CSRF = approver.CSRF
		case "request-policy":
			policy.denyRequest = true
		}
		denied, receipt, err := service.RequestGrant(ctx, wrong)
		policy.denyRequest = false
		if !errors.Is(err, identity.ForbiddenError{}) || !reflect.DeepEqual(denied, impersonation.RequestResult{}) || !reflect.DeepEqual(receipt, identity.CommandResult{}) {
			t.Fatal("typed Request disclosed a grant or receipt without current actor, CSRF or request authority", invalid, err)
		}
		if after := snapshotM24KeyedRequestEffects(t, ctx, pool); !reflect.DeepEqual(after, before) {
			t.Fatal("denied typed Request changed native effects or request mappings", invalid)
		}
	}

	started := time.Now().UTC().Truncate(time.Microsecond)
	pending, receipt, err := service.RequestGrant(ctx, input)
	if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Feature == nil || receipt.Feature.BeforeVersion != 0 || receipt.Feature.AfterVersion != 1 {
		t.Fatal("typed Request did not return the committed original 0-to-1 receipt", err)
	}
	binding := receipt.Binding
	if binding.RecordID != string(binding.CommandID) || binding.OperationID != requestAction || binding.TenantID != requester.Tenant || binding.ActorID != "request-admin" || binding.UserID != input.Target {
		t.Fatal("typed Request receipt was not bound to its original administrator and target")
	}
	var requestedAt, expiresAt time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT requested_at,expires_at FROM identity_impersonation.grants WHERE tenant_id=$1 AND grant_id=$2`,
		string(requester.Tenant), binding.RecordID).Scan(&requestedAt, &expiresAt); err != nil {
		t.Fatal("typed Request returned before its original grant was durable", err)
	}
	original := m24Must(impersonation.NewRequest(impersonation.RequestInput{
		Tenant: requester.Tenant,
		Actor:  m24Must(impersonation.NewActor(requester.Tenant, "request-admin")),
		Target: m24Must(impersonation.NewTarget(requester.Tenant, input.Target, 1)),
		Scope:  input.Scope, Reason: input.Reason, Duration: input.Duration, Policy: cfg.Policy,
	}))
	wantGrant := m24Must(impersonation.NewPendingGrant(impersonation.GrantID(binding.RecordID), original, requestedAt))
	if !reflect.DeepEqual(pending.Grant, wantGrant) || requestedAt.Before(started) || requestedAt.After(time.Now().UTC()) || !pending.Grant.ExpiresAt().Equal(expiresAt) {
		t.Fatal("typed Request lost the pending v1 original intent, target version, private reason, duration or durable timestamps")
	}
	assertM24Grant(t, ctx, pool, binding.CommandID, "pending_approval", 1, 0)
	assertM24CommandEffects(t, ctx, pool, binding.CommandID, 1)
	assertM24NoSessionIssuance(t, ctx, pool)
	policy.legacy.recovery[string(binding.CommandID)] = binding
	committed := snapshotM24KeyedRequestEffects(t, ctx, pool)
	replayed, replayReceipt, err := service.RequestGrant(ctx, input)
	if err != nil || !reflect.DeepEqual(replayed, pending) || !reflect.DeepEqual(replayReceipt, receipt) {
		t.Fatal("same-key typed Request changed the original grant or exact receipt", err)
	}
	if after := snapshotM24KeyedRequestEffects(t, ctx, pool); !reflect.DeepEqual(after, committed) {
		t.Fatal("same-key typed Request repeated mapping, audit, lifecycle or other native writes")
	}

	approval := m24Must(native.PrepareApproval(ctx, ApproveInput{
		Authentication: approver, CommandID: m24Must(identity.NewCommandID()),
		GrantID: impersonation.GrantID(binding.RecordID), ExpectedVersion: 1,
		Reason: m24Must(impersonation.NewReason("private later approval reason")), Network: "192.0.2.12",
	}))
	approved := m24Must(native.Execute(ctx, approval))
	if approved.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native distinct approval did not advance the stored grant")
	}
	assertM24Grant(t, ctx, pool, binding.CommandID, "approved", 2, 1)
	advanced := snapshotM24KeyedRequestEffects(t, ctx, pool)
	restartedNative := m24Must(NewService(pool, cfg))
	restarted := m24Must(NewKeyedRequestService(restartedNative, keys, custody))
	replayed, replayReceipt, err = restarted.RequestGrant(ctx, input)
	if err != nil || !reflect.DeepEqual(replayed, pending) || !reflect.DeepEqual(replayReceipt, receipt) {
		t.Fatal("restart replay substituted the approved current grant for the original pending result", err)
	}
	recovered, recoveredReceipt, err := restartedNative.RecoverRequestGrant(ctx, requester, binding)
	if err != nil || !reflect.DeepEqual(recovered, pending) || !reflect.DeepEqual(recoveredReceipt, receipt) {
		t.Fatal("native restart recovery lost the original pending typed result or exact receipt after approval", err)
	}
	for _, invalid := range []string{"actor", "csrf", "request-policy", "recovery-policy"} {
		wrong := input
		switch invalid {
		case "actor":
			wrong.Authentication = approver
		case "csrf":
			wrong.Authentication.CSRF = approver.CSRF
		case "request-policy":
			policy.denyRequest = true
		case "recovery-policy":
			policy.denyRecovery = true
		}
		denied, deniedReceipt, requestErr := restarted.RequestGrant(ctx, wrong)
		recoveryDenied, recoveryReceipt, recoveryErr := restartedNative.RecoverRequestGrant(ctx, wrong.Authentication, binding)
		policy.denyRequest, policy.denyRecovery = false, false
		if !errors.Is(requestErr, identity.ForbiddenError{}) || !reflect.DeepEqual(denied, impersonation.RequestResult{}) || !reflect.DeepEqual(deniedReceipt, identity.CommandResult{}) {
			t.Fatal("retained request key disclosed a typed grant without current actor, CSRF, request or recovery authority", invalid, requestErr)
		}
		if !errors.Is(recoveryErr, identity.ForbiddenError{}) || !reflect.DeepEqual(recoveryDenied, impersonation.RequestResult{}) || !reflect.DeepEqual(recoveryReceipt, identity.CommandResult{}) {
			t.Fatal("native typed recovery disclosed a grant without current actor, CSRF or disclosure authority", invalid, recoveryErr)
		}
	}
	wrongOperation, wrongReceipt, err := restartedNative.RecoverRequestGrant(ctx, approver, approved.Binding)
	if !errors.Is(err, identity.ForbiddenError{}) || !reflect.DeepEqual(wrongOperation, impersonation.RequestResult{}) || !reflect.DeepEqual(wrongReceipt, identity.CommandResult{}) {
		t.Fatal("typed Request recovery accepted a different committed operation", err)
	}
	nextPolicy := &m24KeyedRequestAuthorization{legacy: &m24Authorization{revision: 2, recovery: policy.legacy.recovery}}
	cfg.Policy = m24Must(impersonation.NewPolicy(cfg.Policy.ID(), 2))
	cfg.Authorization = nextPolicy
	nextNative := m24Must(NewService(pool, cfg))
	recovered, recoveredReceipt, err = nextNative.RecoverRequestGrant(ctx, requester, binding)
	if err != nil || !reflect.DeepEqual(recovered, pending) || !reflect.DeepEqual(recoveredReceipt, receipt) || nextPolicy.requestChecks != 1 {
		t.Fatal("historical recovery did not retain the original policy while applying current request authority", err)
	}
	if after := snapshotM24KeyedRequestEffects(t, ctx, pool); !reflect.DeepEqual(after, advanced) {
		t.Fatal("typed replay, recovery or denied disclosure changed grant, mapping, audit, lifecycle or charged attempt")
	}
	assertM24Grant(t, ctx, pool, binding.CommandID, "approved", 2, 1)
	assertM24CommandEffects(t, ctx, pool, binding.CommandID, 1)
	assertM24NoSessionIssuance(t, ctx, pool)
	encoded, marshalErr := json.Marshal(pending)
	if bytes.Contains(encoded, []byte(input.Reason.StorageText())) || bytes.Contains([]byte(fmt.Sprintf("%v %#v", pending, pending)), []byte(input.Reason.StorageText())) {
		t.Fatal("typed Request implicitly serialized or formatted the private original reason")
	}
	if marshalErr != nil && len(encoded) != 0 {
		t.Fatal("typed Request returned partial serialized data on serialization failure")
	}
}
