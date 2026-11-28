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

func TestImpersonationTypedApprovalOriginalPartialQuorumAfterCompletionAndRestartPostgres(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	_, _, cfg, writes, requester, firstReviewer, activation := newM24DenialFixture(t, ctx, pool)
	for _, migration := range m24Must((ConfigurableQuorumMigrationSource{}).Load(ctx))[9:] {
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
	m24Exec(t, ctx, pool, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('m24-tenant','approve-admin-2','active',1)`)
	secondReviewer := seedM24PasswordTOTPSession(t, ctx, pool, "approve-admin-2", cfg.Session.Validation.LookupKeys[0], cfg.CSRFKey)
	cfg.Policy = m24Must(impersonation.NewPolicyWithQuorum("m24-distinct-admin", 1, 2))
	requestID := m24Must(identity.NewCommandID())
	grantID := impersonation.GrantID(requestID)
	policy := &m24KeyedApprovalAuthorization{legacy: writes.base.activation.legacy, grantID: grantID}
	cfg.Authorization = policy
	native := m24Must(NewServiceWithConfigurableQuorum(pool, cfg, activation))
	request := m24Must(native.PrepareRequest(ctx, RequestInput{
		Authentication: requester, CommandID: requestID, Target: "target-user",
		Scope:    m24Must(impersonation.NewScope([]string{"profile.read", "address.read"})),
		Reason:   m24Must(impersonation.NewReason("private typed quorum original request")),
		Duration: 10 * time.Minute, Network: "192.0.2.11",
	}))
	requested := m24Must(native.Execute(ctx, request))
	if requested.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("two-reviewer original request did not commit")
	}
	keys := m24Must(kernel.NewRequestKeyConfig("m24-keyed-approval", [32]byte{96}, kernel.CommandQueryPolicy{
		Authorization: policy, Clock: cfg.Session.Validation.Clock, PolicyVersion: cfg.Policy.Version(),
	}))
	custody := KeyedApprovalCustody{
		ConfigurationID: "m24-keyed-two-approval-v1", ActiveKey: "m24-approval-v1",
		Keys: map[string][]byte{"m24-approval-v1": bytes.Repeat([]byte{97}, 32)},
	}
	service := m24Must(NewKeyedApprovalService(native, keys, custody))
	firstInput := KeyedApprovalInput{
		Authentication: firstReviewer, GrantID: grantID, ExpectedVersion: 1,
		Reason: m24Must(impersonation.NewReason("private typed first distinct approval")), Network: "192.0.2.12",
		Key: m24Must(identity.NewIdempotencyKey([]byte("m24-typed-first-partial-approval"))),
	}
	before := snapshotM24KeyedRequestEffects(t, ctx, pool)
	for _, invalid := range []string{"actor", "csrf", "approval-policy"} {
		wrong := firstInput
		switch invalid {
		case "actor":
			wrong.Authentication = requester
		case "csrf":
			wrong.Authentication.CSRF = requester.CSRF
		case "approval-policy":
			policy.denyApproval = true
		}
		denied, receipt, err := service.ApproveQuorum(ctx, wrong)
		policy.denyApproval = false
		if !errors.Is(err, identity.ForbiddenError{}) || !reflect.DeepEqual(denied, impersonation.ApproveResult{}) || !reflect.DeepEqual(receipt, identity.CommandResult{}) {
			t.Fatal("typed approval disclosed quorum or receipt without current actor, CSRF or named approval authority", invalid, err)
		}
		if after := snapshotM24KeyedRequestEffects(t, ctx, pool); !reflect.DeepEqual(after, before) {
			t.Fatal("denied typed approval changed grant, request mappings or native effects", invalid)
		}
	}

	first, firstReceipt, err := service.ApproveQuorum(ctx, firstInput)
	if err != nil || firstReceipt.Outcome != identity.CommitOutcomeCommitted || firstReceipt.Binding.ActorID != "approve-admin" || firstReceipt.Binding.RecordID != string(grantID) ||
		firstReceipt.Feature == nil || firstReceipt.Feature.BeforeVersion != 1 || firstReceipt.Feature.AfterVersion != 2 {
		t.Fatal("first typed approval did not commit the original partial 1-to-2 receipt", err)
	}
	var firstAt time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT decided_at FROM identity_impersonation.approvals WHERE tenant_id=$1 AND grant_id=$2 AND approver_id=$3`,
		string(firstReviewer.Tenant), string(grantID), "approve-admin").Scan(&firstAt); err != nil {
		t.Fatal("typed approval returned before its first decision was durable", err)
	}
	wantFirst := impersonation.QuorumResult{
		GrantID: grantID, RequiredApprovals: 2, Status: impersonation.StatusPendingApproval, Version: 2,
		Approvals: []impersonation.QuorumApproval{{ApproverID: "approve-admin", DecidedAt: firstAt.UTC()}},
	}
	if !reflect.DeepEqual(first.Quorum, wantFirst) {
		t.Fatal("first typed approval lost the original threshold, pending version or exact reviewer decision metadata")
	}
	policy.legacy.recovery[string(firstReceipt.Binding.CommandID)] = firstReceipt.Binding
	assertM24Grant(t, ctx, pool, requestID, "pending_approval", 2, 1)
	partial := snapshotM24KeyedRequestEffects(t, ctx, pool)
	replayed, replayReceipt, err := service.ApproveQuorum(ctx, firstInput)
	if err != nil || !reflect.DeepEqual(replayed, first) || !reflect.DeepEqual(replayReceipt, firstReceipt) {
		t.Fatal("same-key typed approval changed its original partial quorum or receipt", err)
	}
	if after := snapshotM24KeyedRequestEffects(t, ctx, pool); !reflect.DeepEqual(after, partial) {
		t.Fatal("same-key typed approval repeated native or request-mapping writes")
	}

	secondInput := KeyedApprovalInput{
		Authentication: secondReviewer, GrantID: grantID, ExpectedVersion: 2,
		Reason: m24Must(impersonation.NewReason("private typed second distinct approval")), Network: "192.0.2.13",
		Key: m24Must(identity.NewIdempotencyKey([]byte("m24-typed-second-final-approval"))),
	}
	second, secondReceipt, err := service.ApproveQuorum(ctx, secondInput)
	if err != nil || secondReceipt.Outcome != identity.CommitOutcomeCommitted || secondReceipt.Binding.ActorID != "approve-admin-2" || secondReceipt.Binding.RecordID != string(grantID) ||
		secondReceipt.Binding.CommandID == firstReceipt.Binding.CommandID || secondReceipt.Feature == nil || secondReceipt.Feature.BeforeVersion != 2 || secondReceipt.Feature.AfterVersion != 3 {
		t.Fatal("second typed approval did not commit the separate decisive 2-to-3 receipt", err)
	}
	var secondAt time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT decided_at FROM identity_impersonation.approvals WHERE tenant_id=$1 AND grant_id=$2 AND approver_id=$3`,
		string(secondReviewer.Tenant), string(grantID), "approve-admin-2").Scan(&secondAt); err != nil {
		t.Fatal("typed approval returned before its decisive decision was durable", err)
	}
	wantSecond := impersonation.QuorumResult{
		GrantID: grantID, RequiredApprovals: 2, Status: impersonation.StatusApproved, Version: 3,
		Approvals: []impersonation.QuorumApproval{
			{ApproverID: "approve-admin", DecidedAt: firstAt.UTC()},
			{ApproverID: "approve-admin-2", DecidedAt: secondAt.UTC()},
		},
	}
	if !reflect.DeepEqual(second.Quorum, wantSecond) || !reflect.DeepEqual(first.Quorum, wantFirst) {
		t.Fatal("decisive typed approval lost its ordered reviewer metadata or mutated the earlier partial result")
	}
	policy.legacy.recovery[string(secondReceipt.Binding.CommandID)] = secondReceipt.Binding
	assertM24Grant(t, ctx, pool, requestID, "approved", 3, 2)
	completed := snapshotM24KeyedRequestEffects(t, ctx, pool)
	restartedNative := m24Must(NewServiceWithConfigurableQuorum(pool, cfg, activation))
	restarted := m24Must(NewKeyedApprovalService(restartedNative, keys, custody))
	for _, wrapper := range []*KeyedApprovalService{service, restarted} {
		replayed, replayReceipt, err := wrapper.ApproveQuorum(ctx, firstInput)
		if err != nil || !reflect.DeepEqual(replayed, first) || !reflect.DeepEqual(replayReceipt, firstReceipt) {
			t.Fatal("later completion or restart replaced the original typed partial quorum and receipt", err)
		}
	}
	recovered, recoveredReceipt, err := restartedNative.RecoverApproveQuorum(ctx, firstReviewer, firstReceipt.Binding)
	if err != nil || !reflect.DeepEqual(recovered, first) || !reflect.DeepEqual(recoveredReceipt, firstReceipt) {
		t.Fatal("native typed approval recovery lost the original reviewer's partial quorum after completion", err)
	}
	recovered, recoveredReceipt, err = restartedNative.RecoverApproveQuorum(ctx, secondReviewer, secondReceipt.Binding)
	if err != nil || !reflect.DeepEqual(recovered, second) || !reflect.DeepEqual(recoveredReceipt, secondReceipt) {
		t.Fatal("native typed approval recovery lost the decisive reviewer's original complete quorum", err)
	}
	for _, invalid := range []string{"actor", "csrf", "approval-policy", "recovery-policy"} {
		wrong := firstInput
		switch invalid {
		case "actor":
			wrong.Authentication = requester
		case "csrf":
			wrong.Authentication.CSRF = requester.CSRF
		case "approval-policy":
			policy.denyApproval = true
		case "recovery-policy":
			policy.denyRecovery = true
		}
		denied, deniedReceipt, approvalErr := restarted.ApproveQuorum(ctx, wrong)
		recoveryDenied, recoveryReceipt, recoveryErr := restartedNative.RecoverApproveQuorum(ctx, wrong.Authentication, firstReceipt.Binding)
		policy.denyApproval, policy.denyRecovery = false, false
		if !errors.Is(approvalErr, identity.ForbiddenError{}) || !reflect.DeepEqual(denied, impersonation.ApproveResult{}) || !reflect.DeepEqual(deniedReceipt, identity.CommandResult{}) {
			t.Fatal("retained typed approval disclosed quorum without current actor, CSRF, named approval or recovery authority", invalid, approvalErr)
		}
		if !errors.Is(recoveryErr, identity.ForbiddenError{}) || !reflect.DeepEqual(recoveryDenied, impersonation.ApproveResult{}) || !reflect.DeepEqual(recoveryReceipt, identity.CommandResult{}) {
			t.Fatal("native typed approval recovery disclosed quorum without current actor, CSRF, named approval or recovery authority", invalid, recoveryErr)
		}
	}
	wrongOperation, wrongReceipt, err := restartedNative.RecoverApproveQuorum(ctx, requester, requested.Binding)
	if !errors.Is(err, identity.ForbiddenError{}) || !reflect.DeepEqual(wrongOperation, impersonation.ApproveResult{}) || !reflect.DeepEqual(wrongReceipt, identity.CommandResult{}) {
		t.Fatal("typed approval recovery accepted the original request operation", err)
	}

	for _, currentThreshold := range []int{3, 1} {
		nextPolicy := &m24KeyedApprovalAuthorization{
			legacy: &m24Authorization{revision: 2, recovery: policy.legacy.recovery}, grantID: grantID,
		}
		cfg.Authorization = nextPolicy
		var nextNative *Service
		if currentThreshold == 1 {
			cfg.Policy = m24Must(impersonation.NewPolicy(cfg.Policy.ID(), 2))
			nextNative = m24Must(NewServiceWithDenial(pool, cfg, activation))
		} else {
			cfg.Policy = m24Must(impersonation.NewPolicyWithQuorum(cfg.Policy.ID(), 2, currentThreshold))
			nextNative = m24Must(NewServiceWithConfigurableQuorum(pool, cfg, activation))
		}
		recovered, recoveredReceipt, err = nextNative.RecoverApproveQuorum(ctx, firstReviewer, firstReceipt.Binding)
		if err != nil || !reflect.DeepEqual(recovered, first) || !reflect.DeepEqual(recoveredReceipt, firstReceipt) || nextPolicy.approvalChecks == 0 {
			t.Fatal("historical partial approval recovery replaced threshold two with the current threshold or omitted current named authority", currentThreshold, err)
		}
		firstAuthorityChecks := nextPolicy.approvalChecks
		recovered, recoveredReceipt, err = nextNative.RecoverApproveQuorum(ctx, secondReviewer, secondReceipt.Binding)
		if err != nil || !reflect.DeepEqual(recovered, second) || !reflect.DeepEqual(recoveredReceipt, secondReceipt) || nextPolicy.approvalChecks <= firstAuthorityChecks {
			t.Fatal("historical decisive approval recovery replaced the original approved version with the current threshold or omitted current named authority", currentThreshold, err)
		}
	}
	if after := snapshotM24KeyedRequestEffects(t, ctx, pool); !reflect.DeepEqual(after, completed) {
		t.Fatal("typed approval replay, recovery or denied disclosure changed grants, mappings, sessions, counters, audit or lifecycle effects")
	}
	assertM24Grant(t, ctx, pool, requestID, "approved", 3, 2)
	assertM24CommandEffects(t, ctx, pool, firstReceipt.Binding.CommandID, 1)
	assertM24CommandEffects(t, ctx, pool, secondReceipt.Binding.CommandID, 1)
	var sessions, families, issuances int
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM session_store.sessions),(SELECT count(*) FROM session_store.families),(SELECT count(*) FROM session_store.session_issuances)`).Scan(&sessions, &families, &issuances); err != nil || sessions != 3 || families != 3 || issuances != 0 {
		t.Fatal("typed approval issued a session or changed the original administrator sessions", sessions, families, issuances, err)
	}
	for _, result := range []impersonation.ApproveResult{first, second} {
		encoded, marshalErr := json.Marshal(result)
		formatted := []byte(fmt.Sprintf("%v %#v", result, result))
		for _, reason := range []string{"private typed quorum original request", firstInput.Reason.StorageText(), secondInput.Reason.StorageText()} {
			if bytes.Contains(encoded, []byte(reason)) || bytes.Contains(formatted, []byte(reason)) {
				t.Fatal("typed approval implicitly represented a private request or decision reason")
			}
		}
		if marshalErr != nil && len(encoded) != 0 {
			t.Fatal("typed approval returned partial serialized data on serialization failure")
		}
	}
}
