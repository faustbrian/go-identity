//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestUserAnonymizeSessionUpdateBorrowedPrimaryHistoryIntegration(t *testing.T) {
	ctx, pool := lifecyclePositionDatabase(t)
	base := PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
	credentials := CredentialMigrationSource{Base: base, Version: 12}
	fence := UserAnonymizeFenceMigrationSource{Base: credentials, Version: 13, ValidationVersion: 14}
	installUnlinkPreparationHistory(t, ctx, pool, UserAnonymizeCascadeMigrationSource{Base: fence, Version: 15})
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users
 (tenant_id,user_id,status,version,authority_version,privacy_epoch,identifier_version,credential_version,legal_hold,legal_hold_version)
 VALUES('test-tenant','target-user','active',3,5,7,17,19,true,9),
 ('test-tenant','test-admin','active',1,1,1,1,1,false,1)`); err != nil {
		t.Fatal("seed actual identity admission subjects", err)
	}
	spec := anonymizationProofIntent()
	contracts := testUserAnonymizeContracts()
	var err error
	spec.ConsumerManifestSHA256, err = UserAnonymizeConsumerManifestDigest(contracts)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := freezeUserAnonymizeConsumers(contracts)
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewUserAnonymizeCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	claim := anonymizeCodecClaim(t, spec)
	setup, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rollbackPreparation(setup) }()
	seedPendingAnonymizeCommand(t, ctx, setup, spec.Binding)
	w := pendingAnonymizeFixtureWork(ctx, setup, command, spec)
	admission, err := admitUserAnonymizePending(ctx, w, snapshot, time.Hour)
	if err != nil {
		t.Fatal("admit the existing native pending-cascade fixture", err)
	}
	trigger := identity.CommandResult{Binding: spec.Binding, Outcome: identity.CommitOutcomeCommitted,
		AuditEventID: "anonymize-trigger-audit", UserAnonymize: &admission}
	triggerBody, err := encodeJournalResult(claim, trigger)
	if err != nil {
		t.Fatal(err)
	}
	triggerKey, _ := base64.RawURLEncoding.DecodeString(string(spec.Binding.CommandID))
	// Close only the fixture's existing journal; no production owner or native
	// session table is installed or called by this kernel integration test.
	if _, err := setup.Exec(ctx, `UPDATE identity.identity_command_id_claims SET safe_fields=$2 WHERE command_id=$1`, triggerKey, claim.safeFields); err != nil {
		t.Fatal(err)
	}
	if _, err := setup.Exec(ctx, `UPDATE identity.commands SET state='committed',generation=1,attempt=1,
 lease_owner=decode(repeat('01',16),'hex'),lease_until=transaction_timestamp()+interval '1 minute',
 heartbeat_at=transaction_timestamp(),created_at=transaction_timestamp(),updated_at=transaction_timestamp(),
 result_version=1,terminal_class='committed',result=$2,terminal_at=transaction_timestamp() WHERE command_id=$1`, triggerKey, triggerBody); err != nil {
		t.Fatal(err)
	}
	binding, history := anonymizeSessionUpdateHistory(t, func(s *identity.FeatureCommandSpec, _ *CommandPlan) {
		s.Binding.TenantID, s.Binding.UserID, s.Binding.ActorID = spec.Binding.TenantID, spec.Binding.UserID, identity.ActorID(spec.Binding.UserID)
	})
	rotationID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	rotation, rotationHistory := anonymizeSessionRotationHistory(t, func(s *identity.FeatureCommandSpec, _ *CommandPlan) {
		s.Binding.CommandID = rotationID
		s.Binding.TenantID, s.Binding.UserID, s.Binding.ActorID = spec.Binding.TenantID, spec.Binding.UserID, identity.ActorID(spec.Binding.UserID)
	})
	selectionID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	activeSelection, selectionHistory := anonymizeOrganizationSelectionHistory(t, func(s *identity.FeatureCommandSpec, _ *CommandPlan) {
		s.Binding.CommandID = selectionID
		s.Binding.TenantID, s.Binding.UserID, s.Binding.ActorID = spec.Binding.TenantID, spec.Binding.UserID, identity.ActorID(spec.Binding.UserID)
	})
	recovery, recoveryMatch, recoveryHistory := anonymizeSSORecoveryHistory(t, func(b *identity.CommandBinding) {
		b.TenantID, b.UserID = spec.Binding.TenantID, spec.Binding.UserID
	})
	browserIssue, browserFlow, browserHistory := anonymizeSSOPreAuthIssueHistory(t, spec.Binding.TenantID)
	key, _ := base64.RawURLEncoding.DecodeString(string(binding.CommandID))
	rotationKey, _ := base64.RawURLEncoding.DecodeString(string(rotationID))
	selectionKey, _ := base64.RawURLEncoding.DecodeString(string(selectionID))
	recoveryKey, _ := base64.RawURLEncoding.DecodeString(string(recovery.CommandID))
	browserKey, _ := base64.RawURLEncoding.DecodeString(string(browserIssue.CommandID))
	const installHistory = `WITH claimed AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,$2,$3,$4,1,$5) RETURNING command_id,tenant_id,purpose)
 INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 command_plan,result_version,terminal_class,result,terminal_at)
 SELECT command_id,tenant_id,purpose,'committed',1,1,decode(repeat('02',16),'hex'),$6,$6,$6,$6,$7,1,'committed',$8,$6 FROM claimed`
	if _, err := setup.Exec(ctx, installHistory,
		key, history.tenant, history.purpose, history.fingerprint, history.scope, *history.until, history.plan, history.result); err != nil {
		t.Fatal("persist canonical terminal update in kernel history only", err)
	}
	if _, err := setup.Exec(ctx, installHistory, rotationKey, rotationHistory.tenant, rotationHistory.purpose,
		rotationHistory.fingerprint, rotationHistory.scope, *rotationHistory.until, rotationHistory.plan, rotationHistory.result); err != nil {
		t.Fatal("persist canonical terminal rotation in kernel history only", err)
	}
	if _, err := setup.Exec(ctx, installHistory, selectionKey, selectionHistory.tenant, selectionHistory.purpose,
		selectionHistory.fingerprint, selectionHistory.scope, *selectionHistory.until, selectionHistory.plan, selectionHistory.result); err != nil {
		t.Fatal("persist canonical terminal organization selection in kernel history only", err)
	}
	if _, err := setup.Exec(ctx, installHistory, recoveryKey, recoveryHistory.tenant, recoveryHistory.purpose,
		recoveryHistory.fingerprint, recoveryHistory.scope, *recoveryHistory.until, recoveryHistory.plan, recoveryHistory.result); err != nil {
		t.Fatal("persist canonical terminal SSO consume in kernel history only", err)
	}
	if _, err := setup.Exec(ctx, installHistory, browserKey, browserHistory.tenant, browserHistory.purpose,
		browserHistory.fingerprint, browserHistory.scope, *browserHistory.until, browserHistory.plan, browserHistory.result); err != nil {
		t.Fatal("persist canonical terminal browser issuance in kernel history only", err)
	}
	if err := setup.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	scope := UserAnonymizeCascadeScope{TenantID: spec.Binding.TenantID, UserID: spec.Binding.UserID,
		CascadeID: admission.CascadeID, Generation: admission.Generation}
	selection := UserAnonymizeConsumerSelection{ID: "identity/session", Contract: contracts["identity/session"], RetentionPolicyVersion: spec.RetentionPolicyVersion}
	borrow, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	held, err := LockUserAnonymizeSessionUpdates(ctx, borrow, scope, selection)
	if err != nil || !held.Held() {
		t.Fatal("current primary hold did not inhibit update custody", err)
	}
	if got, err := held.CommittedUpdate(ctx, binding.CommandID, binding.RecordID, 4, 5); err == nil || got != (identity.CommandBinding{}) {
		t.Fatal("held subject acquired original update binding", err)
	}
	heldRotation, err := LockUserAnonymizeSessionRotations(ctx, borrow, scope, selection)
	if err != nil || !heldRotation.Held() {
		t.Fatal("current primary hold did not inhibit rotation custody", err)
	}
	if got, err := heldRotation.CommittedRotation(ctx, rotationID, rotation.RecordID, 4, 5); err == nil || got != (identity.CommandBinding{}) {
		t.Fatal("held subject acquired original rotation binding", err)
	}
	heldSelection, err := LockUserAnonymizeOrganizationSelections(ctx, borrow, scope, selection)
	if err != nil || !heldSelection.Held() {
		t.Fatal("current primary hold did not inhibit organization selection custody", err)
	}
	if got, err := heldSelection.CommittedSelection(ctx, selectionID, activeSelection.RecordID, 4, 5); err == nil || got != (identity.CommandBinding{}) {
		t.Fatal("held subject acquired original organization selection binding", err)
	}
	heldRecovery, err := LockUserAnonymizeSSORecoverySessions(ctx, borrow, scope, selection)
	if err != nil || !heldRecovery.Held() || heldRecovery.RequireCommittedConsume(ctx, recoveryMatch) == nil {
		t.Fatal("current primary hold allowed original recovery-session custody", err)
	}
	if got, err := heldRecovery.CommittedSSOPreAuthIssue(ctx, browserIssue.CommandID, browserFlow, browserIssue.PolicyID, browserIssue.PolicyVersion); err == nil || got != (identity.CommandBinding{}) {
		t.Fatal("current primary hold allowed original browser-issue custody", err)
	}
	if err := borrow.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id='test-tenant' AND user_id='target-user'`); err != nil {
		t.Fatal("release the fixture hold through the primary version transition", err)
	}
	borrow, err = pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rollbackPreparation(borrow) }()
	origin, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	work, err := LockUserAnonymizeSessionUpdates(origin, borrow, scope, selection)
	if err != nil || work.Held() {
		t.Fatal("released exact consumer could not borrow history", err)
	}
	if got, err := work.CommittedUpdate(ctx, binding.CommandID, binding.RecordID, 4, 5); err != nil || got != binding {
		t.Fatal("native transaction did not conserve the original terminal binding", err)
	}
	rotationWork, err := LockUserAnonymizeSessionRotations(origin, borrow, scope, selection)
	if err != nil || rotationWork.Held() {
		t.Fatal("released exact consumer could not borrow rotation history", err)
	}
	if got, err := rotationWork.CommittedRotation(ctx, rotationID, rotation.RecordID, 4, 5); err != nil || got != rotation {
		t.Fatal("native transaction lost the exact terminal rotation binding", err)
	}
	if got, err := rotationWork.CommittedRotation(ctx, binding.CommandID, binding.RecordID, 4, 5); err == nil || got != (identity.CommandBinding{}) {
		t.Fatal("rotation reader accepted update journal history", err)
	}
	selectionWork, err := LockUserAnonymizeOrganizationSelections(origin, borrow, scope, selection)
	if err != nil || selectionWork.Held() {
		t.Fatal("released exact consumer could not borrow organization selection history", err)
	}
	if got, err := selectionWork.CommittedSelection(ctx, selectionID, activeSelection.RecordID, 4, 5); err != nil || got != activeSelection {
		t.Fatal("the native transaction lost the exact terminal organization selection binding", err)
	}
	if got, err := selectionWork.CommittedSelection(ctx, rotationID, rotation.RecordID, 4, 5); err == nil || got != (identity.CommandBinding{}) {
		t.Fatal("organization selection reader accepted rotation history", err)
	}
	recoveryWork, err := LockUserAnonymizeSSORecoverySessions(origin, borrow, scope, selection)
	if err != nil || recoveryWork.Held() {
		t.Fatal("released exact consumer could not borrow SSO recovery history", err)
	}
	if err := recoveryWork.RequireCommittedConsume(ctx, recoveryMatch); err != nil {
		t.Fatal("the native transaction lost exact expired committed SSO custody", err)
	}
	if got, err := recoveryWork.CommittedSSOPreAuthIssue(ctx, browserIssue.CommandID, browserFlow, browserIssue.PolicyID, browserIssue.PolicyVersion); err != nil || got != browserIssue {
		t.Fatal("the native transaction lost the original anonymous browser-issue binding", err)
	}
	sibling := recoveryMatch
	sibling.ConsumeCommandID = selectionID
	if err := recoveryWork.RequireCommittedConsume(ctx, sibling); err == nil {
		t.Fatal("recovery-session reader accepted organization selection history")
	}
	for _, variant := range []struct {
		name string
		edit func(*UserAnonymizeCascadeScope, *UserAnonymizeConsumerSelection)
	}{
		{"generation", func(s *UserAnonymizeCascadeScope, _ *UserAnonymizeConsumerSelection) { s.Generation++ }},
		{"subject", func(s *UserAnonymizeCascadeScope, _ *UserAnonymizeConsumerSelection) { s.UserID = "test-admin" }},
		{"contract", func(_ *UserAnonymizeCascadeScope, p *UserAnonymizeConsumerSelection) { p.Contract.Version++ }},
		{"retention", func(_ *UserAnonymizeCascadeScope, p *UserAnonymizeConsumerSelection) { p.RetentionPolicyVersion++ }},
	} {
		t.Run(variant.name, func(t *testing.T) {
			other, pin := scope, selection
			variant.edit(&other, &pin)
			if got, err := LockUserAnonymizeSessionUpdates(ctx, borrow, other, pin); err == nil || got != (UserAnonymizeSessionUpdateWork{}) {
				t.Fatal("unadmitted cascade or contract obtained a borrowed reader", err)
			}
			if got, err := LockUserAnonymizeSessionRotations(ctx, borrow, other, pin); err == nil || got != (UserAnonymizeSessionRotationWork{}) {
				t.Fatal("unadmitted cascade or contract obtained rotation custody", err)
			}
			if got, err := LockUserAnonymizeOrganizationSelections(ctx, borrow, other, pin); err == nil || got != (UserAnonymizeOrganizationSelectionWork{}) {
				t.Fatal("unadmitted cascade or contract obtained organization selection custody", err)
			}
			if got, err := LockUserAnonymizeSSORecoverySessions(ctx, borrow, other, pin); err == nil || got != (UserAnonymizeSSORecoverySessionWork{}) {
				t.Fatal("unadmitted cascade or contract obtained SSO recovery custody", err)
			}
		})
	}
	if _, err := borrow.Exec(ctx, `UPDATE identity.commands SET state='pending',result_version=NULL,terminal_class=NULL,result=NULL,terminal_at=NULL WHERE command_id=$1`, key); err != nil {
		t.Fatal(err)
	}
	if got, err := work.CommittedUpdate(ctx, binding.CommandID, binding.RecordID, 4, 5); !errors.As(err, new(identity.ConflictError)) || got != (identity.CommandBinding{}) {
		t.Fatal("pending original journal was not denied as conflict", err)
	}
	if _, err := borrow.Exec(ctx, `UPDATE identity.commands SET state='pending',result_version=NULL,terminal_class=NULL,result=NULL,terminal_at=NULL WHERE command_id=$1`, rotationKey); err != nil {
		t.Fatal(err)
	}
	var pending identity.InProgressError
	if got, err := rotationWork.CommittedRotation(ctx, rotationID, rotation.RecordID, 4, 5); !errors.As(err, &pending) || pending.CommandID != rotationID || got != (identity.CommandBinding{}) {
		t.Fatal("pending rotation was not retained as unresolved", err)
	}
	if _, err := borrow.Exec(ctx, `UPDATE identity.commands SET state='pending',result_version=NULL,terminal_class=NULL,result=NULL,terminal_at=NULL WHERE command_id=$1`, selectionKey); err != nil {
		t.Fatal(err)
	}
	if got, err := selectionWork.CommittedSelection(ctx, selectionID, activeSelection.RecordID, 4, 5); !errors.As(err, &pending) || pending.CommandID != selectionID || got != (identity.CommandBinding{}) {
		t.Fatal("pending organization selection was not retained as unresolved", err)
	}
	if _, err := borrow.Exec(ctx, `UPDATE identity.commands SET state='pending',result_version=NULL,terminal_class=NULL,result=NULL,terminal_at=NULL WHERE command_id=$1`, recoveryKey); err != nil {
		t.Fatal(err)
	}
	if err := recoveryWork.RequireCommittedConsume(ctx, recoveryMatch); !errors.As(err, &pending) || pending.CommandID != recovery.CommandID {
		t.Fatal("pending original SSO consume did not remain unresolved", err)
	}
	if err := borrow.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if got, err := work.CommittedUpdate(ctx, binding.CommandID, binding.RecordID, 4, 5); err == nil || got != (identity.CommandBinding{}) {
		t.Fatal("ended native transaction retained history access", err)
	}
	if got, err := rotationWork.CommittedRotation(ctx, rotationID, rotation.RecordID, 4, 5); err == nil || got != (identity.CommandBinding{}) {
		t.Fatal("ended native transaction retained rotation custody", err)
	}
	if got, err := selectionWork.CommittedSelection(ctx, selectionID, activeSelection.RecordID, 4, 5); err == nil || got != (identity.CommandBinding{}) {
		t.Fatal("ended native transaction retained organization selection custody", err)
	}
	if err := recoveryWork.RequireCommittedConsume(ctx, recoveryMatch); err == nil {
		t.Fatal("ended native transaction retained SSO recovery custody")
	}
}
