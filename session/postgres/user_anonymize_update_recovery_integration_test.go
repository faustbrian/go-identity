//go:build integration

package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
)

func testDisposedSessionUpdateRecovery(t *testing.T, ctx context.Context, pool *database.Pool, execution IssueExecutorConfig, reader *session.SessionService, issue func(*testing.T) (session.GetResult, session.GetRequest)) {
	t.Helper()
	executor, err := NewUpdateExecutor(pool, UpdateExecutorConfig{Execution: execution, Sessions: reader})
	if err != nil {
		t.Fatal(err)
	}
	updater, err := session.NewSessionUpdater(reader, executor, session.UpdateConfig{PolicyID: execution.PolicyID, PolicyVersion: execution.PolicyVersion, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	caller, _ := issue(t)
	source, _ := caller.Session.Bindings()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	prepare := func(label string) session.UpdateCommandRequest {
		t.Helper()
		request, err := updater.Prepare(caller, session.UpdatePreparation{CommandID: id, CorrelationID: "m37-disposed-update", SessionID: source.SessionID, ExpectedVersion: source.Version, DeviceLabel: label})
		if err != nil {
			t.Fatal(err)
		}
		return request
	}
	original, changed := prepare("Private historical device"), prepare("Changed historical intent")
	committed, err := updater.Update(ctx, original)
	if err != nil || committed.CommitOutcome != identity.CommitOutcomeCommitted || committed.Device.Label != "Private historical device" {
		t.Fatal("commit genuine native update before disposing its evidence", err)
	}
	originalReceipt, err := executor.RecoverUpdate(ctx, original)
	if err != nil || originalReceipt.Outcome != identity.CommitOutcomeCommitted || originalReceipt.Validate() != nil {
		t.Fatal("intact typed recovery lost the original commitment", err)
	}
	assertPublicRecovery := func(t *testing.T, request session.UpdateCommandRequest, wantError bool) {
		t.Helper()
		out, err := updater.Recover(ctx, request)
		if (err != nil) != wantError || out.CommitOutcome != identity.CommitOutcomeCommitted || out.CommandID != id || out.Recovery != committed.Recovery || !out.Replayed || out.Session != (session.Session{}) || out.Device != (session.Device{}) {
			t.Fatal("public historical recovery changed outcome, scope or metadata disclosure", err)
		}
	}
	t.Run("intact original recovery is unchanged", func(t *testing.T) {
		assertPublicRecovery(t, original, false)
	})

	installDisposedUpdateRecoveryHistory(t, ctx, pool)
	const cascade identity.CascadeID = "AgICAgICAgICAgICAgICAg"
	admission := seedDisposedUpdateRecoveryAdmission(t, ctx, pool, source.TenantID, source.UserID, cascade)
	commandKey := mustCommandBytes(t, id)
	var retainedBefore string
	const retainedMetadata = `SELECT (to_jsonb(u)-'source_record'-'successor_record'-'disposal_cascade_id'-'disposal_generation')::text
 FROM session_store.session_updates u WHERE tenant_id=$1 AND command_id=$2`
	if err := pool.Raw().QueryRow(ctx, retainedMetadata, string(source.TenantID), commandKey).Scan(&retainedBefore); err != nil {
		t.Fatal("snapshot original safe update evidence", err)
	}
	setMarker := func(t *testing.T, selected identity.CascadeID, generation uint64) {
		t.Helper()
		tag, err := pool.Raw().Exec(ctx, `UPDATE session_store.session_updates
 SET source_record=NULL,successor_record=NULL,disposal_cascade_id=$3,disposal_generation=$4
 WHERE tenant_id=$1 AND command_id=$2`, string(source.TenantID), commandKey, string(selected), generation)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatal("set one explicit disposed historical update marker", err)
		}
	}
	var fingerprint [32]byte
	for i := range fingerprint {
		fingerprint[i] = 0x41
	}
	cleaner, err := NewAnonymizedSessionUpdateSnapshotCleaner(pool, execution.Repository, kernel.StatusConsumerContract{Version: 1, Fingerprint: fingerprint}, 7)
	if err != nil {
		t.Fatal(err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: source.TenantID, UserID: source.UserID, CascadeID: cascade, Generation: 1}
	setHold := func(held bool) {
		t.Helper()
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=$3,legal_hold_version=legal_hold_version+1,
 privacy_epoch=privacy_epoch+CASE WHEN $3 THEN 1 ELSE 0 END WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID), held); err != nil {
			t.Fatal("change synthetic pending admission hold", err)
		}
	}
	if _, err := pool.Raw().Exec(ctx, `ALTER INDEX session_store.session_updates_subject_order RENAME TO staged_update_subject_order`); err != nil {
		t.Fatal("detach the selected index from worker readiness", err)
	}
	setHold(true)
	if held, err := cleaner.Sweep(ctx, scope, 1); err != nil || held.State != SessionUpdateSnapshotsRetainedUnderHold || held.Removed != 0 {
		t.Fatal("held snapshots were not preserved", held, err)
	}
	var intactCount int
	const countIntact = `SELECT count(*) FROM session_store.session_updates WHERE tenant_id=$1 AND user_id=$2 AND source_record IS NOT NULL AND successor_record IS NOT NULL`
	if err := pool.Raw().QueryRow(ctx, countIntact, string(scope.TenantID), string(scope.UserID)).Scan(&intactCount); err != nil || intactCount < 1 {
		t.Fatal("read initial intact history", intactCount, err)
	}
	setHold(false)
	if result, err := cleaner.Sweep(ctx, scope, 1); err == nil || result != (SessionUpdateSnapshotSweepResult{}) {
		t.Fatal("unheld worker proceeded without the required index", result, err)
	}
	if _, err := pool.Raw().Exec(ctx, `ALTER INDEX session_store.staged_update_subject_order RENAME TO session_updates_subject_order`); err != nil {
		t.Fatal("restore the selected physical index", err)
	}
	if err := cleaner.CheckReady(ctx); err != nil {
		t.Fatal("worker rejected the installed index and validated disposition", err)
	}
	wrong := scope
	wrong.Generation++
	if result, err := cleaner.Sweep(ctx, wrong, 1); err == nil || result != (SessionUpdateSnapshotSweepResult{}) {
		t.Fatal("wrong generation reached disposal", result, err)
	}
	// This narrow state fixture preserves the genuine original claim and plan,
	// but represents the command journal before its result had been committed.
	var resultVersion int32
	var terminalAt time.Time
	var originalBody []byte
	if err := pool.Raw().QueryRow(ctx, `SELECT result_version,terminal_at,result FROM identity.commands WHERE tenant_id=$1 AND command_id=$2`, string(scope.TenantID), commandKey).Scan(&resultVersion, &terminalAt, &originalBody); err != nil {
		t.Fatal("read the fixture's original update outcome", err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.commands SET state='pending',result_version=NULL,terminal_class=NULL,result=NULL,terminal_at=NULL
 WHERE tenant_id=$1 AND command_id=$2`, string(scope.TenantID), commandKey); err != nil {
		t.Fatal("stage the original plan before its committed outcome", err)
	}
	pending, err := cleaner.Sweep(ctx, scope, 32)
	if err != nil || pending.State != SessionUpdateSnapshotsAwaitingCommit || pending.Removed != intactCount-1 {
		t.Fatal("pending original command was not retained while committed siblings were disposed", pending, err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.commands SET state='committed',result_version=$3,terminal_class='committed',result=$4,terminal_at=$5
 WHERE tenant_id=$1 AND command_id=$2`, string(scope.TenantID), commandKey, resultVersion, originalBody, terminalAt); err != nil {
		t.Fatal("restore the genuine committed update outcome", err)
	}
	intactCount -= pending.Removed
	for index := range intactCount {
		want := SessionUpdateSnapshotsRemaining
		if index == intactCount-1 {
			want = SessionUpdateSnapshotsDrained
		}
		if result, err := cleaner.Sweep(ctx, scope, 1); err != nil || result.State != want || result.Removed != 1 {
			t.Fatal("bounded disposal did not remove exactly one intact update", index, result, err)
		}
	}
	if result, err := cleaner.Sweep(ctx, scope, 1); err != nil || result.State != SessionUpdateSnapshotsDrained || result.Removed != 0 {
		t.Fatal("repeated disposal did not observe a drained scope", result, err)
	}

	t.Run("exact original typed recovery survives disposed snapshots", func(t *testing.T) {
		restarted, err := NewUpdateExecutor(pool, UpdateExecutorConfig{Execution: execution, Sessions: reader})
		if err != nil {
			t.Fatal(err)
		}
		out, err := restarted.RecoverUpdate(ctx, original)
		if err != nil || !reflect.DeepEqual(out, originalReceipt) {
			t.Fatal("disposed snapshots erased or changed the exact committed typed receipt", err)
		}
		assertPublicRecovery(t, original, false)
	})
	t.Run("same scope changed label remains a conflict", func(t *testing.T) {
		out, err := executor.RecoverUpdate(ctx, changed)
		var conflict identity.ConflictError
		if !errors.As(err, &conflict) || conflict.CommandID != id || !reflect.DeepEqual(out, originalReceipt) {
			t.Fatal("disposed snapshots accepted changed original label intent or erased commitment", err)
		}
		assertPublicRecovery(t, changed, true)
	})
	t.Run("stale execution returns no session label or synchronizer state", func(t *testing.T) {
		out, err := executor.ExecuteUpdate(ctx, original)
		if err == nil || out.Session != (session.Session{}) || out.DeviceLabel != "" {
			t.Fatal("disposed update execution returned retained session or label metadata", err)
		}
		public, err := updater.Update(ctx, original)
		if err == nil || public.Session != (session.Session{}) || public.Device != (session.Device{}) {
			t.Fatal("disposed update execution revived public session metadata", err)
		}
	})
	for _, marker := range []struct {
		name       string
		cascade    identity.CascadeID
		generation uint64
	}{
		{"missing original cascade", "AwMDAwMDAwMDAwMDAwMDAw", 1},
		{"mismatched original generation", cascade, 2},
	} {
		t.Run(marker.name, func(t *testing.T) {
			setMarker(t, marker.cascade, marker.generation)
			defer setMarker(t, cascade, 1)
			out, err := executor.RecoverUpdate(ctx, original)
			if err == nil || !reflect.DeepEqual(out, originalReceipt) {
				t.Fatal("unmatched disposal authority was accepted or erased known commitment", err)
			}
			assertPublicRecovery(t, original, true)
		})
	}
	t.Run("missing frozen session consumer fails closed", func(t *testing.T) {
		if _, err := pool.Raw().Exec(ctx, `DELETE FROM identity.user_anonymize_consumers
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=1 AND consumer_id='identity/session'`, string(source.TenantID), string(cascade)); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 VALUES($1,$2,1,0,'identity/session',1,decode(repeat('41',32),'hex'))`, string(source.TenantID), string(cascade)); err != nil {
				t.Error("restore only fixture frozen consumer", err)
			}
		}()
		out, err := executor.RecoverUpdate(ctx, original)
		if err == nil || !reflect.DeepEqual(out, originalReceipt) {
			t.Fatal("missing frozen session consumer authorized disposed evidence", err)
		}
		assertPublicRecovery(t, original, true)
	})
	t.Run("noncommitted original anonymization journal fails closed", func(t *testing.T) {
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.commands SET state='aborted',terminal_class='denied'
 WHERE tenant_id=$1 AND purpose='identity.user.anonymize' AND command_id=$2`, string(source.TenantID), mustCommandBytes(t, admission)); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if _, err := pool.Raw().Exec(ctx, `UPDATE identity.commands SET state='committed',terminal_class='committed'
 WHERE tenant_id=$1 AND purpose='identity.user.anonymize' AND command_id=$2`, string(source.TenantID), mustCommandBytes(t, admission)); err != nil {
				t.Error("restore only fixture original anonymization journal", err)
			}
		}()
		out, err := executor.RecoverUpdate(ctx, original)
		if err == nil || !reflect.DeepEqual(out, originalReceipt) {
			t.Fatal("noncommitted anonymization journal authorized disposed evidence", err)
		}
		assertPublicRecovery(t, original, true)
	})
	var retainedAfter string
	if err := pool.Raw().QueryRow(ctx, retainedMetadata, string(source.TenantID), commandKey).Scan(&retainedAfter); err != nil || retainedAfter != retainedBefore {
		t.Fatal("historical recovery changed retained scope, versions or intent digests", err)
	}
	var disposed bool
	if err := pool.Raw().QueryRow(ctx, `SELECT source_record IS NULL AND successor_record IS NULL AND disposal_cascade_id=$3 AND disposal_generation=1
 FROM session_store.session_updates WHERE tenant_id=$1 AND command_id=$2`, string(source.TenantID), commandKey, string(cascade)).Scan(&disposed); err != nil || !disposed {
		t.Fatal("historical replay rehydrated disposed session evidence", err)
	}
}

func installDisposedUpdateRecoveryHistory(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	installDisposedSessionRecoveryHistory(t, ctx, pool)
	for _, source := range []migrations.Source{
		UserAnonymizeUpdateDispositionMigrationSource{Schema: "session_store", Version: 184, ValidationVersion: 185},
		UserAnonymizeUpdateSubjectMigrationSource{Schema: "session_store", Version: 186},
	} {
		steps, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range steps {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install native disposed update recovery suffix", err)
			}
		}
	}
}

func installDisposedSessionRecoveryHistory(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	// Rotation and update journeys share one native database and kernel suffix.
	var installedCascade bool
	if err := pool.Raw().QueryRow(ctx, `SELECT to_regclass('identity.user_anonymize_cascades') IS NOT NULL`).Scan(&installedCascade); err != nil {
		t.Fatal("inspect shared native anonymization history", err)
	}
	if installedCascade {
		return
	}
	base := kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}
	privacy := kernel.PrivacyExportMigrationSource{Base: base, Version: 180}
	fence := kernel.UserAnonymizeFenceMigrationSource{Base: privacy, Version: 181, ValidationVersion: 182}
	installed, err := base.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	history, err := (kernel.UserAnonymizeCascadeMigrationSource{Base: fence, Version: 183}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history[len(installed):] {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install shared native anonymization recovery suffix", err)
		}
	}
}

func seedDisposedUpdateRecoveryAdmission(t *testing.T, ctx context.Context, pool *database.Pool, tenant identity.TenantID, user identity.UserID, cascade identity.CascadeID) identity.CommandID {
	t.Helper()
	var status, version, authority, epoch, disposition, holdVersion string
	var held bool
	if err := pool.Raw().QueryRow(ctx, `SELECT status,version::text,authority_version::text,privacy_epoch::text,privacy_disposition,legal_hold,legal_hold_version::text
 FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, string(tenant), string(user)).Scan(&status, &version, &authority, &epoch, &disposition, &held, &holdVersion); err != nil {
		t.Fatal("snapshot shared fixture actor before isolated pending admission", err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		if _, err := pool.Raw().Exec(cleanup, `UPDATE identity.users SET status=$3,version=$4::text::numeric,authority_version=$5::text::numeric,
 privacy_epoch=$6::text::numeric,privacy_disposition=$7,legal_hold=$8,legal_hold_version=$9::text::numeric WHERE tenant_id=$1 AND user_id=$2`, string(tenant), string(user), status, version, authority, epoch, disposition, held, holdVersion); err != nil {
			t.Error("restore exact shared fixture actor lifecycle columns", err)
		}
	})
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	// This is the kernel work_lifecycle.go canonical event frame for index 0,
	// not another event allocator or anonymization admission implementation.
	frame := []byte("\xa4\x65class\x69lifecycle\x65index\x00\x67profile\x75identity-effect-id-v1\x6acommand_id\x76" + string(command))
	event := sha256.Sum256(frame)
	// As in the existing native cleaner fixtures, these rows are the retained
	// committed coordinator output. Real admission and disposal run separately.
	const seed = `WITH claim AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,$2,'identity.user.anonymize',decode(repeat('01',32),'hex'),1,decode('01','hex'))
 RETURNING command_id,tenant_id,purpose
 ) INSERT INTO identity.commands(tenant_id,purpose,command_id,state,generation,attempt,lease_owner,lease_until,
 heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
 SELECT tenant_id,purpose,command_id,'committed',1,1,command_id,now(),now(),now(),now(),1,'committed',decode('01','hex'),now() FROM claim`
	if _, err := pool.Raw().Exec(ctx, seed, mustCommandBytes(t, command), string(tenant)); err != nil {
		t.Fatal("seed exact committed anonymization journal", err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET status='suspended',version=version+1,authority_version=authority_version+1,
 privacy_epoch=privacy_epoch+1,privacy_disposition='anonymization-pending' WHERE tenant_id=$1 AND user_id=$2`, string(tenant), string(user)); err != nil {
		t.Fatal("stage only original subject pending lifecycle", err)
	}
	const retained = `WITH admitted AS (
 INSERT INTO identity.user_anonymize_cascades(tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,
 before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,
 legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 SELECT tenant_id,$3,1,user_id,$4,'identity.user.anonymize','identity-lifecycle-consumers-v1',decode(repeat('01',32),'hex'),
 version-1,version,authority_version-1,authority_version,privacy_epoch-1,privacy_epoch,
 legal_hold,legal_hold_version,7,$5,'identity.anonymization_requested.v1',1,now(),now()+interval '1 hour','pending'
 FROM identity.users WHERE tenant_id=$1 AND user_id=$2
 RETURNING tenant_id,cascade_id,generation
 ) INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 SELECT tenant_id,cascade_id,generation,0,'identity/session',1,decode(repeat('41',32),'hex') FROM admitted`
	if _, err := pool.Raw().Exec(ctx, retained, string(tenant), string(user), string(cascade), mustCommandBytes(t, command), hex.EncodeToString(event[:])); err != nil {
		t.Fatal("seed exact retained anonymization cascade and frozen session consumer", err)
	}
	return command
}
