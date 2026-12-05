//go:build integration

package postgres

import (
	"context"
	"reflect"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
)

func testAnonymizedRotationSnapshotCleanup(t *testing.T, ctx context.Context, pool *database.Pool, execution IssueExecutorConfig, validation session.ServiceConfig, reader *session.SessionService, prepare func(*testing.T) (*RotationExecutor, session.RotationRequest, session.GetRequest), issued map[string]session.Token, successors map[identity.CommandID]session.Token) {
	t.Helper()
	type committedRotation struct {
		request session.RotationRequest
		source  session.SessionSpec
		binding identity.CommandBinding
		family  uint64
		receipt identity.CommandResult
	}
	rotations := make([]committedRotation, 0, 2)
	for range 2 {
		executor, request, _ := prepare(t)
		command, _ := request.Command()
		rotation, _ := command.Rotation()
		source, _ := rotation.Source.Bindings()
		vector, _ := source.Authority.Bindings()
		out, err := executor.ExecuteRotation(ctx, request)
		if err != nil || out.Receipt.Outcome != identity.CommitOutcomeCommitted || out.Receipt.Validate() != nil || out.Session == (session.Session{}) {
			t.Fatal("commit genuine native rotation before snapshot disposal", err)
		}
		rotations = append(rotations, committedRotation{request: request, source: source, binding: rotation.Binding, family: vector.SessionFamily.Version, receipt: out.Receipt})
	}
	original := rotations[0]
	credential, err := session.NewCredential(session.CredentialCookie, successors[original.binding.CommandID])
	if err != nil {
		t.Fatal(err)
	}
	successor := session.GetRequest{TenantID: original.source.TenantID, Credential: credential}
	if got, err := reader.Get(ctx, successor); err != nil || !got.Authenticated {
		t.Fatal("genuine rotated successor is not initially authenticated", err)
	}

	installDisposedSessionRecoveryHistory(t, ctx, pool)
	for _, source := range []migrations.Source{
		UserAnonymizeRotationDispositionMigrationSource{Schema: "session_store", Version: 187, ValidationVersion: 188},
		UserAnonymizeRotationSubjectMigrationSource{Schema: "session_store", Version: 189},
		UserAnonymizeRotationPredecessorMigrationSource{Schema: "session_store", Version: 190},
	} {
		steps, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range steps {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install native rotation snapshot disposition and subject index", err)
			}
		}
	}
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	// Retained cascades are unique by subject/privacy_epoch. The later update
	// journey restores this same shared issuer subject, so reserve a distinct
	// fixture epoch without deleting either journey's retained cascade.
	var originalEpoch string
	if err := pool.Raw().QueryRow(ctx, `UPDATE identity.users SET privacy_epoch=privacy_epoch+1
 WHERE tenant_id=$1 AND user_id=$2 RETURNING (privacy_epoch-1)::text`, string(original.source.TenantID), string(original.source.UserID)).Scan(&originalEpoch); err != nil {
		t.Fatal("reserve a distinct native rotation admission epoch", err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		if _, err := pool.Raw().Exec(cleanup, `UPDATE identity.users SET privacy_epoch=$3::text::numeric
 WHERE tenant_id=$1 AND user_id=$2`, string(original.source.TenantID), string(original.source.UserID), originalEpoch); err != nil {
			t.Error("restore shared issuer subject's original privacy epoch", err)
		}
	})
	seedDisposedUpdateRecoveryAdmission(t, ctx, pool, original.source.TenantID, original.source.UserID, cascade)
	scope := kernel.UserAnonymizeCascadeScope{TenantID: original.source.TenantID, UserID: original.source.UserID, CascadeID: cascade, Generation: 1}
	var fingerprint [32]byte
	for i := range fingerprint {
		fingerprint[i] = 0x41
	}
	cleaner, err := NewAnonymizedSessionRotationSnapshotCleaner(pool, execution.Repository, kernel.StatusConsumerContract{Version: 1, Fingerprint: fingerprint}, 7)
	if err != nil {
		t.Fatal(err)
	}
	setHold := func(held bool) {
		t.Helper()
		tag, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=$3,legal_hold_version=legal_hold_version+1,
 privacy_epoch=privacy_epoch+CASE WHEN $3 THEN 1 ELSE 0 END WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID), held)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatal("change the admitted subject's live hold", err)
		}
	}
	readHistory := func(query string) string {
		t.Helper()
		var result string
		if err := pool.Raw().QueryRow(ctx, query, string(scope.TenantID), string(scope.UserID)).Scan(&result); err != nil {
			t.Fatal("read exact original rotation evidence", err)
		}
		return result
	}
	const completeHistory = `SELECT jsonb_agg(to_jsonb(x) ORDER BY command_id)::text
 FROM session_store.session_rotations x WHERE tenant_id=$1 AND user_id=$2`
	const safeHistory = `SELECT jsonb_agg(to_jsonb(x)-'source_record'-'successor_record'-'disposal_cascade_id'-'disposal_generation'-'source_family_version' ORDER BY command_id)::text
 FROM session_store.session_rotations x WHERE tenant_id=$1 AND user_id=$2`
	intactHistory, safeBefore := readHistory(completeHistory), readHistory(safeHistory)
	setHold(true)
	if held, err := cleaner.Sweep(ctx, scope, 1); err != nil || held.State != SessionRotationSnapshotsRetainedUnderHold || held.Removed != 0 {
		t.Fatal("held native rotation snapshots were not preserved", held, err)
	}
	if readHistory(completeHistory) != intactHistory {
		t.Fatal("held sweep changed native rotation history")
	}
	setHold(false)
	func() {
		if _, err := pool.Raw().Exec(ctx, `ALTER INDEX session_store.retired_tokens_rotation_command RENAME TO staged_rotation_predecessor_order`); err != nil {
			t.Fatal("detach the exact unique predecessor index from worker readiness", err)
		}
		defer func() {
			restore, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
			defer cancel()
			if _, err := pool.Raw().Exec(restore, `ALTER INDEX session_store.staged_rotation_predecessor_order RENAME TO retired_tokens_rotation_command`); err != nil {
				t.Error("restore the exact unique predecessor index", err)
			}
		}()
		if err := cleaner.CheckReady(ctx); err == nil {
			t.Fatal("worker readiness accepted a missing unique predecessor index")
		}
		if result, err := cleaner.Sweep(ctx, scope, 1); err == nil || result != (SessionRotationSnapshotSweepResult{}) {
			t.Fatal("unheld rotation disposal proceeded without its unique predecessor index", result, err)
		}
		if readHistory(completeHistory) != intactHistory {
			t.Fatal("failed predecessor readiness changed native rotation history")
		}
	}()
	if err := cleaner.CheckReady(ctx); err != nil {
		t.Fatal("worker rejected the restored unique predecessor index", err)
	}
	var pendingKey, originalResult []byte
	var resultVersion int32
	var terminalClass, originalJournal string
	var terminalAt time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT j.command_id,j.result_version,j.terminal_class,j.result,j.terminal_at,to_jsonb(j)::text
 FROM identity.commands j WHERE j.tenant_id=$1 AND j.purpose='identity.session.refresh' AND j.state='committed'
 AND j.command_id=(SELECT x.command_id FROM session_store.session_rotations x
 WHERE x.tenant_id=j.tenant_id AND x.user_id=$2 AND x.source_record IS NOT NULL ORDER BY x.command_id LIMIT 1)`, string(scope.TenantID), string(scope.UserID)).Scan(&pendingKey, &resultVersion, &terminalClass, &originalResult, &terminalAt, &originalJournal); err != nil {
		t.Fatal("save the earliest exact rotation's original committed journal", err)
	}
	func() {
		tag, err := pool.Raw().Exec(ctx, `UPDATE identity.commands SET state='pending',result_version=NULL,terminal_class=NULL,result=NULL,terminal_at=NULL
 WHERE tenant_id=$1 AND purpose='identity.session.refresh' AND command_id=$2`, string(scope.TenantID), pendingKey)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatal("stage only the earliest genuine rotation journal as clean pending", err)
		}
		defer func() {
			restore, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
			defer cancel()
			tag, err := pool.Raw().Exec(restore, `UPDATE identity.commands SET state='committed',result_version=$3,terminal_class=$4,result=$5,terminal_at=$6
 WHERE tenant_id=$1 AND purpose='identity.session.refresh' AND command_id=$2`, string(scope.TenantID), pendingKey, resultVersion, terminalClass, originalResult, terminalAt)
			if err != nil || tag.RowsAffected() != 1 {
				t.Error("restore the exact original committed rotation terminal fields", err)
			}
		}()
		if result, err := cleaner.Sweep(ctx, scope, 1); err != nil || result.State != SessionRotationSnapshotsAwaitingCommit || result.Removed != 0 {
			t.Fatal("earliest pending rotation did not retain its bounded snapshot pair", result, err)
		}
		var intact int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM session_store.session_rotations
 WHERE tenant_id=$1 AND user_id=$2 AND source_record IS NOT NULL AND successor_record IS NOT NULL`, string(scope.TenantID), string(scope.UserID)).Scan(&intact); err != nil || intact != len(rotations) || readHistory(completeHistory) != intactHistory {
			t.Fatal("pending bounded rotation sweep changed either intact snapshot pair", err)
		}
	}()
	var restoredJournal string
	if err := pool.Raw().QueryRow(ctx, `SELECT to_jsonb(j)::text FROM identity.commands j
 WHERE tenant_id=$1 AND purpose='identity.session.refresh' AND command_id=$2`, string(scope.TenantID), pendingKey).Scan(&restoredJournal); err != nil || restoredJournal != originalJournal {
		t.Fatal("pending fixture did not restore the unchanged original terminal journal", err)
	}
	for index := range rotations {
		want := SessionRotationSnapshotsRemaining
		if index == len(rotations)-1 {
			want = SessionRotationSnapshotsDrained
		}
		if result, err := cleaner.Sweep(ctx, scope, 1); err != nil || result.State != want || result.Removed != 1 {
			t.Fatal("bounded rotation disposal did not remove exactly one snapshot pair", index, result, err)
		}
	}
	if result, err := cleaner.Sweep(ctx, scope, 1); err != nil || result.State != SessionRotationSnapshotsDrained || result.Removed != 0 {
		t.Fatal("repeated rotation disposal changed a drained scope", result, err)
	}
	if readHistory(safeHistory) != safeBefore {
		t.Fatal("rotation disposal changed original binding, versions or intent digests")
	}
	for _, rotation := range rotations {
		var disposed bool
		if err := pool.Raw().QueryRow(ctx, `SELECT source_record IS NULL AND successor_record IS NULL
 AND disposal_cascade_id=$3 AND disposal_generation=1 AND source_family_version=$4::text::numeric
 FROM session_store.session_rotations WHERE tenant_id=$1 AND command_id=$2`, string(scope.TenantID), mustCommandBytes(t, rotation.binding.CommandID), string(cascade), strconv.FormatUint(rotation.family, 10)).Scan(&disposed); err != nil || !disposed {
			t.Fatal("disposed pair lost its exact original cascade or source family version", err)
		}
	}
	restarted, err := NewRotationExecutor(pool, RotationExecutorConfig{Execution: execution, Sessions: reader})
	if err != nil {
		t.Fatal(err)
	}
	assertReceiptOnly := func() {
		t.Helper()
		out, err := restarted.RecoverRotation(ctx, original.request)
		if err != nil || !out.Replayed || out.Session != (session.Session{}) || !reflect.DeepEqual(out.Receipt, original.receipt) {
			t.Fatal("disposed original rotation did not retain only its exact historical receipt", err)
		}
	}
	assertReceiptOnly()
	if out, err := restarted.ExecuteRotation(ctx, original.request); err == nil || out.Session != (session.Session{}) {
		t.Fatal("ordinary rotation execution exposed a disposed session", err)
	}
	if got, err := reader.Get(ctx, successor); err != nil || got.Authenticated {
		t.Fatal("anonymization-pending successor authenticated after disposal", err)
	}

	guard, err := NewFamilyReplayGuard(pool, FamilyReplayGuardConfig{Execution: execution, LookupKeys: validation.LookupKeys, ActorID: "session-replay-worker"})
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	input := FamilyReplayInput{TenantID: scope.TenantID, Token: issued[original.source.SessionID], CommandID: id, CorrelationID: "m37-disposed-predecessor"}
	revoked, err := guard.CheckReplay(ctx, input)
	if err != nil || revoked.Outcome != identity.CommitOutcomeCommitted || revoked.Binding.RecordID != original.source.FamilyID || revoked.Feature == nil || revoked.Feature.BeforeVersion != original.family || revoked.Feature.AfterVersion != original.family+1 {
		t.Fatal("issued predecessor lost protective revocation after snapshot disposal", err)
	}
	if repeated, err := guard.CheckReplay(ctx, input); err != nil || !reflect.DeepEqual(repeated, revoked) {
		t.Fatal("disposed predecessor repeated protective effects or changed its receipt", err)
	}
	var audits, events, revocations int
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=$1),
 (SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1),
 (SELECT count(*) FROM session_store.family_revocations WHERE command_id=$1)`, mustCommandBytes(t, id)).Scan(&audits, &events, &revocations); err != nil || audits != 1 || events != 1 || revocations != 1 {
		t.Fatal("disposed predecessor protective effects were not atomic and idempotent", err)
	}
	stored, err := restarted.owned.native.Get(ctx, scope.TenantID, original.source.SessionID)
	if err != nil || !stored.FamilyRevoked || stored.CurrentFamilyVersion != original.family+1 {
		t.Fatal("disposed predecessor did not revoke its exact original family", err)
	}
	if got, err := reader.Get(ctx, successor); err != nil || got.Authenticated {
		t.Fatal("protectively revoked successor became authenticated", err)
	}
	assertReceiptOnly()
	if readHistory(safeHistory) != safeBefore {
		t.Fatal("recovery or protective revocation changed retained rotation integrity")
	}
}
