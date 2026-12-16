//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// The original regression exposed both retained send outputs after existing
// factor cleanup. This witness changes only their selected output custody,
// retaining both original native factors, challenges, deliveries and receipts.
func TestReferencePostgresUserAnonymizationNativeOTPEnrollmentSendOutputErasure(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeNativeOTPEnrollmentSendOutput: &referenceOTPEnrollmentSendOutputFixture{},
	}, true)
}

type referenceOTPEnrollmentSendOriginal struct {
	query  identity.RecoveryQuery
	caller authorization.DecisionContext
	result mfa.OtpSendResult
}

type referenceOTPEnrollmentSendOutputFixture struct {
	originals []referenceOTPEnrollmentSendOriginal
}

// Called only after the actual native first send succeeds, before confirmation.
// A second mapped key exercises ordinary resend replacement; no persisted
// timestamps, attribution, authenticated rows or policy are fabricated.
func (s *referenceOTPEnrollmentSendOutputFixture) prepare(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, messages <-chan string, request mfa.OtpSendRequest, first mfa.OtpSendResult, user identity.UserID) {
	t.Helper()
	owner, err := features.MFAOTPEnrollmentConfirmation()
	if err != nil {
		t.Fatal(err)
	}
	capture := func(result mfa.OtpSendResult, input mfa.OtpSendRequest) {
		t.Helper()
		if result.Outcome != identity.CommitOutcomeCommitted || result.CommandID == "" || result.ChallengeID != string(result.CommandID) || result.DeliveryState != delivery.StateQueued {
			t.Fatal("genuine enrollment send did not retain its native committed result")
		}
		s.originals = append(s.originals, referenceOTPEnrollmentSendOriginal{
			query: identity.RecoveryQuery{CommandID: result.CommandID, TenantID: input.TenantID, UserID: user,
				ActorID: identity.ActorID(user), ActorKind: authorization.SubjectUser, OperationID: "identity.mfa.otp-send", RecordID: string(input.FactorID)},
			caller: input.Caller.Clone(), result: result,
		})
		if replay, err := owner.OtpSend(ctx, input); err != nil || replay != result {
			t.Fatal("exact native send retry replaced its original result", err)
		}
		if processed, err := workers.ProcessDeliveryOne(ctx, 0); err != nil || !processed.Claimed {
			t.Fatal("genuine original delivery was not processed", err)
		}
		select {
		case <-messages:
		case <-ctx.Done():
			t.Fatal("genuine original delivery did not reach the synthetic recipient")
		}
	}
	capture(first, request)
	profile, _, err := f.config.MFAOTPEnrollment.Policy.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	var lastSent time.Time
	if err := f.pool.Raw().QueryRow(ctx, `SELECT max(sent_at[cardinality(sent_at)]) FROM otp_store.send_families WHERE tenant_id=$1`, string(request.TenantID)).Scan(&lastSent); err != nil {
		t.Fatal("observe the real native resend deadline", err)
	}
	timer := time.NewTimer(max(0, time.Until(lastSent.Add(profile.ResendInterval))))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal("genuine resend deadline exceeded the fixture budget")
	}
	second := request
	second.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("reference-otp-enrollment-send-output-second"))
	if err != nil {
		t.Fatal(err)
	}
	resent, err := owner.OtpSend(ctx, second)
	if err != nil || resent.CommandID == first.CommandID {
		t.Fatal("ordinary distinct-key resend did not create its own original", err)
	}
	capture(resent, second)
	var latest []byte
	if err := f.pool.Raw().QueryRow(ctx, `SELECT last_send_command_id FROM identity_mfa.otp_factors WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3`, string(request.TenantID), string(user), string(request.FactorID)).Scan(&latest); err != nil || base64.RawURLEncoding.EncodeToString(latest) != string(resent.CommandID) {
		t.Fatal("the second genuine send did not replace latest attribution", err)
	}
}

type referenceOTPEnrollmentSendSnapshot struct {
	generated, empty, marked, exactMarker   bool
	mapCount, challengeCount, deliveryCount int
	history, output, factor                 string
}

func observeReferenceOTPEnrollmentSendOutput(t *testing.T, ctx context.Context, db referenceNativeTOTPQuery, scope kernel.UserAnonymizeCascadeScope, original referenceOTPEnrollmentSendOriginal) referenceOTPEnrollmentSendSnapshot {
	t.Helper()
	key, err := base64.RawURLEncoding.Strict().DecodeString(string(original.query.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	var got referenceOTPEnrollmentSendSnapshot
	err = db.QueryRow(ctx, `SELECT
 COALESCE(c.state='committed' AND c.terminal_class='committed' AND c.preparation_profile=4
  AND c.preparation_ciphertext IS NOT NULL AND c.preparation_ciphertext_generation=c.preparation_started_generation,false),
 c.preparation_ciphertext IS NULL AND c.preparation_ciphertext_generation IS NULL,
 num_nonnulls(c.otp_enrollment_send_output_erased_cascade_id,c.otp_enrollment_send_output_erased_generation)>0,
 COALESCE(c.otp_enrollment_send_output_erased_cascade_id=$5 AND c.otp_enrollment_send_output_erased_generation::text=$6,false),
 (SELECT count(*) FROM identity.request_key_mappings r WHERE r.tenant_id=c.tenant_id AND r.command_id=c.command_id
  AND r.actor_kind='user' AND r.actor_id=$3 AND r.method='POST' AND r.route_id=c.purpose
  AND r.request_preparation_identity IS NOT NULL AND r.request_preparation_ciphertext IS NOT NULL),
 (SELECT count(*) FROM otp_store.challenges o WHERE o.tenant_id=c.tenant_id AND o.issue_command_id=c.command_id),
 (SELECT count(*) FROM identity.delivery_intents d WHERE d.tenant_id=c.tenant_id AND d.command_id=c.command_id),
 encode(sha256(convert_to(jsonb_build_object(
  'command',to_jsonb(c)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation',
   'otp_enrollment_send_output_erased_cascade_id','otp_enrollment_send_output_erased_generation'],
  'claim',(SELECT to_jsonb(k) FROM identity.identity_command_id_claims k WHERE k.command_id=c.command_id),
  'mapping',(SELECT jsonb_agg(to_jsonb(r)) FROM identity.request_key_mappings r WHERE r.command_id=c.command_id),
  'challenge',(SELECT jsonb_agg(to_jsonb(o)) FROM otp_store.challenges o WHERE o.issue_command_id=c.command_id),
  'delivery',(SELECT jsonb_agg(to_jsonb(d) ORDER BY d.effect_id) FROM identity.delivery_intents d WHERE d.tenant_id=c.tenant_id AND d.command_id=c.command_id)
 )::text,'UTF8')),'hex'),
 COALESCE(encode(sha256(c.preparation_ciphertext),'hex'),''),
 (SELECT encode(sha256(convert_to(to_jsonb(f)::text,'UTF8')),'hex') FROM identity_mfa.otp_factors f
  WHERE f.tenant_id=c.tenant_id AND f.user_id=$3 AND f.factor_id=$4 AND f.created_purpose='identity.mfa.enable')
 FROM identity.commands c WHERE c.tenant_id=$1 AND c.command_id=$2 AND c.purpose='identity.mfa.otp-send'`,
		string(original.query.TenantID), key, string(original.query.UserID), original.query.RecordID,
		string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10)).Scan(&got.generated, &got.empty, &got.marked, &got.exactMarker,
		&got.mapCount, &got.challengeCount, &got.deliveryCount, &got.history, &got.output, &got.factor)
	if err != nil || got.mapCount != 1 || got.challengeCount != 1 || got.deliveryCount != 1 || len(got.history) != 64 || len(got.factor) != 64 || got.generated == got.empty {
		t.Fatal("genuine original lost exact mapped/native custody", err)
	}
	return got
}

func (s *referenceOTPEnrollmentSendOutputFixture) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, config reference.StoreConfiguration, admitted identity.CommandResult) {
	t.Helper()
	if len(s.originals) != 2 || admitted.UserAnonymize == nil || !admitted.UserAnonymize.LegalHold ||
		admitted.Binding.UserID != s.originals[0].query.UserID || s.originals[0].query.RecordID != s.originals[1].query.RecordID {
		t.Fatal("send witness needs two genuine originals of one factor and exact held admission")
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: admitted.UserAnonymize.CascadeID, Generation: admitted.UserAnonymize.Generation}
	// Select and apply the actual forward expansion/validation, after original
	// generation and before activating disposal. This preserves existing rows.
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := backend.ForNamespace("identity_mfa_enrollment_send_output")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(kernel.UserAnonymizeOTPEnrollmentSendOutputMigrationSource{Version: 1, ValidationVersion: 2}, ledger)
	if err != nil {
		t.Fatal(err)
	}
	var retainedCommands int64
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.commands`).Scan(&retainedCommands); err != nil || retainedCommands < int64(len(s.originals)) {
		t.Fatal("the forward migration must validate populated history", err)
	}
	started := time.Now()
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("apply actual enrollment-send forward output-disposal history", err)
	}
	elapsed := time.Since(started)
	var validated bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT convalidated FROM pg_catalog.pg_constraint
 WHERE conrelid='identity.commands'::regclass AND conname='identity_otp_enrollment_send_output_disposition_shape'`).Scan(&validated); err != nil || !validated {
		t.Fatal("the forward history did not validate the disposition constraint", err)
	}
	t.Logf("enrollment-send schema: expansion and validation over %d retained commands took %s (local fixture)", retainedCommands, elapsed)
	selection := kernel.UserAnonymizeOTPEnrollmentSendOutputSelection{
		Contract: config.UserAnonymization.ConsumerContracts["identity/mfa"], RetentionPolicyVersion: config.UserAnonymization.RetentionPolicyVersion,
	}
	owner, err := features.MFAOTPEnrollmentConfirmation()
	if err != nil {
		t.Fatal(err)
	}
	pending := observeReferenceSignupOutputAdmission(t, ctx, f, scope, true)
	admin := identity.UserID(admitted.Binding.ActorID)
	adminBefore := observeReferenceNativeTOTPFactorSnapshot(t, ctx, f.pool.Raw(), scope.TenantID, admin, false)
	before := make([]referenceOTPEnrollmentSendSnapshot, len(s.originals))
	for i, original := range s.originals {
		before[i] = observeReferenceOTPEnrollmentSendOutput(t, ctx, f.pool.Raw(), scope, original)
		if !before[i].generated || before[i].empty || before[i].marked || before[i].exactMarker || len(before[i].output) != 64 {
			t.Fatal("public native send did not retain its own real generated output")
		}
	}
	want := append([]referenceOTPEnrollmentSendSnapshot(nil), before...)
	assertCustody := func(q referenceNativeTOTPQuery, expected []referenceOTPEnrollmentSendSnapshot) {
		t.Helper()
		for i, original := range s.originals {
			if observeReferenceOTPEnrollmentSendOutput(t, ctx, q, scope, original) != expected[i] {
				t.Fatal("disposal changed protected native custody, another send, or its exact output marker")
			}
		}
		if observeReferenceNativeTOTPFactorSnapshot(t, ctx, q, scope.TenantID, admin, false) != adminBefore {
			t.Fatal("send output disposal changed the unrelated administrator's native TOTP custody")
		}
	}
	assertRecovery := func(held bool) {
		t.Helper()
		for _, original := range s.originals {
			if recovered, err := owner.RecoverOtpSend(ctx, original.query, original.caller); err != nil || !reflect.DeepEqual(recovered, original.result) {
				t.Fatal("genuine original lost its unchanged credential-free send receipt", err)
			}
		}
		if observeReferenceSignupOutputAdmission(t, ctx, f, scope, held) != pending {
			t.Fatal("send output disposal changed or acknowledged the original pending MFA admission")
		}
	}
	begin := func(conn interface {
		Begin(context.Context) (pgx.Tx, error)
	}) pgx.Tx {
		t.Helper()
		tx, err := conn.Begin(ctx)
		if err != nil {
			t.Fatal("borrow actual original-send disposal transaction", err)
		}
		t.Cleanup(func() {
			bounded, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = tx.Rollback(bounded)
		})
		return tx
	}
	stage := func(tx pgx.Tx, original referenceOTPEnrollmentSendOriginal, expected kernel.UserAnonymizeOTPEnrollmentSendOutputStatus) {
		t.Helper()
		bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		got, err := kernel.StageUserAnonymizeOTPEnrollmentSendOutputErasure(bounded, tx, scope, original.query.CommandID, selection)
		if err != nil || got.Status != expected {
			t.Fatal("unexpected original enrollment-send output disposition", got.Status, err)
		}
	}
	assertRecovery(true)
	tx := begin(f.pool.Raw())
	for _, original := range s.originals {
		stage(tx, original, kernel.UserAnonymizeOTPEnrollmentSendOutputHeld)
	}
	assertCustody(tx, before)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit held output-disposal no-op", err)
	}
	assertCustody(f.pool.Raw(), before)
	assertRecovery(true)
	tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release the disposable target's lawful hold", err)
	}
	pending.holdVersion++
	assertRecovery(false)
	for i, original := range s.originals {
		// Dispose the older send first while the newer send's complete output
		// remains untouched. No latest pointer participates in the Stage call.
		previous := append([]referenceOTPEnrollmentSendSnapshot(nil), want...)
		want[i].generated, want[i].empty, want[i].marked, want[i].exactMarker, want[i].output = false, true, true, true, ""
		tx = begin(f.pool.Raw())
		stage(tx, original, kernel.UserAnonymizeOTPEnrollmentSendOutputStaged)
		assertCustody(tx, want)
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal("roll back exact original-send output disposition", err)
		}
		assertCustody(f.pool.Raw(), previous)
		assertRecovery(false)

		tx = begin(f.pool.Raw())
		stage(tx, original, kernel.UserAnonymizeOTPEnrollmentSendOutputStaged)
		assertCustody(tx, want)
		if err := tx.Commit(ctx); err != nil {
			t.Fatal("commit exact original-send output disposition", err)
		}
		assertCustody(f.pool.Raw(), want)
		assertRecovery(false)

		// A separate physical connection observes only durable original state;
		// reconstruct the caller-owned transaction and retry the same original.
		reconnected, err := pgx.Connect(ctx, f.pool.Raw().Config().ConnString())
		if err != nil {
			t.Fatal("reconnect after committed original-send disposition", err)
		}
		t.Cleanup(func() {
			bounded, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = reconnected.Close(bounded)
		})
		assertCustody(reconnected, want)
		tx = begin(reconnected)
		stage(tx, original, kernel.UserAnonymizeOTPEnrollmentSendOutputStaged)
		assertCustody(tx, want)
		if err := tx.Commit(ctx); err != nil {
			t.Fatal("commit exact original retry after physical reconnect", err)
		}
		assertCustody(reconnected, want)
		if err := reconnected.Close(ctx); err != nil {
			t.Fatal("close owned retry connection", err)
		}
		assertRecovery(false)
	}
	// Keep the RED's desired disposal oracle for both original sends, alongside
	// the stronger exact-marker, sibling, receipt and retained-custody checks.
	for _, original := range s.originals {
		if observeReferenceOTPEnrollmentSendOutput(t, ctx, f.pool.Raw(), scope, original).generated {
			t.Fatal("committed enrollment-send generated output remains after selected output cleanup")
		}
	}
}
