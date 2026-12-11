//go:build integration

package passwordpostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/phone"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// Run last in the successful native phone-completion profile, after its real
// public completion, proof-free recovery, identical replay and changed-input
// denial assertions. Only privacy admission is synthetic; signup, canonical
// phone request, SMS/TOTP, risk, replacement, sessions and recovery retain their
// actual owners. No origin enumeration or consumer acknowledgement is involved.
func testNativePhoneResetCompletionOutputRecovery(t *testing.T, parent context.Context, pool *database.Pool, completion func() *PhonePasswordResetService, input phone.PasswordResetCompleteRequest, query identity.RecoveryQuery, caller authorization.DecisionContext, original phone.PasswordResetCompleteResult, preparationCalls func() int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	beforeCalls := preparationCalls()
	request, err := input.Bindings()
	if err != nil {
		t.Fatal("phone output disposition requires its genuine initiating request")
	}
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(original.CommandID))
	if err != nil || len(command) != 16 || original.CommandID != request.CommandID || original.CommandID != query.CommandID || original.Outcome != identity.CommitOutcomeCommitted || request.TenantID != query.TenantID || query.UserID == "" {
		t.Fatal("phone output disposition requires the exact genuine committed completion and recovery scope")
	}
	native := completion().read().native
	tables := strings.NewReplacer(
		"@sessions@", pgx.Identifier{native.primary.c.Session.Schema, "sessions"}.Sanitize(),
		"@resets@", pgx.Identifier{native.primary.c.Session.Schema, "password_resets"}.Sanitize(),
		"@preauth@", pgx.Identifier{native.primary.c.Session.Schema, "preauth_transactions"}.Sanitize(),
		"@risk@", pgx.Identifier{native.c.Risk.Store.Schema, "issued_evidence"}.Sanitize(),
		"@risk_windows@", pgx.Identifier{native.c.Risk.Store.Schema, "durable_counter_windows"}.Sanitize(),
		"@risk_attempts@", pgx.Identifier{native.c.Risk.Store.Schema, "durable_counter_attempts"}.Sanitize(),
	)
	var eligible bool
	if err := pool.Raw().QueryRow(ctx, tables.Replace(`SELECT j.state='committed' AND j.terminal_class='committed'
 AND j.preparation_profile=2 AND j.command_plan IS NOT NULL AND j.preparation_ciphertext IS NOT NULL
 AND j.preparation_ciphertext_generation=j.preparation_started_generation
 AND EXISTS(SELECT 1 FROM identity_password.replacements r
  WHERE (r.tenant_id,r.purpose,r.command_id)=(j.tenant_id,j.purpose,j.command_id) AND r.user_id=$3)
 AND EXISTS(SELECT 1 FROM identity.credential_replacements r
  WHERE r.tenant_id=j.tenant_id AND r.command_key=j.command_id AND r.user_id=$3)
 AND EXISTS(SELECT 1 FROM @resets@ s WHERE s.tenant_id=j.tenant_id AND s.command_id=j.command_id AND s.user_id=$3 AND s.purpose=j.purpose)
 AND EXISTS(SELECT 1 FROM phone_codes.challenges o WHERE o.tenant_id=j.tenant_id AND o.consumer_command_id=j.command_id AND o.consumer_purpose=j.purpose AND o.subject_id=$3 AND o.state='finalized')
 AND EXISTS(SELECT 1 FROM @risk@ r WHERE r.tenant_id=j.tenant_id AND r.reservation_command_id=j.command_id AND r.reservation_purpose=j.purpose AND r.user_id=$3 AND r.state='finalized')
 FROM identity.commands j WHERE j.tenant_id=$1 AND j.purpose='identity.phone.password-reset-complete' AND j.command_id=$2`),
		string(query.TenantID), command, string(query.UserID)).Scan(&eligible); err != nil || !eligible {
		t.Fatal("genuine phone completion lacks original output, replacement, SMS, risk or session custody", err)
	}
	// Registration has a native UNIQUE(tenant_id,user_id), so this is the exact
	// account's original committed predecessor, not another completion template.
	var signupCommand []byte
	if err := pool.Raw().QueryRow(ctx, `SELECT b.command_id FROM identity.registration_bindings b
 JOIN identity.commands j USING(tenant_id,purpose,command_id)
 WHERE b.tenant_id=$1 AND b.user_id=$2 AND b.purpose='identity.password.signup'
 AND j.state='committed' AND j.terminal_class='committed'`, string(query.TenantID), string(query.UserID)).Scan(&signupCommand); err != nil || len(signupCommand) != 16 {
		t.Fatal("the genuine reset subject lost its qualifying original signup", err)
	}
	scope, materialSelection := userAnonymizeMaterialPendingFixture(t, ctx, pool, password.CredentialKey{TenantID: query.TenantID, SubjectID: query.UserID}, signupCommand)
	selection := kernel.UserAnonymizePasswordResetCompletionOutputSelection{Contract: materialSelection.Contract, RetentionPolicyVersion: materialSelection.RetentionPolicyVersion}
	// The native completion fixture already installed the kernel/password phone
	// replacement histories. Install each output phase in its own transaction,
	// preserving the mandatory signup -> change -> EMAIL -> phone guard order.
	for _, source := range []migrations.Source{
		kernel.UserAnonymizeSignupOutputMigrationSource{Version: 520, ValidationVersion: 521},
		kernel.UserAnonymizePasswordChangeOutputMigrationSource{Version: 522, ValidationVersion: 523},
		kernel.UserAnonymizePasswordResetCompletionOutputMigrationSource{Version: 524, ValidationVersion: 525},
		kernel.UserAnonymizePhoneResetCompletionOutputMigrationSource{Version: 526, ValidationVersion: 527},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal("load the additive native phone output history", err)
		}
		for _, migration := range history {
			func() {
				tx, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback(ctx) }()
				if _, err := tx.Exec(ctx, migration.UpSQL()); err != nil {
					t.Fatal("install the additive native phone output phase", err)
				}
				if err := tx.Commit(ctx); err != nil {
					t.Fatal(err)
				}
			}()
		}
	}
	_, flowID, _, err := request.Flow.Bindings()
	if err != nil {
		t.Fatal("the genuine phone completion lost its original browser scope")
	}
	args := []any{string(query.TenantID), command, string(query.UserID), flowID}
	snapshotSQL := tables.Replace(nativePhoneResetCompletionOutputCustodySQL)
	// Only database-side hashes are saved and compared. The test receives
	// booleans, never retained secrets, verifier/proof bytes or their hashes.
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.identity_test_phone_reset_completion_output_custody AS `+snapshotSQL, args...); err != nil {
		t.Fatal("save bounded database-side phone completion custody", err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if _, err := pool.Raw().Exec(cleanup, `DROP TABLE public.identity_test_phone_reset_completion_output_custody`); err != nil {
			t.Error("remove disposable phone completion comparison hashes", err)
		}
	}()
	assertCustody := func(wantOriginalOutput bool) {
		t.Helper()
		var retained, sameOutput bool
		if err := pool.Raw().QueryRow(ctx, `WITH current AS (`+snapshotSQL+`)
 SELECT current.retained=original.retained,current.output=original.output
 FROM current CROSS JOIN public.identity_test_phone_reset_completion_output_custody original`, args...).Scan(&retained, &sameOutput); err != nil || !retained || sameOutput != wantOriginalOutput || preparationCalls() != beforeCalls {
			t.Fatal("phone output disposition or retry changed original receipt, custody, effects or preparation count", err)
		}
	}
	stage := func(commit bool) kernel.UserAnonymizePasswordResetCompletionOutputResult {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
			defer stop()
			_ = tx.Rollback(cleanup)
		}()
		result, err := kernel.StageUserAnonymizePhoneResetCompletionOutputErasure(ctx, tx, scope, original.CommandID, selection)
		if err != nil {
			t.Fatal("stage the exact genuine phone completion output disposition", err)
		}
		if commit {
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}
		return result
	}
	if held := stage(true); held.Status != kernel.UserAnonymizePasswordResetCompletionOutputHeld {
		t.Fatal("current hold did not preserve genuine phone completion output")
	}
	assertCustody(true)
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal("release the synthetic privacy fixture's current hold", err)
	}
	if staged := stage(false); staged.Status != kernel.UserAnonymizePasswordResetCompletionOutputStaged {
		t.Fatal("genuine phone completion output was not staged")
	}
	assertCustody(true)
	if committed := stage(true); committed.Status != kernel.UserAnonymizePasswordResetCompletionOutputStaged {
		t.Fatal("genuine phone completion output disposition did not commit")
	}
	assertErased := func() {
		t.Helper()
		var erased bool
		if err := pool.Raw().QueryRow(ctx, `SELECT preparation_ciphertext IS NULL AND preparation_ciphertext_generation IS NULL
 AND password_reset_output_erased_cascade_id=$3 AND password_reset_output_erased_generation=1
 FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.phone.password-reset-complete' AND command_id=$2`,
			string(scope.TenantID), command, string(scope.CascadeID)).Scan(&erased); err != nil || !erased {
			t.Fatal("committed phone output lost its exact pending cascade marker", err)
		}
		assertCustody(false)
	}
	assertErased()
	for range 2 {
		if replayed := stage(true); replayed.Status != kernel.UserAnonymizePasswordResetCompletionOutputStaged {
			t.Fatal("exact phone output disposition retry lost the original marker")
		}
		// Reconstruct the public service on every call. Initiation still needs
		// the disposed preparation, whereas authorized recovery takes no proof,
		// SMS/TOTP, browser credential or replacement password.
		retried, err := completion().PasswordResetComplete(ctx, input)
		if !errors.As(err, new(identity.UnavailableError)) || retried.CommandID != original.CommandID || retried.Outcome != identity.CommitOutcomeUnknown || retried.CredentialVersion != 0 || retried.SessionsRevoked {
			t.Fatal("initiating phone retry did not fail closed on disposed preparation", err)
		}
		assertErased()
		recovered, err := completion().RecoverPasswordResetComplete(ctx, query, caller)
		if err != nil || recovered != original {
			t.Fatal("fresh authorized proof-free phone recovery lost its exact original receipt", err)
		}
		assertErased()
	}
}

const nativePhoneResetCompletionOutputCustodySQL = `SELECT sha256(convert_to(jsonb_build_object(
 'command',to_jsonb(j)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation','password_reset_output_erased_cascade_id','password_reset_output_erased_generation'],
 'claim',(SELECT to_jsonb(c) FROM identity.identity_command_id_claims c WHERE c.tenant_id=$1 AND c.command_id=$2),
 'kernel_replacement',(SELECT to_jsonb(r) FROM identity.credential_replacements r WHERE r.tenant_id=$1 AND r.command_key=$2),
 'native_replacement',(SELECT to_jsonb(r) FROM identity_password.replacements r WHERE r.tenant_id=$1 AND r.command_id=$2),
 'material',(SELECT jsonb_agg(to_jsonb(p) ORDER BY p.credential_id) FROM identity_password.credentials p WHERE p.tenant_id=$1 AND p.user_id=$3),
 'references',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.credential_id) FROM identity.credential_references c WHERE c.tenant_id=$1 AND c.user_id=$3),
 'proofs',(SELECT jsonb_agg(to_jsonb(p) ORDER BY p.capability_id) FROM public.capability_identity_one_use p WHERE p.tenant_id=$1 AND p.subject_id=$3),
 'sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY to_jsonb(s)::text) FROM @sessions@ s WHERE s.tenant_id=$1 AND s.user_id=$3),
 'reset_effect',(SELECT to_jsonb(r) FROM @resets@ r WHERE r.tenant_id=$1 AND r.command_id=$2),
 'browser',(SELECT to_jsonb(p) FROM @preauth@ p WHERE p.tenant_id=$1 AND p.flow_id=$4),
 'sms',(SELECT jsonb_agg(to_jsonb(o) ORDER BY o.challenge_id) FROM phone_codes.challenges o WHERE o.tenant_id=$1 AND o.consumer_command_id=$2),
 'phone_request',(SELECT to_jsonb(c) FROM identity.commands c JOIN phone_codes.challenges o ON (o.tenant_id,o.issue_command_purpose,o.issue_command_id)=(c.tenant_id,c.purpose,c.command_id) WHERE o.tenant_id=$1 AND o.consumer_command_id=$2),
 'phone',(SELECT jsonb_agg(to_jsonb(p) ORDER BY p.identifier_id) FROM identity.identifiers p WHERE p.tenant_id=$1 AND p.user_id=$3 AND p.kind='phone'),
 'totp',(SELECT jsonb_agg(to_jsonb(f) ORDER BY f.factor_id) FROM identity_mfa.totp_factors f WHERE f.tenant_id=$1 AND f.user_id=$3),
 'factor_authority',(SELECT to_jsonb(f) FROM identity_mfa.factor_authorities f WHERE f.tenant_id=$1 AND f.user_id=$3),
 'risk',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.record_id) FROM @risk@ r WHERE r.tenant_id=$1 AND r.user_id=$3),
 'risk_windows',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.operation,r.phase,r.dimension,r.root_key) FROM @risk_windows@ r WHERE r.namespace='phone-recovery' AND r.tenant_id=$1),
 'risk_attempts',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.attempt_digest) FROM @risk_attempts@ r WHERE r.namespace='phone-recovery' AND r.tenant_id=$1),
 'audit',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM audit.identity_command_bindings a WHERE a.command_id=$2),
 'audit_records',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM audit.records a JOIN audit.identity_command_bindings b ON b.event_id=a.record_id WHERE b.command_id=$2),
 'events',(SELECT jsonb_agg(to_jsonb(e) ORDER BY to_jsonb(e)::text) FROM public.identity_outbox_bindings e WHERE e.command_id=$2),
 'user',(SELECT to_jsonb(u)-ARRAY['legal_hold','legal_hold_version'] FROM identity.users u WHERE u.tenant_id=$1 AND u.user_id=$3),
 'cascades',(SELECT jsonb_agg(to_jsonb(a) ORDER BY a.cascade_id,a.generation) FROM identity.user_anonymize_cascades a WHERE a.tenant_id=$1 AND a.user_id=$3),
 'consumers',(SELECT jsonb_agg(to_jsonb(m) ORDER BY m.cascade_id,m.generation,m.ordinal) FROM identity.user_anonymize_consumers m JOIN identity.user_anonymize_cascades a USING(tenant_id,cascade_id,generation) WHERE a.tenant_id=$1 AND a.user_id=$3)
 )::text,'UTF8')) AS retained,
 sha256(convert_to(jsonb_build_array(j.preparation_ciphertext,j.preparation_ciphertext_generation)::text,'UTF8')) AS output
 FROM identity.commands j WHERE j.tenant_id=$1 AND j.purpose='identity.phone.password-reset-complete' AND j.command_id=$2`
