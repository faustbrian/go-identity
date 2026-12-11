//go:build integration

package passwordpostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// Run after the real public completion, exact retry, login and reset-request
// assertions. Only privacy admission is synthetic: the preceding delivery
// fixture already left this account pending. Proof, output, receipt, material
// replacement and both public service entry points retain their real owners.
func testNativeResetCompletionOutputRecovery(t *testing.T, parent context.Context, pool *database.Pool, service *ResetService, request password.ResetCompleteRequest, query identity.RecoveryQuery, original password.ResetCompleteResult, preparationCalls func() int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	command, err := base64.RawURLEncoding.DecodeString(string(original.CommandID))
	if err != nil || len(command) != 16 || original.CommandID != request.CommandID || original.CommandID != query.CommandID || original.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("output disposition requires the exact genuine committed reset completion")
	}
	var eligible bool
	if err := pool.Raw().QueryRow(ctx, `SELECT j.state='committed' AND j.terminal_class='committed'
 AND j.preparation_profile=2 AND j.command_plan IS NOT NULL AND j.preparation_ciphertext IS NOT NULL
 AND j.preparation_ciphertext_generation=j.preparation_started_generation
 AND EXISTS(SELECT 1 FROM identity_password.replacements r
 WHERE (r.tenant_id,r.purpose,r.command_id)=(j.tenant_id,j.purpose,j.command_id) AND r.user_id=$3)
 AND EXISTS(SELECT 1 FROM identity.credential_replacements r
 WHERE r.tenant_id=j.tenant_id AND r.command_key=j.command_id AND r.user_id=$3)
 AND EXISTS(SELECT 1 FROM identity_password.credentials p WHERE p.tenant_id=j.tenant_id AND p.user_id=$3)
 FROM identity.commands j WHERE j.tenant_id=$1 AND j.purpose='identity.password.reset-complete' AND j.command_id=$2`,
		string(request.TenantID), command, string(query.UserID)).Scan(&eligible); err != nil || !eligible {
		t.Fatal("genuine reset completion lacks original output, provenance, replacement or current material")
	}
	selection := kernel.UserAnonymizePasswordResetCompletionOutputSelection{
		Contract: kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{37}}, RetentionPolicyVersion: 1,
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: request.TenantID, UserID: query.UserID, Generation: 1}
	var cascade string
	if err := pool.Raw().QueryRow(ctx, `SELECT a.cascade_id FROM identity.user_anonymize_cascades a
 JOIN identity.user_anonymize_consumers m USING(tenant_id,cascade_id,generation)
 JOIN identity.users u ON (u.tenant_id,u.user_id)=(a.tenant_id,a.user_id)
 WHERE a.tenant_id=$1 AND a.user_id=$2 AND a.generation=1 AND a.state='pending'
 AND a.retention_policy_version=1 AND m.consumer_id='identity/password' AND m.contract_version=1
 AND m.contract_fingerprint=$3 AND u.status='suspended' AND u.privacy_disposition='anonymization-pending'
 AND NOT u.legal_hold AND u.version=a.user_version AND u.authority_version=a.authority_version`,
		string(scope.TenantID), string(scope.UserID), selection.Contract.Fingerprint[:]).Scan(&cascade); err != nil {
		t.Fatal("preceding synthetic privacy admission is not the exact pending reset subject", err)
	}
	scope.CascadeID, err = identity.ParseCascadeID(cascade)
	if err != nil {
		t.Fatal("pending fixture lost its cascade identity")
	}
	for _, suffix := range []struct {
		column string
		source migrations.Source
	}{
		{"signup_output_erased_cascade_id", kernel.UserAnonymizeSignupOutputMigrationSource{Version: 520, ValidationVersion: 521}},
		{"password_change_output_erased_cascade_id", kernel.UserAnonymizePasswordChangeOutputMigrationSource{Version: 522, ValidationVersion: 523}},
		{"password_reset_output_erased_cascade_id", kernel.UserAnonymizePasswordResetCompletionOutputMigrationSource{Version: 524, ValidationVersion: 525}},
	} {
		var installed bool
		if err := pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM information_schema.columns
 WHERE table_schema='identity' AND table_name='commands' AND column_name=$1)`, suffix.column).Scan(&installed); err != nil {
			t.Fatal("inspect the optional native output suffix", err)
		}
		if installed {
			continue
		}
		history, err := suffix.source.Load(ctx)
		if err != nil {
			t.Fatal("load the additive native output suffix", err)
		}
		for _, migration := range history {
			func() {
				tx, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback(ctx) }()
				if _, err := tx.Exec(ctx, migration.UpSQL()); err != nil {
					t.Fatal("install the additive native output suffix", err)
				}
				if err := tx.Commit(ctx); err != nil {
					t.Fatal(err)
				}
			}()
		}
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+1
 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal("enable the synthetic privacy fixture's current hold", err)
	}

	snapshotSQL := strings.ReplaceAll(nativeResetCompletionOutputCustodySQL, "@sessions@", pgx.Identifier{service.config().Session.Schema, "sessions"}.Sanitize())
	snapshotSQL = strings.ReplaceAll(snapshotSQL, "@resets@", pgx.Identifier{service.config().Session.Schema, "password_resets"}.Sanitize())
	// Keep comparison digests in the disposable database. Secret/proof, verifier,
	// receipt and generated ciphertext bytes never enter test diagnostics.
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.identity_test_reset_completion_output_custody AS `+snapshotSQL,
		string(request.TenantID), command, string(query.UserID)); err != nil {
		t.Fatal("save database-side reset completion custody digests", err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if _, err := pool.Raw().Exec(cleanup, `DROP TABLE public.identity_test_reset_completion_output_custody`); err != nil {
			t.Error("remove disposable reset completion comparison digests", err)
		}
	}()
	beforeCalls := preparationCalls()
	assertCustody := func(wantOriginalOutput bool) {
		t.Helper()
		var retained, sameOutput bool
		if err := pool.Raw().QueryRow(ctx, `WITH current AS (`+snapshotSQL+`)
 SELECT current.retained=original.retained,current.output=original.output
 FROM current CROSS JOIN public.identity_test_reset_completion_output_custody original`,
			string(request.TenantID), command, string(query.UserID)).Scan(&retained, &sameOutput); err != nil || !retained || sameOutput != wantOriginalOutput || preparationCalls() != beforeCalls {
			t.Fatal("reset output disposition or retry changed receipt, proof, verifier, replacement, effects or preparation count")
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
		result, err := kernel.StageUserAnonymizePasswordResetCompletionOutputErasure(ctx, tx, scope, original.CommandID, selection)
		if err != nil {
			t.Fatal("stage the exact native reset completion output disposition", err)
		}
		if commit {
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}
		return result
	}
	if held := stage(true); held.Status != kernel.UserAnonymizePasswordResetCompletionOutputHeld {
		t.Fatal("current hold did not preserve the genuine reset completion output")
	}
	assertCustody(true)
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal("release the synthetic privacy fixture's current hold", err)
	}
	if staged := stage(false); staged.Status != kernel.UserAnonymizePasswordResetCompletionOutputStaged {
		t.Fatal("exact native reset output was not staged")
	}
	assertCustody(true)
	if committed := stage(true); committed.Status != kernel.UserAnonymizePasswordResetCompletionOutputStaged {
		t.Fatal("exact native reset output disposition did not commit")
	}
	assertErased := func() {
		t.Helper()
		var erased bool
		if err := pool.Raw().QueryRow(ctx, `SELECT preparation_ciphertext IS NULL AND preparation_ciphertext_generation IS NULL
 AND password_reset_output_erased_cascade_id=$3 AND password_reset_output_erased_generation=1
 FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.password.reset-complete' AND command_id=$2`,
			string(scope.TenantID), command, string(scope.CascadeID)).Scan(&erased); err != nil || !erased {
			t.Fatal("committed native reset output lost its exact pending cascade marker")
		}
		assertCustody(false)
	}
	assertErased()
	for range 2 {
		if replayed := stage(true); replayed.Status != kernel.UserAnonymizePasswordResetCompletionOutputStaged {
			t.Fatal("exact output disposition retry lost the original marker")
		}
		// Initiation still needs the erased preparation; it must not regenerate
		// it or fabricate a new successful result from the supplied proof/password.
		retried, err := service.ResetComplete(ctx, request)
		if !errors.As(err, new(identity.UnavailableError)) || retried.CommandID != original.CommandID || retried.Outcome != identity.CommitOutcomeUnknown || retried.CredentialVersion != 0 || retried.SessionsRevoked {
			t.Fatal("initiating retry did not fail closed on disposed native reset preparation")
		}
		assertErased()
		// This public API accepts only original scope and current authorization,
		// not the proof or password retained by the initiating request above.
		recovered, err := service.RecoverResetComplete(ctx, query, request.Caller)
		if err != nil || recovered != original {
			t.Fatal("authorized proof-free reset recovery lost its exact original committed receipt", err)
		}
		assertErased()
	}
}

const nativeResetCompletionOutputCustodySQL = `SELECT sha256(convert_to(jsonb_build_object(
 'command',to_jsonb(j)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation','password_reset_output_erased_cascade_id','password_reset_output_erased_generation'],
 'claim',(SELECT to_jsonb(c) FROM identity.identity_command_id_claims c WHERE c.tenant_id=$1 AND c.command_id=$2),
 'kernel_replacement',(SELECT to_jsonb(r) FROM identity.credential_replacements r WHERE r.tenant_id=$1 AND r.command_key=$2),
 'native_replacement',(SELECT to_jsonb(r) FROM identity_password.replacements r WHERE r.tenant_id=$1 AND r.command_id=$2),
 'material',(SELECT jsonb_agg(to_jsonb(p) ORDER BY p.credential_id) FROM identity_password.credentials p WHERE p.tenant_id=$1 AND p.user_id=$3),
 'references',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.credential_id) FROM identity.credential_references c WHERE c.tenant_id=$1 AND c.user_id=$3),
 'proofs',(SELECT jsonb_agg(to_jsonb(p) ORDER BY p.capability_id) FROM public.capability_identity_one_use p WHERE p.tenant_id=$1 AND p.subject_id=$3),
 'sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY to_jsonb(s)::text) FROM @sessions@ s WHERE s.tenant_id=$1 AND s.user_id=$3),
 'reset_effect',(SELECT to_jsonb(r) FROM @resets@ r WHERE r.tenant_id=$1 AND r.command_id=$2),
 'audit',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM audit.identity_command_bindings a WHERE a.command_id=$2),
 'audit_records',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM audit.records a JOIN audit.identity_command_bindings b ON b.event_id=a.record_id WHERE b.command_id=$2),
 'events',(SELECT jsonb_agg(to_jsonb(e) ORDER BY to_jsonb(e)::text) FROM public.identity_outbox_bindings e WHERE e.command_id=$2),
 'user',(SELECT to_jsonb(u)-ARRAY['legal_hold','legal_hold_version'] FROM identity.users u WHERE u.tenant_id=$1 AND u.user_id=$3),
 'cascades',(SELECT jsonb_agg(to_jsonb(a) ORDER BY a.cascade_id,a.generation) FROM identity.user_anonymize_cascades a WHERE a.tenant_id=$1 AND a.user_id=$3),
 'consumers',(SELECT jsonb_agg(to_jsonb(m) ORDER BY m.cascade_id,m.generation,m.ordinal) FROM identity.user_anonymize_consumers m JOIN identity.user_anonymize_cascades a USING(tenant_id,cascade_id,generation) WHERE a.tenant_id=$1 AND a.user_id=$3)
 )::text,'UTF8')) AS retained,
 sha256(convert_to(jsonb_build_array(j.preparation_ciphertext,j.preparation_ciphertext_generation)::text,'UTF8')) AS output
 FROM identity.commands j WHERE j.tenant_id=$1 AND j.purpose='identity.password.reset-complete' AND j.command_id=$2`
