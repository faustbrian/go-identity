//go:build integration

package passwordintegration_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	passworddb "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
)

// The caller supplies the real committed native change and reconstructed
// service. Only pending privacy admission is synthetic disposable setup; the
// original generated output, replacement, keyed retry and recovery are real.
func testNativePasswordChangeOutputErasure(t *testing.T, parent context.Context, pool *database.Pool, service *passworddb.KeyedPasswordChangeService, request passworddb.PasswordChangeRequest, key identity.IdempotencyKey, query identity.RecoveryQuery, original passworddb.PasswordChangeResult, calls *atomic.Int64) {
	t.Helper()
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	command, err := base64.RawURLEncoding.DecodeString(string(original.CommandID))
	if err != nil || len(command) != 16 || original.CommandID != query.CommandID || original.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("output erasure requires the exact genuine committed native change")
	}
	var committed, outputPresent, provenanceMatches, inputPresent, replacementPresent bool
	err = pool.Raw().QueryRow(ctx, `SELECT
 j.state='committed' AND j.terminal_class='committed',
 j.preparation_ciphertext IS NOT NULL AND COALESCE(octet_length(j.preparation_ciphertext)>0,false),
 COALESCE(j.preparation_ciphertext_generation=j.preparation_started_generation,false),
 EXISTS(SELECT 1 FROM identity.request_key_mappings m WHERE m.tenant_id=j.tenant_id AND m.command_id=j.command_id AND m.request_preparation_ciphertext IS NOT NULL),
 EXISTS(SELECT 1 FROM identity.credential_replacements r WHERE r.tenant_id=j.tenant_id AND r.command_key=j.command_id AND r.user_id=$3)
 AND EXISTS(SELECT 1 FROM identity_password.replacements r WHERE (r.tenant_id,r.purpose,r.command_id)=(j.tenant_id,j.purpose,j.command_id) AND r.user_id=$3)
 FROM identity.commands j WHERE j.tenant_id=$1 AND j.purpose='identity.password.change' AND j.command_id=$2`,
		string(request.TenantID), command, string(query.UserID)).Scan(&committed, &outputPresent, &provenanceMatches, &inputPresent, &replacementPresent)
	if err != nil || !committed || !outputPresent || !provenanceMatches || !inputPresent || !replacementPresent {
		t.Fatal("genuine native change lacks original output, provenance, input or replacement custody")
	}

	scope, selection := nativePasswordChangeOutputPendingFixture(t, ctx, pool, query.UserID, request.TenantID, command)
	for _, source := range []migrations.Source{
		kernel.UserAnonymizeSignupOutputMigrationSource{Version: 504, ValidationVersion: 505},
		kernel.UserAnonymizePasswordChangeOutputMigrationSource{Version: 506, ValidationVersion: 507},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal("load the optional native output disposition suffix", err)
		}
		for _, migration := range history {
			if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("install the optional native output disposition suffix", err)
			}
		}
	}

	// Retain only comparison digests inside this disposable database. No generated
	// ciphertext, request input, receipt or verifier bytes enter test diagnostics.
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.identity_test_password_change_output_custody AS `+nativePasswordChangeOutputSnapshotSQL,
		string(request.TenantID), command, string(original.CommandID), string(query.UserID)); err != nil {
		t.Fatal("save database-side native change custody", err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if _, err := pool.Raw().Exec(cleanup, `DROP TABLE public.identity_test_password_change_output_custody`); err != nil {
			t.Error("remove disposable native change comparison digests", err)
		}
	}()
	assertCustody := func(wantOriginalOutput bool) {
		t.Helper()
		var retained, sameOutput bool
		err := pool.Raw().QueryRow(ctx, `WITH current AS (`+nativePasswordChangeOutputSnapshotSQL+`)
 SELECT current.retained=original.retained,current.output=original.output
 FROM current CROSS JOIN public.identity_test_password_change_output_custody original`,
			string(request.TenantID), command, string(original.CommandID), string(query.UserID)).Scan(&retained, &sameOutput)
		if err != nil || !retained || sameOutput != wantOriginalOutput {
			t.Fatal("output disposition changed retained input, receipt, replacement, material or effects")
		}
	}
	stage := func(selected identity.CommandID, commit bool) (kernel.UserAnonymizePasswordChangeOutputResult, error) {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal("begin caller-owned native change output disposition", err)
		}
		defer func() {
			cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
			defer stop()
			_ = tx.Rollback(cleanup)
		}()
		result, err := kernel.StageUserAnonymizePasswordChangeOutputErasure(ctx, tx, scope, selected, selection)
		if err != nil || !commit {
			return result, err
		}
		if err := tx.Commit(ctx); err != nil {
			return kernel.UserAnonymizePasswordChangeOutputResult{}, err
		}
		return result, nil
	}
	beforeCalls := calls.Load()
	for range 2 {
		held, err := stage(original.CommandID, true)
		if err != nil || held.Status != kernel.UserAnonymizePasswordChangeOutputHeld {
			t.Fatal("current lawful hold did not retain the genuine original output", err)
		}
		assertCustody(true)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal("release the synthetic admission fixture's lawful hold", err)
	}
	staged, err := stage(original.CommandID, false)
	if err != nil || staged.Status != kernel.UserAnonymizePasswordChangeOutputStaged {
		t.Fatal("exact admitted work did not stage native change output erasure", err)
	}
	assertCustody(true)
	committedOutput, err := stage(original.CommandID, true)
	if err != nil || committedOutput != staged {
		t.Fatal("fresh admitted work did not commit the staged native output disposition", err)
	}
	assertErased := func() {
		t.Helper()
		var erased, denied bool
		err := pool.Raw().QueryRow(ctx, `SELECT
 j.preparation_ciphertext IS NULL AND j.preparation_ciphertext_generation IS NULL
 AND j.password_change_output_erased_cascade_id=$3 AND j.password_change_output_erased_generation=$4::numeric,
 u.status='suspended' AND u.privacy_disposition='anonymization-pending'
 AND NOT EXISTS(SELECT 1 FROM reauth_sessions.sessions s WHERE s.tenant_id=u.tenant_id AND s.user_id=u.user_id AND s.state='active')
 FROM identity.commands j JOIN identity.users u ON u.tenant_id=j.tenant_id AND u.user_id=$5
 WHERE j.tenant_id=$1 AND j.purpose='identity.password.change' AND j.command_id=$2`,
			string(scope.TenantID), command, string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), string(scope.UserID)).Scan(&erased, &denied)
		if err != nil || !erased || !denied || calls.Load() != beforeCalls {
			t.Fatalf("native output disposition mismatch: read_failed=%t erased=%t denied=%t no_repeated_preparation=%t", err != nil, erased, denied, calls.Load() == beforeCalls)
		}
		assertCustody(false)
	}
	assertErased()
	for range 2 {
		repeated, err := stage(original.CommandID, true)
		if err != nil || repeated != committedOutput {
			t.Fatal("exact marker retry lost its original native output disposition", err)
		}
		assertErased()
	}
	absentCommand, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	absent, err := stage(absentCommand, true)
	if err != nil || absent.Status != kernel.UserAnonymizePasswordChangeOutputAbsent {
		t.Fatal("an absent exact command did not remain absent", err)
	}
	assertErased()
	replayed, err := service.Change(ctx, request, key)
	if err != nil || replayed != original || calls.Load() != beforeCalls {
		t.Fatal("ordinary keyed native change retry lost its original receipt or repeated preparation", err)
	}
	recovered, err := service.Recover(ctx, query, request.Caller)
	if err != nil || recovered != original || calls.Load() != beforeCalls {
		t.Fatal("authorized code-free native change recovery lost its original receipt or repeated preparation", err)
	}
	assertErased()
}

// This setup is an explicitly synthetic pending admission, not a second native
// anonymization implementation. It never replaces the genuine change journal,
// request input, generated ciphertext, credential replacement or recovery.
func nativePasswordChangeOutputPendingFixture(t *testing.T, ctx context.Context, pool *database.Pool, user identity.UserID, tenant identity.TenantID, originalCommand []byte) (kernel.UserAnonymizeCascadeScope, kernel.UserAnonymizePasswordChangeOutputSelection) {
	t.Helper()
	privacy := kernel.PrivacyExportMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 500}
	fence := kernel.UserAnonymizeFenceMigrationSource{Base: privacy, Version: 501, ValidationVersion: 502}
	history, err := (kernel.UserAnonymizeCascadeMigrationSource{Base: fence, Version: 503}).Load(ctx)
	if err != nil {
		t.Fatal("load the pending native anonymization schema", err)
	}
	for _, migration := range history {
		if migration.Version() >= 500 {
			if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("install the pending native anonymization schema", err)
			}
		}
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	command, err := base64.RawURLEncoding.DecodeString(string(id))
	if err != nil {
		t.Fatal(err)
	}
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	// Canonical protocol-v1 CBOR for lifecycle effect index zero, as used by
	// the native signup-output fixture. This is not an erasure acknowledgement.
	event := sha256.Sum256([]byte("\xa4eclassilifecycleeindex\x00gprofileuidentity-effect-id-v1jcommand_idv" + string(id)))
	selection := kernel.UserAnonymizePasswordChangeOutputSelection{Contract: kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{37}}, RetentionPolicyVersion: 1}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		_ = tx.Rollback(cleanup)
	}()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT $1,tenant_id,'identity.user.anonymize',fingerprint,fingerprint_key_version,safe_fields
 FROM identity.identity_command_id_claims WHERE tenant_id=$2 AND command_id=$3`, []any{command, string(tenant), originalCommand}},
		{`INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at)
 SELECT $1,tenant_id,'identity.user.anonymize',state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at
 FROM identity.commands WHERE tenant_id=$2 AND purpose='identity.password.change' AND command_id=$3`, []any{command, string(tenant), originalCommand}},
		{`UPDATE identity.users SET status='suspended',privacy_disposition='anonymization-pending',version=version+1,authority_version=authority_version+1,privacy_epoch=privacy_epoch+1,legal_hold=true
 WHERE tenant_id=$1 AND user_id=$2`, []any{string(tenant), string(user)}},
		{`INSERT INTO identity.user_anonymize_cascades(tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 SELECT tenant_id,$3,1,user_id,$4,'identity.user.anonymize','identity-lifecycle-consumers-v1',$5,version-1,version,authority_version-1,authority_version,privacy_epoch-1,privacy_epoch,true,legal_hold_version,1,$6,'identity.anonymization_requested.v1',1,transaction_timestamp(),transaction_timestamp()+interval '1 hour','pending'
 FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, []any{string(tenant), string(user), string(cascade), command, selection.Contract.Fingerprint[:], hex.EncodeToString(event[:])}},
		{`INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 VALUES($1,$2,1,0,'identity/password',1,$3)`, []any{string(tenant), string(cascade), selection.Contract.Fingerprint[:]}},
	} {
		tag, err := tx.Exec(ctx, statement.sql, statement.args...)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatal("seed the exact synthetic pending native change admission", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit the synthetic pending native change admission", err)
	}
	return kernel.UserAnonymizeCascadeScope{TenantID: tenant, UserID: user, CascadeID: cascade, Generation: 1}, selection
}

const nativePasswordChangeOutputSnapshotSQL = `SELECT sha256(convert_to(jsonb_build_object(
 'command',to_jsonb(j)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation','password_change_output_erased_cascade_id','password_change_output_erased_generation'],
 'input',(SELECT to_jsonb(m) FROM identity.request_key_mappings m WHERE m.tenant_id=$1 AND m.command_id=$2),
 'kernel_replacement',(SELECT to_jsonb(r) FROM identity.credential_replacements r WHERE r.tenant_id=$1 AND r.command_id=$3),
 'native_replacement',(SELECT to_jsonb(r) FROM identity_password.replacements r WHERE r.tenant_id=$1 AND r.command_id=$2),
 'material',(SELECT jsonb_agg(to_jsonb(p) ORDER BY p.credential_id) FROM identity_password.credentials p WHERE p.tenant_id=$1 AND p.user_id=$4),
 'references',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.credential_id) FROM identity.credential_references c WHERE c.tenant_id=$1 AND c.user_id=$4),
 'proof',(SELECT to_jsonb(p) FROM identity_password.reauthentication_records p WHERE p.tenant_id=$1 AND p.consumed_command_id=$2),
 'counters',(SELECT jsonb_agg(to_jsonb(c) ORDER BY to_jsonb(c)::text) FROM password_risk.counter_snapshots c WHERE c.command_id=$2),
 'audit',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM audit.identity_command_bindings a WHERE a.command_id=$2),
 'events',(SELECT jsonb_agg(to_jsonb(e) ORDER BY to_jsonb(e)::text) FROM public.identity_outbox_bindings e WHERE e.command_id=$2)
 )::text,'UTF8')) AS retained,sha256(convert_to(jsonb_build_array(j.preparation_ciphertext,j.preparation_ciphertext_generation)::text,'UTF8')) AS output
 FROM identity.commands j WHERE j.tenant_id=$1 AND j.purpose='identity.password.change' AND j.command_id=$2`
