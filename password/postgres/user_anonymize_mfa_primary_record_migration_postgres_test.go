//go:build integration

package passwordpostgres_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	passworddb "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

// Synthetic owned rows prove the physical rollout only. They are not signed
// password evidence, canonical continuation scope or native workflow recovery.
func TestUserAnonymizeMFAPrimaryRecordMigrationPopulatedUpgrade(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	dsn, directory := os.Getenv("IDENTITY_POSTGRES_TEST_DSN"), os.Getenv("IDENTITY_POSTGRES_TEST_DATA_DIRECTORY")
	config, err := pgx.ParseConfig(dsn)
	if err != nil || dsn == "" || config.Host != "127.0.0.1" || config.Database != "identity_test" || !filepath.IsAbs(directory) {
		t.Fatal("explicit task-owned loopback cluster required")
	}
	admin, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal("task-owned cluster unavailable")
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := admin.Close(bounded); err != nil {
			t.Error("fixture administration cleanup failed")
		}
	})
	var actualDirectory string
	if err := admin.QueryRow(ctx, "SHOW data_directory").Scan(&actualDirectory); err != nil || actualDirectory != directory {
		t.Fatal("cluster is not the exact owned fixture")
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal("fixture database identity unavailable")
	}
	quoted := pgx.Identifier{"mfa_primary_rollout_" + string(id)}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+quoted); err != nil {
		t.Fatal("isolated migration database creation failed")
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if _, err := admin.Exec(bounded, "DROP DATABASE "+quoted); err != nil {
			t.Error("isolated migration database cleanup failed")
		}
	})
	config.Database = "mfa_primary_rollout_" + string(id)
	db := stdlib.OpenDB(*config)
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error("migration connection cleanup failed")
		}
	})
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal("native migration backend unavailable")
	}
	install := func(source migrations.Source, target *migrationdb.Backend) {
		t.Helper()
		runner, err := migrations.NewRunner(source, target)
		if err != nil {
			t.Fatal("native migration history rejected", err)
		}
		if _, err := runner.Up(ctx); err != nil {
			t.Fatal("native migration install failed", err)
		}
	}
	kernelHistory := kernel.CredentialReplacementMigrationSource{Base: kernel.CredentialMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 11}, Version: 12}
	install(kernelHistory, backend)
	passwordBackend, err := backend.ForNamespace("identity_password")
	if err != nil {
		t.Fatal("password migration namespace unavailable")
	}
	// Exercise the real single-ledger upgrade from a previously installed
	// completed-signin disposal, including its selected discovery index.
	signinOrigins := passworddb.UserAnonymizeSigninRecordOriginsMigrationSource{Base: passworddb.MigrationSource{}, Version: 76}
	signinRecords := passworddb.UserAnonymizeSigninRecordMigrationSource{Base: signinOrigins, AddVersion: 77, ValidateVersion: 78, CutoverVersion: 79}
	install(signinRecords, passwordBackend)
	mfaBackend, err := backend.ForNamespace("identity_mfa")
	if err != nil {
		t.Fatal("MFA migration namespace unavailable")
	}
	mfaHistory := mfapg.PasswordContinuationMigrationSource{Base: mfapg.ContinuationMigrationSource{Base: mfapg.MigrationSource{Version: 1}, Version: 2}, Version: 3}
	install(mfaHistory, mfaBackend)
	conn, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal("owned storage unavailable")
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := conn.Close(bounded); err != nil {
			t.Error("fixture storage cleanup failed")
		}
	})
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := conn.Exec(ctx, sql, args...); err != nil {
			t.Fatal("ordinary storage fixture rejected", err)
		}
	}
	command := func(purpose string) (string, []byte) {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal("fixture command unavailable")
		}
		wire, err := base64.RawURLEncoding.Strict().DecodeString(string(id))
		if err != nil {
			t.Fatal("fixture command invalid")
		}
		exec(`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,'tenant-a',$2,$3,1,decode('01','hex'))`, wire, purpose, make([]byte, 32))
		exec(`INSERT INTO identity.commands(tenant_id,purpose,command_id) VALUES('tenant-a',$1,$2)`, purpose, wire)
		return string(id), wire
	}
	for _, user := range []string{"user-a", "user-b"} {
		exec(`INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant-a',$1,'active',1)`, user)
		_, signup := command("identity.password.signup")
		exec(`INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 VALUES('tenant-a',$1,1,1,$2,'identity.password.signup')`, user, signup)
	}
	insert := func(user string) string {
		t.Helper()
		proof, original := command("identity.password.signin")
		payload := []byte("synthetic-owned-mfa-primary-" + proof)
		digest := sha256.Sum256(payload)
		exec(`INSERT INTO identity_password.mfa_primary_records(proof_id,tenant_id,user_id,command_id,purpose,record_digest,record)
 VALUES($1,'tenant-a',$2,$3,'identity.password.signin',$4,$5)`, proof, user, original, digest[:], payload)
		exec(`INSERT INTO identity_mfa.continuations(tenant_id,continuation_id,user_id,source_preauth_id,origin_command_id,origin_purpose,
 origin_fingerprint,origin_generation,scope_digest,original_scope,state,version,max_attempts,attempts_remaining,issued_at,expires_at)
 VALUES('tenant-a',$1,$2,$1,$3,'identity.password.signin',$4,1,$5,decode('01','hex'),1,1,3,3,'2026-01-01 00:00:00+00','2026-01-01 00:05:00+00')`, proof, user, original, make([]byte, 32), digest[:])
		return proof
	}
	target, sibling := insert("user-a"), insert("user-a")
	other := insert("user-b")
	snapshot := func(sql string, args ...any) string {
		t.Helper()
		var value string
		if err := conn.QueryRow(ctx, sql, args...).Scan(&value); err != nil {
			t.Fatal("retained storage snapshot unavailable", err)
		}
		return value
	}
	const primaryCustody = `SELECT (to_jsonb(p)-'record'-'erased_cascade_id'-'erased_generation'-'erased_contract_version'-'erased_contract_fingerprint'-'erased_retention_policy_version')::text
 FROM identity_password.mfa_primary_records p WHERE proof_id=$1`
	const payload = `SELECT encode(record,'hex') FROM identity_password.mfa_primary_records WHERE proof_id=$1`
	originalCustody, originalPayload := snapshot(primaryCustody, target), snapshot(payload, target)
	siblingPayload, otherPayload := snapshot(payload, sibling), snapshot(payload, other)
	const oldReceipts = `SELECT jsonb_agg(to_jsonb(m) ORDER BY version)::text FROM public.golib_migrations_identity_password m WHERE version<80`
	predecessorReceipts := snapshot(oldReceipts)
	source := passworddb.UserAnonymizeMFAPrimaryRecordMigrationSource{Base: signinRecords, AddVersion: 80, ValidateVersion: 81, CutoverVersion: 82}
	history, err := source.Load(ctx)
	if err != nil {
		t.Fatal("optional native rollout history rejected", err)
	}
	assertPhase := func(notNull, validated bool) {
		t.Helper()
		var actualNotNull, actualValidated bool
		if err := conn.QueryRow(ctx, `SELECT a.attnotnull,c.convalidated FROM pg_catalog.pg_attribute a
 JOIN pg_catalog.pg_constraint c ON c.conrelid=a.attrelid AND c.conname='mfa_primary_records_user_anonymize_payload'
 WHERE a.attrelid='identity_password.mfa_primary_records'::regclass AND a.attname='record' AND NOT a.attisdropped`).Scan(&actualNotNull, &actualValidated); err != nil || actualNotNull != notNull || actualValidated != validated {
			t.Fatal("rollout did not retain the expected physical nullable/validation phase", err)
		}
	}
	const retire = `UPDATE identity_password.mfa_primary_records SET record=NULL,erased_cascade_id=$2,
 erased_generation=1,erased_contract_version=1,erased_contract_fingerprint=$3,erased_retention_policy_version=1 WHERE proof_id=$1`
	fingerprint := sha256.Sum256([]byte("synthetic-owned-retention-contract"))
	deny := func(sql, code string, args ...any) {
		t.Helper()
		_, err := conn.Exec(ctx, sql, args...)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != code {
			t.Fatalf("expected ordinary storage constraint %s, got %v", code, err)
		}
	}
	install(reauthenticationMigrationPrefix(history[:len(history)-2]), passwordBackend)
	assertPhase(true, false)
	deny(retire, "23502", target, target, fingerprint[:])
	afterAdd := insert("user-a")
	install(reauthenticationMigrationPrefix(history[:len(history)-1]), passwordBackend)
	assertPhase(true, true)
	deny(retire, "23502", target, target, fingerprint[:])
	if snapshot(payload, target) != originalPayload || snapshot(primaryCustody, target) != originalCustody || snapshot(oldReceipts) != predecessorReceipts {
		t.Fatal("expand or validation rewrote original evidence or predecessor migration receipts")
	}
	install(source, passwordBackend)
	assertPhase(false, true)
	if snapshot(payload, target) != originalPayload || snapshot(primaryCustody, target) != originalCustody {
		t.Fatal("cutover itself changed retained primary evidence")
	}
	deny(`UPDATE identity_password.mfa_primary_records SET record=NULL WHERE proof_id=$1`, "23514", target)
	const continuations = `SELECT jsonb_agg(to_jsonb(c) ORDER BY continuation_id)::text FROM identity_mfa.continuations c`
	const commands = `SELECT jsonb_agg(to_jsonb(c) ORDER BY command_id)::text FROM identity.commands c`
	const claims = `SELECT jsonb_agg(to_jsonb(c) ORDER BY command_id)::text FROM identity.identity_command_id_claims c`
	originalContinuations, originalCommands, originalClaims := snapshot(continuations), snapshot(commands), snapshot(claims)
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal("begin provisional payload retirement", err)
	}
	if tag, err := tx.Exec(ctx, retire, target, target, fingerprint[:]); err != nil || tag.RowsAffected() != 1 {
		_ = tx.Rollback(ctx)
		t.Fatal("validated cutover did not permit exact provisional retirement", err)
	}
	if err := tx.Rollback(ctx); err != nil || snapshot(payload, target) != originalPayload {
		t.Fatal("caller rollback did not preserve the original payload", err)
	}
	exec(retire, target, target, fingerprint[:])
	var exact bool
	if err := conn.QueryRow(ctx, `SELECT record IS NULL AND erased_cascade_id=$2 AND erased_generation=1 AND erased_contract_version=1
 AND erased_contract_fingerprint=$3 AND erased_retention_policy_version=1 FROM identity_password.mfa_primary_records WHERE proof_id=$1`, target, target, fingerprint[:]).Scan(&exact); err != nil || !exact {
		t.Fatal("selected payload did not retain its exact full disposition tuple", err)
	}
	if snapshot(primaryCustody, target) != originalCustody || snapshot(continuations) != originalContinuations || snapshot(commands) != originalCommands || snapshot(claims) != originalClaims || snapshot(oldReceipts) != predecessorReceipts {
		t.Fatal("retirement changed original digest, linkage, commands, claims or predecessor receipts")
	}
	if snapshot(payload, sibling) != siblingPayload || snapshot(payload, other) != otherPayload || snapshot(payload, afterAdd) == "" {
		t.Fatal("selected retirement changed another retained primary payload")
	}
	deny(`UPDATE identity_password.mfa_primary_records SET record=decode('01','hex') WHERE proof_id=$1`, "23514", target)
	deny(`UPDATE identity_password.mfa_primary_records SET erased_generation=2 WHERE proof_id=$1`, "23514", target)
	insert("user-a")
	const allPrimaries = `SELECT jsonb_agg(to_jsonb(p) ORDER BY proof_id)::text FROM identity_password.mfa_primary_records p`
	const allReceipts = `SELECT jsonb_agg(to_jsonb(m) ORDER BY version)::text FROM public.golib_migrations_identity_password m`
	primaries, receipts := snapshot(allPrimaries), snapshot(allReceipts)
	install(source, passwordBackend)
	if snapshot(allPrimaries) != primaries || snapshot(allReceipts) != receipts {
		t.Fatal("migration replay changed retained payloads, dispositions or migration receipts")
	}
}
