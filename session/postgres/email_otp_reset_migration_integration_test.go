//go:build integration

package postgres

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestEmailOTPResetSessionMigrationAndPreAuthPostgres(t *testing.T) {
	requireEmailOTPResetFixtureOwnership(t)
	ctx, pool, _ := anonymousSessionDatabase(t)
	config := Config{Schema: "session_store", MaximumDuration: time.Second}
	rollback := func(tx pgx.Tx) {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		_ = tx.Rollback(cleanup)
	}
	apply := func(step migrations.Migration) {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal("begin fixture migration")
		}
		defer rollback(tx)
		if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("apply fixture migration")
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal("commit fixture migration")
		}
	}
	for _, source := range []migrations.Source{
		PreAuthMigrationSource{Schema: config.Schema, Version: 25},
		PasswordResetMigrationSource{Schema: config.Schema, Version: 26},
		PhonePasswordResetMigrationSource{Schema: config.Schema, Version: 27},
	} {
		steps, err := source.Load(ctx)
		if err != nil {
			t.Fatal("load original migration prefix")
		}
		for _, step := range steps {
			apply(step)
		}
	}

	// These synthetic rows exercise the existing FK/CHECK constraints only.
	// No admission owner, reset participant, command execution or effect is built.
	seedEvidence := func(id byte, purpose string) error {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			return err
		}
		defer rollback(tx)
		command := bytes.Repeat([]byte{id}, 16)
		digest := bytes.Repeat([]byte{id}, 32)
		if _, err := tx.Exec(ctx, `WITH claim AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,'guest-tenant',$2,$3,1,decode('01','hex')) RETURNING command_id,tenant_id,purpose
) INSERT INTO identity.commands(command_id,tenant_id,purpose) SELECT command_id,tenant_id,purpose FROM claim`, command, purpose, digest); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO session_store.password_resets
 (tenant_id,command_id,purpose,user_id,credential_id,before_user_version,before_authority_version,before_credential_version,revoked_count,effects_digest,binding_digest,result_digest)
 VALUES('guest-tenant',$1,$2,'schema-only-user','schema-only-password',1,1,1,0,$3,$3,$3)`, command, purpose, digest); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	snapshot := func(id byte) string {
		t.Helper()
		var value string
		if err := pool.Raw().QueryRow(ctx, `SELECT to_jsonb(p)::text FROM session_store.password_resets p WHERE tenant_id='guest-tenant' AND command_id=$1`, bytes.Repeat([]byte{id}, 16)).Scan(&value); err != nil {
			t.Fatal("read retained synthetic evidence")
		}
		return value
	}
	legacy := map[byte]string{}
	for index, purpose := range []string{"identity.password.reset-complete", "identity.phone.password-reset-complete"} {
		id := byte(index + 1)
		if seedEvidence(id, purpose) != nil {
			t.Fatal("original purpose no longer admits synthetic evidence")
		}
		legacy[id] = snapshot(id)
	}
	var denied *pgconn.PgError
	if err := seedEvidence(3, session.EmailOTPPasswordRecoveryAction); !errors.As(err, &denied) || denied.Code != "23514" || denied.ConstraintName != "password_resets_purpose_check" {
		t.Fatal("selected purpose did not require the forward expansion")
	}

	var now time.Time
	if pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil {
		t.Fatal("read owned fixture clock")
	}
	type retainedPreAuth struct {
		record  session.PreAuthTransaction
		payload []byte
	}
	var records []retainedPreAuth
	for index, purpose := range []session.PreAuthPurpose{session.PreAuthSessionIssuance, session.PreAuthPhonePasswordRecovery, session.PreAuthEmailOTPPasswordRecovery} {
		base := testPreAuth(t, now.UTC())
		spec, err := base.Bindings()
		if err != nil {
			t.Fatal("read original fixture binding")
		}
		spec.Binding.ID, err = identity.NewPreAuthTransactionID()
		if err != nil {
			t.Fatal("allocate isolated pre-auth fixture")
		}
		spec.Cookie.Sum = [32]byte{byte(index + 1)}
		spec.Binding.Intent.Purpose = purpose
		if purpose != session.PreAuthSessionIssuance {
			spec.Binding.Intent.Remember = session.RememberPolicy{}
			spec.Binding.Intent.IdentifierBinding = [32]byte{71}
			spec.Binding.Intent.Action = "identity.phone.password-reset-request"
		}
		if purpose == session.PreAuthEmailOTPPasswordRecovery {
			spec.Binding.Intent.Action = session.EmailOTPPasswordRecoveryAction
			spec.Binding.Intent.CallbackURL = ""
		}
		record, err := session.NewPreAuthTransaction(spec)
		if err != nil {
			t.Fatal("construct selected or legacy pre-auth fixture")
		}
		payload, err := encodePreAuth(record)
		if err != nil {
			t.Fatal("encode original selected or legacy pre-auth")
		}
		func() {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal("begin pre-auth fixture insertion")
			}
			defer rollback(tx)
			if InsertPreAuth(ctx, preAuthTestTx{tx}, config, record) != nil || tx.Commit(ctx) != nil {
				t.Fatal("persist original selected or legacy pre-auth")
			}
		}()
		records = append(records, retainedPreAuth{record: record, payload: payload})
	}

	steps, err := (EmailOTPPasswordResetMigrationSource{Schema: config.Schema, Version: 28}).Load(ctx)
	if err != nil || len(steps) != 2 {
		t.Fatal("load separate expansion and validation")
	}
	validated := func() bool {
		t.Helper()
		var value bool
		if pool.Raw().QueryRow(ctx, `SELECT convalidated FROM pg_catalog.pg_constraint WHERE conrelid='session_store.password_resets'::regclass AND conname='password_resets_purpose_check'`).Scan(&value) != nil {
			t.Fatal("read installed purpose constraint state")
		}
		return value
	}
	apply(steps[0])
	if validated() || seedEvidence(3, session.EmailOTPPasswordRecoveryAction) != nil {
		t.Fatal("expansion failed to admit selected evidence before separate validation")
	}
	apply(steps[1])
	if !validated() {
		t.Fatal("separate validation did not complete")
	}
	for id, before := range legacy {
		if snapshot(id) != before {
			t.Fatal("forward migration changed original link or phone evidence")
		}
	}
	if err := seedEvidence(4, "identity.otp.signin"); !errors.As(err, &denied) || denied.Code != "23514" || denied.ConstraintName != "password_resets_purpose_check" {
		t.Fatal("purpose expansion admitted an unrelated operation")
	}
	for _, original := range records {
		spec, err := original.record.Bindings()
		if err != nil {
			t.Fatal("read retained pre-auth binding")
		}
		var stored []byte
		if err := pool.Raw().QueryRow(ctx, `SELECT record FROM session_store.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2`, string(spec.Binding.Intent.TenantID), string(spec.Binding.ID)).Scan(&stored); err != nil || !bytes.Equal(stored, original.payload) {
			t.Fatal("migration changed persisted selected or legacy pre-auth bytes")
		}
		restored, err := decodePreAuth(stored)
		if err != nil {
			t.Fatal("decode persisted selected or legacy pre-auth")
		}
		wire, err := encodePreAuth(restored)
		if err != nil || !bytes.Equal(wire, original.payload) {
			t.Fatal("selected or legacy durable pre-auth roundtrip changed custody")
		}
		func() {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal("begin retained pre-auth read")
			}
			defer rollback(tx)
			if RequirePreAuth(ctx, preAuthTestTx{tx}, config, original.record) != nil {
				t.Fatal("native reader denied retained selected or legacy pre-auth")
			}
		}()
	}
}

func requireEmailOTPResetFixtureOwnership(t *testing.T) {
	t.Helper()
	root := os.Getenv("IDENTITY_EMAIL_OTP_RESET_PGROOT")
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		t.Fatal("explicit private fixture root required")
	}
	data, socket := filepath.Join(root, "data"), filepath.Join(root, "socket")
	for _, path := range []string{root, data, socket} {
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
			t.Fatal("fixture directories must be private real directories")
		}
		owner, ok := info.Sys().(*syscall.Stat_t)
		if !ok || owner.Uid != uint32(os.Getuid()) {
			t.Fatal("fixture directory belongs to another owner")
		}
	}
	config, err := pgx.ParseConfig(os.Getenv("IDENTITY_POSTGRES_TEST_DSN"))
	if err != nil || config.Host != "127.0.0.1" || config.Database != "identity_test" {
		t.Fatal("explicit disposable loopback identity_test required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for _, host := range []string{socket, "127.0.0.1"} {
		selected := config.Copy()
		selected.Host = host
		selected.Fallbacks = nil
		connection, err := pgx.ConnectConfig(ctx, selected)
		if err != nil {
			t.Fatal("owned PostgreSQL fixture unavailable")
		}
		var actual string
		readErr := connection.QueryRow(ctx, "SHOW data_directory").Scan(&actual)
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		closeErr := connection.Close(cleanup)
		stop()
		if readErr != nil || closeErr != nil || actual != data {
			t.Fatal("PostgreSQL fixture data ownership mismatch")
		}
	}
}
