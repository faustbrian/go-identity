//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestPhoneSignupCreationOnlineMigrationPopulatedHistory(t *testing.T) {
	ctx, pool, _, legacy := phoneSignupCreationStore(t, false)
	type disposition struct {
		purpose                      string
		user, identifier, credential any
		accepted                     bool
	}
	retained := []disposition{
		{"identity.password.signup", "password-user", "password-email", "password", false},
		{"identity.password.signup", nil, nil, nil, true},
		{"identity.username.signup", "username-user", "username-email", "username-password", false},
		{"identity.username.signup", nil, nil, nil, true},
		{"identity.magic-link.consume", "magic-user", "magic-email", nil, false},
		{"identity.passkey.register-verify", "passkey-user", nil, "passkey", false},
	}
	insert := func(row disposition) error {
		binding := codecBinding()
		var err error
		binding.CommandID, err = identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		binding.OperationID = row.purpose
		seedPhoneSignupCreationCommand(t, ctx, pool, binding)
		id, err := base64.RawURLEncoding.DecodeString(string(binding.CommandID))
		if err != nil {
			t.Fatal(err)
		}
		_, err = pool.Raw().Exec(ctx, `INSERT INTO identity.registration_bindings(tenant_id,purpose,command_id,user_id,identifier_id,credential_id,accepted_only) VALUES($1,$2,$3,$4,$5,$6,$7)`, string(binding.TenantID), row.purpose, id, row.user, row.identifier, row.credential, row.accepted)
		return err
	}
	for _, row := range retained {
		if err := insert(row); err != nil {
			t.Fatal("existing disposition", row.purpose, err)
		}
	}
	const snapshot = `SELECT json_agg(binding ORDER BY command_id)::text FROM identity.registration_bindings binding`
	var before string
	if err := pool.Raw().QueryRow(ctx, snapshot).Scan(&before); err != nil {
		t.Fatal(err)
	}
	assertRetained := func() {
		t.Helper()
		var after string
		if err := pool.Raw().QueryRow(ctx, snapshot).Scan(&after); err != nil || after != before {
			t.Fatal("online migration changed retained original registration history", err)
		}
	}
	source := PhoneSignupCreationOnlineMigrationSource{Base: legacy.Base, Version: legacy.Version, ValidationVersion: legacy.Version + 1}
	history, err := source.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	install, validate := history[len(history)-2], history[len(history)-1]
	installTx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer installTx.Rollback(context.Background())
	if _, err := installTx.Exec(ctx, install.UpSQL()); err != nil {
		t.Fatal("metadata-only constraint replacement", err)
	}
	var lockTimeout string
	if err := installTx.QueryRow(ctx, `SHOW lock_timeout`).Scan(&lockTimeout); err != nil || lockTimeout != "5s" {
		t.Fatal("constraint replacement lacks the five-second lock bound", lockTimeout, err)
	}
	if err := installTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	assertRetained()
	assertValidation := func(want bool) {
		t.Helper()
		var count int
		var validated bool
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*),coalesce(bool_and(convalidated=$1),false) FROM pg_catalog.pg_constraint WHERE conrelid='identity.registration_bindings'::regclass AND conname IN ('identity_registration_purpose_v5','identity_registration_disposition_v5')`, want).Scan(&count, &validated); err != nil || count != 2 || !validated {
			t.Fatal("purpose and disposition constraints have the wrong validation state", want, count, err)
		}
	}
	assertValidation(false)
	for _, row := range []disposition{
		{"identity.phone.verify", nil, nil, nil, true},
		{"identity.phone.verify", "phone-user", "phone-id", "password", false},
		{"identity.phone.verify", "phone-user", nil, nil, false},
		{"identity.magic-link.consume", "magic-user", "magic-email", "password", false},
		{"identity.passkey.register-verify", "passkey-user", "phone-id", "passkey", false},
		{"identity.password.signup", "password-user", "password-email", nil, false},
		{"identity.not-a-registration", "unknown-user", "unknown-id", nil, false},
	} {
		var constraint *pgconn.PgError
		if err := insert(row); !errors.As(err, &constraint) || constraint.Code != "23514" {
			t.Fatal("NOT VALID constraints admitted an invalid new registration", row.purpose, err)
		}
	}
	assertRetained()
	if err := insert(disposition{"identity.phone.verify", "phone-user", "phone-id", nil, false}); err != nil {
		t.Fatal("unvalidated constraints rejected valid phone registration", err)
	}
	if err := pool.Raw().QueryRow(ctx, snapshot).Scan(&before); err != nil {
		t.Fatal(err)
	}

	writer, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Rollback(context.Background())
	if _, err := writer.Exec(ctx, `LOCK TABLE identity.registration_bindings IN ROW EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	validationTx, err := pool.Raw().Begin(bounded)
	if err != nil {
		t.Fatal(err)
	}
	defer validationTx.Rollback(context.Background())
	if _, err := validationTx.Exec(bounded, validate.UpSQL()); err != nil {
		t.Fatal("separate validation blocked an ordinary registration writer", err)
	}
	if err := validationTx.Commit(bounded); err != nil {
		t.Fatal(err)
	}
	if err := writer.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	assertValidation(true)
	assertRetained()
}
