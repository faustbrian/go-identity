//go:build integration

package postgres

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestIdentifierNormalizationOnlineMigrationPopulatedHistory(t *testing.T) {
	ctx, pool, repository := newAccountAuthorityStore(t)
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,display_value,version,verification_state,verification_version) VALUES('tenant-a','owner','email','email','old@example.test','Old@example.test',1,1,1)`); err != nil {
		t.Fatal(err)
	}
	var before string
	if err := pool.Raw().QueryRow(ctx, `SELECT jsonb_build_array(ctid::text,xmin::text,to_jsonb(i))::text FROM identity.identifiers i WHERE identifier_id='email'`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	query := identity.IdentifierQuery{TenantID: "tenant-a", UserID: "owner", MaximumIdentifiers: 128}
	oldState, err := repository.GetIdentifierState(ctx, query)
	if err != nil {
		t.Fatal(err)
	}
	base := AccountMigrationSource{Base: CredentialMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}, Version: 12}
	history, err := (IdentifierNormalizationOnlineMigrationSource{Base: base, Version: 13, ValidationVersion: 14}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	install, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer install.Rollback(context.Background())
	if _, err := install.Exec(ctx, history[len(history)-2].UpSQL()); err != nil {
		t.Fatal("populated normalization metadata expansion", err)
	}
	if err := install.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	assertRetained := func() {
		t.Helper()
		var after, profile, version string
		if err := pool.Raw().QueryRow(ctx, `SELECT jsonb_build_array(ctid::text,xmin::text,to_jsonb(i)-'normalization_profile'-'normalization_version')::text,normalization_profile,normalization_version::text FROM identity.identifiers i WHERE identifier_id='email'`).Scan(&after, &profile, &version); err != nil || after != before || profile != "" || version != "0" {
			t.Fatal("normalization rewrote retained identity or invented a canonical-policy binding", err)
		}
		state, err := repository.GetIdentifierState(ctx, query)
		if err != nil || !reflect.DeepEqual(oldState, state) {
			t.Fatal("normalization changed the existing identifier reader's result", err)
		}
	}
	assertValidation := func(want bool) {
		t.Helper()
		var got bool
		if err := pool.Raw().QueryRow(ctx, `SELECT convalidated FROM pg_catalog.pg_constraint WHERE conrelid='identity.identifiers'::regclass AND conname='identity_identifier_normalization_binding'`).Scan(&got); err != nil || got != want {
			t.Fatal("wrong normalization validation state", got, err)
		}
	}
	assertRetained()
	assertValidation(false)
	const insert = `INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,display_value,version,verification_state,verification_version,normalization_profile,normalization_version) VALUES('tenant-a','other',$1,'phone',$2::text,$2::text,1,1,1,$3,$4::text::numeric)`
	for _, pair := range []struct{ profile, version string }{
		{"identity.phone.e164-v1", "0"}, {"", "1"}, {"", "0.0"}, {"Bad", "1"},
		{"identity.phone.e164-v1", "4294967296"}, {"identity.phone.e164-v1", "1.0"},
	} {
		_, err := pool.Raw().Exec(ctx, insert, "invalid", "+358401234567", pair.profile, pair.version)
		var constraint *pgconn.PgError
		if !errors.As(err, &constraint) || constraint.Code != "23514" || constraint.ConstraintName != "identity_identifier_normalization_binding" {
			t.Fatal("unvalidated normalization check admitted a malformed binding", err)
		}
	}
	writer, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Rollback(context.Background())
	if _, err := writer.Exec(ctx, insert, "live-phone", "+358401234567", "identity.phone.e164-v1", "1"); err != nil {
		t.Fatal("ordinary bound identifier write", err)
	}
	bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	validate, err := pool.Raw().Begin(bounded)
	if err != nil {
		t.Fatal(err)
	}
	defer validate.Rollback(context.Background())
	if _, err := validate.Exec(bounded, history[len(history)-1].UpSQL()); err != nil {
		t.Fatal("separate normalization validation blocked an ordinary identifier writer", err)
	}
	if err := validate.Commit(bounded); err != nil {
		t.Fatal(err)
	}
	if err := writer.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	assertValidation(true)
	assertRetained()
	var profile, version string
	if err := pool.Raw().QueryRow(ctx, `SELECT normalization_profile,normalization_version::text FROM identity.identifiers WHERE identifier_id='live-phone'`).Scan(&profile, &version); err != nil || profile != "identity.phone.e164-v1" || version != "1" {
		t.Fatal("ordinary bound identifier write was not retained", err)
	}
}
