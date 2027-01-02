//go:build integration

package postgres

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// A form_post link-start row is refused by the signin-only form_post
// constraint and admitted once FormPostLinkMigrationSource runs; existing and
// new form_post signin rows stay valid, every other non-query operation stays
// refused, and the validation step accepts the populated table.
func TestFormPostLinkMigrationAdmitsLinkStarts(t *testing.T) {
	ctx, db := rpMigrationDatabase(t)
	if _, err := db.Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant-a','original-user','active',7)`); err != nil {
		t.Fatal(err)
	}
	base, err := (MigrationSource{Schema: "oauth_rp", Version: 100}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	signinOnly, err := (FormPostMigrationSource{Schema: "oauth_rp", Version: 101}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range append(base, signinOnly...) {
		if _, err := db.Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("predecessor", step.Name(), err)
		}
	}
	next := byte(1)
	insert := func(operation string, formPost bool) error {
		t.Helper()
		id, fingerprint := bytes.Repeat([]byte{next}, 16), bytes.Repeat([]byte{next}, 32)
		next++
		if _, err := db.Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,'tenant-a',$2,$3,1,$4)`, id, operation, fingerprint, []byte{1}); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,'tenant-a',$2)`, id, operation); err != nil {
			t.Fatal(err)
		}
		statement := rpInsertTransaction
		if operation == "identity.oauth.signin-start" {
			statement = strings.Replace(statement, "'original-user',NULL,'original-session',1", "NULL,'original-preauth',NULL,NULL", 1)
		}
		if formPost {
			statement = strings.Replace(statement, "'https://identity.example/v1/oauth/callback','query'", "'https://identity.example/v1/oauth/callback/form-post','form_post'", 1)
		}
		_, err := db.Exec(ctx, statement, id, operation, fingerprint, bytes.Repeat([]byte{5}, 64))
		return err
	}
	refused := func(err error) bool {
		var failure *pgconn.PgError
		return errors.As(err, &failure) && failure.Code == "23514"
	}
	if err := insert("identity.oauth.signin-start", true); err != nil {
		t.Fatal("a form_post signin row was refused before the expansion", err)
	}
	if err := insert("identity.account.link-start", true); !refused(err) {
		t.Fatal("a form_post link row was admitted before the expansion", err)
	}
	expansion, err := (FormPostLinkMigrationSource{Schema: "oauth_rp", Version: 103}).Load(ctx)
	if err != nil || len(expansion) != 2 {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, expansion[0].UpSQL()); err != nil {
		t.Fatal("form_post link expansion", err)
	}
	if err := insert("identity.account.link-start", true); err != nil {
		t.Fatal("a form_post link row was refused after the expansion", err)
	}
	if err := insert("identity.oauth.signin-start", true); err != nil {
		t.Fatal("a form_post signin row was refused after the expansion", err)
	}
	if err := insert("identity.account.link-start", false); err != nil {
		t.Fatal("a query link row was refused after the expansion", err)
	}
	if _, err := db.Exec(ctx, expansion[1].UpSQL()); err != nil {
		t.Fatal("validating the populated table failed", err)
	}
	var constraints int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM pg_constraint WHERE conrelid='oauth_rp.transactions'::regclass AND conname='transactions_response_mode_form_post_link_check' AND convalidated`).Scan(&constraints); err != nil || constraints != 1 {
		t.Fatal("the wider constraint is not the single validated one", constraints, err)
	}
	var old int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM pg_constraint WHERE conrelid='oauth_rp.transactions'::regclass AND conname='transactions_response_mode_form_post_check'`).Scan(&old); err != nil || old != 0 {
		t.Fatal("the signin-only constraint survived", old, err)
	}
}
