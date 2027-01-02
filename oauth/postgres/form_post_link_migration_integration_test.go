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
	if err != nil || len(expansion) != 3 {
		t.Fatal(err)
	}
	canonical := func() (int, string) {
		t.Helper()
		var n int
		var definition string
		if err := db.QueryRow(ctx, `SELECT count(*),coalesce(max(pg_get_constraintdef(oid)),'') FROM pg_constraint WHERE conrelid='oauth_rp.transactions'::regclass AND conname='transactions_response_mode_form_post_check'`).Scan(&n, &definition); err != nil {
			t.Fatal(err)
		}
		return n, definition
	}
	for step, migration := range expansion[:2] {
		if _, err := db.Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal("form_post link expansion step", step, err)
		}
		// Readiness names the canonical constraint: it survives adding and
		// validation, and links stay refused until the cutover.
		if n, _ := canonical(); n != 1 {
			t.Fatal("the canonical constraint is missing after step", step)
		}
		if err := insert("identity.account.link-start", true); !refused(err) {
			t.Fatal("a form_post link row was admitted before the cutover, step", step, err)
		}
		if err := insert("identity.oauth.signin-start", true); err != nil {
			t.Fatal("a form_post signin row was refused during the expansion", err)
		}
	}
	if _, err := db.Exec(ctx, expansion[2].UpSQL()); err != nil {
		t.Fatal("cutover failed", err)
	}
	var interim int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM pg_constraint WHERE conrelid='oauth_rp.transactions'::regclass AND conname='transactions_response_mode_form_post_link_check'`).Scan(&interim); err != nil || interim != 0 {
		t.Fatal("the interim constraint name survived the cutover", interim, err)
	}
	if n, definition := canonical(); n != 1 || !strings.Contains(definition, "identity.account.link-start") {
		t.Fatal("the canonical constraint is not the wider one after the cutover", n, definition)
	}
	var validated bool
	if err := db.QueryRow(ctx, `SELECT convalidated FROM pg_constraint WHERE conrelid='oauth_rp.transactions'::regclass AND conname='transactions_response_mode_form_post_check'`).Scan(&validated); err != nil || !validated {
		t.Fatal("the canonical constraint is not validated after the cutover", err)
	}
	if err := insert("identity.account.link-start", true); err != nil {
		t.Fatal("a form_post link row was refused after the cutover", err)
	}
	if err := insert("identity.oauth.signin-start", true); err != nil {
		t.Fatal("a form_post signin row was refused after the cutover", err)
	}
	if err := insert("identity.account.link-start", false); err != nil {
		t.Fatal("a query link row was refused after the cutover", err)
	}
	if err := insert("identity.oauth.reauthentication-start", true); !refused(err) {
		t.Fatal("a form_post row for another operation was admitted after the cutover", err)
	}
	receipt, err := (FormPostLinkReceiptMigrationSource{Schema: "oauth_rp", Version: 106}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range receipt {
		if _, err := db.Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("receipt migration", step.Name(), err)
		}
	}
	// Only a form_post link transaction may record the callback receipt.
	for mode, want := range map[string]bool{"form_post link": true, "form_post signin": false, "query link": false} {
		operation, responseMode := "identity.account.link-start", "form_post"
		if mode == "form_post signin" {
			operation = "identity.oauth.signin-start"
		}
		if mode == "query link" {
			responseMode = "query"
		}
		tag, err := db.Exec(ctx, `UPDATE oauth_rp.transactions SET form_post_received_at=clock_timestamp() WHERE transaction_id=(SELECT transaction_id FROM oauth_rp.transactions WHERE operation=$1 AND response_mode=$2 AND form_post_received_at IS NULL LIMIT 1)`, operation, responseMode)
		if (err == nil) != want || !want && !refused(err) || want && tag.RowsAffected() != 1 {
			t.Fatal("receipt admission wrong for", mode, err, tag.RowsAffected())
		}
	}
	// The compare-and-set the form_post callback uses admits one receipt.
	tag, err := db.Exec(ctx, `UPDATE oauth_rp.transactions SET form_post_received_at=clock_timestamp() WHERE operation='identity.account.link-start' AND response_mode='form_post' AND form_post_received_at IS NULL AND transaction_id=(SELECT transaction_id FROM oauth_rp.transactions WHERE operation='identity.account.link-start' AND response_mode='form_post' AND form_post_received_at IS NOT NULL LIMIT 1)`)
	if err != nil || tag.RowsAffected() != 0 {
		t.Fatal("a second receipt was recorded for a received transaction", err, tag.RowsAffected())
	}
}
