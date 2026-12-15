//go:build integration

package postgres

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestPhonePurposeOnlineMigrationPopulatedHistory(t *testing.T) {
	ctx, db, peer := otpDatabase(t)
	nativeChallenge(t, ctx, db)
	var before string
	const snapshot = `SELECT jsonb_build_array(ctid::text,xmin::text,to_jsonb(c))::text FROM otp_store.challenges c WHERE challenge_id='challenge'`
	if err := db.QueryRow(ctx, snapshot).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO otp_store.digest_keys VALUES(1,'hmac-sha256-v1')`); err != nil {
		t.Fatal(err)
	}
	history, err := (PhonePurposeOnlineMigrationSource{Schema: "otp_store", Version: 101, ValidationVersion: 102}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	install, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer install.Rollback(context.Background())
	if _, err := install.Exec(ctx, history[0].UpSQL()); err != nil {
		t.Fatal("populated phone purpose expansion", err)
	}
	if err := install.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	assertValidation := func(want bool) {
		t.Helper()
		var got bool
		if err := db.QueryRow(ctx, `SELECT convalidated FROM pg_catalog.pg_constraint WHERE conrelid='otp_store.challenges'::regclass AND conname='challenges_purpose_v2'`).Scan(&got); err != nil || got != want {
			t.Fatal("wrong phone purpose validation state", got, err)
		}
	}
	assertValidation(false)
	for index, purpose := range []string{"signin", "email-verification", "password-reset", "email-change", "mfa", "step-up", "phone-verification"} {
		id := byte(81 + index)
		issue := otpCommand(t, ctx, db, "tenant", id)
		insert := strings.Replace(insertChallenge, "'email-verification'", "'"+purpose+"'", 1)
		if _, err := db.Exec(ctx, insert, "tenant", purpose, issue, bytes.Repeat([]byte{id}, 32)); err != nil {
			t.Fatal("unvalidated constraint rejected an admitted purpose", purpose, err)
		}
	}
	foreignIssue := otpCommand(t, ctx, db, "tenant", 90)
	foreign := strings.Replace(insertChallenge, "'email-verification'", "'phone-other'", 1)
	_, err = db.Exec(ctx, foreign, "tenant", "foreign", foreignIssue, bytes.Repeat([]byte{90}, 32))
	var constraint *pgconn.PgError
	if !errors.As(err, &constraint) || constraint.Code != "23514" || constraint.ConstraintName != "challenges_purpose_v2" {
		t.Fatal("unvalidated phone purpose check admitted an unknown purpose", err)
	}

	issue := otpCommand(t, ctx, db, "tenant", 91)
	writer, err := peer.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Rollback(context.Background())
	phone := strings.Replace(insertChallenge, "'email-verification'", "'phone-verification'", 1)
	if _, err := writer.Exec(ctx, phone, "tenant", "live-phone", issue, bytes.Repeat([]byte{91}, 32)); err != nil {
		t.Fatal("ordinary challenge writer", err)
	}
	bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	validate, err := db.Begin(bounded)
	if err != nil {
		t.Fatal(err)
	}
	defer validate.Rollback(context.Background())
	if _, err := validate.Exec(bounded, history[1].UpSQL()); err != nil {
		t.Fatal("separate phone validation blocked a live ordinary writer", err)
	}
	if err := validate.Commit(bounded); err != nil {
		t.Fatal(err)
	}
	if err := writer.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	assertValidation(true)
	var after, purpose string
	if err := db.QueryRow(ctx, snapshot).Scan(&after); err != nil || before != after {
		t.Fatal("online phone purpose migration rewrote retained challenge data", err)
	}
	if err := db.QueryRow(ctx, `SELECT purpose FROM otp_store.challenges WHERE challenge_id='live-phone'`).Scan(&purpose); err != nil || purpose != "phone-verification" {
		t.Fatal("ordinary phone challenge write was not retained", err)
	}
}
