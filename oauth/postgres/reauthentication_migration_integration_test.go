//go:build integration

package postgres

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestReauthenticationMigrationPreservesPopulatedHistoryAndWriteGuards(t *testing.T) {
	ctx, db := rpMigrationDatabase(t)
	prior, err := (MigrationSource{Schema: "oauth_rp", Version: 100}).Load(ctx)
	if err != nil {
		t.Fatal("load original RP schema", err)
	}
	if _, err := db.Exec(ctx, prior[0].UpSQL()); err != nil {
		t.Fatal("install original RP schema", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant-a','original-user','active',7)`); err != nil {
		t.Fatal("seed existing RP owner", err)
	}
	writer, err := pgx.ConnectConfig(ctx, db.Config())
	if err != nil {
		t.Fatal("open independent RP writer", err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := writer.Close(cleanup); err != nil {
			t.Error("independent writer cleanup failed", err)
		}
	})
	statement := strings.Replace(rpInsertTransaction, "'original-user',NULL,'original-session',1", "$5,$6,$7,$8", 1)
	var marker byte
	insert := func(operation string, user, preauth, session, version any) ([]byte, error) {
		t.Helper()
		marker++
		id, fingerprint := bytes.Repeat([]byte{marker}, 16), bytes.Repeat([]byte{marker}, 32)
		if _, err := writer.Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,'tenant-a',$2,$3,1,$4)`, id, operation, fingerprint, []byte{1}); err != nil {
			t.Fatal("seed original command claim", err)
		}
		if _, err := writer.Exec(ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,'tenant-a',$2)`, id, operation); err != nil {
			t.Fatal("seed original command journal", err)
		}
		writeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		_, err := writer.Exec(writeCtx, statement, id, operation, fingerprint, bytes.Repeat([]byte{5}, 64), user, preauth, session, version)
		return id, err
	}
	requireState := func(err error, state string) {
		t.Helper()
		var pgerr *pgconn.PgError
		if !errors.As(err, &pgerr) || pgerr.Code != state {
			t.Fatalf("expected SQLSTATE %s, got %v", state, err)
		}
	}
	oldLink, err := insert("identity.account.link-start", "original-user", nil, "original-session", 1)
	if err != nil {
		t.Fatal("populate original link transaction", err)
	}
	oldSignin, err := insert("identity.oauth.signin-start", nil, "original-preauth", nil, nil)
	if err != nil {
		t.Fatal("populate original signin transaction", err)
	}
	snapshot := func() string {
		t.Helper()
		var retained string
		if err := writer.QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(t) ORDER BY transaction_id)::text FROM oauth_rp.transactions t WHERE origin_command_id IN($1,$2)`, oldLink, oldSignin).Scan(&retained); err != nil {
			t.Fatal("read original transaction history", err)
		}
		return retained
	}
	before := snapshot()
	_, err = insert("identity.oauth.reauthentication-start", "original-user", nil, "original-session", 1)
	requireState(err, "23514")
	steps, err := (ReauthenticationMigrationSource{Schema: "oauth_rp", Version: 101, ValidationVersion: 102}).Load(ctx)
	if err != nil || len(steps) != 2 {
		t.Fatal("load separate RP expansion and validation", err)
	}
	expand, err := db.Begin(ctx)
	if err != nil {
		t.Fatal("begin RP expansion", err)
	}
	defer expand.Rollback(ctx)
	if _, err := expand.Exec(ctx, steps[0].UpSQL()); err != nil {
		t.Fatal("expand populated RP schema", err)
	}
	if err := expand.Commit(ctx); err != nil {
		t.Fatal("commit expansion before validating retained rows", err)
	}
	checkPhase := func(validated bool) {
		t.Helper()
		var guards, valid int
		if err := writer.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE convalidated) FROM pg_constraint WHERE conrelid='oauth_rp.transactions'::regclass AND conname IN('transactions_operation_check','transactions_check1')`).Scan(&guards, &valid); err != nil || guards != 2 || validated && valid != 2 || !validated && valid != 0 {
			t.Fatalf("expected both guards validated=%t, got %d guards/%d valid: %v", validated, guards, valid, err)
		}
		if retained := snapshot(); retained != before {
			t.Fatal("RP expansion or validation changed original signin/link rows")
		}
		for _, operation := range []string{"identity.account.link-start", "identity.oauth.reauthentication-start"} {
			if _, err := insert(operation, "original-user", nil, "original-session", 1); err != nil {
				t.Fatal("authenticated RP shape unavailable", operation, err)
			}
			for _, shape := range []struct {
				user, preauth, session, version any
			}{
				{nil, nil, "original-session", 1},
				{"original-user", "foreign-preauth", "original-session", 1},
				{"original-user", nil, nil, 1},
				{"original-user", nil, "original-session", nil},
			} {
				_, err := insert(operation, shape.user, shape.preauth, shape.session, shape.version)
				requireState(err, "23514")
			}
		}
		if _, err := insert("identity.oauth.signin-start", nil, "original-preauth", nil, nil); err != nil {
			t.Fatal("original anonymous signin shape unavailable", err)
		}
		for _, shape := range []struct {
			user, preauth, session, version any
		}{
			{"original-user", "original-preauth", nil, nil},
			{nil, nil, nil, nil},
			{nil, "original-preauth", "original-session", nil},
			{nil, "original-preauth", nil, 1},
		} {
			_, err := insert("identity.oauth.signin-start", shape.user, shape.preauth, shape.session, shape.version)
			requireState(err, "23514")
		}
		_, err := insert("identity.oauth.reauthentication-start-extra", "original-user", nil, "original-session", 1)
		requireState(err, "23514")
		_, err = insert("identity.oauth.reauthentication-start", "missing-user", nil, "original-session", 1)
		requireState(err, "23503")
		_, err = writer.Exec(ctx, `UPDATE oauth_rp.transactions SET pkce_ciphertext=NULL WHERE origin_command_id=$1`, oldLink)
		requireState(err, "23514")
		_, err = writer.Exec(ctx, `UPDATE oauth_rp.transactions SET expires_at=issued_at+interval '11 minutes' WHERE origin_command_id=$1`, oldSignin)
		requireState(err, "23514")
		var records, users int
		if err := writer.QueryRow(ctx, `SELECT (SELECT count(*) FROM oauth_rp.reauthentication_records),(SELECT count(*) FROM identity.users WHERE tenant_id='tenant-a' AND user_id='original-user' AND version=7)`).Scan(&records, &users); err != nil || records != 0 || users != 1 {
			t.Fatal("additive record table changed existing identity or fabricated proof", err)
		}
	}
	checkPhase(false)
	validate, err := db.Begin(ctx)
	if err != nil {
		t.Fatal("begin separately committed RP validation", err)
	}
	defer validate.Rollback(ctx)
	if _, err := validate.Exec(ctx, steps[1].UpSQL()); err != nil {
		t.Fatal("validate retained original rows and new RP shapes", err)
	}
	var exclusive, validation int
	if err := validate.QueryRow(ctx, `SELECT count(*) FILTER(WHERE mode='AccessExclusiveLock'),count(*) FILTER(WHERE mode='ShareUpdateExclusiveLock') FROM pg_locks WHERE pid=pg_backend_pid() AND relation='oauth_rp.transactions'::regclass AND granted`).Scan(&exclusive, &validation); err != nil || exclusive != 0 || validation != 1 {
		t.Fatal("validation retained the expansion's traffic-blocking lock", exclusive, validation, err)
	}
	if _, err := insert("identity.oauth.reauthentication-start", "original-user", nil, "original-session", 1); err != nil {
		t.Fatal("separate RP writer blocked by validation transaction", err)
	}
	if err := validate.Commit(ctx); err != nil {
		t.Fatal("commit separately acquired RP validation", err)
	}
	checkPhase(true)
}
