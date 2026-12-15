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

func TestConsumingOnlineMigrationPreservesPopulatedState(t *testing.T) {
	for _, reserved := range []bool{false, true} {
		t.Run(map[bool]string{false: "issued", true: "legacy-reserved"}[reserved], func(t *testing.T) {
			ctx, db, peer := otpDatabase(t)
			codec, attempt, _, _ := nativeChallenge(t, ctx, db)
			binding := nativeConsumer(t, ctx, db, codec, attempt, 1)
			if reserved {
				tx, err := db.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback(context.Background())
				reserveNative(t, ctx, tx, codec, attempt, binding)
				if err := tx.Commit(ctx); err != nil {
					t.Fatal(err)
				}
			}
			var before string
			if err := db.QueryRow(ctx, `SELECT jsonb_build_array(ctid::text,xmin::text,to_jsonb(c))::text FROM otp_store.challenges c`).Scan(&before); err != nil {
				t.Fatal(err)
			}
			history, err := (ConsumingOnlineMigrationSource{Schema: "otp_store", Version: 102, ValidationVersion: 103}).Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			install, err := db.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer install.Rollback(context.Background())
			if _, err := install.Exec(ctx, history[0].UpSQL()); err != nil {
				t.Fatal("populated custody expansion", err)
			}
			if err := install.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			assertRetained := func() {
				t.Helper()
				var after string
				var missing bool
				if err := db.QueryRow(ctx, `SELECT jsonb_build_array(ctid::text,xmin::text,to_jsonb(c)-'consumer_envelope'-'consumer_owner'-'consumer_record_requirement'-'consumer_subject_requirement')::text, consumer_envelope IS NULL AND consumer_owner IS NULL AND consumer_record_requirement IS NULL AND consumer_subject_requirement IS NULL FROM otp_store.challenges c`).Scan(&after, &missing); err != nil || before != after || !missing {
					t.Fatal("online custody rewrote history or invented original authority", err)
				}
			}
			assertValidation := func(want bool) {
				t.Helper()
				var got bool
				if err := db.QueryRow(ctx, `SELECT convalidated FROM pg_catalog.pg_constraint WHERE conrelid='otp_store.challenges'::regclass AND conname='otp_original_custody'`).Scan(&got); err != nil || got != want {
					t.Fatal("wrong custody validation state", got, err)
				}
			}
			assertRetained()
			assertValidation(false)

			// With no envelope, the insert trigger permits this partial projection;
			// only the immediately enforced NOT VALID check must reject it.
			if _, err := db.Exec(ctx, `INSERT INTO otp_store.digest_keys VALUES(1,'hmac-sha256-v1')`); err != nil {
				t.Fatal(err)
			}
			issue := otpCommand(t, ctx, db, "tenant", 82)
			invalidInsert := strings.Replace(insertChallenge, "state,version)", "state,version,consumer_owner)", 1)
			invalidInsert = strings.Replace(invalidInsert, "'issued',1)", "'issued',1,'partial')", 1)
			_, err = db.Exec(ctx, invalidInsert, "tenant", "invalid-original", issue, bytes.Repeat([]byte{82}, 32))
			var constraint *pgconn.PgError
			if !errors.As(err, &constraint) || constraint.Code != "23514" || constraint.ConstraintName != "otp_original_custody" {
				t.Fatal("unvalidated custody check admitted partial original projection", err)
			}

			writer, err := peer.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer writer.Rollback(context.Background())
			if _, err := writer.Exec(ctx, `LOCK TABLE otp_store.challenges IN ROW EXCLUSIVE MODE`); err != nil {
				t.Fatal(err)
			}
			bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			validation, err := db.Begin(bounded)
			if err != nil {
				t.Fatal(err)
			}
			defer validation.Rollback(context.Background())
			if _, err := validation.Exec(bounded, history[1].UpSQL()); err != nil {
				t.Fatal("separately committed validation blocked an ordinary challenge writer", err)
			}
			if err := validation.Commit(bounded); err != nil {
				t.Fatal(err)
			}
			if err := writer.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			assertValidation(true)
			assertRetained()
			participant := &Contributor{schema: "otp_store", codec: codec}
			tx, err := db.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			if _, _, err := participant.retainedOriginal(ctx, sqlChallengeQuery(tx), binding); err == nil {
				t.Fatal("nullable historical custody acquired consuming recovery authority")
			}
		})
	}
}

func TestConsumingOnlineMigrationBoundsLockAcquisition(t *testing.T) {
	ctx, db, peer := otpDatabase(t)
	nativeChallenge(t, ctx, db)
	history, err := (ConsumingOnlineMigrationSource{Schema: "otp_store", Version: 102, ValidationVersion: 103}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := peer.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Rollback(context.Background())
	if _, err := writer.Exec(ctx, `LOCK TABLE otp_store.challenges IN ROW EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	bounded, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	install, err := db.Begin(bounded)
	if err != nil {
		t.Fatal(err)
	}
	defer install.Rollback(context.Background())
	started := time.Now()
	_, err = install.Exec(bounded, history[0].UpSQL())
	var lock *pgconn.PgError
	if !errors.As(err, &lock) || lock.Code != "55P03" || bounded.Err() != nil || time.Since(started) > 8*time.Second {
		t.Fatal("custody expansion did not stop at its server-side lock bound", err)
	}
	if err := install.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := writer.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	var present bool
	if err := db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid='otp_store.challenges'::regclass AND attname='consumer_envelope' AND NOT attisdropped)`).Scan(&present); err != nil || present {
		t.Fatal("timed-out expansion left partial custody columns", err)
	}
}
