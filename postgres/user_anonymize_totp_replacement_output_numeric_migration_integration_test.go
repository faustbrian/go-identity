//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestUserAnonymizeTOTPReplacementOutputNumericMigrationPreservesPopulatedRelations(t *testing.T) {
	ctx, pool, _, _ := totpReplacementOutputDatabase(t)
	history, err := (UserAnonymizeTOTPReplacementOutputNumericMigrationSource{Version: 22, ValidationVersion: 23}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	read := func() string {
		t.Helper()
		var snapshot string
		var commands int
		if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT jsonb_object_agg(c.relname,pg_relation_filenode(c.oid))::text FROM pg_class c
 WHERE c.oid='identity.commands'::regclass OR c.oid IN (
 SELECT indexrelid FROM pg_index WHERE indrelid='identity.commands'::regclass)),
 (SELECT count(*) FROM identity.commands)`).Scan(&snapshot, &commands); err != nil || commands < 3 {
			t.Fatal("missing populated original-command fixture", commands, err)
		}
		return snapshot
	}
	before := read()
	for i, step := range history {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal("install populated native replacement output history", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if after := read(); after != before {
			t.Fatalf("TOTP marker migration %d rewrote populated command heap or indexes: before=%s after=%s", i, before, after)
		}
		var validated bool
		if err := pool.Raw().QueryRow(ctx, `SELECT convalidated FROM pg_constraint
 WHERE conrelid='identity.commands'::regclass AND conname='identity_totp_replacement_output_disposition_shape'`).Scan(&validated); err != nil || validated != (i == 1) {
			t.Fatal("expansion and validation did not commit separately", err)
		}
	}
}

func TestUserAnonymizeTOTPReplacementOutputNumericMigrationPreservesNativeCustody(t *testing.T) {
	ctx, pool, scope, command := totpReplacementOutputDatabase(t)
	history, err := (UserAnonymizeTOTPReplacementOutputNumericMigrationSource{Version: 22, ValidationVersion: 23}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	spec, _ := command.Feature()
	key, _ := base64.RawURLEncoding.DecodeString(string(spec.Binding.CommandID))
	selection := UserAnonymizeTOTPReplacementOutputSelection{Contract: testUserAnonymizeContracts()[anonymizeFactorOwner], RetentionPolicyVersion: 7}
	begin := func(t *testing.T) pgx.Tx {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rollbackPreparation(tx) })
		return tx
	}
	read := func(reader interface {
		QueryRow(context.Context, string, ...any) pgx.Row
	}) (string, bool) {
		t.Helper()
		var snapshot string
		var output bool
		if err := reader.QueryRow(ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(c)-ARRAY['totp_replacement_output_erased_cascade_id','totp_replacement_output_erased_generation']
  -CASE WHEN command_id=$1 THEN ARRAY['preparation_ciphertext','preparation_ciphertext_generation'] ELSE ARRAY[]::text[] END ORDER BY command_id) FROM identity.commands c),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY command_id) FROM identity.request_key_mappings r))::text,
 (SELECT preparation_ciphertext IS NOT NULL FROM identity.commands WHERE command_id=$1)`, key).Scan(&snapshot, &output); err != nil {
			t.Fatal("read retained original and unrelated output custody", err)
		}
		return snapshot, output
	}
	before, output := read(pool.Raw())
	if !output {
		t.Fatal("fixture did not retain replacement output")
	}
	t.Run("hold and current admission", func(t *testing.T) {
		for _, test := range []struct {
			mutation string
			held     bool
		}{
			{`UPDATE identity.users SET legal_hold=true,legal_hold_version=2,privacy_epoch=3`, true},
			{`UPDATE identity.users SET version=3`, false},
		} {
			tx := begin(t)
			if _, err := tx.Exec(ctx, test.mutation); err != nil {
				t.Fatal(err)
			}
			got, err := StageUserAnonymizeTOTPReplacementOutputErasure(ctx, tx, scope, spec.Binding.CommandID, selection)
			if test.held {
				if err != nil || got.Status != UserAnonymizeTOTPReplacementOutputHeld {
					t.Fatal("numeric installation lost legal hold", got, err)
				}
			} else if err == nil || got != (UserAnonymizeTOTPReplacementOutputResult{}) {
				t.Fatal("numeric installation accepted stale admission", got, err)
			}
			if snapshot, output := read(tx); snapshot != before || !output {
				t.Fatal("denied admission changed original output custody")
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		}
	})
	stage := func(t *testing.T, tx pgx.Tx) {
		t.Helper()
		got, err := StageUserAnonymizeTOTPReplacementOutputErasure(ctx, tx, scope, spec.Binding.CommandID, selection)
		if err != nil || got.Status != UserAnonymizeTOTPReplacementOutputStaged {
			t.Fatal("numeric installation rejected original replacement output", got, err)
		}
		if snapshot, output := read(tx); snapshot != before || output {
			t.Fatal("numeric marker changed retained receipt, plan, input or unrelated output")
		}
	}
	t.Run("rollback and exact generation shape", func(t *testing.T) {
		tx := begin(t)
		stage(t, tx)
		// Isolate the installed CHECK from custody triggers to test numeric range
		// and scale themselves, not rejection by the immutable marker guard.
		if _, err := tx.Exec(ctx, `CREATE TEMP TABLE totp_numeric_marker_shape
 (LIKE identity.commands INCLUDING CONSTRAINTS) ON COMMIT DROP`); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO pg_temp.totp_numeric_marker_shape
 SELECT * FROM identity.commands WHERE command_id=$1`, key); err != nil {
			t.Fatal(err)
		}
		for _, test := range []struct {
			generation string
			valid      bool
		}{
			{"1", true}, {"18446744073709551615", true},
			{"0", false}, {"-1", false}, {"18446744073709551616", false},
			{"1.5", false}, {"1.0", false}, {"NaN", false}, {"Infinity", false},
		} {
			t.Run(test.generation, func(t *testing.T) {
				probe, err := tx.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = rollbackPreparation(probe) }()
				_, err = probe.Exec(ctx, `UPDATE pg_temp.totp_numeric_marker_shape
 SET totp_replacement_output_erased_generation=$1::text::numeric`, test.generation)
				if test.valid {
					if err != nil {
						t.Fatal("numeric marker rejected valid uint64 generation", err)
					}
					return
				}
				if pgErr, ok := errors.AsType[*pgconn.PgError](err); !ok || pgErr.Code != "23514" || pgErr.ConstraintName != "identity_totp_replacement_output_disposition_shape" {
					t.Fatal("numeric marker shape accepted invalid uint64 generation", err)
				}
			})
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if snapshot, output := read(pool.Raw()); snapshot != before || !output {
			t.Fatal("rollback lost original output custody")
		}
	})
	t.Run("commit and original terminal replay", func(t *testing.T) {
		for range 2 {
			tx := begin(t)
			stage(t, tx)
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}
		tx := begin(t)
		claim, err := prepareClaim(command, [32]byte{1})
		if err != nil {
			t.Fatal(err)
		}
		disposition, err := lockCommandClaim(ctx, tx, claim, claimKeys{current: 1, retained: map[uint32][32]byte{1: {1}}})
		if err != nil || disposition != claimReplay {
			t.Fatal("numeric marker changed original claim replay", err)
		}
		reserved, err := reservePreparationJournal(ctx, tx, claim, disposition, [16]byte{4}, time.Minute, 4)
		if err != nil || reserved.journal.disposition != journalTerminal || reserved.generate || len(reserved.output) != 0 || reserved.outputGeneration != 0 || reserved.journal.result == nil || reserved.journal.result.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("numeric marker regenerated output or lost original terminal receipt", err)
		}
	})
}
