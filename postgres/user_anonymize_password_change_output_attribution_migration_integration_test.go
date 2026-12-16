//go:build integration

package postgres

import (
	"encoding/base64"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestUserAnonymizePasswordChangeOutputAttributionNativeNewPendingOutput(t *testing.T) {
	f := passwordChangeOutputRetentionDatabase(t)
	source := UserAnonymizePasswordChangeOutputAttributionMigrationSource{
		Base: passwordChangeOutputAttributionHistory(t), Version: 26, IndexVersion: 27,
	}
	installUnlinkPreparationHistory(t, f.ctx, f.pool, source)
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=2,privacy_epoch=2
 WHERE tenant_id='output-retention' AND user_id='held-user'`); err != nil {
		t.Fatal(err)
	}
	for _, subject := range []string{"active-user", "held-user", "writer-first"} {
		t.Run(subject, func(t *testing.T) {
			request, reservation, owner := f.reserve(t, subject)
			tx := f.begin(t)
			f.lockWriter(t, tx, request, subject)
			if err := retainJournalPreparation(f.ctx, tx, request, reservation, owner, []byte("synthetic-native-attributed-output")); err != nil {
				t.Fatal("attribution rejected the ordinary active-subject writer", err)
			}
			if err := tx.Commit(f.ctx); err != nil {
				t.Fatal(err)
			}
			key, _ := base64.RawURLEncoding.DecodeString(string(request.commandID))
			var attributed, state string
			var retained bool
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT password_change_output_subject_id,state,preparation_ciphertext IS NOT NULL
 FROM identity.commands WHERE tenant_id=$1 AND purpose=$2 AND command_id=$3`, string(request.tenant), request.purpose, key).
				Scan(&attributed, &state, &retained); err != nil || attributed != subject || state != "pending" || !retained {
				t.Fatal("native pending output did not retain its exact immutable mapped subject", err)
			}
			var selected int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.commands
 WHERE tenant_id=$1 AND purpose='identity.password.change' AND password_change_output_subject_id=$2
 AND preparation_ciphertext IS NOT NULL`, string(request.tenant), subject).Scan(&selected); err != nil || selected != 1 {
				t.Fatal("live-output partition omitted pending custody or included a sibling", selected, err)
			}
			// Exact-generation recovery must not remint attribution or renew the
			// original generation. The retained writer remains authoritative.
			tx = f.begin(t)
			f.lockClaim(t, tx, request)
			if err := retainJournalPreparation(f.ctx, tx, request, reservation, owner, []byte("synthetic-native-attributed-output")); err != nil {
				t.Fatal("exact native output recovery changed after attribution", err)
			}
			if err := tx.Commit(f.ctx); err != nil {
				t.Fatal(err)
			}
		})
	}
	var ready bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid=i.indexrelid
 JOIN pg_catalog.pg_am a ON a.oid=c.relam
 WHERE i.indexrelid=pg_catalog.to_regclass('identity.commands_password_change_live_output_subject')
 AND i.indrelid='identity.commands'::pg_catalog.regclass AND a.amname='btree'
 AND i.indisvalid AND i.indisready AND i.indislive AND i.indnkeyatts=3 AND i.indnatts=3
 AND pg_catalog.pg_get_indexdef(i.indexrelid,1,true)='tenant_id'
 AND pg_catalog.pg_get_indexdef(i.indexrelid,2,true)='password_change_output_subject_id'
 AND pg_catalog.pg_get_indexdef(i.indexrelid,3,true)='command_id'
 AND pg_catalog.pg_get_expr(i.indpred,i.indrelid)='((purpose = ''identity.password.change''::text) AND (preparation_ciphertext IS NOT NULL))'
)`).Scan(&ready); err != nil || !ready {
		t.Fatal("separate concurrent phase did not install the physical live-output subject partition", err)
	}
}

func TestUserAnonymizePasswordChangeOutputAttributionNativePreservesUnenrolledLegacy(t *testing.T) {
	f := passwordChangeOutputRetentionDatabase(t)
	request, reservation, owner := f.reserve(t, "active-user")
	tx := f.begin(t)
	f.lockWriter(t, tx, request, "active-user")
	if err := retainJournalPreparation(f.ctx, tx, request, reservation, owner, []byte("synthetic-existing-native-output")); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	key, _ := base64.RawURLEncoding.DecodeString(string(request.commandID))
	var before string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT to_jsonb(c)::text FROM identity.commands c
 WHERE tenant_id=$1 AND purpose=$2 AND command_id=$3`, string(request.tenant), request.purpose, key).Scan(&before); err != nil {
		t.Fatal(err)
	}
	source := UserAnonymizePasswordChangeOutputAttributionMigrationSource{
		Base: passwordChangeOutputAttributionHistory(t), Version: 26, IndexVersion: 27,
	}
	installUnlinkPreparationHistory(t, f.ctx, f.pool, source)
	var after string
	var unattributed, retained bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (to_jsonb(c)-'password_change_output_subject_id')::text,
 password_change_output_subject_id IS NULL,preparation_ciphertext IS NOT NULL
 FROM identity.commands c WHERE tenant_id=$1 AND purpose=$2 AND command_id=$3`, string(request.tenant), request.purpose, key).
		Scan(&after, &unattributed, &retained); err != nil || before != after || !unattributed || !retained {
		t.Fatal("schema phase rewrote or silently enrolled original retained output", err)
	}
	// The legitimate exact replay does not execute a new output write. It must
	// preserve that legacy state, not silently treat it as qualified inventory.
	tx = f.begin(t)
	f.lockClaim(t, tx, request)
	if err := retainJournalPreparation(f.ctx, tx, request, reservation, owner, []byte("synthetic-existing-native-output")); err != nil {
		t.Fatal("attribution expansion changed exact retained-output recovery", err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT password_change_output_subject_id IS NULL
 FROM identity.commands WHERE tenant_id=$1 AND purpose=$2 AND command_id=$3`, string(request.tenant), request.purpose, key).
		Scan(&unattributed); err != nil || !unattributed {
		t.Fatal("an exact replay silently enrolled legacy custody", err)
	}
}

func TestUserAnonymizePasswordChangeOutputAttributionNativeMetadataLockBudget(t *testing.T) {
	f := passwordChangeOutputRetentionDatabase(t)
	history, err := (UserAnonymizePasswordChangeOutputAttributionMigrationSource{
		Base: passwordChangeOutputAttributionHistory(t), Version: 26, IndexVersion: 27,
	}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	blocker := f.begin(t)
	if _, err := blocker.Exec(f.ctx, `LOCK TABLE identity.commands IN ROW EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	install := f.begin(t)
	_, err = install.Exec(f.ctx, history[len(history)-2].UpSQL())
	var locked *pgconn.PgError
	if !errors.As(err, &locked) || locked.Code != "55P03" {
		t.Fatal("metadata expansion queued behind ordinary traffic", err)
	}
	if err := install.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err := blocker.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	var absent bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute
 WHERE attrelid='identity.commands'::pg_catalog.regclass AND attname='password_change_output_subject_id'
 AND attnum>0 AND NOT attisdropped)`).Scan(&absent); err != nil || !absent {
		t.Fatal("refused metadata expansion left partial attribution storage", err)
	}
}
