//go:build integration

package postgres

import (
	"encoding/base64"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// This tests durable journal attribution, not authenticated MFA admission or
// proof issuance. Native composition must prove which validated subject the
// preparation owner supplies; SQL does not decode or authorize a subject.
func TestUserAnonymizeMFADirectOriginAttributionMigrationCustody(t *testing.T) {
	ctx, pool, _ := newAccountAuthorityStore(t)
	if _, err := pool.Raw().Exec(ctx, preparationSchemaSQL+admissionPreparationSchemaSQL+counterPreparationSchemaSQL); err != nil {
		t.Fatal("install original preparation history", err)
	}
	seed := func(tenant, purpose string, profile int16, retained bool) []byte {
		t.Helper()
		command, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		key, err := base64.RawURLEncoding.DecodeString(string(command))
		if err != nil {
			t.Fatal(err)
		}
		var declaration []byte
		if retained {
			declaration = []byte("synthetic-original-declaration")
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,$2,$3,decode(repeat('01',32),'hex'),1,decode('01','hex'));
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,preparation_profile,preparation_declaration)
 VALUES($1,$2,$3,'pending',1,1,$1,now()+interval '1 minute',now(),now(),now(),$5,$4);`,
			pgx.QueryExecModeSimpleProtocol, key, tenant, purpose, declaration, profile); err != nil {
			t.Fatal("seed original preparation journal", err)
		}
		return key
	}
	legacy := seed("tenant-a", "identity.mfa.otp-verify", 4, true)
	var before, guardBefore, filenodeBefore string
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT to_jsonb(c)::text FROM identity.commands c WHERE command_id=$1),
 pg_get_functiondef('identity.guard_command_preparation()'::regprocedure),pg_relation_filenode('identity.commands'::regclass)::text`, legacy).
		Scan(&before, &guardBefore, &filenodeBefore); err != nil {
		t.Fatal(err)
	}
	history, err := (UserAnonymizeMFADirectOriginAttributionMigrationSource{Version: 20, ValidationVersion: 21, IndexVersion: 22}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if step.TransactionMode() == migrations.TransactionModeNone {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install concurrent original-subject index", err)
			}
			continue
		}
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal("install original-subject phase", step.Name(), err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	var after, guardAfter, filenodeAfter string
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT (to_jsonb(c)-'mfa_direct_origin_subject_id')::text FROM identity.commands c WHERE command_id=$1),
 pg_get_functiondef('identity.guard_command_preparation()'::regprocedure),pg_relation_filenode('identity.commands'::regclass)::text`, legacy).
		Scan(&after, &guardAfter, &filenodeAfter); err != nil || after != before || guardAfter != guardBefore || filenodeAfter != filenodeBefore {
		t.Fatal("expansion rewrote legacy custody, preparation guard or populated table", err)
	}
	constraintFailure := func(statement string, args ...any) {
		t.Helper()
		_, err := pool.Raw().Exec(ctx, statement, args...)
		var check *pgconn.PgError
		if !errors.As(err, &check) || check.Code != "23514" {
			t.Fatal("attribution did not preserve original preparation boundary", err)
		}
	}
	constraintFailure(`UPDATE identity.commands SET mfa_direct_origin_subject_id='user-a' WHERE command_id=$1`, legacy)
	for _, purpose := range []string{
		"identity.mfa.enable", "identity.mfa.totp-uri", "identity.mfa.totp-verify", "identity.mfa.otp-send",
		"identity.mfa.otp-verify", "identity.mfa.factor-update", "identity.mfa.recovery-regenerate", "identity.mfa.trusted-device-revoke",
	} {
		t.Run(purpose, func(t *testing.T) {
			key := seed("tenant-a", purpose, 4, false)
			constraintFailure(`UPDATE identity.commands SET mfa_direct_origin_subject_id='user-a' WHERE command_id=$1`, key)
			if _, err := pool.Raw().Exec(ctx, `UPDATE identity.commands SET preparation_declaration=$2,mfa_direct_origin_subject_id='user-a' WHERE command_id=$1`, key, []byte("synthetic-original-declaration")); err != nil {
				t.Fatal("first declaration did not atomically retain original subject", err)
			}
			if _, err := pool.Raw().Exec(ctx, `UPDATE identity.commands SET mfa_direct_origin_subject_id='user-a',preparation_declaration=$2 WHERE command_id=$1`, key, []byte("synthetic-original-declaration")); err != nil {
				t.Fatal("exact retry changed immutable attribution", err)
			}
			constraintFailure(`UPDATE identity.commands SET mfa_direct_origin_subject_id='user-b' WHERE command_id=$1`, key)
			constraintFailure(`UPDATE identity.commands SET mfa_direct_origin_subject_id=NULL WHERE command_id=$1`, key)
			constraintFailure(`UPDATE identity.commands SET tenant_id='tenant-b' WHERE command_id=$1`, key)
			constraintFailure(`UPDATE identity.commands SET preparation_declaration=$2 WHERE command_id=$1`, key, []byte("replacement-declaration"))
		})
	}
	for _, partition := range []struct{ tenant, subject string }{{"tenant-a", "user-b"}, {"tenant-b", "user-a"}} {
		key := seed(partition.tenant, "identity.mfa.otp-verify", 4, false)
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.commands SET mfa_direct_origin_subject_id=$2,preparation_declaration=$3 WHERE command_id=$1`, key, partition.subject, []byte("synthetic-original-declaration")); err != nil {
			t.Fatal(err)
		}
	}
	var count int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.commands WHERE tenant_id='tenant-a' AND mfa_direct_origin_subject_id='user-a'`).Scan(&count); err != nil || count != 8 {
		t.Fatal("exact subject range lost declaration-only originals or included siblings", count, err)
	}
	for _, profile := range []int16{1, 2} {
		key := seed("tenant-a", "identity.mfa.enable", profile, false)
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.commands SET preparation_started_generation=generation,mfa_direct_origin_subject_id='start-user' WHERE command_id=$1`, key); err != nil {
			t.Fatal("initial start without a declaration did not retain original subject", err)
		}
		legacyStarted := seed("tenant-a", "identity.mfa.enable", profile, false)
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.commands SET preparation_started_generation=generation WHERE command_id=$1`, legacyStarted); err != nil {
			t.Fatal(err)
		}
		constraintFailure(`UPDATE identity.commands SET mfa_direct_origin_subject_id='start-user' WHERE command_id=$1`, legacyStarted)
	}
	var indexReady bool
	if err := pool.Raw().QueryRow(ctx, `SELECT EXISTS (
 SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid JOIN pg_am a ON a.oid=c.relam
 WHERE i.indexrelid=to_regclass('identity.commands_mfa_direct_origin_subject')
 AND i.indrelid='identity.commands'::regclass AND a.amname='btree'
 AND i.indisvalid AND i.indisready AND i.indislive AND i.indnkeyatts=3 AND i.indnatts=3
 AND pg_get_indexdef(i.indexrelid,1,true)='tenant_id'
 AND pg_get_indexdef(i.indexrelid,2,true)='mfa_direct_origin_subject_id'
 AND pg_get_indexdef(i.indexrelid,3,true)='command_id'
 AND pg_get_expr(i.indpred,i.indrelid)='(mfa_direct_origin_subject_id IS NOT NULL)')`).Scan(&indexReady); err != nil || !indexReady {
		t.Fatal("online phase did not install exact usable subject range", err)
	}
}
