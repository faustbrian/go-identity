//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Synthetic signed records isolate the storage leaf, not current-owner
// admission or producer verification. The protected native consumer must also
// prove those owners through its actual guarded Work composition.
func TestOAuthReauthenticationConsumptionSQLRollbackAndExactlyOnce(t *testing.T) {
	ctx, db, record, binding := oauthConsumptionDatabase(t, true)
	for _, candidate := range []struct {
		name   string
		change func(*auth.SignedReauthenticationRecord, *identity.CommandBinding)
	}{
		{"canonical mismatch", func(r *auth.SignedReauthenticationRecord, _ *identity.CommandBinding) { r.CredentialVersion++ }},
		{"foreign tenant", func(_ *auth.SignedReauthenticationRecord, b *identity.CommandBinding) { b.TenantID = "other-tenant" }},
		{"foreign user", func(_ *auth.SignedReauthenticationRecord, b *identity.CommandBinding) { b.UserID = "other-user" }},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			r, b := record, binding
			candidate.change(&r, &b)
			tx := oauthConsumptionBegin(t, ctx, db)
			var forbidden identity.ForbiddenError
			if err := consumeOAuthReauthenticationRecord(ctx, oauthConsumptionSQLWork{tx}, "oauth_rp", b, r, time.Minute); !errors.As(err, &forbidden) {
				t.Fatal("foreign or changed original was not refused", err)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal("rollback refused command", err)
			}
		})
	}
	tx := oauthConsumptionBegin(t, ctx, db)
	if err := consumeOAuthReauthenticationRecord(ctx, oauthConsumptionSQLWork{tx}, "oauth_rp", binding, record, time.Minute); err != nil {
		t.Fatal("mark original proof inside rollback transaction", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal("rollback proof consumption", err)
	}
	var unused bool
	if err := db.QueryRow(ctx, `SELECT consumed_command_id IS NULL AND consumed_purpose IS NULL AND consumed_at IS NULL FROM oauth_rp.reauthentication_records WHERE proof_id=$1`, string(record.Proof.Proof.ID)).Scan(&unused); err != nil || !unused {
		t.Fatal("rolled-back protected mutation consumed proof", err)
	}
	tx = oauthConsumptionBegin(t, ctx, db)
	if err := consumeOAuthReauthenticationRecord(ctx, oauthConsumptionSQLWork{tx}, "oauth_rp", binding, record, time.Minute); err != nil {
		t.Fatal("consume exact original after rollback", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit protected proof use", err)
	}
	second := binding
	second.CommandID = "AwMDAwMDAwMDAwMDAwMDAw"
	oauthConsumptionSeedCommand(t, ctx, db, second.CommandID, "identity.password.set", false)
	tx = oauthConsumptionBegin(t, ctx, db)
	var forbidden identity.ForbiddenError
	if err := consumeOAuthReauthenticationRecord(ctx, oauthConsumptionSQLWork{tx}, "oauth_rp", second, record, time.Minute); !errors.As(err, &forbidden) {
		t.Fatal("distinct logical command reused a consumed proof", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal("rollback second-use denial", err)
	}
	var command, wire []byte
	var purpose string
	var consumedAt time.Time
	if err := db.QueryRow(ctx, `SELECT consumed_command_id,consumed_purpose,consumed_at,record FROM oauth_rp.reauthentication_records WHERE proof_id=$1`, string(record.Proof.Proof.ID)).Scan(&command, &purpose, &consumedAt, &wire); err != nil {
		t.Fatal("read exact committed consumption", err)
	}
	expected, err := encodeOAuthReauthenticationRecord(record)
	if err != nil || !bytes.Equal(command, bytes.Repeat([]byte{2}, 16)) || purpose != "identity.password.set" || consumedAt.Before(record.Proof.Proof.IssuedAt) || !consumedAt.Before(record.Proof.Proof.ExpiresAt) || !bytes.Equal(wire, expected) {
		t.Fatal("consumption changed original signed evidence or command identity", err)
	}
	for _, statement := range []string{
		`UPDATE oauth_rp.reauthentication_records SET consumed_command_id=NULL,consumed_purpose=NULL,consumed_at=NULL WHERE proof_id=$1`,
		`UPDATE oauth_rp.reauthentication_records SET consumed_command_id=decode(repeat('03',16),'hex') WHERE proof_id=$1`,
		`UPDATE oauth_rp.reauthentication_records SET record='altered'::bytea WHERE proof_id=$1`,
		`UPDATE oauth_rp.reauthentication_records SET origin_transaction_id='BQUFBQUFBQUFBQUFBQUFBQ' WHERE proof_id=$1`,
	} {
		_, err := db.Exec(ctx, statement, string(record.Proof.Proof.ID))
		var guard *pgconn.PgError
		if !errors.As(err, &guard) || guard.Code != "23514" {
			t.Fatal("retained consumption or original signed tuple could be rewritten", err)
		}
	}
}

func TestOAuthReauthenticationConsumptionSQLKeepsHistoricalOriginsUnavailable(t *testing.T) {
	ctx, db, record, binding := oauthConsumptionDatabaseWithOrigin(t, true, nil)
	tx := oauthConsumptionBegin(t, ctx, db)
	origin, _, err := lockOAuthReauthenticationRecord(ctx, oauthConsumptionSQLWork{tx}, "oauth_rp", binding, record, time.Minute)
	var forbidden identity.ForbiddenError
	if !errors.As(err, &forbidden) || origin != "" {
		t.Fatal("historical proof without original RP pointer became consumable", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(ctx, `UPDATE oauth_rp.reauthentication_records SET origin_transaction_id=$2 WHERE proof_id=$1`, string(record.Proof.Proof.ID), *oauthConsumptionOrigin())
	var guard *pgconn.PgError
	if !errors.As(err, &guard) || guard.Code != "23514" {
		t.Fatal("historical RP pointer could be silently backfilled", err)
	}
	var unused bool
	if err := db.QueryRow(ctx, `SELECT consumed_command_id IS NULL AND origin_transaction_id IS NULL FROM oauth_rp.reauthentication_records WHERE proof_id=$1`, string(record.Proof.Proof.ID)).Scan(&unused); err != nil || !unused {
		t.Fatal("historical proof was consumed or backfilled", err)
	}
}

func TestOAuthReauthenticationConsumptionSQLRequiresCommittedIssuer(t *testing.T) {
	ctx, db, record, binding := oauthConsumptionDatabase(t, false)
	// Retained metadata may exist without a terminal issuing command; it must
	// never become usable proof merely because its canonical signed bytes match.
	tx := oauthConsumptionBegin(t, ctx, db)
	var forbidden identity.ForbiddenError
	if err := consumeOAuthReauthenticationRecord(ctx, oauthConsumptionSQLWork{tx}, "oauth_rp", binding, record, time.Minute); !errors.As(err, &forbidden) {
		t.Fatal("uncommitted issuer released usable proof", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
}

func oauthConsumptionDatabase(t *testing.T, committed bool) (context.Context, *pgx.Conn, auth.SignedReauthenticationRecord, identity.CommandBinding) {
	t.Helper()
	return oauthConsumptionDatabaseWithOrigin(t, committed, oauthConsumptionOrigin())
}

func oauthConsumptionDatabaseWithOrigin(t *testing.T, committed bool, origin *string) (context.Context, *pgx.Conn, auth.SignedReauthenticationRecord, identity.CommandBinding) {
	t.Helper()
	return oauthConsumptionDatabaseIssued(t, committed, origin, 0)
}

// oauthConsumptionDatabaseIssued stamps the proof lead after database time,
// as an application clock ahead of PostgreSQL (or behind it, when negative)
// admits the provider's authentication time.
func oauthConsumptionDatabaseIssued(t *testing.T, committed bool, origin *string, lead time.Duration) (context.Context, *pgx.Conn, auth.SignedReauthenticationRecord, identity.CommandBinding) {
	t.Helper()
	ctx, db := rpMigrationDatabase(t)
	prior, err := (MigrationSource{Schema: "oauth_rp", Version: 100}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	producer, err := (ReauthenticationMigrationSource{Schema: "oauth_rp", Version: 101, ValidationVersion: 102}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	consumer, err := (ReauthenticationConsumptionMigrationSource{Schema: "oauth_rp", Version: 103, ValidationVersion: 104}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range append(append(prior, producer...), consumer...) {
		tx := oauthConsumptionBegin(t, ctx, db)
		if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install separately committed OAuth record history", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant-a','original-user','active',7)`); err != nil {
		t.Fatal(err)
	}
	record, binding, _ := oauthConsumptionFixture(t)
	var now time.Time
	if err := db.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	now = now.Add(lead).UTC()
	record.Proof.Proof.IssuedAt, record.Proof.Proof.ExpiresAt = now, now.Add(time.Minute)
	key, err := NewReauthenticationSigningKey("consumption-evidence", ed25519.NewKeyFromSeed(bytes.Repeat([]byte{27}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	record, err = key.sign(record)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := encodeOAuthReauthenticationRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	original := identity.CommandID(record.Proof.Proof.ID)
	oauthConsumptionSeedCommand(t, ctx, db, original, "identity.oauth.reauthenticate", committed)
	oauthConsumptionSeedCommand(t, ctx, db, binding.CommandID, "identity.password.set", false)
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(original))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO oauth_rp.reauthentication_records(proof_id,tenant_id,user_id,command_id,purpose,record,origin_transaction_id) VALUES($1,'tenant-a','original-user',$2,'identity.oauth.reauthenticate',$3,$4)`, string(original), command, wire, origin); err != nil {
		t.Fatal("seed synthetic committed native output", err)
	}
	return ctx, db, record, binding
}

func oauthConsumptionSeedCommand(t *testing.T, ctx context.Context, db *pgx.Conn, command identity.CommandID, purpose string, committed bool) {
	t.Helper()
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(command))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,'tenant-a',$2,$3,1,$4)`, raw, purpose, bytes.Repeat([]byte{4}, 32), []byte{1}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,'tenant-a',$2)`, raw, purpose); err != nil {
		t.Fatal(err)
	}
	if committed {
		if _, err := db.Exec(ctx, `UPDATE identity.commands SET state='committed',generation=1,attempt=1,lease_owner=$1,lease_until=statement_timestamp()+interval '1 minute',heartbeat_at=statement_timestamp(),created_at=statement_timestamp(),updated_at=statement_timestamp(),result_version=1,terminal_class='committed',result=$2,terminal_at=statement_timestamp() WHERE command_id=$1`, raw, []byte{1}); err != nil {
			t.Fatal("seed synthetic terminal issuing command", err)
		}
	}
}

func oauthConsumptionBegin(t *testing.T, ctx context.Context, db *pgx.Conn) pgx.Tx {
	t.Helper()
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := tx.Rollback(cleanup); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
			t.Error("owned record transaction cleanup failed", err)
		}
	})
	return tx
}

type oauthConsumptionSQLWork struct{ pgx.Tx }

func (w oauthConsumptionSQLWork) Query(ctx context.Context, sql string, args ...any) (oauthReauthenticationConsumptionRows, error) {
	return w.Tx.Query(ctx, sql, args...)
}
func (w oauthConsumptionSQLWork) Exec(ctx context.Context, sql string, args ...any) (int64, error) {
	result, err := w.Tx.Exec(ctx, sql, args...)
	return result.RowsAffected(), err
}
func (w oauthConsumptionSQLWork) DatabaseTime(ctx context.Context) (time.Time, error) {
	var now time.Time
	err := w.Tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now)
	return now, err
}
