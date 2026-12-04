//go:build integration

package passwordpostgres

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Transaction-owned fixtures leave the supplied disposable database unchanged;
// this test creates or drops no database and resets no existing schema. The
// password history is real; minimal kernel parents isolate its CHECK/FK/index
// contract, not command authorization or proof authentication.
func TestUserAnonymizeConsumptionMigrationNativeTuple(t *testing.T) {
	port, file := os.Getenv("IDENTITY_REFERENCE_POSTGRES_PORT"), os.Getenv("IDENTITY_REFERENCE_PASSWORD_FILE")
	credential, err := os.ReadFile(file)
	if err != nil || file == "" || port == "" {
		t.Fatal("disposable PostgreSQL required")
	}
	u := &url.URL{Scheme: "postgres", User: url.UserPassword("postgres", strings.TrimSpace(string(credential))), Host: net.JoinHostPort("127.0.0.1", port), Path: "/postgres", RawQuery: "sslmode=disable"}
	clear(credential)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, u.String())
	if err != nil {
		t.Fatal("disposable primary unavailable")
	}
	defer conn.Close(context.Background())
	var rich migrations.Source = ActionReauthenticationMigrationSource{Base: EmailReauthenticationMigrationSource{}, Version: 10}
	rich = PhoneReauthenticationMigrationSource{Base: rich, Version: 11}
	rich = PhoneRemovalReauthenticationMigrationSource{Base: rich, Version: 12}
	rich = PhoneChangeReauthenticationMigrationSource{Base: rich, Version: 13}
	rich = OrganizationLifecycleReauthenticationMigrationSource{Base: rich, Version: 14}
	rich = AnonymousUpgradeReauthenticationMigrationSource{Base: rich, Version: 15}
	rich = PasskeyReauthenticationMigrationSource{Base: rich, Version: 16}
	rich = PasskeyManagementReauthenticationMigrationSource{Base: rich, Version: 17}
	rich = PasskeyDeletionReauthenticationMigrationSource{Base: rich, Version: 18}
	rich = AccountUnlinkReauthenticationMigrationSource{Base: rich, Version: 19}
	for _, tc := range []struct {
		name             string
		base             migrations.Source
		optionalAdmitted bool
	}{
		{"minimal", MigrationSource{}, false},
		{"rich", rich, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := conn.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			exec := func(sql string, args ...any) {
				t.Helper()
				if _, err := tx.Exec(ctx, sql, args...); err != nil {
					t.Fatalf("native tuple fixture failed: %v", err)
				}
			}
			exec(`CREATE SCHEMA identity;
CREATE DOMAIN identity.directory_id AS text CHECK(VALUE<>'');
CREATE DOMAIN identity.version AS bigint CHECK(VALUE>0);
CREATE TABLE identity.users(tenant_id identity.directory_id,user_id identity.directory_id,PRIMARY KEY(tenant_id,user_id));
CREATE TABLE identity.commands(tenant_id identity.directory_id,purpose text COLLATE "C",command_id bytea,PRIMARY KEY(tenant_id,purpose,command_id));
CREATE TABLE identity.credential_references(tenant_id identity.directory_id,user_id identity.directory_id,credential_id identity.directory_id,PRIMARY KEY(tenant_id,user_id,credential_id));
INSERT INTO identity.users VALUES('tenant-a','user-a');`)
			before, err := tc.base.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, step := range before {
				exec(step.UpSQL())
			}
			commandID := byte(0)
			command := func(purpose string) []byte {
				t.Helper()
				commandID++
				id := make([]byte, 16)
				id[15] = commandID
				exec(`INSERT INTO identity.commands(tenant_id,purpose,command_id) VALUES('tenant-a',$1,$2)`, purpose, id)
				return id
			}
			oldVerifier, oldConsumer := command("identity.password.verify"), command("identity.password.change")
			newVerifier, secondVerifier := command("identity.password.verify"), command("identity.password.verify")
			anonymize := command("identity.user.anonymize")
			optional := command("identity.organization.archive")
			unsupported := command("identity.mfa.disable")
			payload := []byte("opaque-retained-native-proof")
			const oldProof = "old-proof-aaaaaaaaaaaaaa"
			const newProof = "new-proof-aaaaaaaaaaaaaa"
			const secondProof = "second-proof-aaaaaaaaaaa"
			exec(`INSERT INTO identity_password.reauthentication_records(proof_id,tenant_id,user_id,command_id,purpose,record,consumed_command_id,consumed_purpose,consumed_at)
VALUES($1,'tenant-a','user-a',$2,'identity.password.verify',$3,$4,'identity.password.change','2026-01-01 00:00:00+00')`, oldProof, oldVerifier, payload, oldConsumer)
			for _, proof := range []struct {
				id      string
				command []byte
			}{{newProof, newVerifier}, {secondProof, secondVerifier}} {
				exec(`INSERT INTO identity_password.reauthentication_records(proof_id,tenant_id,user_id,command_id,purpose,record)
VALUES($1,'tenant-a','user-a',$2,'identity.password.verify',$3)`, proof.id, proof.command, payload)
			}
			update := func(proof string, consumer []byte, purpose string, wantCode string) {
				t.Helper()
				exec("SAVEPOINT tuple_write")
				_, err := tx.Exec(ctx, `UPDATE identity_password.reauthentication_records SET consumed_command_id=$2,consumed_purpose=$3,consumed_at='2026-02-01 00:00:00+00' WHERE proof_id=$1`, proof, consumer, purpose)
				if wantCode == "" {
					if err != nil {
						t.Fatalf("previously admitted or new exact purpose rejected: %v", err)
					}
				} else {
					pgErr, ok := errors.AsType[*pgconn.PgError](err)
					if !ok || pgErr.Code != wantCode {
						t.Fatalf("expected custody constraint %s, got %v", wantCode, err)
					}
					exec("ROLLBACK TO SAVEPOINT tuple_write")
				}
				exec("RELEASE SAVEPOINT tuple_write")
			}
			update(newProof, anonymize, "identity.user.anonymize", "23514")
			source := UserAnonymizeConsumptionMigrationSource{Base: tc.base, AddVersion: 40, ValidateVersion: 45, CutoverVersion: 50}
			history, err := source.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			steps := history[len(before):]
			exec(steps[0].UpSQL())
			update(newProof, anonymize, "identity.user.anonymize", "23514")
			var validated bool
			if err := tx.QueryRow(ctx, `SELECT convalidated FROM pg_catalog.pg_constraint WHERE conrelid='identity_password.reauthentication_records'::regclass AND conname='reauthentication_consumption_user_anonymize'`).Scan(&validated); err != nil || validated {
				t.Fatal("add phase scanned existing rows or omitted new-write constraint", err)
			}
			exec(steps[1].UpSQL())
			update(newProof, anonymize, "identity.user.anonymize", "23514")
			// The outer fixture transaction replaces the runner's commits. Preserve
			// the add phase's empty temporary object under another temporary name.
			exec("ALTER TABLE pg_temp.identity_password_user_anonymize_guard RENAME TO identity_password_user_anonymize_add_guard")
			exec(steps[2].UpSQL())
			update(newProof, anonymize, "identity.user.anonymize", "")
			update(secondProof, anonymize, "identity.user.anonymize", "23505")
			update(secondProof, unsupported, "identity.mfa.disable", "23514")
			for _, malformed := range []struct {
				name string
				sql  string
			}{
				{"partial tuple", `UPDATE identity_password.reauthentication_records SET consumed_purpose=NULL WHERE proof_id=$1`},
				{"invalid command width", `UPDATE identity_password.reauthentication_records SET consumed_command_id=decode('01','hex') WHERE proof_id=$1`},
				{"infinite consumption time", `UPDATE identity_password.reauthentication_records SET consumed_at='infinity' WHERE proof_id=$1`},
			} {
				exec("SAVEPOINT malformed_tuple")
				_, err := tx.Exec(ctx, malformed.sql, newProof)
				pgErr, ok := errors.AsType[*pgconn.PgError](err)
				if !ok || pgErr.Code != "23514" {
					t.Fatalf("%s weakened the original complete-marker constraint: %v", malformed.name, err)
				}
				exec("ROLLBACK TO SAVEPOINT malformed_tuple")
				exec("RELEASE SAVEPOINT malformed_tuple")
			}
			if tc.optionalAdmitted {
				update(secondProof, optional, "identity.organization.archive", "")
			} else {
				update(secondProof, optional, "identity.organization.archive", "23514")
			}
			missingCommand := make([]byte, 16)
			missingCommand[0] = 127
			update(secondProof, missingCommand, "identity.user.anonymize", "23503")
			var record, verifier, consumer []byte
			var purpose string
			var consumedAt time.Time
			if err := tx.QueryRow(ctx, `SELECT record,command_id,consumed_command_id,consumed_purpose,consumed_at FROM identity_password.reauthentication_records WHERE proof_id=$1`, oldProof).Scan(&record, &verifier, &consumer, &purpose, &consumedAt); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(record, payload) || !bytes.Equal(verifier, oldVerifier) || !bytes.Equal(consumer, oldConsumer) || purpose != "identity.password.change" || !consumedAt.Equal(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) {
				t.Fatal("preexisting signed proof or consumption marker changed")
			}
			if err := tx.QueryRow(ctx, `SELECT convalidated FROM pg_catalog.pg_constraint WHERE conrelid='identity_password.reauthentication_records'::regclass AND conname='reauthentication_consumption_complete'`).Scan(&validated); err != nil || !validated {
				t.Fatal("cutover did not retain a validated canonical guard", err)
			}
		})
	}
}
